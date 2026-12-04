// Project:   hyperi-agent
// File:      crates/agent-core/src/scrub.rs
// Purpose:   Secrets and personal data scrubbed from records by grippo's scrubber
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Secrets and personal data scrubbed from records by grippo's scrubber.
//!
//! The scrubber makes every decision. This module turns the `scrub` section into its build
//! options and its report into the agent's counts, and is the only one that names its crate.

use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, OnceLock, PoisonError};

use scalo::grippo::scrub::{
    AllowlistConfig, FIELD_RULE, GITLEAKS, HashKey, Kind, Layers, PII_RULES, Redaction, Report,
    RuleConfig, ScrubError, ScrubScratch, Scrubber, ScrubberBuilder, SkipTarget, Strictness,
};
use serde_json::Value;

use crate::config::{AllowValuesSection, RedactionSection, ScrubModeSection, ScrubSection};
use crate::cursor::replace_private_file;
use crate::secret::read_secret_file;

/// The file under the state folder holding the key an install generated for itself.
pub const KEY_FILE: &str = "scrub-hash-key";

/// The shipped gitleaks rules, read once.
static SHIPPED: LazyLock<Result<RuleConfig, String>> =
    LazyLock::new(|| RuleConfig::from_toml(GITLEAKS).map_err(|e| e.to_string()));

fn shipped() -> Result<&'static RuleConfig, String> {
    SHIPPED.as_ref().map_err(Clone::clone)
}

/// A hash key, which never shows in `Debug` output.
#[derive(Clone)]
pub struct Key(HashKey);

impl Key {
    /// The key a key file holds, or `None` when it holds nothing.
    #[must_use]
    pub fn new(text: String) -> Option<Self> {
        HashKey::new(text.into_bytes()).map(Self)
    }
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Key(<redacted>)")
    }
}

/// One rule's counts, by layer and kind.
type RuleCounts = BTreeMap<(&'static str, &'static str), u64>;

/// What the scrubbers have counted since the agent started, which a reload keeps.
#[derive(Debug, Default)]
pub struct Tally {
    /// Counts by rule.
    rows: Mutex<BTreeMap<String, RuleCounts>>,
    /// The rules the running config's build left out.
    skipped: Mutex<Vec<String>>,
    /// Records a scrub changed.
    changed: AtomicU64,
}

/// One count of the tally.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TallyRow {
    /// The rule id, such as `github-pat`, `credential-field` or `email`.
    pub rule: String,
    /// `secret`, `field`, `text` or `pii`.
    pub layer: &'static str,
    /// `redacted`, `observed`, `allowlisted_value`, `excepted_field`, `low_entropy`, or
    /// `skipped_rule` for a rule the build left out, whose count is 1.
    pub kind: &'static str,
    /// How many, since the agent started.
    pub count: u64,
}

impl Tally {
    fn add(&self, report: &Report) {
        if report.is_empty() {
            return;
        }
        if report.changed() {
            self.changed.fetch_add(1, Ordering::Relaxed);
        }
        let mut rows = self.rows.lock().unwrap_or_else(PoisonError::into_inner);
        for entry in report.entries() {
            let key = (entry.layer.as_str(), entry.kind.as_str());
            let count = u64::from(entry.count);
            if let Some(row) = rows.get_mut(entry.rule) {
                *row.entry(key).or_default() += count;
            } else {
                rows.insert(entry.rule.to_owned(), BTreeMap::from([(key, count)]));
            }
        }
    }

    fn set_skipped(&self, scrubber: &Scrubber) {
        let rules = scrubber
            .skipped()
            .iter()
            .filter_map(|s| match &s.target {
                SkipTarget::Rule(id) => Some(id.clone()),
                _ => None,
            })
            .collect();
        *self.skipped.lock().unwrap_or_else(PoisonError::into_inner) = rules;
    }

    /// Every count, by rule, layer and kind, then each skipped rule.
    #[must_use]
    pub fn rows(&self) -> Vec<TallyRow> {
        let rows = self.rows.lock().unwrap_or_else(PoisonError::into_inner);
        let mut out: Vec<TallyRow> = rows
            .iter()
            .flat_map(|(rule, counts)| {
                counts.iter().map(|(&(layer, kind), &count)| TallyRow {
                    rule: rule.clone(),
                    layer,
                    kind,
                    count,
                })
            })
            .collect();
        drop(rows);
        let skipped = self.skipped.lock().unwrap_or_else(PoisonError::into_inner);
        out.extend(skipped.iter().map(|rule| TallyRow {
            rule: rule.clone(),
            layer: "secret",
            kind: "skipped_rule",
            count: 1,
        }));
        out
    }

    /// The records changed, the totals by kind and the rules skipped, as the heartbeat reports
    /// them.
    #[must_use]
    pub fn summary(&self) -> Value {
        let mut summary = serde_json::Map::new();
        summary.insert(
            "records_changed".into(),
            self.changed.load(Ordering::Relaxed).into(),
        );
        let rows = self.rows.lock().unwrap_or_else(PoisonError::into_inner);
        for kind in Kind::ALL {
            let total: u64 = rows
                .values()
                .flat_map(|counts| counts.iter())
                .filter(|((_, k), _)| *k == kind.as_str())
                .map(|(_, n)| n)
                .sum();
            summary.insert(kind.as_str().into(), total.into());
        }
        drop(rows);
        let skipped = self
            .skipped
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len();
        summary.insert("skipped_rules".into(), skipped.into());
        Value::Object(summary)
    }

    /// Adds `count` to one row, as a scrub would.
    #[cfg(test)]
    pub(crate) fn note(&self, rule: &str, layer: &'static str, kind: &'static str, count: u64) {
        let mut rows = self.rows.lock().unwrap_or_else(PoisonError::into_inner);
        *rows
            .entry(rule.to_owned())
            .or_default()
            .entry((layer, kind))
            .or_default() += count;
    }
}

/// What every build of one config's scrubber takes.
struct Spec {
    config: RuleConfig,
    layers: Layers,
    without: Vec<String>,
    /// The value allowlists for every rule.
    allow: Vec<AllowlistConfig>,
    except: Vec<String>,
    /// What `enforce` writes.
    redaction: Redaction,
}

impl Spec {
    fn build(&self, redaction: Redaction) -> Result<Scrubber, String> {
        let builder = Scrubber::builder()
            .layers(self.layers)
            .redaction(redaction)
            .except_fields(&self.except)
            .without_rules(&self.without);
        self.allow
            .iter()
            .cloned()
            .fold(builder, ScrubberBuilder::allow)
            .build(&self.config)
            .map_err(|e| e.to_string())
    }
}

/// The scrubbers one config builds: its default mode's at once, the other the first time a
/// scrub rule asks for it.
pub struct Scrubbers {
    mode: ScrubModeSection,
    /// None when neither secrets nor personal data are scrubbed.
    spec: Option<Spec>,
    enforce: OnceLock<Option<Scrubber>>,
    observe: OnceLock<Option<Scrubber>>,
    tally: Arc<Tally>,
}

impl fmt::Debug for Scrubbers {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Scrubbers")
            .field("mode", &self.mode)
            .field("on", &self.spec.is_some())
            .finish_non_exhaustive()
    }
}

/// One filter's buffers for each mode's scrubber, reused across records.
#[derive(Debug, Default)]
pub struct Work {
    enforce: Option<(ScrubScratch, Report)>,
    observe: Option<(ScrubScratch, Report)>,
}

impl Scrubbers {
    /// The scrubbers `section` describes, counting into `tally`.
    ///
    /// With `redaction: hash` and no key from the config, the install's own key is read from
    /// [`KEY_FILE`] in `key_dir`, generated there first when it is missing or empty. With no
    /// `key_dir` a key is generated and kept nowhere, as `validate` needs.
    ///
    /// # Errors
    ///
    /// Why the key could not be read or kept, or why the default mode's scrubber did not build.
    pub fn new(
        section: &ScrubSection,
        key_dir: Option<&Path>,
        tally: Arc<Tally>,
    ) -> Result<Self, String> {
        let spec = match layers(section) {
            None => None,
            Some(layers) => Some(Spec {
                config: rule_config(section)?,
                layers,
                without: section.exclude_rules.clone(),
                allow: section
                    .allow_values
                    .iter()
                    .filter(|allow| allow.rules.is_empty())
                    .map(allowlist)
                    .collect(),
                except: section
                    .except_fields
                    .iter()
                    .map(|path| below_event(path).unwrap_or(path).to_owned())
                    .collect(),
                redaction: match section.redaction {
                    RedactionSection::Mask => Redaction::Mask,
                    RedactionSection::Hash => Redaction::Hash(hash_key(section, key_dir)?.0),
                },
            }),
        };
        let scrubbers = Self {
            mode: section.mode,
            spec,
            enforce: OnceLock::new(),
            observe: OnceLock::new(),
            tally,
        };
        scrubbers.prime(section.mode)?;
        Ok(scrubbers)
    }

    /// Builds `mode`'s scrubber now, so a scrub rule's first record doesn't wait for it.
    ///
    /// # Errors
    ///
    /// Why the scrubber did not build.
    pub fn prime(&self, mode: ScrubModeSection) -> Result<(), String> {
        if let (Some(spec), Some(slot)) = (&self.spec, self.slot(mode))
            && slot.get().is_none()
        {
            let built = spec.build(self.redaction(mode))?;
            self.tally.set_skipped(&built);
            let _ = slot.set(Some(built));
        }
        Ok(())
    }

    /// `scrub.mode`, the mode of a record no scrub rule decides.
    #[must_use]
    pub const fn mode(&self) -> ScrubModeSection {
        self.mode
    }

    /// Whether a record scrubbed in `mode` is looked at.
    #[must_use]
    pub const fn scrubs(&self, mode: ScrubModeSection) -> bool {
        self.spec.is_some() && !matches!(mode, ScrubModeSection::Off)
    }

    const fn slot(&self, mode: ScrubModeSection) -> Option<&OnceLock<Option<Scrubber>>> {
        match mode {
            ScrubModeSection::Enforce => Some(&self.enforce),
            ScrubModeSection::Observe => Some(&self.observe),
            ScrubModeSection::Off => None,
        }
    }

    fn redaction(&self, mode: ScrubModeSection) -> Redaction {
        match (mode, &self.spec) {
            (ScrubModeSection::Enforce, Some(spec)) => spec.redaction.clone(),
            _ => Redaction::Observe,
        }
    }

    /// `mode`'s scrubber, built on first use. A build that fails is logged once, and records
    /// in that mode are then sent as they are.
    fn scrubber(&self, mode: ScrubModeSection) -> Option<&Scrubber> {
        let spec = self.spec.as_ref()?;
        self.slot(mode)?
            .get_or_init(|| match spec.build(self.redaction(mode)) {
                Ok(built) => {
                    self.tally.set_skipped(&built);
                    Some(built)
                }
                Err(error) => {
                    tracing::error!(%error, ?mode, "the scrubber did not build; records in this mode are sent unscrubbed");
                    None
                }
            })
            .as_ref()
    }

    /// Scrubs `event` in `mode`, counting what it found.
    pub fn scrub(&self, mode: ScrubModeSection, event: &mut Value, work: &mut Work) {
        let Some(scrubber) = self.scrubber(mode) else {
            return;
        };
        let slot = match mode {
            ScrubModeSection::Enforce => &mut work.enforce,
            ScrubModeSection::Observe => &mut work.observe,
            ScrubModeSection::Off => return,
        };
        let (scratch, report) = slot.get_or_insert_with(|| (scrubber.scratch(), scrubber.report()));
        report.clear();
        scrubber.scrub_value(event, scratch, report);
        self.tally.add(report);
    }
}

/// The layers `section` turns on, or `None` for none.
fn layers(section: &ScrubSection) -> Option<Layers> {
    let mut on: Option<Layers> = None;
    let mut add = |layer: Layers| on = Some(on.map_or(layer, |l| l.with(layer)));
    if section.secrets {
        add(Layers::SECRET.with(Layers::FIELD).with(Layers::TEXT));
    }
    if section.pii {
        add(Layers::PII);
    }
    on
}

/// The shipped rules with the value allowlists `section` gives particular rules.
fn rule_config(section: &ScrubSection) -> Result<RuleConfig, String> {
    let mut config = shipped()?.clone();
    for allow in &section.allow_values {
        for rule in config
            .rules
            .iter_mut()
            .filter(|r| allow.rules.contains(&r.id))
        {
            rule.allowlists.push(allowlist(allow));
        }
    }
    Ok(config)
}

/// `allow` as the scrubber takes it.
fn allowlist(allow: &AllowValuesSection) -> AllowlistConfig {
    let mut config = AllowlistConfig::default();
    config.regexes.clone_from(&allow.regexes);
    config.stopwords.clone_from(&allow.stopwords);
    config
}

/// `path` without its leading `event.`, or `None` when it isn't under `event`.
fn below_event(path: &str) -> Option<&str> {
    path.strip_prefix("event.").filter(|rest| !rest.is_empty())
}

/// The key `section` names, else the install's own.
fn hash_key(section: &ScrubSection, key_dir: Option<&Path>) -> Result<Key, String> {
    if let Some(key) = &section.hash_key {
        return Ok(key.clone());
    }
    let Some(dir) = key_dir else {
        return Key::new(random_hex()?).ok_or_else(|| "no key was generated".to_owned());
    };
    let path = dir.join(KEY_FILE);
    let read = || read_secret_file(&path).map_err(|e| e.to_string());
    let text = if path.exists() {
        read()?
    } else {
        String::new()
    };
    if let Some(key) = Key::new(text) {
        return Ok(key);
    }
    let fresh = random_hex()?;
    replace_private_file(dir, KEY_FILE, format!("{fresh}\n").as_bytes()).map_err(|e| {
        format!(
            "{}: the scrub hash key could not be kept: {e}",
            path.display()
        )
    })?;
    Key::new(read()?).ok_or_else(|| format!("{} holds no key", path.display()))
}

/// 256 random bits from the TLS provider's generator, as hex.
fn random_hex() -> Result<String, String> {
    use std::fmt::Write as _;

    let mut bytes = [0_u8; 32];
    tokio_rustls::rustls::crypto::aws_lc_rs::default_provider()
        .secure_random
        .fill(&mut bytes)
        .map_err(|_| "the OS gave no random bytes for the scrub hash key".to_owned())?;
    Ok(bytes.iter().fold(String::with_capacity(64), |mut hex, b| {
        let _ = write!(hex, "{b:02x}");
        hex
    }))
}

/// Checks what a scrubber build would refuse or skip in `section`, giving the key below
/// `scrub` and why.
///
/// # Errors
///
/// The first field path, value allowlist or excluded rule that the scrubber can't take.
pub fn check(section: &ScrubSection) -> Result<(), (String, String)> {
    for (i, path) in section.except_fields.iter().enumerate() {
        let key = || format!("except_fields[{i}]");
        let Some(below) = below_event(path) else {
            return Err((key(), format!("`{path}` is not under `event.`")));
        };
        Scrubber::builder()
            .layers(Layers::FIELD)
            .strictness(Strictness::Strict)
            .except_fields([below])
            .build(&RuleConfig::default())
            .map_err(|_| {
                (
                    key(),
                    format!(
                        "`{path}` is not a field path: dotted names, and `*` only as a whole last segment"
                    ),
                )
            })?;
    }
    if section.exclude_rules.is_empty() && section.allow_values.is_empty() {
        return Ok(());
    }
    let shipped = shipped().map_err(|e| (String::new(), e))?;
    let gitleaks = |id: &str| shipped.rules.iter().any(|r| r.id == id);
    for (i, id) in section.exclude_rules.iter().enumerate() {
        if id != FIELD_RULE && !gitleaks(id) && !PII_RULES.contains(&id.as_str()) {
            return Err((
                format!("exclude_rules[{i}]"),
                format!(
                    "`{id}` is not a rule: give a gitleaks rule id such as `generic-api-key`, a personal data check ({}), or `{FIELD_RULE}`",
                    PII_RULES.join(", ")
                ),
            ));
        }
    }
    for (i, allow) in section.allow_values.iter().enumerate() {
        if allow.regexes.is_empty() && allow.stopwords.is_empty() {
            return Err((
                format!("allow_values[{i}]"),
                "holds no `regexes` or `stopwords`".to_owned(),
            ));
        }
        if let Some((j, id)) = allow.rules.iter().enumerate().find(|(_, id)| !gitleaks(id)) {
            return Err((
                format!("allow_values[{i}].rules[{j}]"),
                format!(
                    "`{id}` is not a gitleaks rule: `rules` takes gitleaks rule ids, and an entry with no `rules` spares personal data too"
                ),
            ));
        }
        Scrubber::builder()
            .layers(Layers::SECRET)
            .allow(allowlist(allow))
            .build(&RuleConfig::default())
            .map_err(|e| {
                let why = match e {
                    ScrubError::GlobalAllowlist { reason } => {
                        format!("a regex doesn't compile: {reason}")
                    }
                    other => other.to_string(),
                };
                (format!("allow_values[{i}].regexes"), why)
            })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    /// The message `pushed with <a GitHub token> today` scrubbed with `key`.
    fn hashed(key: &str) -> String {
        let section = ScrubSection {
            redaction: RedactionSection::Hash,
            hash_key: Key::new(key.to_owned()),
            pii: false,
            ..ScrubSection::default()
        };
        let scrubbers = Scrubbers::new(&section, None, Arc::default()).unwrap();
        let mut event = json!({ "message": format!("pushed with {PAT} today") });
        scrubbers.scrub(ScrubModeSection::Enforce, &mut event, &mut Work::default());
        event["message"].as_str().unwrap().to_owned()
    }

    /// Split so secret scanners of this repo pass it over.
    const PAT: &str = concat!("ghp_", "R2b9Kq7LmX4vT8zW1nY6pC3sD5fG0hJ2kQ9w");

    #[test]
    fn a_hash_token_is_the_same_wherever_the_key_is_and_differs_with_another() {
        let site = hashed("site key");
        assert!(site.starts_with("pushed with [GITHUB_PAT_"), "{site}");
        assert_eq!(site.len(), "pushed with [GITHUB_PAT_] today".len() + 32);
        assert_eq!(hashed("site key"), site, "one key, one token");
        assert_ne!(hashed("another key"), site);
    }

    #[test]
    fn the_default_scrub_masks_an_address_and_leaves_systemd_unit_names() {
        let scrubbers = Scrubbers::new(&ScrubSection::default(), None, Arc::default()).unwrap();
        let mut event = json!({ "_SYSTEMD_UNIT": "user@1000.service",
            "MESSAGE": "Started getty@tty1.service, mailed ops@corp.internal" });
        scrubbers.scrub(ScrubModeSection::Enforce, &mut event, &mut Work::default());
        let after = json!({ "_SYSTEMD_UNIT": "user@1000.service",
            "MESSAGE": "Started getty@tty1.service, mailed [EMAIL_REDACTED]" });
        assert_eq!(event, after);
    }

    #[cfg(unix)]
    #[test]
    fn an_install_generates_its_hash_key_once_and_keeps_it_private() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let section = ScrubSection {
            redaction: RedactionSection::Hash,
            ..ScrubSection::default()
        };
        let file = dir.path().join(KEY_FILE);
        let first = hash_key(&section, Some(dir.path())).unwrap();
        let kept = std::fs::read_to_string(&file).unwrap();
        assert_eq!(kept.trim_end().len(), 64, "{kept}");
        let mode = std::fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0, "{mode:o}");
        hash_key(&section, Some(dir.path())).unwrap();
        assert_eq!(
            std::fs::read_to_string(&file).unwrap(),
            kept,
            "read again, not replaced"
        );

        std::fs::write(&file, "\n").unwrap();
        hash_key(&section, Some(dir.path())).unwrap();
        let replaced = std::fs::read_to_string(&file).unwrap();
        assert_ne!(replaced, kept, "an emptied file gets a new key");

        let site = ScrubSection {
            hash_key: Key::new("from config".into()),
            ..section
        };
        hash_key(&site, Some(dir.path())).unwrap();
        assert_eq!(
            std::fs::read_to_string(&file).unwrap(),
            replaced,
            "a key from the config leaves the install's own alone"
        );
        assert_eq!(format!("{first:?}"), "Key(<redacted>)");
    }

    #[test]
    fn what_the_scrubber_cannot_take_is_named_by_its_key() {
        let allow = |regexes: &[&str], rules: &[&str]| AllowValuesSection {
            regexes: regexes.iter().map(|r| (*r).to_owned()).collect(),
            stopwords: Vec::new(),
            rules: rules.iter().map(|r| (*r).to_owned()).collect(),
        };
        // (section, the key refused or None when it is taken, a word of the reason)
        let cases = [
            (ScrubSection::default(), None, ""),
            (
                ScrubSection {
                    exclude_rules: vec!["github-pat".into(), "email".into(), FIELD_RULE.into()],
                    allow_values: vec![allow(&["^ghp_0+$"], &["github-pat"]), allow(&["x"], &[])],
                    ..ScrubSection::default()
                },
                None,
                "",
            ),
            (
                ScrubSection {
                    except_fields: vec!["event.a.*".into(), "event_data.b".into()],
                    ..ScrubSection::default()
                },
                Some("except_fields[1]"),
                "not under `event.`",
            ),
            (
                ScrubSection {
                    except_fields: vec!["event.a.*.b".into()],
                    ..ScrubSection::default()
                },
                Some("except_fields[0]"),
                "not a field path",
            ),
            (
                ScrubSection {
                    exclude_rules: vec!["au-tfn".into(), "phone".into()],
                    ..ScrubSection::default()
                },
                Some("exclude_rules[1]"),
                "`phone` is not a rule",
            ),
            (
                ScrubSection {
                    allow_values: vec![allow(&["x"], &["github-pat", "email"])],
                    ..ScrubSection::default()
                },
                Some("allow_values[0].rules[1]"),
                "`email` is not a gitleaks rule",
            ),
            (
                ScrubSection {
                    allow_values: vec![allow(&["(unclosed"], &[])],
                    ..ScrubSection::default()
                },
                Some("allow_values[0].regexes"),
                "doesn't compile",
            ),
            (
                ScrubSection {
                    allow_values: vec![allow(&[], &[])],
                    ..ScrubSection::default()
                },
                Some("allow_values[0]"),
                "holds no",
            ),
        ];
        for (section, key, word) in cases {
            let got = check(&section);
            match key {
                None => assert!(got.is_ok(), "{section:?}: {got:?}"),
                Some(key) => {
                    let (refused, why) = got.expect_err(key);
                    assert_eq!(refused, key, "{why}");
                    assert!(why.contains(word), "{key}: {why}");
                }
            }
        }
    }
}

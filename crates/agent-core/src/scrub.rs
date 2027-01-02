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

mod audit;

use std::borrow::Cow;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};

use scalo::grippo::scrub::{
    AllowlistConfig, FIELD_RULE, FindKind, HashKey, Layers, MIN_HASH_KEY, PII_RULES, PolicyBuilder,
    Redaction, Report, RuleConfig, RuleSpec, ScrubError, ScrubRules, ScrubScratch, Scrubber,
    SkipTarget, Strictness,
};
use serde_json::Value;

use crate::config::{AllowValuesSection, RedactionSection, ScrubModeSection, ScrubSection};
use crate::cursor::replace_private_file;
use crate::secret::read_secret_file;

/// The file under the state folder holding the key an install generated for itself.
pub const KEY_FILE: &str = "scrub-hash-key";

/// grippo's opt-in rules for the password `net use` and `net user` take.
const NET_RULE_IDS: [&str; 2] = ["windows-net-use-password", "windows-net-user-password"];

fn net_rules() -> Result<Vec<RuleSpec>, String> {
    NET_RULE_IDS
        .iter()
        .map(|id| RuleSpec::opt_in(id).ok_or_else(|| format!("grippo has no opt-in rule {id}")))
        .collect()
}

/// The bundled gitleaks and grippo rules and the net rules, read once.
static SHIPPED: LazyLock<Result<RuleConfig, String>> = LazyLock::new(|| {
    let mut config = RuleConfig::bundled().map_err(|e| e.to_string())?;
    config.rules.extend(net_rules()?);
    Ok(config)
});

fn shipped() -> Result<&'static RuleConfig, String> {
    SHIPPED.as_ref().map_err(Clone::clone)
}

/// The net rules alone, built once, for masks that hold whatever `scrub` says.
static NET_PASSWORDS: LazyLock<Result<Scrubber, String>> = LazyLock::new(|| {
    let mut config = RuleConfig::default();
    config.rules = net_rules()?;
    let rules = ScrubRules::builder()
        .layers(Layers::SECRET)
        .build(&config)
        .map_err(|e| e.to_string())?;
    rules.policy().build().map_err(|e| e.to_string())
});

/// A scrubber that masks only the passwords `net use` and `net user` take.
///
/// # Errors
///
/// Why grippo's rules for them did not build.
pub fn net_passwords() -> Result<&'static Scrubber, String> {
    NET_PASSWORDS.as_ref().map_err(Clone::clone)
}

/// Every secret rule, built once, for text no `scrub` setting covers.
static SECRETS: LazyLock<Result<Scrubber, String>> = LazyLock::new(|| {
    let rules = ScrubRules::builder()
        .layers(Layers::ALL.without(Layers::PII))
        .build(shipped()?)
        .map_err(|e| e.to_string())?;
    rules.policy().build().map_err(|e| e.to_string())
});

/// Which of `fields`, each a name and its text, hold a secret by either, whatever `scrub` says.
/// Every one of them when the rules didn't build, so none goes unread.
pub(crate) fn secret_fields(fields: BTreeSet<(String, String)>) -> BTreeSet<(String, String)> {
    let Ok(scrubber) = SECRETS.as_ref() else {
        return fields;
    };
    let one = |(name, text): &(String, String)| serde_json::json!({ name: text });
    let mut masked = Value::Array(fields.iter().map(one).collect());
    let (mut scratch, mut report) = (scrubber.scratch(), scrubber.report());
    scrubber.scrub_in_place_with(&mut masked, &mut scratch, &mut report);
    let after = masked.as_array().map_or(&[][..], Vec::as_slice);
    (fields.into_iter().enumerate())
        .filter(|(n, (name, text))| after.get(*n).and_then(|one| one[name].as_str()) != Some(text))
        .map(|(_, field)| field)
        .collect()
}

/// A hash key, which never shows in `Debug` output.
#[derive(Clone)]
pub struct Key(HashKey);

impl Key {
    /// The key a key file holds, or `None` when it holds nothing.
    ///
    /// # Errors
    ///
    /// A key under [`MIN_HASH_KEY`] bytes, which a search of every shorter key would find.
    pub fn new(text: String) -> Result<Option<Self>, String> {
        if text.is_empty() {
            return Ok(None);
        }
        HashKey::new(text.into_bytes())
            .map(|key| Some(Self(key)))
            .ok_or_else(|| format!("holds a key under {MIN_HASH_KEY} bytes"))
    }
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Key(<redacted>)")
    }
}

/// How gitleaks opens a rule that goes by a product's name near a random value, which guesses.
const NEAR_A_NAME: &str = r"[\w.-]{0,50}?";

/// The other rules that guess: by what comes after `curl -u`, or as 40 hex digits, which a git
/// commit is too.
const GUESSES: [&str; 7] = [
    "curl-auth-header",
    "curl-auth-user",
    "facebook-access-token",
    "freemius-secret-key",
    "kubernetes-secret-yaml",
    "nuget-config-password",
    "sourcegraph-access-token",
];

/// Rules that want a name near a value with a prefix of its own.
const HAVE_A_PREFIX_TOO: [&str; 2] = ["new-relic-user-api-key", "typeform-api-token"];

/// The rules that know a token by its own form, such as `github-pat`.
static TOKEN_RULES: LazyLock<BTreeSet<&'static str>> = LazyLock::new(|| {
    let rules = shipped().map_or(&[][..], |config| &config.rules);
    (rules.iter())
        .filter(|rule| !NET_RULE_IDS.contains(&rule.id.as_str()))
        .filter(|rule| !GUESSES.contains(&rule.id.as_str()))
        .filter(|rule| {
            (rule.regex.as_ref()).is_some_and(|regex| {
                !regex.contains(NEAR_A_NAME) || HAVE_A_PREFIX_TOO.contains(&rule.id.as_str())
            })
        })
        .map(|rule| rule.id.as_str())
        .collect()
});

/// Token rules whose form a public value has too, such as a key a web page gives its visitors.
const PUBLIC_TOO: [&str; 3] = ["flutterwave-public-key", "gcp-api-key", "jwt"];

/// Finds the tokens in a file's text by the rules that know one by its own form.
pub struct TokenFinder {
    scrubber: Scrubber,
    scratch: ScrubScratch,
}

impl TokenFinder {
    /// A finder for one thread.
    ///
    /// # Errors
    ///
    /// Why the shipped rules did not build.
    pub fn new() -> Result<Self, String> {
        let rules = TOKEN_RULES.iter().filter(|rule| !PUBLIC_TOO.contains(rule));
        let rules = ScrubRules::builder()
            .layers(Layers::SECRET)
            .only_rules(rules.copied())
            .build(shipped()?)
            .map_err(|e| e.to_string())?;
        let scrubber = rules.policy().build().map_err(|e| e.to_string())?;
        Ok(Self {
            scratch: scrubber.scratch(),
            scrubber,
        })
    }

    /// The rules that know a token in `text`.
    pub fn rules(&mut self, text: &[u8]) -> BTreeSet<&'static str> {
        let found = self.scrubber.find_with(text, &mut self.scratch);
        (found.iter())
            .filter_map(|find| TOKEN_RULES.get(find.rule).copied())
            .collect()
    }
}

/// Most sources and rules [`Tally`] keeps tokens by, and the most of them a heartbeat lists.
const KEPT_TOKENS: usize = 1024;
const LISTED_TOKENS: usize = 50;

/// The tokens one rule found in one source's records.
#[derive(Debug, Default)]
struct Tokens {
    masked: u64,
    /// Found by a source that observes, so left as written there.
    observed: u64,
    /// The find's place among all of them, so the latest can be listed first.
    last: u64,
}

/// The tokens found, by source and rule.
#[derive(Debug, Default)]
struct TokensBySource {
    rows: BTreeMap<(String, &'static str), Tokens>,
    finds: u64,
}

impl TokensBySource {
    fn add(&mut self, source: &str, found: impl Iterator<Item = (&'static str, bool, u64)>) {
        for (rule, masked, count) in found {
            self.finds += 1;
            let key = (source.to_owned(), rule);
            if self.rows.len() >= KEPT_TOKENS && !self.rows.contains_key(&key) {
                let oldest = self.rows.iter().min_by_key(|(_, tokens)| tokens.last);
                if let Some(key) = oldest.map(|(key, _)| key.clone()) {
                    self.rows.remove(&key);
                }
            }
            let tokens = self.rows.entry(key).or_default();
            *(if masked {
                &mut tokens.masked
            } else {
                &mut tokens.observed
            }) += count;
            tokens.last = self.finds;
        }
    }

    /// The rows a heartbeat lists, those left as written first and then the latest, and how many
    /// of those kept it leaves out.
    fn listed(&self) -> (Vec<Value>, usize) {
        let mut rows: Vec<_> = self.rows.iter().collect();
        rows.sort_by_key(|(_, tokens)| Reverse((tokens.observed > 0, tokens.last)));
        let left_out = rows.len().saturating_sub(LISTED_TOKENS);
        rows.truncate(LISTED_TOKENS);
        let row = |((source, rule), tokens): (&(String, &str), &Tokens)| {
            serde_json::json!({ "source": source, "rule": rule, "masked": tokens.masked,
                "observed": tokens.observed })
        };
        (rows.into_iter().map(row).collect(), left_out)
    }
}

/// One kind of find in a report.
#[derive(Clone, Copy)]
struct Found<'a> {
    rule: &'a str,
    layer: &'static str,
    kind: FindKind,
    count: u64,
}

/// Each token in `found`: its rule, whether it was masked, and how many.
fn tokens_in<'a>(
    found: impl Iterator<Item = Found<'a>>,
) -> impl Iterator<Item = (&'static str, bool, u64)> {
    found.filter_map(|found| {
        let masked = match found.kind {
            FindKind::Redacted => true,
            FindKind::Observed => false,
            _ => return None,
        };
        let &rule = TOKEN_RULES.get(found.rule)?;
        Some((rule, masked, found.count))
    })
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
    /// The tokens found as each source was read.
    tokens: Mutex<TokensBySource>,
}

/// One count of the tally.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TallyRow {
    /// The rule id, such as `github-pat`, `credential-field` or `email`.
    pub rule: String,
    /// `secret`, `field`, `text` or `pii`.
    pub layer: &'static str,
    /// What was done, as grippo's [`FindKind`] names it, such as `redacted` or `malformed`, or
    /// `skipped_rule` for a rule the build left out, whose count is 1.
    pub kind: &'static str,
    /// How many, since the agent started.
    pub count: u64,
}

impl Tally {
    /// Adds what a scrub found, in the records of `source` where one is being read, and what the
    /// scrub of a command's `arguments` before it masked, as finds of `kind`.
    fn add(&self, report: &Report, (arguments, kind): (&Report, FindKind), source: Option<&str>) {
        if report.is_empty() && !arguments.changed() {
            return;
        }
        let found = || {
            // What they held and kept is in the other report too.
            let masked = arguments
                .entries()
                .filter(|entry| entry.kind == FindKind::Redacted);
            let masked = masked.map(|entry| (kind, entry));
            let entries = report
                .entries()
                .map(|entry| (entry.kind, entry))
                .chain(masked);
            entries.map(|(kind, entry)| Found {
                rule: entry.rule,
                layer: entry.layer.as_str(),
                kind,
                count: u64::from(entry.count),
            })
        };
        if let Some(source) = source {
            let mut tokens = tokens_in(found()).peekable();
            if tokens.peek().is_some() {
                let mut kept = self.tokens.lock().unwrap_or_else(PoisonError::into_inner);
                kept.add(source, tokens);
            }
        }
        if report.changed() || (kind == FindKind::Redacted && arguments.changed()) {
            self.changed.fetch_add(1, Ordering::Relaxed);
        }
        let mut rows = self.rows.lock().unwrap_or_else(PoisonError::into_inner);
        for found in found() {
            let key = (found.layer, found.kind.as_str());
            if let Some(row) = rows.get_mut(found.rule) {
                *row.entry(key).or_default() += found.count;
            } else {
                rows.insert(found.rule.to_owned(), BTreeMap::from([(key, found.count)]));
            }
        }
    }

    fn set_skipped(&self, rules: &ScrubRules) {
        let rules = rules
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

    /// The records changed, the totals by kind, the rules skipped and the tokens by source, as
    /// the heartbeat reports them.
    #[must_use]
    pub fn summary(&self) -> Value {
        let mut summary = serde_json::Map::new();
        summary.insert(
            "records_changed".into(),
            self.changed.load(Ordering::Relaxed).into(),
        );
        let rows = self.rows.lock().unwrap_or_else(PoisonError::into_inner);
        for kind in FindKind::ALL {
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
        let tokens = self.tokens.lock().unwrap_or_else(PoisonError::into_inner);
        let (rows, left_out) = tokens.listed();
        drop(tokens);
        if !rows.is_empty() {
            // A key with "token" in it is masked by a sink that scrubs.
            summary.insert("by_source".into(), rows.into());
            summary.insert("by_source_omitted".into(), left_out.into());
        }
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

/// One config's policies over one compile of its rules.
struct Policies {
    enforce: Scrubber,
    observe: Scrubber,
    /// `enforce` for a command's arguments, with no excepted field: `event.password` isn't what
    /// follows `--password`.
    arguments: Scrubber,
    /// The same with a plain mask, which `observe` knows from a secret.
    observed_arguments: Scrubber,
}

/// The scrubbers one config builds.
pub struct Scrubbers {
    mode: ScrubModeSection,
    /// The fields of an event `except_fields` leaves alone.
    spared: BTreeSet<String>,
    /// None when neither secrets nor personal data are scrubbed.
    policies: Option<Policies>,
    tally: Arc<Tally>,
}

impl fmt::Debug for Scrubbers {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Scrubbers")
            .field("mode", &self.mode)
            .field("on", &self.policies.is_some())
            .finish_non_exhaustive()
    }
}

/// One filter's scan buffers and report, reused across records and shared by both modes.
#[derive(Debug, Default)]
pub struct Work(Option<Buffers>);

#[derive(Debug)]
struct Buffers {
    scratch: ScrubScratch,
    report: Report,
    /// What the arguments of a command held.
    arguments: Report,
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
    /// Why the key could not be read or kept, or why the rules or a policy did not build.
    pub fn new(
        section: &ScrubSection,
        key_dir: Option<&Path>,
        tally: Arc<Tally>,
    ) -> Result<Self, String> {
        let policies = match layers(section) {
            None => None,
            Some(layers) => {
                let rules = ScrubRules::builder()
                    .layers(layers)
                    .without_rules(&section.exclude_rules)
                    .build(shipped()?)
                    .map_err(|e| e.to_string())?;
                tally.set_skipped(&rules);
                let enforce = match section.redaction {
                    RedactionSection::Mask => Redaction::Mask,
                    RedactionSection::Hash => Redaction::Hash(hash_key(section, key_dir)?.0),
                };
                let build = |except: &[String], redaction| {
                    let policy = policy(&rules, except, section).redaction(redaction);
                    policy.build().map_err(|e| e.to_string())
                };
                Some(Policies {
                    arguments: build(&[], enforce.clone())?,
                    observed_arguments: build(&[], Redaction::Mask)?,
                    enforce: build(&section.except_fields, enforce)?,
                    observe: build(&section.except_fields, Redaction::Observe)?,
                })
            }
        };
        let spared = section.except_fields.iter().map(String::as_str);
        Ok(Self {
            mode: section.mode,
            spared: spared.filter_map(below_event).map(str::to_owned).collect(),
            policies,
            tally,
        })
    }

    /// `scrub.mode`, the mode of a record no scrub rule decides.
    #[must_use]
    pub const fn mode(&self) -> ScrubModeSection {
        self.mode
    }

    /// Whether a record scrubbed in `mode` is looked at.
    #[must_use]
    pub const fn scrubs(&self, mode: ScrubModeSection) -> bool {
        self.policies.is_some() && !matches!(mode, ScrubModeSection::Off)
    }

    /// Scrubs `event` in `mode`, counting what it found, by `source` too where one is being read.
    pub fn scrub(
        &self,
        mode: ScrubModeSection,
        event: &mut Value,
        work: &mut Work,
        source: Option<&str>,
    ) {
        let Some(policies) = &self.policies else {
            return;
        };
        let (scrubber, masks) = match mode {
            ScrubModeSection::Enforce => (&policies.enforce, &policies.arguments),
            ScrubModeSection::Observe => (&policies.observe, &policies.observed_arguments),
            ScrubModeSection::Off => return,
        };
        let Buffers {
            scratch,
            report,
            arguments,
        } = work.0.get_or_insert_with(|| Buffers {
            scratch: scrubber.scratch(),
            report: scrubber.report(),
            arguments: scrubber.report(),
        });
        report.clear();
        arguments.clear();
        let replaced = self.mask_command(masks, event, scratch, arguments);
        scrubber.scrub_in_place_with(event, scratch, report);
        // The scan took them masked, so it counts no find a second time.
        let kind = if matches!(mode, ScrubModeSection::Observe) {
            for (field, value) in replaced {
                event[field] = value;
            }
            FindKind::Observed
        } else {
            FindKind::Redacted
        };
        self.tally.add(report, (arguments, kind), source);
    }

    /// Masks the command line an audit record in `event` has, in its text and in the fields
    /// journald splits it into. Returns each field it changed, as it was.
    fn mask_command(
        &self,
        scrubber: &Scrubber,
        event: &mut Value,
        scratch: &mut ScrubScratch,
        report: &mut Report,
    ) -> Vec<(String, Value)> {
        let Some(fields) = event.as_object_mut() else {
            return Vec::new();
        };
        let mut masked = Vec::new();
        let mut has_line = false;
        // One pass takes fewer instructions than looking up both names, for each event.
        for (key, value) in &*fields {
            let name = match key.as_str() {
                "message" => "message",
                "MESSAGE" => "MESSAGE",
                _ => continue,
            };
            if !self.spared.contains(name)
                && let Some(line) = value.as_str()
            {
                has_line = true;
                let found = audit::scrub(scrubber, line, scratch, report);
                masked.extend(found.map(|found| (name, found)));
            }
        }
        // A `keep` rule can have left the fields without their line, or `except_fields` spares it.
        if !has_line && let Some(line) = audit::joined(fields) {
            let found = audit::scrub(scrubber, &line, scratch, report);
            masked.extend(found.map(|found| ("", found)));
        }
        if masked.is_empty() {
            return Vec::new();
        }
        let mut replaced = Vec::new();
        for (key, value) in fields {
            if self.spared.contains(key) {
                continue;
            }
            let new = masked.iter().find_map(|(name, masked)| {
                if key == name {
                    Some(Cow::Borrowed(masked.line.as_str()))
                } else {
                    masked.split_field(key, value.as_str()?)
                }
            });
            if let Some(new) = new.map(Value::from) {
                replaced.push((key.clone(), std::mem::replace(value, new)));
            }
        }
        if replaced.is_empty() {
            report.clear();
        }
        replaced
    }
}

/// The policy `section` sets over `rules` with the fields `except`, before its redaction.
fn policy(rules: &ScrubRules, except: &[String], section: &ScrubSection) -> PolicyBuilder {
    let except = (except.iter()).map(|path| below_event(path).unwrap_or(path));
    let start = rules.policy().except_fields(except);
    section.allow_values.iter().fold(start, |policy, allow| {
        let list = allowlist(allow);
        if list.regexes.is_empty() && list.stopwords.is_empty() {
            policy
        } else if allow.rules.is_empty() {
            policy.allow(list)
        } else {
            policy.allow_rules(&allow.rules, list)
        }
    })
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

/// `allow` as the scrubber takes it. An empty string matches every value, so it is left out.
fn allowlist(allow: &AllowValuesSection) -> AllowlistConfig {
    let filled = |list: &[String]| list.iter().filter(|s| !s.is_empty()).cloned().collect();
    let mut config = AllowlistConfig::default();
    config.regexes = filled(&allow.regexes);
    config.stopwords = filled(&allow.stopwords);
    config
}

/// The keys of `section` that hold an empty string in a value allowlist.
pub fn empty_allow_values(section: &ScrubSection) -> Vec<String> {
    let mut keys = Vec::new();
    for (i, allow) in section.allow_values.iter().enumerate() {
        for (name, list) in [("regexes", &allow.regexes), ("stopwords", &allow.stopwords)] {
            let empty = (list.iter().enumerate()).filter(|(_, s)| s.is_empty());
            keys.extend(empty.map(|(j, _)| format!("allow_values[{i}].{name}[{j}]")));
        }
    }
    keys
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
        return Key::new(random_hex()?)?.ok_or_else(|| "no key was generated".to_owned());
    };
    let path = dir.join(KEY_FILE);
    let read = || read_secret_file(&path).map_err(|e| e.to_string());
    let text = if path.exists() {
        read()?
    } else {
        String::new()
    };
    let kept = |text| Key::new(text).map_err(|why| format!("{} {why}", path.display()));
    if let Some(key) = kept(text)? {
        return Ok(key);
    }
    let fresh = random_hex()?;
    replace_private_file(dir, KEY_FILE, format!("{fresh}\n").as_bytes()).map_err(|e| {
        format!(
            "{}: the scrub hash key could not be kept: {e}",
            path.display()
        )
    })?;
    kept(read()?)?.ok_or_else(|| format!("{} holds no key", path.display()))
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
    let built = |e: ScrubError| (String::new(), e.to_string());
    let fields = ScrubRules::builder()
        .layers(Layers::FIELD)
        .strictness(Strictness::Strict)
        .build(&RuleConfig::default())
        .map_err(built)?;
    for (i, path) in section.except_fields.iter().enumerate() {
        let key = || format!("except_fields[{i}]");
        let Some(below) = below_event(path) else {
            return Err((key(), format!("`{path}` is not under `event.`")));
        };
        fields
            .policy()
            .except_fields([below])
            .build()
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
    // No config rule is compiled: the build checks the ids against the shipped config.
    let rules = ScrubRules::builder()
        .only_rules(Vec::<String>::new())
        .without_rules(&section.exclude_rules)
        .build(shipped().map_err(|e| (String::new(), e))?)
        .map_err(|e| {
            let Some(id) = first_unknown(&e) else {
                return built(e);
            };
            let i = (section.exclude_rules.iter())
                .position(|rule| *rule == id)
                .unwrap_or_default();
            (
                format!("exclude_rules[{i}]"),
                format!(
                    "`{id}` is not a rule: give a gitleaks or grippo rule id such as `generic-api-key`, a personal data check ({}), or `{FIELD_RULE}`",
                    PII_RULES.join(", ")
                ),
            )
        })?;
    for (i, allow) in section.allow_values.iter().enumerate() {
        if allow.regexes.is_empty() && allow.stopwords.is_empty() {
            return Err((
                format!("allow_values[{i}]"),
                "holds no `regexes` or `stopwords`".to_owned(),
            ));
        }
        let policy = if allow.rules.is_empty() {
            rules.policy().allow(allowlist(allow))
        } else {
            rules.policy().allow_rules(&allow.rules, allowlist(allow))
        };
        policy.build().map_err(|e| {
            let rule = |id: &str, why: &str| {
                let j = allow.rules.iter().position(|r| r == id).unwrap_or_default();
                (format!("allow_values[{i}].rules[{j}]"), format!("`{id}` {why}"))
            };
            if let Some(id) = first_unknown(&e) {
                return rule(
                    &id,
                    "is not a rule: `rules` takes gitleaks and grippo rule ids and personal data checks, and an entry with no `rules` covers them all",
                );
            }
            match e {
                ScrubError::FieldRuleAllowlist => rule(
                    FIELD_RULE,
                    "takes no value allowlist: leave its fields alone with `except_fields`",
                ),
                ScrubError::Allowlist { reason, .. } => (
                    format!("allow_values[{i}].regexes"),
                    format!("a regex doesn't compile: {reason}"),
                ),
                other => (format!("allow_values[{i}].regexes"), other.to_string()),
            }
        })?;
    }
    Ok(())
}

/// The first rule id a build didn't know, when that is why it failed.
fn first_unknown(e: &ScrubError) -> Option<String> {
    match e {
        ScrubError::UnknownRules { unknown } => unknown.first().map(|u| u.id.clone()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    /// The message `pushed with <a GitHub token> today` scrubbed with `key`.
    fn hashed(key: &str) -> String {
        let section = ScrubSection {
            redaction: RedactionSection::Hash,
            hash_key: Key::new(key.to_owned()).unwrap(),
            pii: false,
            ..ScrubSection::default()
        };
        let scrubbers = Scrubbers::new(&section, None, Arc::default()).unwrap();
        let mut event = json!({ "message": format!("pushed with {PAT} today") });
        scrubbers.scrub(
            ScrubModeSection::Enforce,
            &mut event,
            &mut Work::default(),
            None,
        );
        event["message"].as_str().unwrap().to_owned()
    }

    /// Split so secret scanners of this repo pass it over.
    const PAT: &str = concat!("ghp_", "R2b9Kq7LmX4vT8zW1nY6pC3sD5fG0hJ2kQ9w");

    #[test]
    fn tokens_are_counted_by_the_source_they_were_read_from() {
        let tally = Arc::new(Tally::default());
        let scrubbers = Scrubbers::new(&ScrubSection::default(), None, Arc::clone(&tally)).unwrap();
        let scrub = |mode, message: &str, source| {
            let mut event = json!({ "message": message });
            scrubbers.scrub(mode, &mut event, &mut Work::default(), source);
        };
        let pat = format!("pushed with {PAT}");
        let (mask, observe) = (ScrubModeSection::Enforce, ScrubModeSection::Observe);
        assert!(tally.summary().get("by_source").is_none(), "none found yet");
        scrub(observe, &pat, Some("ci"));
        scrub(mask, &pat, Some("app"));
        scrub(mask, &format!("{pat} then {PAT}"), Some("app"));
        scrub(mask, &pat, None);
        // Found by an address's form and by a name beside it, so neither is a known token.
        scrub(mask, "mailed ops@corp.internal", Some("app"));
        scrub(mask, "password=hunter2", Some("app"));
        let summary = tally.summary();
        assert_eq!(
            summary["by_source"],
            json!([
                { "source": "ci", "rule": "github-pat", "masked": 0, "observed": 1 },
                { "source": "app", "rule": "github-pat", "masked": 3, "observed": 0 },
            ]),
            "one left as written comes first"
        );
        assert_eq!(summary["by_source_omitted"], 0);
        assert_eq!(summary["redacted"], 6, "a sink's finds are in the totals");
        let mut beat = json!({ "scrub": summary });
        let sent = beat.clone();
        scrubbers.scrub(mask, &mut beat, &mut Work::default(), None);
        assert_eq!(beat, sent, "a sink that scrubs leaves the list");
    }

    #[test]
    fn a_heartbeat_lists_the_latest_tokens_and_says_how_many_it_leaves_out() {
        let tally = Arc::new(Tally::default());
        let scrubbers = Scrubbers::new(&ScrubSection::default(), None, Arc::clone(&tally)).unwrap();
        let sources = KEPT_TOKENS + 10;
        for n in 0..sources {
            let mut event = json!({ "message": PAT });
            let source = format!("app-{n}");
            let mode = ScrubModeSection::Enforce;
            scrubbers.scrub(mode, &mut event, &mut Work::default(), Some(&source));
        }
        let summary = tally.summary();
        let rows = summary["by_source"].as_array().unwrap();
        assert_eq!(rows.len(), LISTED_TOKENS);
        assert_eq!(rows[0]["source"], format!("app-{}", sources - 1));
        assert_eq!(summary["by_source_omitted"], KEPT_TOKENS - LISTED_TOKENS);
    }

    #[test]
    fn the_token_rules_are_those_that_know_a_token_by_its_form() {
        for (rule, known) in [
            ("github-pat", true),
            ("aws-access-token", true),
            ("private-key", true),
            ("typeform-api-token", true),
            ("generic-api-key", false),
            ("curl-auth-user", false),
            ("sourcegraph-access-token", false),
            ("facebook-secret", false),
            ("windows-net-use-password", false),
            ("email", false),
        ] {
            assert_eq!(TOKEN_RULES.contains(rule), known, "{rule}");
        }
    }

    #[test]
    fn a_hash_token_is_the_same_wherever_the_key_is_and_differs_with_another() {
        let site = hashed("the site's own key");
        assert!(site.starts_with("pushed with [GITHUB_PAT_"), "{site}");
        assert_eq!(site.len(), "pushed with [GITHUB_PAT_] today".len() + 32);
        assert_eq!(hashed("the site's own key"), site, "one key, one token");
        assert_ne!(hashed("another site's key"), site);
    }

    #[test]
    fn the_default_scrub_masks_an_address_and_leaves_systemd_unit_names() {
        let scrubbers = Scrubbers::new(&ScrubSection::default(), None, Arc::default()).unwrap();
        let mut event = json!({ "_SYSTEMD_UNIT": "user@1000.service",
            "MESSAGE": "Started getty@tty1.service, mailed ops@corp.internal" });
        scrubbers.scrub(
            ScrubModeSection::Enforce,
            &mut event,
            &mut Work::default(),
            None,
        );
        let after = json!({ "_SYSTEMD_UNIT": "user@1000.service",
            "MESSAGE": "Started getty@tty1.service, mailed [EMAIL_REDACTED]" });
        assert_eq!(event, after);
    }

    #[test]
    fn the_default_scrub_masks_a_credential_in_a_url_and_keeps_the_rest_of_the_line() {
        let scrubbers = Scrubbers::new(&ScrubSection::default(), None, Arc::default()).unwrap();
        let line = |value: &str, name: &str| {
            format!(
                r#"203.0.113.7 - - [22/Dec/2026:03:14:07 +0000] "GET /orders?{name}={value}&page=2 HTTP/1.1" 200 512 "-" "curl/8.18.0""#
            )
        };
        let random = concat!("9f8e7d6c5b4a", "39281706f5e4d3c2b1a0");
        let mut leaks = Vec::new();
        for (name, value) in [
            ("api_key", random),
            ("apikey", random),
            ("api-key", random),
            ("access_token", random),
            ("token", random),
            ("password", "hunter2"),
        ] {
            let mut event = json!({ "message": line(value, name) });
            scrubbers.scrub(
                ScrubModeSection::Enforce,
                &mut event,
                &mut Work::default(),
                None,
            );
            let after = event["message"].as_str().unwrap();
            if after.contains(value) || !after.contains("&page=2 HTTP/1.1") {
                leaks.push(after.to_owned());
            }
        }
        assert!(leaks.is_empty(), "{leaks:#?}");
    }

    #[test]
    fn windows_fields_that_only_sound_secret_are_sent_as_they_are() {
        let scrubbers = Scrubbers::new(&ScrubSection::default(), None, Arc::default()).unwrap();
        let mut event = json!({
            "event_data": {
                "ElevatedToken": "%%1842",
                "PasswordProperties": "1",
                "TerminalSessionId": "2",
            },
            "user_data": { "EventXML": { "SessionID": "3" } },
        });
        let read = event.clone();
        scrubbers.scrub(
            ScrubModeSection::Enforce,
            &mut event,
            &mut Work::default(),
            None,
        );
        assert_eq!(event, read);

        let mut event = json!({ "event_data": { "AccessToken": "%%1842" } });
        let read = event.clone();
        scrubbers.scrub(
            ScrubModeSection::Enforce,
            &mut event,
            &mut Work::default(),
            None,
        );
        assert_ne!(event, read, "a token field is masked");
    }

    #[test]
    fn a_password_masked_inside_json_text_leaves_the_json_readable() {
        let scrubbers = Scrubbers::new(&ScrubSection::default(), None, Arc::default()).unwrap();
        for text in [
            r#"{"c":"net user bob p4ss\\"}"#,
            r#"{"c":"net use \\\\srv\\share p4ss\\","n":1}"#,
        ] {
            let mut event = json!({ "message": text });
            scrubbers.scrub(
                ScrubModeSection::Enforce,
                &mut event,
                &mut Work::default(),
                None,
            );
            let masked = event["message"].as_str().unwrap();
            assert!(!masked.contains("p4ss"), "{text} -> {masked}");
            let read: Result<Value, _> = serde_json::from_str(masked);
            assert!(read.is_ok(), "{text} -> {masked}: {read:?}");
        }
    }

    #[test]
    fn the_default_scrub_masks_windows_command_line_passwords() {
        let scrubbers = Scrubbers::new(&ScrubSection::default(), None, Arc::default()).unwrap();
        // (command line, the text kept before the password, the password or "" for none)
        let cases = [
            (r"net user bob S3cret! /add", "net user bob ", "S3cret!"),
            (
                r#"net1.exe user "Bob Smith" "pa ss""#,
                r#"net1.exe user "Bob Smith" "#,
                "pa ss",
            ),
            (
                r"cmd.exe /c net user bob S3cret!",
                "cmd.exe /c net user bob ",
                "S3cret!",
            ),
            (
                r"net use \\srv\share S3cret /user:corp\bob",
                r"net use \\srv\share ",
                "S3cret",
            ),
            (
                r"net.exe use Z: \\srv\share /user:corp\bob S3cret /persistent:no",
                r"net.exe use Z: \\srv\share /user:corp\bob ",
                "S3cret",
            ),
            (r"net user bob /delete", r"net user bob /delete", ""),
            (r"net user bob *", r"net user bob *", ""),
            (r"net use Z: /delete", r"net use Z: /delete", ""),
            (
                r"net use /user:corp\bob \\srv\share S3cret",
                r"net use /user:corp\bob \\srv\share ",
                "S3cret",
            ),
            (
                r#"net use /user:"corp\bob smith" \\srv\share S3cret"#,
                r#"net use /user:"corp\bob smith" \\srv\share "#,
                "S3cret",
            ),
            (r"net user bob 'pa ss' /add", "net user bob ", "pa ss"),
            // PowerShell takes any unique prefix of a parameter name.
            (r"tool.exe -Passw hunter2 -x", "tool.exe -Passw", "hunter2"),
            (
                r"tool.exe -Passwor hunter2 -x",
                "tool.exe -Passwor",
                "hunter2",
            ),
            (r"tool.exe -PassThru -x", r"tool.exe -PassThru -x", ""),
            // A pipeline output (4103) parameter binding.
            (
                "ParameterBinding(Connect-Thing): name=\"Name\"; value=\"bob\"\r\nParameterBinding(Connect-Thing): name=\"AdminPassword\"; value=\"hunter2\"",
                "ParameterBinding(Connect-Thing): name=\"Name\"; value=\"bob\"",
                "hunter2",
            ),
            (
                "ParameterBinding(Connect-Thing): name=\"Token\"; value=\"abc123\"",
                "name=\"Token\"; value=",
                "abc123",
            ),
        ];
        for (line, kept, password) in cases {
            let mut event = json!({ "event_data": { "CommandLine": line },
                "message": format!("Process Command Line:\t{line}\r\n") });
            scrubbers.scrub(
                ScrubModeSection::Enforce,
                &mut event,
                &mut Work::default(),
                None,
            );
            for text in [&event["event_data"]["CommandLine"], &event["message"]] {
                let text = text.as_str().unwrap();
                assert!(text.contains(kept), "{line} -> {text}");
                if password.is_empty() {
                    assert!(text.contains(line), "{line} -> {text}");
                } else {
                    assert!(!text.contains(password), "{line} -> {text}");
                }
            }
        }
    }

    #[test]
    fn the_default_scrub_masks_a_secret_behind_escapes_and_line_breaks() {
        let scrubbers = Scrubbers::new(&ScrubSection::default(), None, Arc::default()).unwrap();
        let token = concat!("9f8e7d6c5b4a", "39281706f5e4d3c2b1a0");
        let nested = format!("GET /login?next=%2Fcb%253Faccess_token%253D{token} HTTP/1.1");
        // (what hides the secret, line, secret)
        let cases = [
            (
                "quotes .NET writes as \\u0022",
                r#"{"Message":"body {\u0022password\u0022:\u0022hunter2\u0022,\u0022n\u0022:1}"}"#,
                "hunter2",
            ),
            (
                "the same after a syslog header",
                r#"Dec 23 08:31:00 web1 shop[812]: {"Message":"body {\u0022password\u0022:\u0022hunter2\u0022}"}"#,
                "hunter2",
            ),
            (
                "a PowerShell line carried on by a backtick",
                "net use \\\\srv\\share `\r\n  S3cret /user:corp\\bob",
                "S3cret",
            ),
            (
                "a cmd line carried on by a caret",
                "net use \\\\srv\\share ^\r\n  S3cret /user:corp\\bob",
                "S3cret",
            ),
            (
                "a quote PowerShell escapes inside the value",
                r#"$Password="a`" S3cret""#,
                "S3cret",
            ),
            ("an address encoded twice", &nested, token),
            (
                "net use after an escaped line break",
                r#"{"c":"cd x\r\nnet use \\\\srv\\share S3cret"}"#,
                "S3cret",
            ),
            (
                "net user after an escaped line break",
                r#"{"c":"cd x\nnet user bob S3cret /add"}"#,
                "S3cret",
            ),
            (
                "a name after an escaped line break and tab",
                r#"{"c":"host=db1\n\tpassword=hunter2"}"#,
                "hunter2",
            ),
            (
                "a name after an escaped ampersand",
                r#"{"c":"user=bob\u0026password=hunter2"}"#,
                "hunter2",
            ),
            (
                "a password that looks like a second share",
                r"net use \\srv\share \\S3cret /user:corp\bob",
                "S3cret",
            ),
            ("a full-width colon", "password\u{FF1A}hunter2", "hunter2"),
            (
                "a header value a Python client rejects",
                r"httpx.LocalProtocolError: Illegal header value b'Bearer hunter2\n'",
                "hunter2",
            ),
            (
                "the same with a scheme of its own",
                r"Invalid header value b'Basic Ym9iOmh1bnRlcjI=\n'",
                "Ym9iOmh1bnRlcjI",
            ),
            (
                "a quote inside a rejected header value",
                r"Illegal header value b'abc'S3cret'",
                "S3cret",
            ),
            (
                "a header value Python requests rejects",
                "Invalid leading whitespace, reserved character(s), or return character(s) in header value: ' S3cret'",
                "S3cret",
            ),
            (
                "a header value Go rejects",
                r#"net/http: invalid header field value "S3cret" for key Authorization"#,
                "S3cret",
            ),
            (
                "JSON with a blank before its colon",
                r#"{"msg" : "x\rpassword=hunter2"}"#,
                "hunter2",
            ),
        ];
        let mut leaks = Vec::new();
        for (what, line, secret) in cases {
            let mut event = json!({ "message": line });
            scrubbers.scrub(
                ScrubModeSection::Enforce,
                &mut event,
                &mut Work::default(),
                None,
            );
            let after = event["message"].as_str().unwrap();
            if after.contains(secret) {
                leaks.push(format!("{what}: {after}"));
            }
        }
        assert!(leaks.is_empty(), "{leaks:#?}");
    }

    #[test]
    fn an_event_with_two_names_masked_alike_stays_an_object() {
        let scrubbers = Scrubbers::new(&ScrubSection::default(), None, Arc::default()).unwrap();
        let (bob, ann) = ("bob@corp.example", "ann@corp.example");
        // (where the two names sit, event)
        let cases = [
            ("at the top", json!({ "message": "x", bob: 1, ann: 2 })),
            (
                "one object down",
                json!({ "message": "x", "columns": { bob: 1, ann: 2 } }),
            ),
        ];
        for (at, mut event) in cases {
            scrubbers.scrub(
                ScrubModeSection::Enforce,
                &mut event,
                &mut Work::default(),
                None,
            );
            assert!(event.is_object(), "{at}: {event}");
            let text = event.to_string();
            assert!(!text.contains(bob) && !text.contains(ann), "{at}: {text}");
        }
    }

    #[test]
    fn a_value_allowlist_for_a_personal_data_check_spares_only_what_it_matches() {
        let section = ScrubSection {
            allow_values: vec![AllowValuesSection {
                regexes: vec!["@corp[.]internal$".into()],
                stopwords: Vec::new(),
                rules: vec!["email".into()],
            }],
            ..ScrubSection::default()
        };
        let scrubbers = Scrubbers::new(&section, None, Arc::default()).unwrap();
        let mut event = json!({ "MESSAGE": "mailed ops@corp.internal and bob@example.com" });
        scrubbers.scrub(
            ScrubModeSection::Enforce,
            &mut event,
            &mut Work::default(),
            None,
        );
        let after = json!({ "MESSAGE": "mailed ops@corp.internal and [EMAIL_REDACTED]" });
        assert_eq!(event, after);
    }

    #[test]
    fn an_empty_allow_value_spares_nothing() {
        let list = |entries: &[&str]| entries.iter().map(|s| (*s).to_owned()).collect();
        for (regexes, stopwords, named) in [
            (list(&[""]), Vec::new(), "allow_values[0].regexes[0]"),
            (
                Vec::new(),
                list(&["corp", ""]),
                "allow_values[0].stopwords[1]",
            ),
        ] {
            let section = ScrubSection {
                allow_values: vec![AllowValuesSection {
                    regexes,
                    stopwords,
                    rules: Vec::new(),
                }],
                ..ScrubSection::default()
            };
            check(&section).unwrap();
            assert_eq!(empty_allow_values(&section), [named]);
            let scrubbers = Scrubbers::new(&section, None, Arc::default()).unwrap();
            let mut event = json!({ "MESSAGE": "mailed bob@example.com" });
            scrubbers.scrub(
                ScrubModeSection::Enforce,
                &mut event,
                &mut Work::default(),
                None,
            );
            assert_eq!(
                event,
                json!({ "MESSAGE": "mailed [EMAIL_REDACTED]" }),
                "{named}"
            );
        }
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
            hash_key: Key::new("from the config file".into()).unwrap(),
            ..section.clone()
        };
        hash_key(&site, Some(dir.path())).unwrap();
        assert_eq!(
            std::fs::read_to_string(&file).unwrap(),
            replaced,
            "a key from the config leaves the install's own alone"
        );
        assert_eq!(format!("{first:?}"), "Key(<redacted>)");

        std::fs::write(&file, "short key\n").unwrap();
        let err = hash_key(&section, Some(dir.path())).unwrap_err();
        assert!(err.ends_with("holds a key under 16 bytes"), "{err}");
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "short key\n");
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
                    allow_values: vec![
                        allow(&["^ghp_0+$"], &["github-pat"]),
                        allow(&["x"], &[]),
                        allow(&["@corp[.]internal$"], &["email"]),
                    ],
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
                    exclude_rules: vec!["github-pat".into(), "phone".into()],
                    ..ScrubSection::default()
                },
                Some("exclude_rules[1]"),
                "`phone` is not a rule",
            ),
            (
                ScrubSection {
                    allow_values: vec![allow(&["x"], &["github-pat", "phone"])],
                    ..ScrubSection::default()
                },
                Some("allow_values[0].rules[1]"),
                "`phone` is not a rule",
            ),
            (
                ScrubSection {
                    allow_values: vec![allow(&["x"], &[FIELD_RULE])],
                    ..ScrubSection::default()
                },
                Some("allow_values[0].rules[0]"),
                "takes no value allowlist",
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

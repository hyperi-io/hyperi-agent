// Project:   hyperi-agent
// File:      crates/agent-core/src/attack.rs
// Purpose:   MITRE ATT&CK labels: which techniques an event is relevant to
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! MITRE ATT&CK labels: which techniques an event is relevant to.
//!
//! A rule gives a technique id and nothing else: an auditd key, a Sysmon rule name, a macOS
//! audit key, a rule of `rules/labels/`, or a site's own. The name, the tactics and the current id
//! of one MITRE retired come from `attack/attack.json`.
//!
//! A label is not a detection, and anything that can write to a log can earn its record one.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, LazyLock};

use scalo::grippo::expr::ProgramSet;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::config::FilterSection;
use crate::filter::When;
use crate::record::Record;
use crate::rules::{self, Line};

const DATA_JSON: &str = include_str!("../../../attack/attack.json");
const LABELS: [&str; 2] = [
    include_str!("../../../rules/labels/windows.json"),
    include_str!("../../../rules/labels/linux.json"),
];

/// The `framework` of every label.
const FRAMEWORK: &str = "MITRE ATT&CK";

/// The most techniques one event is labelled with, as a log line can name any number.
const MAX_IDS: usize = 16;

/// The most labels a filter keeps for the next event with the same techniques.
const MAX_KEPT: usize = 256;

/// The longest id or key a rule may have.
const MAX_NAME: usize = 64;

/// The kernel's limit on a rule's keys.
const MAX_KEY_BYTES: usize = 256;

/// The provider whose `RuleName` holds techniques, in an event another host forwarded too.
const SYSMON: &str = "Microsoft-Windows-Sysmon";

/// The key of every unified log record the macOS endpoint integration writes, which no audit rule
/// made.
const UNIFIED_LOG_KEY: &str = "syslog";

/// The techniques and tactics an event is relevant to, with the fields of ECS's `threat`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Threat {
    /// Always `MITRE ATT&CK`.
    pub framework: String,
    /// The techniques, a sub-technique's parent included.
    pub technique: Technique,
    /// Every tactic of those techniques.
    pub tactic: Names,
}

/// Ids, each once, with their names in the same order.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Names {
    /// Such as `T1053` or `TA0002`.
    pub id: Vec<String>,
    /// Such as `Scheduled Task/Job` or `Execution`.
    pub name: Vec<String>,
}

impl Names {
    fn put(&mut self, id: &str, name: &str) {
        if !self.id.iter().any(|kept| kept == id) {
            self.id.push(id.to_owned());
            self.name.push(name.to_owned());
        }
    }

    const fn is_empty(&self) -> bool {
        self.id.is_empty()
    }
}

/// Techniques, and the sub-techniques among them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Technique {
    /// The techniques' ids.
    pub id: Vec<String>,
    /// Their names, in the same order.
    pub name: Vec<String>,
    /// The sub-techniques, left out when there are none.
    #[serde(default, skip_serializing_if = "Names::is_empty")]
    pub subtechnique: Names,
}

/// `attack/attack.json`.
#[derive(Debug, Default, Deserialize)]
struct Data {
    attack_version: String,
    tactics: BTreeMap<String, String>,
    techniques: HashMap<String, Live>,
    retired: HashMap<String, Retired>,
}

#[derive(Debug, Deserialize)]
struct Live {
    name: String,
    tactics: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct Retired {
    now: Option<String>,
}

/// Parsed on first use, so an agent with labels off never holds it. A file that can't be read
/// labels nothing.
static DATA: LazyLock<Data> = LazyLock::new(|| {
    serde_json::from_str(DATA_JSON).unwrap_or_else(|e| {
        tracing::error!(error = %e, "the built-in ATT&CK data can't be read, so nothing is labelled");
        Data::default()
    })
});

/// What became of a technique id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Status {
    /// The id to use, itself or its replacement.
    Current(&'static str),
    /// Retired by MITRE with nothing in its place.
    Withdrawn,
    /// Not an ATT&CK technique.
    Unknown,
}

impl Data {
    fn status(&'static self, id: &str) -> Status {
        if let Some((id, _)) = self.techniques.get_key_value(id) {
            return Status::Current(id);
        }
        match self.retired.get(id) {
            None => Status::Unknown,
            Some(Retired { now: Some(now) }) => Status::Current(now),
            Some(Retired { now: None }) => Status::Withdrawn,
        }
    }

    fn threat(&self, ids: &[&str]) -> Threat {
        let mut technique = Technique::default();
        let mut parents = Names::default();
        let mut tactics = BTreeSet::new();
        for id in ids {
            let Some(live) = self.techniques.get(*id) else {
                continue;
            };
            tactics.extend(live.tactics.iter().map(String::as_str));
            match id.split_once('.') {
                Some((parent, _)) => {
                    technique.subtechnique.put(id, &live.name);
                    if let Some(of) = self.techniques.get(parent) {
                        parents.put(parent, &of.name);
                    }
                }
                None => parents.put(id, &live.name),
            }
        }
        technique.id = parents.id;
        technique.name = parents.name;
        let mut tactic = Names::default();
        for id in tactics {
            tactic.put(id, self.tactics.get(id).map_or("", String::as_str));
        }
        Threat {
            framework: FRAMEWORK.to_owned(),
            technique,
            tactic,
        }
    }
}

/// The ATT&CK version the labels come from, such as `20.2`.
#[must_use]
pub fn version() -> &'static str {
    &DATA.attack_version
}

/// A rule's techniques, each by its current id.
type Ids = Vec<&'static str>;

/// A rule of a labels file.
#[derive(Deserialize)]
#[serde(tag = "source", rename_all = "kebab-case")]
enum LabelRule {
    WindowsEvent(WindowsRule),
    Syslog(SyslogRule),
    AuditKey(KeyRule),
    MacosKey(KeyRule),
}

#[derive(Deserialize)]
struct WindowsRule {
    channel: String,
    event_ids: Vec<u64>,
    provider: Option<String>,
    provider_prefix: Option<String>,
    label: Vec<String>,
}

#[derive(Deserialize)]
struct SyslogRule {
    programs: Vec<String>,
    #[serde(rename = "match")]
    lines: Vec<Line>,
    label: Vec<String>,
}

/// The macOS file isn't built in, so an unknown field in it is refused here.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyRule {
    id: String,
    key: String,
    label: Vec<String>,
    /// For the products that write an id in front of a key.
    literal: Option<bool>,
    goals: Option<Vec<String>>,
    #[serde(rename = "why")]
    _why: Option<String>,
}

/// The provider a rule asks for.
#[derive(Clone, PartialEq, Eq)]
enum Provider {
    Any,
    Is(String),
    StartsWith(String),
}

impl Provider {
    fn matches(&self, name: Option<&str>) -> bool {
        let has = |name: Option<&str>, want: &str| {
            name.is_some_and(|name| name.eq_ignore_ascii_case(want))
        };
        match self {
            Self::Any => true,
            Self::Is(want) => has(name, want),
            Self::StartsWith(want) => has(name.and_then(|name| name.get(..want.len())), want),
        }
    }
}

/// An event a channel's rule labels.
#[derive(PartialEq, Eq)]
struct WindowsEvent {
    channel: String,
    provider: Provider,
    ids: Ids,
}

/// What a program's rule labels.
#[derive(Clone, PartialEq, Eq)]
struct SyslogEvent {
    /// Each holds for the message.
    lines: Vec<Line>,
    ids: Ids,
}

/// A site's own rule.
pub(crate) struct SiteRule {
    when: When,
    ids: Ids,
}

/// A site's own rules. A set reads the record once for all of its rules, and looks a field compared
/// with whole values up once however many rules compare it.
#[derive(Default)]
struct SiteRules {
    set: Option<ProgramSet>,
    /// The place in the config and the ids of each rule in `set`.
    joined: Vec<(usize, Ids)>,
    /// The rules a set can't answer, run one at a time, each with its place in the config.
    alone: Vec<(usize, SiteRule)>,
}

impl SiteRules {
    fn new(rules: Vec<SiteRule>) -> Self {
        let texts: Vec<&str> = rules.iter().filter_map(|r| r.when.joins_set()).collect();
        let set = (texts.len() > 1)
            .then(|| crate::filter::set(&texts))
            .flatten();
        let (joined, alone): (Vec<_>, Vec<_>) = rules
            .into_iter()
            .enumerate()
            .partition(|(_, rule)| set.is_some() && rule.when.joins_set().is_some());
        Self {
            set,
            joined: joined
                .into_iter()
                .map(|(at, rule)| (at, rule.ids))
                .collect(),
            alone,
        }
    }

    const fn len(&self) -> usize {
        self.joined.len() + self.alone.len()
    }

    /// Adds the ids of the rules that match the record in `json`, in the config's order, which says
    /// whose ids are kept at the limit.
    fn find(&self, json: &[u8], hits: &mut Vec<usize>, found: &mut Found) {
        hits.clear();
        if let Some(set) = &self.set {
            set.matching(json, hits);
        }
        let mut joined = hits.iter().map(|&hit| &self.joined[hit]).peekable();
        for (at, rule) in &self.alone {
            while let Some((_, ids)) = joined.next_if(|(before, _)| before < at) {
                found.all(ids);
            }
            if rule.when.matches(json) {
                found.all(&rule.ids);
            }
        }
        for (_, ids) in joined {
            found.all(ids);
        }
    }
}

/// The label rules every source shares, each filed under the one value a record is looked up by.
#[derive(Default, PartialEq, Eq)]
pub struct Tables {
    windows: HashMap<u64, Vec<WindowsEvent>>,
    programs: HashMap<String, Vec<SyslogEvent>>,
    audit_keys: HashMap<String, Ids>,
    macos_keys: HashMap<String, Ids>,
}

/// Finds the techniques a source's records are relevant to.
pub struct Labeller {
    tables: Arc<Tables>,
    rules: SiteRules,
}

/// What a filter reuses from one record to the next for its labels.
#[derive(Default)]
pub(crate) struct Labels {
    found: Found,
    /// The site rules that matched, by position.
    hits: Vec<usize>,
    /// Labels by their technique ids, so events with the same ones share an allocation.
    kept: HashMap<Vec<&'static str>, Arc<Threat>>,
}

impl std::fmt::Debug for Labeller {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Labeller")
            .field("rules", &self.rules.len())
            .finish_non_exhaustive()
    }
}

/// The current ids of a rule's `label`, those this ATT&CK data doesn't have left out.
fn current(label: &[String]) -> Ids {
    let ids = label.iter().filter_map(|id| match DATA.status(id) {
        Status::Current(id) => Some(id),
        Status::Withdrawn | Status::Unknown => None,
    });
    ids.collect()
}

impl Tables {
    /// The built-in rules. A file that can't be read labels nothing.
    #[must_use]
    pub fn builtin() -> Self {
        let mut tables = Self::default();
        for text in LABELS {
            match rules::parse(text) {
                Ok(rules) => rules.into_iter().for_each(|rule| tables.add(rule)),
                Err(e) => {
                    tracing::error!(error = %e, "a built-in labels file can't be read, so it labels nothing");
                }
            }
        }
        tables
    }

    fn add(&mut self, rule: LabelRule) {
        match rule {
            LabelRule::WindowsEvent(rule) => {
                let provider = match (rule.provider, rule.provider_prefix) {
                    (Some(name), _) => Provider::Is(name),
                    (None, Some(start)) => Provider::StartsWith(start),
                    (None, None) => Provider::Any,
                };
                for id in rule.event_ids {
                    self.windows.entry(id).or_default().push(WindowsEvent {
                        channel: rule.channel.clone(),
                        provider: provider.clone(),
                        ids: current(&rule.label),
                    });
                }
            }
            LabelRule::Syslog(rule) => {
                // The one field a program's line has.
                if rule.lines.iter().any(|line| line.field != "message") {
                    return;
                }
                let event = SyslogEvent {
                    ids: current(&rule.label),
                    lines: rule.lines,
                };
                for program in rule.programs {
                    (self.programs.entry(program).or_default()).push(event.clone());
                }
            }
            LabelRule::AuditKey(rule) => {
                self.audit_keys.insert(rule.key, current(&rule.label));
            }
            LabelRule::MacosKey(rule) => {
                self.macos_keys.insert(rule.key, current(&rule.label));
            }
        }
    }

    /// Adds the keys of the macOS endpoint integration, from its labels file's `text`. Returns the
    /// techniques in it that this ATT&CK data doesn't have, which are left out.
    ///
    /// # Errors
    ///
    /// What in the file breaks `rules/schema.json`. No key is added then.
    pub fn add_macos(&mut self, text: &str) -> Result<BTreeSet<String>, String> {
        let mut keys = HashMap::new();
        let mut names = BTreeSet::new();
        let mut unknown = BTreeSet::new();
        for rule in rules::parse(text)? {
            let LabelRule::MacosKey(rule) = rule else {
                return Err("a rule's `source` is not `macos-key`".to_owned());
            };
            if !is_rule_id(&rule.id) || !is_key(&rule.key) {
                return Err(format!("`{}` has a bad `id` or `key`", rule.id));
            }
            if leading_id(&rule.key).is_some() {
                return Err(format!("`{}`: its `key` starts with a technique", rule.id));
            }
            if rule.key == UNIFIED_LOG_KEY {
                return Err(format!(
                    "`{}`: `{UNIFIED_LOG_KEY}` is no audit rule's `key`",
                    rule.id
                ));
            }
            if rule.literal == Some(false) {
                return Err(format!("`{}`: `literal` is true or left out", rule.id));
            }
            if let Some(goals) = &rule.goals {
                let mut seen = BTreeSet::new();
                if goals.is_empty() || !goals.iter().all(|id| is_rule_id(id) && seen.insert(id)) {
                    return Err(format!(
                        "`{}`: `goals` is empty, or has a bad or repeated id",
                        rule.id
                    ));
                }
            }
            if rule.label.len() > MAX_IDS {
                return Err(format!("`{}` has over {MAX_IDS} techniques", rule.id));
            }
            for (n, id) in rule.label.iter().enumerate() {
                if leading_id(id) != Some(id) {
                    return Err(format!("`{}`: `{id}` is no technique id", rule.id));
                }
                if rule.label.iter().take(n).any(|earlier| earlier == id) {
                    return Err(format!("`{}`: `{id}` comes twice", rule.id));
                }
                if DATA.status(id) == Status::Unknown {
                    unknown.insert(id.clone());
                }
            }
            let ids = current(&rule.label);
            if !names.insert(rule.id.clone()) || keys.insert(rule.key, ids).is_some() {
                return Err(format!("`{}` has an `id` or `key` another has", rule.id));
            }
        }
        self.macos_keys = keys;
        Ok(unknown)
    }
}

/// A rule's id, as `rules/schema.json` has it: lower case words joined by one `-`.
fn is_rule_id(id: &str) -> bool {
    let is_word = |word: &str| {
        !word.is_empty() && (word.bytes()).all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    };
    id.len() <= MAX_NAME && id.split('-').all(is_word)
}

/// An audit rule's key, as `rules/schema.json` has it.
fn is_key(key: &str) -> bool {
    let is_plain = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-');
    (1..=MAX_NAME).contains(&key.len()) && key.bytes().all(is_plain)
}

impl Labeller {
    /// The rules every source shares, and this source's own.
    pub(crate) fn new(tables: &Arc<Tables>, rules: Vec<SiteRule>) -> Self {
        Self {
            tables: Arc::clone(tables),
            rules: SiteRules::new(rules),
        }
    }

    /// The label for `record`, or `None` when it is relevant to no technique. With rules of the
    /// site's own, `json` holds the record as they read it.
    pub(crate) fn label(
        &self,
        record: &Record,
        labels: &mut Labels,
        json: &mut Vec<u8>,
    ) -> Option<Arc<Threat>> {
        let Labels { found, hits, kept } = labels;
        found.0.clear();
        // A site's rules come first, as a log line can fill the limit.
        if self.rules.len() > 0 {
            if crate::filter::write_json(record, json) {
                self.rules.find(json, hits, found);
            } else {
                json.clear();
            }
        }
        let event = &record.event;
        match record.stamp.source.kind.as_str() {
            "windows_event_log" => self.windows_event(event, found),
            "journald" => self.journal_entry(event, found),
            "file" => {
                if let Some(line) = text(event, "message") {
                    // A cut line's last word can be the start of a longer key.
                    let is_cut = event.get("truncated").and_then(Value::as_bool) == Some(true);
                    let whole = line.rsplit_once(' ').filter(|_| is_cut);
                    self.line(whole.map_or(line, |(whole, _)| whole), found);
                }
            }
            "hyperi_audit" => {
                if let Some(key) = text(event, "key").filter(|key| *key != UNIFIED_LOG_KEY) {
                    one_key(&self.tables.macos_keys, key, found);
                }
            }
            _ => {}
        }
        found.threat(kept)
    }

    fn windows_event(&self, event: &Value, found: &mut Found) {
        let Some(system) = event.get("system") else {
            return;
        };
        let provider = text(system, "provider");
        if provider.is_some_and(|name| name.eq_ignore_ascii_case(SYSMON))
            && let Some(name) = (event.get("event_data")).and_then(|data| text(data, "RuleName"))
        {
            found.sysmon_rule(name);
        }
        let rows = system
            .get("event_id")
            .and_then(Value::as_u64)
            .and_then(|id| self.tables.windows.get(&id));
        let channel = text(system, "channel").unwrap_or_default();
        for row in rows.into_iter().flatten() {
            if channel.eq_ignore_ascii_case(&row.channel) && row.provider.matches(provider) {
                found.all(&row.ids);
            }
        }
    }

    fn journal_entry(&self, event: &Value, found: &mut Found) {
        if text(event, "_AUDIT_TYPE_NAME") == Some("SYSCALL")
            && let Some(key) = text(event, "_AUDIT_FIELD_KEY")
        {
            self.audit_key(key, found);
        }
        if let (Some(program), Some(message)) =
            (text(event, "SYSLOG_IDENTIFIER"), text(event, "MESSAGE"))
        {
            self.program(program, message, found);
        }
    }

    /// An auditd `key=` value: quoted, or in hex when a rule has more than one key.
    fn audit_key(&self, value: &str, found: &mut Found) {
        let keys = &self.tables.audit_keys;
        if let Some(quoted) = value.strip_prefix('"') {
            one_key(keys, quoted.trim_end_matches('"'), found);
            return;
        }
        let mut buffer = [0; MAX_KEY_BYTES];
        let Some(bytes) = unhex(value, &mut buffer) else {
            one_key(keys, value, found);
            return;
        };
        // The kernel joins a rule's keys with this byte.
        for key in bytes.split(|b| *b == 1) {
            if let Ok(key) = str::from_utf8(key) {
                one_key(keys, key, found);
            }
        }
    }

    /// A line of the audit log or a syslog file. Both are tried, as a program's message can hold
    /// text that reads as an audit record.
    fn line(&self, line: &str, found: &mut Found) {
        // A multiline source joins an event's records, and each keeps to its own line.
        for key in line.lines().filter_map(audit_key) {
            self.audit_key(key, found);
        }
        if let Some((program, message)) = syslog_program(line) {
            self.program(program, message, found);
        }
    }

    fn program(&self, program: &str, message: &str, found: &mut Found) {
        for row in (self.tables.programs.get(program)).into_iter().flatten() {
            if row.lines.iter().all(|line| line.matches(message)) {
                found.all(&row.ids);
            }
        }
    }
}

/// Labels an audit rule's `key`: as `keys` has it, or by the ids in front of it.
fn one_key(keys: &HashMap<String, Ids>, key: &str, found: &mut Found) {
    if let Some(ids) = keys.get(key) {
        found.all(ids);
    } else {
        found.key(key);
    }
}

impl SiteRule {
    /// A site's `label` rule, ready to run.
    ///
    /// # Errors
    ///
    /// An expression that doesn't compile, or techniques that are missing, too many or unknown.
    pub(crate) fn new(rule: &FilterSection, allow_complex: bool) -> Result<Self, String> {
        if rule.techniques.is_empty() {
            return Err("`label` needs `techniques`".to_owned());
        }
        if rule.techniques.len() > MAX_IDS {
            return Err(format!("`techniques` takes {MAX_IDS} ids at most"));
        }
        let unknown = |id: &&String| DATA.status(id) == Status::Unknown;
        if let Some(id) = rule.techniques.iter().find(unknown) {
            return Err(format!(
                "`{id}` is not a technique in ATT&CK {}, such as T1053 or T1053.003",
                version()
            ));
        }
        Ok(Self {
            when: When::new(&rule.expression, allow_complex)?,
            ids: current(&rule.techniques),
        })
    }
}

/// The ids in `rules` that MITRE retired with nothing in their place, with their rule's index.
pub(crate) fn withdrawn(rules: &[FilterSection]) -> Vec<(usize, &str)> {
    rules
        .iter()
        .enumerate()
        .flat_map(|(i, rule)| rule.techniques.iter().map(move |id| (i, id.as_str())))
        .filter(|(_, id)| DATA.status(id) == Status::Withdrawn)
        .collect()
}

/// The techniques found for one event, each once.
#[derive(Default)]
struct Found(Vec<&'static str>);

impl Found {
    /// The label for these techniques, from `kept` when it has been made before.
    fn threat(
        &mut self,
        kept: &mut HashMap<Vec<&'static str>, Arc<Threat>>,
    ) -> Option<Arc<Threat>> {
        if self.0.is_empty() {
            return None;
        }
        self.0.sort_unstable();
        if let Some(threat) = kept.get(self.0.as_slice()) {
            return Some(Arc::clone(threat));
        }
        if kept.len() >= MAX_KEPT {
            kept.clear();
        }
        let threat = Arc::new(DATA.threat(&self.0));
        kept.insert(self.0.clone(), Arc::clone(&threat));
        Some(threat)
    }

    fn all(&mut self, ids: &[&'static str]) {
        for id in ids {
            if self.0.len() < MAX_IDS && !self.0.contains(id) {
                self.0.push(id);
            }
        }
    }

    /// A rule key that starts with techniques, such as `T1087.001_T1098_localuser`.
    fn key(&mut self, mut key: &str) {
        while let Some(id) = leading_id(key) {
            if let Status::Current(now) = DATA.status(id) {
                self.all(&[now]);
            }
            let rest = key.get(id.len()..).and_then(|rest| rest.strip_prefix('_'));
            let Some(rest) = rest else { return };
            key = rest;
        }
    }

    /// A Sysmon `RuleName`, such as `technique_id=T1033,technique_name=System Owner/User Discovery`.
    fn sysmon_rule(&mut self, name: &str) {
        for part in name.split(',') {
            if let Some(id) = part.trim_start().strip_prefix("technique_id=") {
                self.key(id);
            }
        }
    }
}

fn text<'a>(event: &'a Value, key: &str) -> Option<&'a str> {
    event.get(key).and_then(Value::as_str)
}

/// The technique id `text` starts with, `T` and four digits, then a dot and three for a
/// sub-technique.
fn leading_id(text: &str) -> Option<&str> {
    let bytes = text.as_bytes();
    let digits = |from: usize, to: usize| {
        bytes
            .get(from..to)
            .is_some_and(|part| part.iter().all(u8::is_ascii_digit))
    };
    if bytes.first() != Some(&b'T') || !digits(1, 5) {
        return None;
    }
    let end = if bytes.get(5) == Some(&b'.') && digits(6, 9) {
        9
    } else {
        5
    };
    match bytes.get(end) {
        Some(next) if next.is_ascii_alphanumeric() || *next == b'.' => None,
        _ => text.get(..end),
    }
}

/// The bytes `text` holds in hex, written to `buffer`, or `None` when it isn't hex or is too long.
fn unhex<'a>(text: &str, buffer: &'a mut [u8; MAX_KEY_BYTES]) -> Option<&'a [u8]> {
    let (pairs, []) = text.as_bytes().as_chunks() else {
        return None;
    };
    let bytes = buffer.get_mut(..pairs.len()).filter(|b| !b.is_empty())?;
    let digit = |b: u8| {
        char::from(b)
            .to_digit(16)
            .and_then(|d| u8::try_from(d).ok())
    };
    for (byte, &[high, low]) in bytes.iter_mut().zip(pairs) {
        *byte = digit(high)? << 4 | digit(low)?;
    }
    Some(bytes)
}

/// The `key=` value of an auditd `SYSCALL` line.
///
/// Another type can carry a key without the event having happened: `CONFIG_CHANGE` has it each
/// time a rule loads.
fn audit_key(line: &str) -> Option<&str> {
    // auditd adds its own reading of the fields after this byte.
    let raw = line.split('\x1d').next()?;
    let at = memchr::memmem::find(raw.as_bytes(), b"msg=audit(")?;
    let before = raw.get(..at)?.strip_suffix("type=SYSCALL ")?;
    if !(before.is_empty() || before.ends_with(' ')) {
        return None;
    }
    let (_, value) = raw.rsplit_once(" key=")?;
    value.split(' ').next()
}

/// The program that wrote a syslog line, such as `sudo` in
/// `Dec 26 02:00:50 web1 sudo[812]: ...`, and its message.
fn syslog_program(line: &str) -> Option<(&str, &str)> {
    let (head, message) = line.split_once(": ")?;
    let program = head.rsplit(' ').next()?;
    let program = program.split_once('[').map_or(program, |(name, _)| name);
    Some((program, message))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::record::Interned;
    use crate::record::tests_support::record;

    fn labeller(rules: &[(&str, &[&str])]) -> Result<Labeller, (usize, String)> {
        labeller_of(Tables::builtin(), rules, false)
    }

    fn labeller_of(
        tables: Tables,
        rules: &[(&str, &[&str])],
        allow_complex: bool,
    ) -> Result<Labeller, (usize, String)> {
        let rules = rules.iter().enumerate().map(|(i, (expression, ids))| {
            let rule = FilterSection {
                techniques: ids.iter().map(|&id| id.to_owned()).collect(),
                ..FilterSection::drop(*expression)
            };
            SiteRule::new(&rule, allow_complex).map_err(|why| (i, why))
        });
        Ok(Labeller::new(
            &Arc::new(tables),
            rules.collect::<Result<_, _>>()?,
        ))
    }

    fn from(kind: &str, event: Value) -> Record {
        let mut record = record("");
        let mut stamp = (*record.stamp).clone();
        kind.clone_into(&mut stamp.source.kind);
        record.stamp = Interned::new(stamp);
        record.event = event;
        record
    }

    /// The techniques and sub-techniques `labeller` finds.
    fn ids(labeller: &Labeller, record: &Record) -> Vec<String> {
        labeller
            .label(record, &mut Labels::default(), &mut Vec::new())
            .map_or_else(Vec::new, |threat| {
                [&threat.technique.id, &threat.technique.subtechnique.id]
                    .into_iter()
                    .flatten()
                    .cloned()
                    .collect()
            })
    }

    #[test]
    fn every_id_the_data_names_is_in_it() {
        let data = &*DATA;
        assert!(data.attack_version.contains('.'), "{}", data.attack_version);
        for (id, live) in &data.techniques {
            assert_eq!(leading_id(id), Some(id.as_str()));
            for tactic in &live.tactics {
                assert!(data.tactics.contains_key(tactic), "{id} has {tactic}");
            }
            if let Some((parent, _)) = id.split_once('.') {
                assert!(data.techniques.contains_key(parent), "{id} has no parent");
            }
        }
        for (id, retired) in &data.retired {
            if let Some(now) = &retired.now {
                assert!(data.techniques.contains_key(now), "{id} is now {now}");
            }
        }
    }

    #[test]
    fn every_built_in_rule_is_filed_and_names_techniques_in_the_data() {
        let tables = Tables::builtin();
        let (mut keys, mut programs, mut events) = (0, BTreeSet::new(), 0);
        for rule in LABELS
            .into_iter()
            .flat_map(|text| rules::parse(text).unwrap())
        {
            let label = match rule {
                LabelRule::WindowsEvent(rule) => {
                    events += rule.event_ids.len();
                    rule.label
                }
                LabelRule::Syslog(rule) => {
                    programs.extend(rule.programs);
                    rule.label
                }
                LabelRule::AuditKey(rule) => {
                    keys += 1;
                    assert_eq!(leading_id(&rule.key), None);
                    rule.label
                }
                LabelRule::MacosKey(rule) => panic!("{} is the macOS integration's", rule.id),
            };
            assert_eq!(current(&label).len(), label.len(), "{label:?}");
        }
        assert_eq!(tables.audit_keys.len(), keys);
        assert_eq!(tables.programs.len(), programs.len());
        assert_eq!(tables.windows.values().map(Vec::len).sum::<usize>(), events);
        assert!(tables.macos_keys.is_empty());
    }

    #[test]
    fn the_macos_file_is_read_whole_or_not_at_all() {
        let file = |rules: &str| format!(r#"{{"format": 1, "rules": [{rules}]}}"#);
        let rule = |id: &str, key: &str, label: &str| {
            format!(
                r#"{{"id": "{id}", "source": "macos-key", "key": "{key}", "label": [{label}]}}"#
            )
        };
        let two = file(
            &[
                rule("made-up", "made_up", r#""T1059.002", "T1562.001", "T9999""#),
                rule("no-label", "no_label", ""),
            ]
            .join(","),
        );
        let mut tables = Tables::builtin();
        assert_eq!(tables.add_macos(&two).unwrap(), ["T9999".to_owned()].into());
        let own = labeller_of(tables, &[], false).unwrap();
        for (kind, key, want) in [
            (
                "hyperi_audit",
                "made_up",
                &["T1059", "T1685", "T1059.002"][..],
            ),
            ("hyperi_audit", "no_label", &[]),
            ("hyperi_audit", "T1053.003_other", &["T1053", "T1053.003"]),
            ("hyperi_audit", "other", &[]),
            // The auditd table is Linux's alone.
            ("hyperi_audit", "sudo", &[]),
            ("hyperi_audit", UNIFIED_LOG_KEY, &[]),
            ("unified_log", "made_up", &[]),
        ] {
            assert_eq!(ids(&own, &from(kind, json!({ "key": key }))), want, "{key}");
        }
        let good = rule("made-up", "made_up", r#""T1059""#);
        let goals = good.replace("{\"id\"", r#"{"goals": ["new-service"], "id""#);
        let named = Tables::builtin().add_macos(&file(&goals));
        assert!(goals != good && named.is_ok(), "{named:?}");
        for (text, want) in [
            (String::new(), "EOF"),
            (two.replace("\"format\": 1", "\"format\": 2"), "format 2"),
            (
                file(&good.replace("macos-key", "audit-key")),
                "not `macos-key`",
            ),
            (file(&good.replace("\"key\"", "\"keys\"")), "unknown field"),
            (file(&good.replace("made-up", "Made-up")), "bad `id`"),
            (
                file(&good.replace("made_up", "made up")),
                "bad `id` or `key`",
            ),
            (file(&good.replace("T1059", "T1059_x")), "no technique id"),
            (
                file(&rule("made-up", "made_up", r#""T1059", "T1059""#)),
                "comes twice",
            ),
            (
                file(&good.replace("\"label\"", "\"literal\": false, \"label\"")),
                "`literal` is true",
            ),
            (file(&format!("{good},{good}")), "another has"),
            (
                file(&good.replace("made_up", "T1053.003_cron")),
                "starts with a technique",
            ),
            (
                file(&good.replace("made_up", "T1053-cron")),
                "starts with a technique",
            ),
            (file(&good.replace("made_up", "syslog")), "no audit rule's"),
        ] {
            let mut tables = Tables::builtin();
            let why = tables.add_macos(&text).unwrap_err();
            assert!(why.contains(want), "{text}: {why}");
            assert!(tables.macos_keys.is_empty(), "{text}");
        }
    }

    #[test]
    fn a_label_has_ecs_fields_with_the_parent_and_every_tactic() {
        let labeller = labeller(&[]).unwrap();
        let label = |record: &Record| {
            labeller
                .label(record, &mut Labels::default(), &mut Vec::new())
                .unwrap()
        };
        let cron = from("hyperi_audit", json!({ "key": "T1053.003_cron" }));
        let with_child = label(&cron);
        assert_eq!(
            serde_json::to_value(&*with_child).unwrap(),
            json!({
                "framework": "MITRE ATT&CK",
                "technique": {
                    "id": ["T1053"],
                    "name": ["Scheduled Task/Job"],
                    "subtechnique": { "id": ["T1053.003"], "name": ["Cron"] },
                },
                "tactic": {
                    "id": ["TA0002", "TA0003", "TA0004"],
                    "name": ["Execution", "Persistence", "Privilege Escalation"],
                },
            })
        );
        let parent = from("hyperi_audit", json!({ "key": "T1053_job" }));
        let label = label(&parent);
        let written = serde_json::to_value(&*label).unwrap();
        assert!(
            written["technique"].get("subtechnique").is_none(),
            "{written}"
        );
        assert_eq!(serde_json::from_value::<Threat>(written).unwrap(), *label);
    }

    /// Hex of `T1071_connect4` and `network_connect_4` joined by 0x01, as the kernel writes them.
    const TWO_KEYS: &str = "54313037315F636F6E6E65637434016E6574776F726B5F636F6E6E6563745F34";

    fn audit(kind: &str, key: &str) -> String {
        format!(
            "type={kind} msg=audit(1798250445.631:977): arch=c000003e syscall=42 comm=\"sudo\" key={key}"
        )
    }

    #[test]
    fn an_audit_key_counts_on_the_event_itself_alone() {
        let labeller = labeller(&[]).unwrap();
        let none: &[&str] = &[];
        let forwarded = format!(
            "<133>Dec 26 02:00:50 web2 auditd node=web2 {}",
            audit("SYSCALL", TWO_KEYS)
        );
        let inside = audit("USER_CMD", "x") + " type=SYSCALL msg=audit(1): key=\"T1078_x\"";
        for (line, want) in [
            (
                audit("SYSCALL", "\"T1078_mount\"\u{1d}ARCH=x86_64 SYSCALL=mount"),
                &["T1078"][..],
            ),
            (audit("SYSCALL", TWO_KEYS), &["T1071"]),
            (forwarded, &["T1071"]),
            (audit("CONFIG_CHANGE", TWO_KEYS), none),
            (audit("SYSCALL", "(null)\u{1d}ARCH=x86_64"), none),
            // edge-integration-linux's keys, the second a rule's two in hex.
            (audit("SYSCALL", "\"sniff\""), &["T1040", "T1049"]),
            (
                audit("SYSCALL", "6375726C01737573705F6163746976697479"),
                &["T1105"],
            ),
            (audit("SYSCALL", "\"sniffer\""), none),
            // Every id in front of a key, and none of the plain key's, as it is a site's own rule.
            (
                audit("SYSCALL", "\"T1087.001_T1040_docker\""),
                &["T1040", "T1087", "T1087.001"],
            ),
            (audit("SYSCALL", ""), none),
            (inside, none),
            (
                audit("SYSCALL", "\"sniff\"").replacen("type", "mytype", 1),
                none,
            ),
            // Records a multiline source joined, each with its own type and key.
            (
                audit("SYSCALL", "\"sniff\"") + "\n" + &audit("CWD", "\"T1078_x\""),
                &["T1040", "T1049"],
            ),
            (
                audit("SYSCALL", "(null)") + "\n" + &audit("CONFIG_CHANGE", "\"sniff\""),
                none,
            ),
            // Perl isn't Python, and su isn't sudo.
            (audit("SYSCALL", "\"perl\""), &["T1059"]),
            (audit("SYSCALL", "\"su\""), &["T1548"]),
        ] {
            let record = from("file", json!({ "message": line }));
            assert_eq!(ids(&labeller, &record), want, "{line}");
        }
        // Cut inside `T1059.001_x`, and inside `sniffer`.
        for key in ["\"T1059", "\"sniff", "7375"] {
            let cut = json!({ "message": audit("SYSCALL", key), "truncated": true });
            assert_eq!(ids(&labeller, &from("file", cut)), none, "{key}");
        }
        for (kind, want) in [("SYSCALL", &["T1078"][..]), ("CONFIG_CHANGE", none)] {
            let entry = json!({ "_AUDIT_TYPE_NAME": kind, "_AUDIT_FIELD_KEY": "\"T1078_mount\"" });
            assert_eq!(ids(&labeller, &from("journald", entry)), want, "{kind}");
        }
        // A program's own record, which any account can write, has the field with no underscore.
        let claimed = json!({ "_AUDIT_TYPE_NAME": "SYSCALL", "AUDIT_FIELD_KEY": "\"T1078\"" });
        assert_eq!(ids(&labeller, &from("journald", claimed)), none);
    }

    #[test]
    fn a_program_is_read_from_the_journal_and_from_a_syslog_line() {
        let labeller = labeller(&[]).unwrap();
        let none: &[&str] = &[];
        let sudo = &["T1548", "T1548.003"][..];
        for (program, message, want) in [
            ("sudo", "alice : USER=root ; COMMAND=/bin/ls", sudo),
            (
                "sshd-session",
                "Failed password for root from 192.0.2.1 port 22 ssh2",
                &["T1110"],
            ),
            (
                "useradd",
                "new user: name=x, UID=1001",
                &["T1136", "T1136.001"],
            ),
            ("sshd", "Connection closed by 192.0.2.1", none),
            // The name is the caller's to choose.
            (
                "sshd",
                "Failed password for invalid user Accepted from 192.0.2.5 port 22 ssh2",
                &["T1110"],
            ),
            (
                "su",
                "FAILED SU (to session opened for user) alice on pts/0",
                none,
            ),
            (
                "su",
                "pam_unix(su:session): session opened for user root(uid=0) by alice(uid=1000)",
                &["T1548"],
            ),
            (
                "sshd",
                "error: Failed to allocate internet-domain X11 display socket.",
                none,
            ),
            (
                "useradd",
                "add 'x' to group 'wheel'",
                &["T1098", "T1098.007"],
            ),
            (
                "sudo",
                "alice : USER=root ; COMMAND=/bin/ls type=SYSCALL msg=audit( key=x",
                sudo,
            ),
            ("app", "alice : USER=root ; COMMAND=/bin/ls", none),
        ] {
            let entry = json!({ "SYSLOG_IDENTIFIER": program, "MESSAGE": message });
            assert_eq!(ids(&labeller, &from("journald", entry)), want, "{program}");
            for head in [
                format!("Dec 26 02:00:50 web1 {program}[812]"),
                format!("2026-12-26T02:00:50+00:00 web1 {program}"),
                program.to_owned(),
            ] {
                let line = json!({ "message": format!("{head}: {message}") });
                assert_eq!(ids(&labeller, &from("file", line)), want, "{head}");
            }
        }
        let request = json!({ "message": "GET /?q=sudo ; COMMAND=x HTTP/1.1" });
        assert_eq!(ids(&labeller, &from("file", request)), none);
    }

    #[test]
    fn a_windows_event_is_read_by_channel_provider_and_sysmon_rule() {
        let labeller = labeller(&[]).unwrap();
        let none: &[&str] = &[];
        let powershell = "Microsoft-Windows-PowerShell";
        for (channel, provider, id, want) in [
            (
                "microsoft-windows-powershell/operational",
                powershell,
                4104,
                &["T1059", "T1059.001"][..],
            ),
            ("Security", powershell, 4104, none),
            ("Application", "ASP.NET 4.0.30319.0", 1309, &["T1190"]),
            ("Application", "Another", 1309, none),
            ("Application", "MSSQLSERVER", 18456, &["T1110"]),
            ("Application", "mssql$SALES", 18456, &["T1110"]),
            ("Application", "MSSQL", 18456, none),
            ("Application", "Another", 18456, none),
            ("Security", "Another", 4625, none),
        ] {
            let system = json!({ "channel": channel, "provider": provider, "event_id": id });
            let record = from("windows_event_log", json!({ "system": system }));
            assert_eq!(ids(&labeller, &record), want, "{channel} {provider}");
        }
        let owner = "technique_id=T1033,technique_name=System Owner/User Discovery";
        for (channel, provider, rule, want) in [
            ("ForwardedEvents", SYSMON, owner, &["T1033"][..]),
            (
                "Any",
                SYSMON,
                "technique_id=T1033,technique_name=System Owner/User Discovery,rule=include_x",
                &["T1033"],
            ),
            ("Any", SYSMON, "rule=process_access", none),
            // A firewall rule's name is anyone's to choose.
            (
                "Any",
                "Microsoft-Windows-Windows Firewall With Advanced Security",
                owner,
                none,
            ),
        ] {
            let event = json!({
                "system": { "channel": channel, "provider": provider, "event_id": 1 },
                "event_data": { "RuleName": rule },
            });
            let record = from("windows_event_log", event);
            assert_eq!(ids(&labeller, &record), want, "{provider} {rule}");
        }
    }

    #[test]
    fn a_retired_id_is_sent_as_its_replacement_and_only_from_a_field_that_holds_keys() {
        let labeller = labeller(&[]).unwrap();
        for (kind, key, want) in [
            (
                "hyperi_audit",
                "T1059.002_applescript",
                &["T1059", "T1059.002"][..],
            ),
            ("hyperi_audit", "T1562.001_disable", &["T1685"]),
            ("hyperi_audit", "hyperi_canary", &[]),
            ("unified_log", "T1059.002_applescript", &[]),
        ] {
            assert_eq!(
                ids(&labeller, &from(kind, json!({ "key": key }))),
                want,
                "{kind} {key}"
            );
        }
    }

    #[test]
    fn only_a_whole_technique_id_is_read() {
        for (text, want) in [
            ("T1059", Some("T1059")),
            ("T1059_x", Some("T1059")),
            ("T1059.002", Some("T1059.002")),
            ("T1059.002,x", Some("T1059.002")),
            ("T1059\u{e9}", Some("T1059")),
            ("T10591", None),
            ("T1059x", None),
            ("T1059.2", None),
            ("T1059.0021", None),
            ("T1059.002.1", None),
            ("t1059", None),
            ("T105", None),
            ("T105\u{e9}", None),
            ("", None),
        ] {
            assert_eq!(leading_id(text), want, "{text}");
        }
    }

    #[test]
    fn a_line_naming_every_technique_neither_grows_its_record_nor_the_memory_for_long() {
        let data = &*DATA;
        let labeller = labeller(&[]).unwrap();
        let all: Vec<&'static str> = data.techniques.keys().map(String::as_str).collect();
        let rule: Vec<String> = all.iter().map(|id| format!("technique_id={id}")).collect();
        let mut found = Found::default();
        labeller.windows_event(
            &json!({ "system": { "provider": SYSMON }, "event_data": { "RuleName": rule.join(",") } }),
            &mut found,
        );
        assert_eq!(found.0.len(), MAX_IDS);

        let mut kept = HashMap::new();
        let first = Found(vec!["T1053"]).threat(&mut kept).unwrap();
        let again = Found(vec!["T1053"]).threat(&mut kept).unwrap();
        assert!(Arc::ptr_eq(&first, &again), "one allocation for both");
        for some in all.windows(2) {
            Found(some.to_vec()).threat(&mut kept);
        }
        assert!((1..=MAX_KEPT).contains(&kept.len()), "{}", kept.len());

        let mut buffer = [0; MAX_KEY_BYTES];
        assert!(unhex(&"54".repeat(MAX_KEY_BYTES), &mut buffer).is_some());
        for text in ["54".repeat(MAX_KEY_BYTES + 1).as_str(), "5G", "543", ""] {
            assert_eq!(unhex(text, &mut buffer), None);
        }
    }

    #[test]
    fn a_sites_rule_labels_what_it_matches_and_a_bad_one_is_refused() {
        let own = labeller(&[
            (
                r#"event.SYSLOG_IDENTIFIER == "doas""#,
                &["T1548", "T1562.001"],
            ),
            (r#"event.SYSLOG_IDENTIFIER == "sudo""#, &["T1078"]),
        ])
        .unwrap();
        for (program, want) in [
            ("doas", &["T1548", "T1685"][..]),
            ("sudo", &["T1078", "T1548", "T1548.003"]),
            ("other", &[]),
        ] {
            let entry = json!({ "SYSLOG_IDENTIFIER": program, "MESSAGE": "x ; COMMAND=y" });
            assert_eq!(ids(&own, &from("journald", entry)), want, "{program}");
        }
        // One set of rules answers as each rule does alone, a regex and one only cel runs included.
        let rules = [
            (r#"event.program == "doas""#, "T1548"),
            (r#"event.program == "cron""#, "T1053.003"),
            (r#"event.message.contains("tool-7 ")"#, "T1059"),
            (r#"event.program != "doas""#, "T1078"),
            ("!has(event.nothing.here)", "T1021.004"),
            (r#"event.message.matches("tool-[0-9]+ ")"#, "T1105"),
            (r#"event.program + "x" == "doasx""#, "T1136.001"),
        ];
        let build = |rules: &[(&str, &str)]| {
            let ids: Vec<[&str; 1]> = rules.iter().map(|&(_, id)| [id]).collect();
            let rules: Vec<(&str, &[&str])> = (rules.iter().zip(&ids))
                .map(|(rule, id)| (rule.0, &id[..]))
                .collect();
            labeller_of(Tables::builtin(), &rules, true).unwrap()
        };
        let together = build(&rules);
        assert!(together.rules.set.is_some());
        assert_eq!(together.rules.alone.len(), 1);
        // The first rules win at the limit, whichever way each one runs.
        let many: Vec<&str> = (DATA.techniques.keys().map(String::as_str))
            .filter(|id| !id.contains('.') && *id != "T1136")
            .take(MAX_IDS)
            .collect();
        let (first, second) = (
            r#"event.program + "x" == "doasx""#,
            r#"event.program == "doas""#,
        );
        for rest in [&[][..], &[(r#"event.program == "none""#, &["T1059"][..])]] {
            let rules = [&[(first, &["T1136"][..]), (second, &many)][..], rest].concat();
            let own = labeller_of(Tables::builtin(), &rules, true).unwrap();
            assert_eq!(own.rules.set.is_some(), !rest.is_empty());
            let record = from("site", json!({ "program": "doas" }));
            assert!(ids(&own, &record).contains(&"T1136".to_owned()));
        }
        // Past the fields one set reads, each rule runs alone.
        let fields: Vec<String> = (0..70).map(|n| format!("event.f{n} == \"x\"")).collect();
        let wide: Vec<(&str, &str)> = fields.iter().map(|f| (f.as_str(), "T1059")).collect();
        let wide = build(&wide);
        assert!(wide.rules.set.is_none());
        for event in [
            json!({ "program": "doas", "message": "tool-7 ran" }),
            json!({ "program": "cron", "message": "tool-9 ran on a host", "nothing": { "here": 1 } }),
            json!({ "program": 7, "message": null }),
            json!({ "message": "tool-7" }),
            json!({ "f69": "x" }),
        ] {
            let record = from("site", event.clone());
            let mut want: Vec<String> = rules
                .iter()
                .flat_map(|rule| ids(&build(&[*rule]), &record))
                .collect();
            want.sort_unstable();
            want.dedup();
            let mut got = ids(&together, &record);
            got.sort_unstable();
            assert_eq!(got, want, "{event}");
            assert_eq!(ids(&wide, &record).len(), usize::from(event["f69"] == "x"));
        }
        for (rule, want) in [
            (("true", &[][..]), "needs `techniques`"),
            (("true", &["T9999"][..]), "`T9999` is not a technique"),
            (
                ("true", &["T1053_cron"][..]),
                "`T1053_cron` is not a technique",
            ),
            (("event.a ==", &["T1053"][..]), "event.a =="),
        ] {
            let (i, why) = labeller(&[("true", &["T1053"]), rule]).unwrap_err();
            assert_eq!(i, 1);
            assert!(why.contains(want), "{why}");
        }
    }
}

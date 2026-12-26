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
//! audit key, a row of `labels/`, or a site's own rule. The name, the tactics and the current id
//! of one MITRE retired come from `attack/attack.json`.
//!
//! A label is not a detection, and anything that can write to a log can earn its record one.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, LazyLock};

use scalo::grippo::expr::ProgramSet;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::config::AttackRuleSection;
use crate::filter::When;
use crate::record::Record;

const DATA_JSON: &str = include_str!("../../../attack/attack.json");
const WINDOWS_EVENTS: &str = include_str!("../../../labels/windows-events.csv");
const LINUX_EVENTS: &str = include_str!("../../../labels/linux-events.csv");
/// The audit keys edge-integration-linux writes with no id in them.
const AUDIT_KEYS: &str = include_str!("../../../labels/audit-keys.csv");

/// The `framework` of every label.
const FRAMEWORK: &str = "MITRE ATT&CK";

/// The most techniques one event is labelled with, as a log line can name any number.
const MAX_IDS: usize = 16;

/// The most labels a filter keeps for the next event with the same techniques.
const MAX_KEPT: usize = 256;

/// The longest auditd key read, twice the kernel's 256 bytes as hex.
const MAX_KEY_BYTES: usize = 512;

/// The techniques and tactics an event is relevant to, in the shape of ECS's `threat`.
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
#[derive(Debug, Deserialize)]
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

/// Parsed on first use, so an agent with labels off never holds it.
#[expect(
    clippy::expect_used,
    reason = "the file is built in, and a test parses it"
)]
static DATA: LazyLock<Data> =
    LazyLock::new(|| serde_json::from_str(DATA_JSON).expect("attack.json is valid"));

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

/// A row of `labels/windows-events.csv`.
struct WindowsEvent {
    /// The channel, or any when empty.
    channel: &'static str,
    /// The provider, or any when empty.
    provider: &'static str,
    ids: Vec<&'static str>,
}

/// A row of `labels/linux-events.csv`, for one of its programs.
struct LinuxEvent {
    contains: &'static str,
    ids: Vec<&'static str>,
}

/// A site's own rule.
struct SiteRule {
    when: When,
    ids: Vec<&'static str>,
}

/// A site's own rules. A set reads the record once for all of its rules, and looks a field compared
/// with whole values up once however many rules compare it.
#[derive(Default)]
struct SiteRules {
    set: Option<ProgramSet>,
    /// The ids of each rule in `set`.
    set_ids: Vec<Vec<&'static str>>,
    /// The rules a set can't answer, run one at a time.
    alone: Vec<SiteRule>,
}

impl SiteRules {
    fn new(rules: Vec<SiteRule>) -> Self {
        let texts: Vec<&str> = rules.iter().filter_map(|r| r.when.joins_set()).collect();
        let set = (texts.len() > 1)
            .then(|| crate::filter::set(&texts))
            .flatten();
        let (joined, alone): (Vec<_>, Vec<_>) = rules
            .into_iter()
            .partition(|rule| set.is_some() && rule.when.joins_set().is_some());
        Self {
            set,
            set_ids: joined.into_iter().map(|rule| rule.ids).collect(),
            alone,
        }
    }

    const fn len(&self) -> usize {
        self.set_ids.len() + self.alone.len()
    }

    /// Adds the ids of the rules that match the record in `json`.
    fn find(&self, json: &[u8], hits: &mut Vec<usize>, found: &mut Found) {
        if let Some(set) = &self.set {
            set.matching(json, hits);
            for &hit in &*hits {
                found.all(&self.set_ids[hit]);
            }
        }
        for rule in &self.alone {
            if rule.when.matches(json) {
                found.all(&rule.ids);
            }
        }
    }
}

/// Finds the techniques a record is relevant to.
pub struct Labeller {
    windows: HashMap<u64, Vec<WindowsEvent>>,
    programs: HashMap<&'static str, Vec<LinuxEvent>>,
    audit_keys: HashMap<&'static str, Vec<&'static str>>,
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

/// The rows of a table in `labels/`, less its heading. No field holds a comma or a quote.
fn rows<const N: usize>(table: &'static str) -> impl Iterator<Item = [&'static str; N]> {
    table.lines().skip(1).filter_map(|line| {
        let fields: Vec<&str> = line.split(',').collect();
        fields.try_into().ok()
    })
}

/// The current ids of a table's `text`, separated by spaces.
fn table_ids(text: &str) -> Vec<&'static str> {
    text.split(' ')
        .filter_map(|id| match DATA.status(id) {
            Status::Current(id) => Some(id),
            Status::Withdrawn | Status::Unknown => None,
        })
        .collect()
}

impl Labeller {
    /// The built-in rules and the site's own.
    ///
    /// # Errors
    ///
    /// The index of the first rule of the site's that can't be used, and why.
    pub fn new(rules: &[AttackRuleSection], allow_complex: bool) -> Result<Self, (usize, String)> {
        let mut windows: HashMap<u64, Vec<WindowsEvent>> = HashMap::new();
        for [channel, provider, event_id, ids] in rows(WINDOWS_EVENTS) {
            if let Ok(event_id) = event_id.parse() {
                windows.entry(event_id).or_default().push(WindowsEvent {
                    channel,
                    provider,
                    ids: table_ids(ids),
                });
            }
        }
        let mut programs: HashMap<&str, Vec<LinuxEvent>> = HashMap::new();
        for [names, contains, ids] in rows(LINUX_EVENTS) {
            for name in names.split(' ') {
                programs.entry(name).or_default().push(LinuxEvent {
                    contains,
                    ids: table_ids(ids),
                });
            }
        }
        let audit_keys = rows(AUDIT_KEYS)
            .map(|[key, ids]| (key, table_ids(ids)))
            .collect();
        let rules = rules
            .iter()
            .enumerate()
            .map(|(i, rule)| site_rule(rule, allow_complex).map_err(|why| (i, why)))
            .collect::<Result<_, _>>()?;
        Ok(Self {
            windows,
            programs,
            audit_keys,
            rules: SiteRules::new(rules),
        })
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
                    self.line(line, found);
                }
            }
            "hyperi_audit" => {
                if let Some(key) = text(event, "key") {
                    found.key(key);
                }
            }
            _ => {}
        }
        found.threat(kept)
    }

    fn windows_event(&self, event: &Value, found: &mut Found) {
        if let Some(name) = event
            .get("event_data")
            .and_then(|data| text(data, "RuleName"))
        {
            found.sysmon_rule(name);
        }
        let Some(system) = event.get("system") else {
            return;
        };
        let rows = system
            .get("event_id")
            .and_then(Value::as_u64)
            .and_then(|id| self.windows.get(&id));
        let is = |want: &str, key: &str| {
            want.is_empty() || text(system, key).is_some_and(|got| got.eq_ignore_ascii_case(want))
        };
        for row in rows.into_iter().flatten() {
            if is(row.channel, "channel") && is(row.provider, "provider") {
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
        if let Some(quoted) = value.strip_prefix('"') {
            self.one_audit_key(quoted.trim_end_matches('"'), found);
            return;
        }
        let Some(bytes) = unhex(value) else {
            self.one_audit_key(value, found);
            return;
        };
        // The kernel joins a rule's keys with this byte.
        for key in bytes.split(|b| *b == 1) {
            if let Ok(key) = str::from_utf8(key) {
                self.one_audit_key(key, found);
            }
        }
    }

    fn one_audit_key(&self, key: &str, found: &mut Found) {
        if let Some(ids) = self.audit_keys.get(key) {
            found.all(ids);
        } else {
            found.key(key);
        }
    }

    /// A line of the audit log or a syslog file. Both are tried, as a program's message can hold
    /// text that reads as an audit record.
    fn line(&self, line: &str, found: &mut Found) {
        if let Some(key) = audit_key(line) {
            self.audit_key(key, found);
        }
        if let Some((program, message)) = syslog_program(line) {
            self.program(program, message, found);
        }
    }

    fn program(&self, program: &str, message: &str, found: &mut Found) {
        for row in self.programs.get(program).into_iter().flatten() {
            if message.contains(row.contains) {
                found.all(&row.ids);
            }
        }
    }
}

/// A site's `rule`, ready to run.
fn site_rule(rule: &AttackRuleSection, allow_complex: bool) -> Result<SiteRule, String> {
    if rule.techniques.is_empty() {
        return Err("`techniques` needs at least one id".to_owned());
    }
    if rule.techniques.len() > MAX_IDS {
        return Err(format!("`techniques` takes {MAX_IDS} ids at most"));
    }
    let mut ids = Vec::new();
    for id in &rule.techniques {
        match DATA.status(id) {
            Status::Current(id) => ids.push(id),
            Status::Withdrawn => {}
            Status::Unknown => {
                return Err(format!(
                    "`{id}` is not a technique in ATT&CK {}, such as T1053 or T1053.003",
                    version()
                ));
            }
        }
    }
    Ok(SiteRule {
        when: When::new(&rule.expression, allow_complex)?,
        ids,
    })
}

/// The ids in `rules` that MITRE retired with nothing in their place, with their rule's index.
pub(crate) fn withdrawn(rules: &[AttackRuleSection]) -> Vec<(usize, &str)> {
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

    /// A rule key that starts with a technique, such as `T1059.002_applescript`.
    fn key(&mut self, key: &str) {
        if let Some(id) = leading_id(key)
            && let Status::Current(id) = DATA.status(id)
        {
            self.all(&[id]);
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

/// The bytes `text` holds in hex, or `None` when it isn't hex.
fn unhex(text: &str) -> Option<Vec<u8>> {
    if text.is_empty() || text.len() > MAX_KEY_BYTES || !text.len().is_multiple_of(2) {
        return None;
    }
    let digit = |b: u8| {
        char::from(b)
            .to_digit(16)
            .and_then(|d| u8::try_from(d).ok())
    };
    let (pairs, _) = text.as_bytes().as_chunks();
    pairs
        .iter()
        .map(|&[high, low]| Some(digit(high)? << 4 | digit(low)?))
        .collect()
}

/// The `key=` value of an auditd `SYSCALL` line.
///
/// Another type can carry a key without the event having happened: `CONFIG_CHANGE` has it each
/// time a rule loads.
fn audit_key(line: &str) -> Option<&str> {
    // auditd adds its own reading of the fields after this byte.
    let raw = line.split('\x1d').next()?;
    let at = memchr::memmem::find(raw.as_bytes(), b"msg=audit(")?;
    if !raw.get(..at)?.ends_with("type=SYSCALL ") {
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
        let rules: Vec<AttackRuleSection> = rules
            .iter()
            .map(|(expression, techniques)| AttackRuleSection {
                expression: (*expression).to_owned(),
                techniques: techniques.iter().map(|&id| id.to_owned()).collect(),
            })
            .collect();
        Labeller::new(&rules, false)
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
    fn every_row_of_the_tables_is_read_and_names_a_technique() {
        let all = |table: &str| table.lines().count() - 1;
        let mut read = 0;
        for [channel, provider, event_id, techniques] in rows(WINDOWS_EVENTS) {
            assert!(event_id.parse::<u64>().is_ok(), "{event_id}");
            assert!(!(channel.is_empty() && provider.is_empty()), "{event_id}");
            assert_eq!(table_ids(techniques).len(), techniques.split(' ').count());
            read += 1;
        }
        assert_eq!(read, all(WINDOWS_EVENTS));
        read = 0;
        for [programs, contains, techniques] in rows(LINUX_EVENTS) {
            assert!(!programs.is_empty() && !contains.is_empty(), "{techniques}");
            assert_eq!(table_ids(techniques).len(), techniques.split(' ').count());
            read += 1;
        }
        assert_eq!(read, all(LINUX_EVENTS));
        read = 0;
        for [key, techniques] in rows(AUDIT_KEYS) {
            assert_eq!(leading_id(key), None);
            assert_eq!(table_ids(techniques).len(), techniques.split(' ').count());
            read += 1;
        }
        assert_eq!(read, all(AUDIT_KEYS));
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
            (audit("SYSCALL", ""), none),
            (inside, none),
        ] {
            let record = from("file", json!({ "message": line }));
            assert_eq!(ids(&labeller, &record), want, "{line}");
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
                "alice : COMMAND=/bin/ls type=SYSCALL msg=audit( key=x",
                sudo,
            ),
            ("app", "alice : COMMAND=/bin/ls", none),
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
        let request = json!({ "message": "GET /?q=sudo COMMAND=x HTTP/1.1" });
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
        ] {
            let system = json!({ "channel": channel, "provider": provider, "event_id": id });
            let record = from("windows_event_log", json!({ "system": system }));
            assert_eq!(ids(&labeller, &record), want, "{channel} {provider}");
        }
        for (rule, want) in [
            (
                "technique_id=T1033,technique_name=System Owner/User Discovery",
                &["T1033"][..],
            ),
            ("rule=process_access", none),
        ] {
            let record = from(
                "windows_event_log",
                json!({ "event_data": { "RuleName": rule } }),
            );
            assert_eq!(ids(&labeller, &record), want, "{rule}");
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
            &json!({ "event_data": { "RuleName": rule.join(",") } }),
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

        for text in ["54".repeat(MAX_KEY_BYTES).as_str(), "5G", "543", ""] {
            assert_eq!(unhex(text), None);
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
            let entry = json!({ "SYSLOG_IDENTIFIER": program, "MESSAGE": "x COMMAND=y" });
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
            let rules: Vec<AttackRuleSection> = rules
                .iter()
                .map(|&(expression, id)| AttackRuleSection {
                    expression: expression.to_owned(),
                    techniques: vec![id.to_owned()],
                })
                .collect();
            Labeller::new(&rules, true).unwrap()
        };
        let together = build(&rules);
        assert!(together.rules.set.is_some());
        assert_eq!(together.rules.alone.len(), 1);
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
            (("true", &[][..]), "needs at least one id"),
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

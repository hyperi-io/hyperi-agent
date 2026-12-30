// Project:   hyperi-agent
// File:      crates/agent-core/src/filter.rs
// Purpose:   CEL filter rules on records, per source and before the sink
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! CEL filter rules on records, run by scalo's `TransportFilterEngine`, the engine every
//! scalo transport runs its `filters_in` and `filters_out` with.
//!
//! A dropped record keeps its envelope and cursor, so the position moves past it and a
//! restart does not read it again.

use std::borrow::Cow;
use std::mem::DropGuard;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::slice;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use scalo::grippo::expr::{Options, ProgramSet};
use scalo::grippo::regex::Regex;
use scalo::grippo::scrub::{Report, ScrubScratch, Scrubber};
use scalo::transport::filter::compiled::CompiledFilter;
use scalo::transport::filter::{
    CelOnError, FilterAction, FilterDirection, FilterDisposition, FilterRule,
    TransportFilterEngine, TransportFilterTierConfig,
};
use serde_json::Value;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::attack::{Labeller, Labels, SiteRule, Tables};
use crate::config::{FilterActionSection, FilterSection, ScrubModeSection};
use crate::cursor::StreamId;
use crate::record::Record;
use crate::scrub::{Scrubbers, Work};
use crate::sink::{Delivery, DeliveryFuture, ReadyFuture, Sink};
use crate::source::{Envelope, Source, SourceCtx, SourceError};

/// Called once for each record the rules drop.
pub type OnDrop = Arc<dyn Fn() + Send + Sync>;

/// Compiled rules, and what counts the records they drop.
pub struct RecordFilter {
    masks: Vec<Mask>,
    drops: Option<TransportFilterEngine>,
    keeps: Vec<Keep>,
    scrubs: Vec<ScrubRule>,
    on_drop: OnDrop,
    scrubbing: Option<Scrubbing>,
    labeller: Option<Labeller>,
    buffers: Mutex<Buffers>,
}

/// What a filter reuses from one record to the next.
#[derive(Default)]
struct Buffers {
    /// The record as the rules read it, or empty until it is written.
    json: Vec<u8>,
    labels: Labels,
    work: Work,
}

/// The largest JSON buffer kept between records.
const KEPT_JSON_BYTES: usize = 64 << 10;

/// Writes `record` over what `json` holds. False when it cannot be serialised.
pub(crate) fn write_json(record: &Record, json: &mut Vec<u8>) -> bool {
    json.clear();
    serde_json::to_writer(json, record).is_ok()
}

/// Why a sink's label rule is refused: another sink would send the same record without it.
pub(crate) const LABEL_ON_SINK: &str =
    "`label` goes on a source or in the top-level `filters`, not on a sink";

/// Which records a rule that isn't a drop acts on. scalo's engine would log it as a drop, and
/// count each match as one.
pub(crate) struct When(CompiledFilter);

impl When {
    pub(crate) fn new(expression: &str, allow_complex: bool) -> Result<Self, String> {
        CompiledFilter::from_expression(
            expression,
            FilterAction::Drop,
            FilterDirection::In,
            &tiers(allow_complex),
        )
        .map(Self)
        .map_err(|e| format!("'{expression}' -- {e}"))
    }

    pub(crate) fn matches(&self, json: &[u8]) -> bool {
        self.0.evaluate(json).is_some()
    }

    /// The expression, when a [`set`] of them can answer it.
    pub(crate) fn joins_set(&self) -> Option<&str> {
        match &self.0 {
            CompiledFilter::Lowered {
                expression_text,
                on_error: CelOnError::Pass,
                ..
            } => Some(expression_text),
            _ => None,
        }
    }
}

/// One read of a record that answers every expression in `texts`, each from [`When::joins_set`].
/// `None` past the 64 fields a set can read.
pub(crate) fn set(texts: &[&str]) -> Option<ProgramSet> {
    // As scalo lowers one alone, whose tier check has already allowed a regex.
    let options = Options::default()
        .with_root_presence(true)
        .with_missing_parent_false(true)
        .with_allow_regex(true);
    let set = ProgramSet::compile(texts, &options).ok()?;
    set.refused().is_empty().then_some(set)
}

/// What a filter scrubs with.
#[derive(Debug, Clone)]
pub struct Scrubbing {
    /// The scrubbers the config built.
    pub scrubbers: Arc<Scrubbers>,
    /// The mode for a record no scrub rule matches: `scrub.mode` at a source, none before the
    /// sink.
    pub fallback: Option<ScrubModeSection>,
}

impl Scrubbing {
    /// Whether a record no rule decides is scrubbed.
    fn by_default(&self) -> bool {
        self.fallback
            .is_some_and(|mode| self.scrubbers.scrubs(mode))
    }
}

/// A scrub rule: when its expression matches, the record is scrubbed in `mode`.
struct ScrubRule {
    when: When,
    mode: ScrubModeSection,
}

/// What the rules made of a record.
enum Verdict {
    /// A drop rule matched.
    Dropped,
    /// It is sent, scrubbed in the mode of the first scrub rule that matched, if one did.
    Sent(Option<ScrubModeSection>),
}

/// A keep rule: when its expression matches, the record's event is cut to these paths.
struct Keep {
    when: When,
    /// Each path below `event`.
    paths: Vec<Vec<String>>,
}

impl Keep {
    /// `event` with only the kept paths that it has.
    fn project(&self, event: &Value) -> Value {
        let mut kept = Value::Object(serde_json::Map::new());
        for path in &self.paths {
            let Some(value) = path.iter().try_fold(event, |at, key| at.get(key.as_str())) else {
                continue;
            };
            let Some((last, parents)) = path.split_last() else {
                continue;
            };
            let mut at = &mut kept;
            for key in parents {
                if !at.get(key.as_str()).is_some_and(Value::is_object) {
                    at[key.as_str()] = Value::Object(serde_json::Map::new());
                }
                at = &mut at[key.as_str()];
            }
            at[last.as_str()] = value.clone();
        }
        kept
    }
}

/// A mask rule: when its expression matches, each match of `pattern` in the field is replaced.
struct Mask {
    when: When,
    /// The path below `event`.
    path: Vec<String>,
    pattern: Regex,
    replace: String,
    /// grippo's `net use` and `net user` rules, run before `pattern`.
    net: Option<NetMask>,
}

/// A scrubber over the `net` password rules, and the buffers it reuses.
struct NetMask {
    scrubber: &'static Scrubber,
    work: Mutex<(ScrubScratch, Report)>,
}

impl NetMask {
    fn new() -> Result<Self, String> {
        let scrubber = crate::scrub::net_passwords()?;
        Ok(Self {
            scrubber,
            work: Mutex::new((scrubber.scratch(), scrubber.report())),
        })
    }

    fn rewrite_text(&self, text: &mut String) -> bool {
        let mut work = self.work.lock().unwrap_or_else(PoisonError::into_inner);
        let (scratch, report) = &mut *work;
        report.clear();
        let masked = self
            .scrubber
            .scrub_text_with(text.as_bytes(), scratch, report);
        drop(work);
        let Some(masked) = masked else {
            return false;
        };
        *text = String::from_utf8(masked)
            .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned());
        true
    }
}

impl Mask {
    /// Rewrites the field in `event`, or each string in it when it is a list, returning whether
    /// any changed.
    fn rewrite(&self, event: &mut Value) -> bool {
        match self
            .path
            .iter()
            .try_fold(event, |at, key| at.get_mut(key.as_str()))
        {
            Some(Value::String(text)) => self.rewrite_text(text),
            Some(Value::Array(items)) => {
                let mut changed = false;
                for item in items {
                    if let Value::String(text) = item {
                        changed |= self.rewrite_text(text);
                    }
                }
                changed
            }
            _ => false,
        }
    }

    fn rewrite_text(&self, text: &mut String) -> bool {
        let net = self.net.as_ref().is_some_and(|net| net.rewrite_text(text));
        match self.pattern.replace_all(text, self.replace.as_str()) {
            Cow::Owned(masked) => {
                *text = masked;
                true
            }
            Cow::Borrowed(_) => net,
        }
    }
}

impl std::fmt::Debug for RecordFilter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecordFilter").finish_non_exhaustive()
    }
}

fn tiers(allow_complex: bool) -> TransportFilterTierConfig {
    let mut tiers = TransportFilterTierConfig {
        allow_cel_filters_in: true,
        allow_complex_filters_in: allow_complex,
        ..TransportFilterTierConfig::default()
    };
    // Over scalo's limit of 1 MiB a rule matches nothing, so a mask would leave its field as it is.
    tiers.budget.max_payload_bytes = usize::MAX;
    tiers
}

/// The engine for `rules`, each a drop.
fn engine(rules: &[&FilterSection], allow_complex: bool) -> Result<TransportFilterEngine, String> {
    let rules: Vec<FilterRule> = rules
        .iter()
        .map(|rule| FilterRule {
            expression: rule.expression.clone(),
            action: FilterAction::Drop,
        })
        .collect();
    TransportFilterEngine::new(&rules, &[], &tiers(allow_complex)).map_err(|e| e.to_string())
}

/// `field` as the path below `event`. A stray dot adds no part, or the rule would name a field
/// no event has and a mask would send its secret.
fn event_path(field: &str) -> Result<Vec<String>, String> {
    let rest = field
        .strip_prefix("event.")
        .filter(|rest| !rest.is_empty())
        .ok_or_else(|| format!("`{field}` is not under `event.`"))?;
    let parts = rest.split('.').filter(|part| !part.is_empty());
    let path: Vec<String> = parts.map(str::to_owned).collect();
    if path.is_empty() {
        return Err(format!("`{field}` names no field"));
    }
    Ok(path)
}

fn keep(rule: &FilterSection, allow_complex: bool) -> Result<Keep, String> {
    if rule.fields.is_empty() {
        return Err("`keep` needs `fields`".to_owned());
    }
    Ok(Keep {
        when: When::new(&rule.expression, allow_complex)?,
        paths: rule
            .fields
            .iter()
            .map(|f| event_path(f))
            .collect::<Result<_, _>>()?,
    })
}

fn mask(rule: &FilterSection, allow_complex: bool) -> Result<Mask, String> {
    let (Some(field), Some(pattern)) = (&rule.field, &rule.pattern) else {
        return Err("`mask` needs `field` and `pattern`".to_owned());
    };
    let path = event_path(field).map_err(|e| format!("`field` {e}"))?;
    let pattern = Regex::new(pattern).map_err(|e| format!("`pattern` does not compile: {e}"))?;
    Ok(Mask {
        when: When::new(&rule.expression, allow_complex)?,
        path,
        pattern,
        replace: rule.replace.clone().unwrap_or_else(|| "***".to_owned()),
        net: rule.net_passwords.then(NetMask::new).transpose()?,
    })
}

/// A credential's flag, such as `-Password`, `-pw` or `/token`.
///
/// PowerShell reads U+2013 to U+2015 as `-`, U+201C to U+201E as `"`, U+2018 to U+201B as `'`,
/// and any unique prefix of a parameter name, so the masks take `-Passw` to `-Passwor` as
/// `-Password`.
const FLAG: &str = r"(?:[-\x{2013}-\x{2015}]{1,2}|/)(?:passw(?:ord|or|o|d)?|pass|pwd|pw|secret|token|apikey|api-key)";
/// `password=` as `sc.exe` takes it. A value joined by `=` or `:` may start with `/` or `-`.
const PASSWORD_EQUALS: &str = r"(?:^|\s)(?:password|passwd|pwd)=[^\S\r\n]*";
/// What may sit between a flag and its value: not a line break, unless a backtick carries the
/// line on, or the next line's command is masked as the value.
const GAP: &str = r"(?:[^\S\r\n]|`\r?\n)+";
/// Any quote PowerShell reads.
const QUOTE: &str = r#"["\x{201C}-\x{201E}'\x{2018}-\x{201B}]"#;
/// `ConvertTo-SecureString` up to its text, past any switches and a key. The arguments skipped
/// before `-String` are capped, or a line repeating the command is read again from each one.
const SECURE_STRING: &str = concat!(
    r"convertto-securestring[^\S\r\n]+[-\x{2013}-\x{2015}]\w+(?:[^\S\r\n]+[^\s|;]+){0,8}?[^\S\r\n]+[-\x{2013}-\x{2015}]string(?:(?:[^\S\r\n]|`\r?\n)+|:)",
    r"|convertto-securestring(?:(?:[^\S\r\n]|`\r?\n)+[-\x{2013}-\x{2015}](?:k|se)\w*(?:[^\S\r\n]+|:)(?:\([^()\r\n]*\)|\S+)|(?:[^\S\r\n]|`\r?\n)+[-\x{2013}-\x{2015}]\w+(?::\$\w+)?)*(?:(?:[^\S\r\n]|`\r?\n)+|:)",
);
/// A `$name = ` assignment, `$env:` and `$obj.` included, whose name is a credential's.
const SCRIPT_ASSIGNMENT: &str = r"\$[\w:.]*(?:password|passwd|pwd|secret|token|apikey)\w*\s*=\s*";
/// A parameter binding in a pipeline output event (4103) whose name is a credential's, or the
/// text `ConvertTo-SecureString` was given.
const PARAMETER_BINDING: &str = concat!(
    r#"name="\w*(?:password|passwd|pwd|secret|token|apikey|credential)\w*";\s*value="#,
    r#"|parameterbinding\(convertto-securestring\):\s*name="string";\s*value="#,
);
/// A quoted value. An unclosed quote runs to the end of the line.
const QUOTED_VALUE: &str = concat!(
    // quotes doubled inside a command quoted the same way
    r#"["\x{201C}-\x{201E}]{2}[^"\x{201C}-\x{201E}\s;,|)&}\]](?:["\x{201C}-\x{201E}]{4}|[^"\x{201C}-\x{201E}\r\n])*["\x{201C}-\x{201E}]{0,2}"#,
    r#"|['\x{2018}-\x{201B}]{2}[^'\x{2018}-\x{201B}\s;,|)&}\]](?:['\x{2018}-\x{201B}]{4}|[^'\x{2018}-\x{201B}\r\n])*['\x{2018}-\x{201B}]{0,2}"#,
    // three or more quotes, masked to the end of the line
    r#"|["\x{201C}-\x{201E}]{3,}[^"\x{201C}-\x{201E}\s][^\r\n]*|['\x{2018}-\x{201B}]{3,}[^'\x{2018}-\x{201B}\s][^\r\n]*"#,
    // three or more quotes and escapes, as JSON held as text writes nested quotes, masked to the
    // end of the line
    r#"|[\\`"\x{201C}-\x{201E}]{2,}["\x{201C}-\x{201E}][^\\`"\x{201C}-\x{201E}\s;,|)&}\]][^\r\n]*"#,
    // a quote escaped by a backslash or a backtick
    r#"|[\\`]["\x{201C}-\x{201E}](?:[\\`]{3}["\x{201C}-\x{201E}]|[^"\x{201C}-\x{201E}\r\n])*["\x{201C}-\x{201E}]?"#,
);
/// A value in double quotes, with a backslash escape, PowerShell's backtick one and doubled quotes.
const DOUBLE_QUOTED: &str = r#"["\x{201C}-\x{201E}](?:`.|\\[^\r\n]|["\x{201C}-\x{201E}]{2}|[^"\x{201C}-\x{201E}`\r\n])*["\x{201C}-\x{201E}]?"#;
/// A value in single quotes, which PowerShell doubles to escape.
const SINGLE_QUOTED: &str = r"['\x{2018}-\x{201B}](?:['\x{2018}-\x{201B}]{2}|[^'\x{2018}-\x{201B}\r\n])*['\x{2018}-\x{201B}]?";
/// The cast or bracket a script may put before a quoted value, as `[string]'x'` or `('x')`.
const CAST: &str = r"(?:(?:\[[^\]\s]+\]|\()\s*)*";
/// How a bare value starts. After a space, `/` or `-` starts the next argument instead.
const BARE_START: &str = r#"[^\s/"\x{201C}-\x{201E}'\x{2018}-\x{201B}\-\x{2013}-\x{2015}]"#;
/// The rest of a bare value, through any part quoted inside it, as `hunt"er 2"`. A quote before a
/// space or a separator closes the command around it.
const BARE_REST: &str = concat!(
    r#"(?:[^\s"\x{201C}-\x{201E}'\x{2018}-\x{201B}]"#,
    r#"|["\x{201C}-\x{201E}][^\s"\x{201C}-\x{201E}'\x{2018}-\x{201B};,|)&}\]](?:`.|\\[^\r\n]|[^"\x{201C}-\x{201E}`\r\n])*["\x{201C}-\x{201E}]?"#,
    r#"|['\x{2018}-\x{201B}][^\s"\x{201C}-\x{201E}'\x{2018}-\x{201B};,|)&}\]][^'\x{2018}-\x{201B}\r\n]*['\x{2018}-\x{201B}]?"#,
    r")*\S*",
);
/// The password in a URL's user info, `scheme://user:password@host`, up to its last `@`. The
/// user may be missing.
const URL_PASSWORD: &str =
    r#"(://[^\s/:]*:)[^\s/@]+(?:@[^\s/@"\x{201C}-\x{201E}'\x{2018}-\x{201B}<>,;]+)*(@)"#;

/// The credential mask, for `prefixes` before a value besides the flags every command line has.
///
/// Each group is text to keep: 1 a quoted flag up to its value on a later line, 2 and 3 a flag
/// quoted with its value, as `"--password=hunter 2"`, 4 and 5 what comes before a value, 6 and 7
/// a URL around its password, 8 what a quoted value is piped into.
fn credential_pattern(prefixes: &[&str]) -> String {
    let flags = [
        // `-pw x`, and `"-pw x y"` as one quoted argument
        format!(r"(?:^|\s|{QUOTE}){FLAG}{GAP}"),
        // `"-pw" "x"` and `'-pw','x'`
        format!(r"{QUOTE}{FLAG}{QUOTE}(?:[^\S\r\n]*,[^\S\r\n]*|{GAP})"),
    ];
    let next: String = flags
        .into_iter()
        .chain([SECURE_STRING.to_owned()])
        .chain(prefixes.iter().map(|p| (*p).to_owned()))
        .collect::<Vec<_>>()
        .join("|");
    [
        "(?i)(",
        // `'-pw'` in a list, its value quoted on a later line
        QUOTE,
        FLAG,
        QUOTE,
        r"[^\S\r\n]*,?(?:[^\S\r\n]*(?:#[^\r\n]*)?\r?\n)+[^\S\r\n]*)(?:",
        DOUBLE_QUOTED,
        "|",
        SINGLE_QUOTED,
        ")|",
        // quoted by an escaped or doubled quote, whose next quote closes the value
        r#"((?:^|\s)[\\`"\x{201C}-\x{201E}]+["\x{201C}-\x{201E}]"#,
        FLAG,
        r#"[:=])(?:`.|[^"\x{201C}-\x{201E}`\r\n])*"#,
        r#"|((?:^|\s)["\x{201C}-\x{201E}]"#,
        FLAG,
        r#"[:=])(?:`.|\\[^\r\n]|["\x{201C}-\x{201E}]{2}|[^"\x{201C}-\x{201E}`\r\n])*"#,
        r"|(?:((?:^|\s)",
        FLAG,
        "[:=]|",
        PASSWORD_EQUALS,
        r")[/\-\x{2013}-\x{2015}]*|(",
        &next,
        "))(?:",
        CAST,
        "(?:",
        QUOTED_VALUE,
        "|",
        DOUBLE_QUOTED,
        r"(?:\w",
        BARE_REST,
        ")?|",
        SINGLE_QUOTED,
        r"(?:\w",
        BARE_REST,
        ")?)|",
        BARE_START,
        BARE_REST,
        ")|",
        URL_PASSWORD,
        "|(?:",
        DOUBLE_QUOTED,
        "|",
        SINGLE_QUOTED,
        r")((?:\s*\))*\s*\|\s*convertto-securestring)",
    ]
    .concat()
}

/// Rules masking credentials for the default Windows selection.
///
/// They cover process command lines (Security 4688, and Sysmon 1, which has the parent's as
/// well), PowerShell script blocks (4104), pipeline output (4103) with its host's command line,
/// and the Windows PowerShell log's engine (400, 403), provider (600) and pipeline (800) events,
/// whose unnamed data holds the host's command line and the pipeline's. The rendered `message` repeats those fields, so
/// each event's message is masked with the same pattern, as is the raw XML of an event that did
/// not parse.
///
/// The password `net use` and `net user` take is masked by the scrub's rules for it, as
/// [`crate::scrub::net_passwords`] builds them.
///
/// These masks overlap the scrub, so `scrub.mode: off` still masks these credentials.
/// Only `collection.keep_credentials` turns them off.
#[must_use]
pub fn credential_masks() -> Vec<FilterSection> {
    let rule = |expression: &str, field: &str, pattern: &str| FilterSection {
        action: FilterActionSection::Mask,
        field: Some(field.to_owned()),
        pattern: Some(pattern.to_owned()),
        replace: Some("${1}${2}${3}${4}${5}${6}[CREDENTIAL_FIELD_REDACTED]${7}${8}".to_owned()),
        net_passwords: true,
        ..FilterSection::drop(expression)
    };
    let command = credential_pattern(&[]);
    let script = credential_pattern(&[SCRIPT_ASSIGNMENT]);
    let pipeline = credential_pattern(&[SCRIPT_ASSIGNMENT, PARAMETER_BINDING]);
    // (expression, pattern, the fields besides `event.message`)
    let events: [(&str, &str, &[&str]); 5] = [
        (
            r#"event.system.event_id == 4688 && event.system.provider == "Microsoft-Windows-Security-Auditing""#,
            command.as_str(),
            &["event.event_data.CommandLine"],
        ),
        (
            r#"event.system.event_id == 1 && event.system.provider == "Microsoft-Windows-Sysmon""#,
            command.as_str(),
            &[
                "event.event_data.CommandLine",
                "event.event_data.ParentCommandLine",
            ],
        ),
        (
            r#"event.system.event_id == 4104 && event.system.provider == "Microsoft-Windows-PowerShell""#,
            script.as_str(),
            &["event.event_data.ScriptBlockText"],
        ),
        (
            r#"event.system.event_id == 4103 && event.system.provider == "Microsoft-Windows-PowerShell""#,
            pipeline.as_str(),
            &["event.event_data.Payload", "event.event_data.ContextInfo"],
        ),
        (
            r#"(event.system.event_id == 400 || event.system.event_id == 403 || event.system.event_id == 600 || event.system.event_id == 800) && event.system.provider == "PowerShell""#,
            pipeline.as_str(),
            &["event.data"],
        ),
    ];
    let mut rules: Vec<FilterSection> = events
        .iter()
        .flat_map(|&(expression, pattern, fields)| {
            fields
                .iter()
                .chain(&["event.message"])
                .copied()
                .map(move |field| rule(expression, field, pattern))
        })
        .collect();
    // An unparsed event has no event id to match, so its XML is masked with the widest pattern.
    rules.push(rule("true", "event.xml", &pipeline));
    rules
}

impl RecordFilter {
    /// `rules` compiled, calling `on_drop` for each drop, or `None` when there are no rules.
    /// Scrub rules compile and scrub nothing, as [`RecordFilter::with_scrubbing`] gives them
    /// the scrubbers.
    ///
    /// # Errors
    ///
    /// As [`RecordFilter::with_scrubbing`].
    pub fn new(
        rules: &[FilterSection],
        allow_complex: bool,
        on_drop: OnDrop,
    ) -> Result<Option<Arc<Self>>, String> {
        Self::with_scrubbing(rules, allow_complex, on_drop, None)
    }

    /// `rules` compiled, calling `on_drop` for each drop and scrubbing with `scrubbing`, or
    /// `None` when there are no rules and nothing is scrubbed by default.
    ///
    /// # Errors
    ///
    /// A rule that does not parse, exceeds the budget, or needs the complex tier without
    /// `allow_complex`, a mask rule missing its field or pattern, a rule of another action
    /// with them, or `mode` on a rule that does not scrub.
    pub fn with_scrubbing(
        rules: &[FilterSection],
        allow_complex: bool,
        on_drop: OnDrop,
        scrubbing: Option<Scrubbing>,
    ) -> Result<Option<Arc<Self>>, String> {
        Self::with_labels(rules, allow_complex, on_drop, scrubbing, None)
    }

    /// [`RecordFilter::with_scrubbing`], labelling each record from `tables` and the label rules
    /// before any other rule reads it, so a keep rule can't cut the field that names the technique.
    /// Without `tables` nothing is labelled.
    ///
    /// # Errors
    ///
    /// As [`RecordFilter::with_scrubbing`].
    pub fn with_labels(
        rules: &[FilterSection],
        allow_complex: bool,
        on_drop: OnDrop,
        scrubbing: Option<Scrubbing>,
        tables: Option<&Arc<Tables>>,
    ) -> Result<Option<Arc<Self>>, String> {
        let mut labels = Vec::new();
        let mut masks = Vec::new();
        let mut drops = Vec::new();
        let mut keeps = Vec::new();
        let mut scrubs = Vec::new();
        for rule in rules {
            if rule.action != FilterActionSection::Keep && !rule.fields.is_empty() {
                return Err("`fields` goes with `action: keep`".to_owned());
            }
            if rule.action != FilterActionSection::Scrub && rule.mode.is_some() {
                return Err("`mode` goes with `action: scrub`".to_owned());
            }
            if rule.action != FilterActionSection::Label && !rule.techniques.is_empty() {
                return Err("`techniques` goes with `action: label`".to_owned());
            }
            match rule.action {
                FilterActionSection::Mask => masks.push(mask(rule, allow_complex)?),
                FilterActionSection::Drop
                | FilterActionSection::Keep
                | FilterActionSection::Scrub
                | FilterActionSection::Label
                    if rule.field.is_some() || rule.pattern.is_some() || rule.replace.is_some() =>
                {
                    return Err(
                        "`field`, `pattern` and `replace` go with `action: mask`".to_owned()
                    );
                }
                FilterActionSection::Keep => keeps.push(keep(rule, allow_complex)?),
                FilterActionSection::Drop => drops.push(rule),
                FilterActionSection::Scrub => scrubs.push(ScrubRule {
                    when: When::new(&rule.expression, allow_complex)?,
                    mode: rule.mode.unwrap_or_default(),
                }),
                FilterActionSection::Label => labels.push(SiteRule::new(rule, allow_complex)?),
            }
        }
        if tables.is_none()
            && labels.len() == rules.len()
            && !scrubbing.as_ref().is_some_and(Scrubbing::by_default)
        {
            return Ok(None);
        }
        let drops = if drops.is_empty() {
            None
        } else {
            Some(engine(&drops, allow_complex)?)
        };
        Ok(Some(Arc::new(Self {
            masks,
            drops,
            keeps,
            scrubs,
            on_drop,
            scrubbing,
            labeller: tables.map(|tables| Labeller::new(tables, labels)),
            buffers: Mutex::default(),
        })))
    }

    /// Checks each rule alone, so an error names the rule that caused it.
    ///
    /// # Errors
    ///
    /// The index of the first rule that does not compile, and why.
    pub fn check(rules: &[FilterSection], allow_complex: bool) -> Result<(), (usize, String)> {
        for (i, rule) in rules.iter().enumerate() {
            Self::new(slice::from_ref(rule), allow_complex, Arc::new(|| {})).map_err(|e| (i, e))?;
        }
        Ok(())
    }

    /// Splits a sink's `rules` into those that compile and, by index, why each other one doesn't.
    #[must_use]
    pub fn usable(
        rules: &[FilterSection],
        allow_complex: bool,
    ) -> (Vec<FilterSection>, Vec<(usize, String)>) {
        let mut usable = Vec::new();
        let mut refused = Vec::new();
        for (i, rule) in rules.iter().enumerate() {
            if rule.action == FilterActionSection::Label {
                refused.push((i, LABEL_ON_SINK.to_owned()));
                continue;
            }
            match Self::check(slice::from_ref(rule), allow_complex) {
                Ok(()) => usable.push(rule.clone()),
                Err((_, why)) => refused.push((i, why)),
            }
        }
        (usable, refused)
    }

    /// Masks `record`, says whether it is sent, cuts a sent one to the fields its keep rules
    /// name, and scrubs it. The rules pass a record that cannot be serialised as it is, and
    /// the default scrub still runs on it. A record that panics them is sent without its
    /// content, so its cursor moves past it and nothing unmasked leaves.
    pub fn apply(&self, record: &mut Record) -> bool {
        catch_unwind(AssertUnwindSafe(|| self.run(record))).unwrap_or_else(|_| {
            // The panic's message can quote the record, so it is left out here.
            tracing::error!(
                id = %record.id,
                "the filter rules or the scrub panicked on a record; it is sent without its content"
            );
            *self.buffers.lock().unwrap_or_else(PoisonError::into_inner) = Buffers::default();
            record.event = serde_json::json!({
                "message": "the agent's filter rules or scrub failed on this record, so its content was left out",
                "parse_error": "filter panicked",
            });
            true
        })
    }

    fn run(&self, record: &mut Record) -> bool {
        let mut buffers = self.buffers.lock().unwrap_or_else(PoisonError::into_inner);
        let Buffers { json, labels, work } = &mut *buffers;
        // A panic on another thread can leave its record here.
        json.clear();
        if let Some(labeller) = &self.labeller {
            record.threat = labeller.label(record, labels, json);
            if record.threat.is_some() {
                json.clear();
            }
        }
        let verdict = if self.has_rules() {
            self.judge(record, json)
        } else {
            Verdict::Sent(None)
        };
        json.clear();
        json.shrink_to(KEPT_JSON_BYTES);
        let Verdict::Sent(decided) = verdict else {
            return false;
        };
        if let Some(scrubbing) = &self.scrubbing
            && let Some(mode) = decided.or(scrubbing.fallback)
        {
            // A sink sees a record once a route and once a retry, so only a source counts by name.
            let source = (scrubbing.fallback).map(|_| record.stamp.source.name.as_str());
            (scrubbing.scrubbers).scrub(mode, &mut record.event, work, source);
        }
        drop(buffers);
        true
    }

    const fn has_rules(&self) -> bool {
        !self.masks.is_empty()
            || self.drops.is_some()
            || !self.keeps.is_empty()
            || !self.scrubs.is_empty()
    }

    fn judge(&self, record: &mut Record, json: &mut Vec<u8>) -> Verdict {
        if json.is_empty() && !write_json(record, json) {
            return Verdict::Sent(None);
        }
        for mask in &self.masks {
            if mask.when.matches(json)
                && mask.rewrite(&mut record.event)
                && !write_json(record, json)
            {
                return Verdict::Sent(None);
            }
        }
        if let Some(FilterDisposition::Drop | FilterDisposition::Dlq) =
            self.drops.as_ref().map(|drops| drops.apply_inbound(json))
        {
            (self.on_drop)();
            return Verdict::Dropped;
        }
        for keep in &self.keeps {
            if keep.when.matches(json) {
                record.event = keep.project(&record.event);
            }
        }
        // `json` still has the fields a keep rule cut, so a scrub rule can read them.
        Verdict::Sent(
            self.scrubs
                .iter()
                .find(|rule| rule.when.matches(json))
                .map(|rule| rule.mode),
        )
    }
}

/// A source whose records pass `filter` on their way to the pipeline.
///
/// Each start gives the inner source its own channel, and a task moves each envelope on,
/// emptying the record of one the rules drop and taking it off the source's channel depth.
/// Its channel holds as many envelopes as the pipeline's, so a stalled sink still holds the
/// source back. The source has ended once the last envelope it sent has moved on, so whoever
/// restarts it knows its last cursor.
pub struct FilteredSource {
    inner: Arc<dyn Source>,
    filter: Arc<RecordFilter>,
    /// Whether a record under another source name passes untouched.
    own_alone: bool,
}

impl FilteredSource {
    /// `inner` with `filter` in front of the pipeline.
    #[must_use]
    pub fn new(inner: Arc<dyn Source>, filter: Arc<RecordFilter>) -> Self {
        Self {
            inner,
            filter,
            own_alone: false,
        }
    }

    /// Filters the records under `inner`'s own name alone. It has put each one under another
    /// name through all the rules and the scrub of that source itself.
    #[must_use]
    pub const fn own_alone(mut self) -> Self {
        self.own_alone = true;
        self
    }
}

impl Source for FilteredSource {
    fn name(&self) -> &str {
        self.inner.name()
    }

    fn owns(&self, stream: &StreamId) -> bool {
        self.inner.owns(stream)
    }

    fn spawn(&self, ctx: SourceCtx) -> JoinHandle<Result<(), SourceError>> {
        let out = ctx.out.clone();
        let (tx, mut rx) = mpsc::channel::<Envelope>(out.max_capacity().max(1));
        let filter = Arc::clone(&self.filter);
        let registry = Arc::clone(&ctx.registry);
        let name = self.inner.name().to_owned();
        let own_alone = self.own_alone;
        let passes = move |record: &mut Record, name: &str| {
            (own_alone && record.stamp.source.name != name) || filter.apply(record)
        };
        let forward = tokio::spawn(async move {
            let mut stats = None;
            while let Some(mut envelope) = rx.recv().await {
                if envelope.record.as_mut().is_some_and(|r| !passes(r, &name)) {
                    envelope.record = None;
                    // The pipeline counts only envelopes with a record out of the source's depth.
                    if stats.is_none() {
                        stats = registry.find(&name);
                    }
                    if let Some(stats) = &stats {
                        stats.note_left_channel();
                    }
                }
                if out.send(envelope).await.is_err() {
                    return;
                }
            }
        });
        let source_name = self.inner.name().to_owned();
        let inner = self.inner.spawn(SourceCtx { out: tx, ..ctx });
        tokio::spawn(async move {
            // Aborting this task must stop the source, as aborting its own task would.
            let mut inner = DropGuard::new(inner, |task| task.abort());
            let outcome = (&mut *inner).await;
            let _ = forward.await;
            outcome.unwrap_or_else(|e| match e.try_into_panic() {
                Ok(panic) => resume_unwind(panic),
                Err(e) => Err(SourceError {
                    source_name,
                    message: e.to_string(),
                }),
            })
        })
    }
}

/// A sink that puts its own filter rules in front of `inner`, as a route's sink does.
///
/// The agent's start record passes untouched, as it proves the endpoint. Drops are counted once
/// the batch is delivered, so a batch sent again is not counted twice.
pub struct FilteredSink {
    inner: Arc<dyn Sink>,
    filter: Arc<RecordFilter>,
    on_drop: OnDrop,
    /// The receiver has taken a record. A batch dropped whole never reached it.
    has_taken: AtomicBool,
}

impl FilteredSink {
    /// `inner` behind `rules`, or `inner` itself when there are none, calling `on_drop` for each
    /// record they drop.
    ///
    /// # Errors
    ///
    /// As [`RecordFilter::with_scrubbing`].
    pub fn wrap(
        inner: Arc<dyn Sink>,
        rules: &[FilterSection],
        allow_complex: bool,
        on_drop: OnDrop,
        scrubbers: Arc<Scrubbers>,
    ) -> Result<Arc<dyn Sink>, String> {
        let scrubbing = Scrubbing {
            scrubbers,
            fallback: None,
        };
        let filter =
            RecordFilter::with_scrubbing(rules, allow_complex, Arc::new(|| {}), Some(scrubbing))?;
        Ok(match filter {
            Some(filter) => Arc::new(Self {
                inner,
                filter,
                on_drop,
                has_taken: AtomicBool::new(false),
            }),
            None => inner,
        })
    }
}

impl Sink for FilteredSink {
    fn deliver<'a>(&'a self, batch: &'a [Record], deadline: Instant) -> DeliveryFuture<'a> {
        Box::pin(async move {
            let mut kept = Vec::with_capacity(batch.len());
            for record in batch {
                let source = &record.stamp.source;
                let is_start = source.kind == "agent" && source.name == "start";
                let mut record = record.clone();
                if is_start || self.filter.apply(&mut record) {
                    kept.push(record);
                }
            }
            let answer = if kept.is_empty() {
                Delivery::Delivered
            } else {
                match self.inner.deliver(&kept, deadline).await {
                    Delivery::Reject { reason } if !self.has_taken.load(Ordering::Relaxed) => {
                        Delivery::Unconfirmed { reason }
                    }
                    answer => {
                        if answer == Delivery::Delivered {
                            self.has_taken.store(true, Ordering::Relaxed);
                        }
                        answer
                    }
                }
            };
            if answer == Delivery::Delivered {
                for _ in kept.len()..batch.len() {
                    (self.on_drop)();
                }
            }
            answer
        })
    }

    fn ready(&self) -> ReadyFuture<'_> {
        self.inner.ready()
    }

    fn state(&self) -> Option<Value> {
        self.inner.state()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::io;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    use bytes::Bytes;
    use serde_json::json;

    use super::*;
    use crate::cursor::{Cursor, Cursors};
    use crate::source::Envelope;

    fn rule(expression: &str) -> FilterSection {
        FilterSection::drop(expression)
    }

    fn record(source: &str, event: &serde_json::Value) -> Record {
        serde_json::from_value(json!({
            "id": "1",
            "collected": "2026-11-23T00:00:00Z",
            "host": {"name": "h", "os": "linux"},
            "agent": {"version": "0", "id": "a"},
            "source": {"type": "file", "name": source},
            "event": event,
        }))
        .unwrap()
    }

    #[test]
    fn a_record_a_rule_matches_is_dropped_and_one_it_cannot_judge_is_kept() {
        // (rule, complex allowed, source name, event, kept)
        let cases = [
            (
                r#"event.level == "debug""#,
                false,
                "app",
                json!({"level": "debug"}),
                false,
            ),
            (
                r#"event.level == "debug""#,
                false,
                "app",
                json!({"level": "info"}),
                true,
            ),
            (
                r#"source.name == "dns" && event.n > 5"#,
                false,
                "dns",
                json!({"n": 7}),
                false,
            ),
            (
                r#"source.name == "dns" && event.n > 5"#,
                false,
                "dns",
                json!({"n": 3}),
                true,
            ),
            (
                r#"source.name == "dns" && event.n > 5"#,
                false,
                "app",
                json!({"n": 7}),
                true,
            ),
            (
                r#"source.name == "dns" && event.n > 5"#,
                false,
                "dns",
                json!({"n": "x"}),
                true,
            ),
            (
                "event.system.event_id == 5158",
                false,
                "windows",
                json!({"system": {"event_id": 5158}}),
                false,
            ),
            (
                "event.system.event_id == 5158",
                false,
                "windows",
                json!({"system": {"event_id": 4624}}),
                true,
            ),
            (
                r#"event.msg.matches("^a+$")"#,
                true,
                "app",
                json!({"msg": "aaa"}),
                false,
            ),
            (
                r#"event.msg.matches("^a+$")"#,
                true,
                "app",
                json!({"msg": "ab"}),
                true,
            ),
        ];
        for (expression, complex, source, event, kept) in cases {
            let counter = Arc::new(AtomicU64::new(0));
            let drops = Arc::clone(&counter);
            let on_drop: OnDrop = Arc::new(move || {
                drops.fetch_add(1, Ordering::Relaxed);
            });
            let filter = RecordFilter::new(&[rule(expression)], complex, on_drop)
                .unwrap()
                .unwrap();
            let mut record = record(source, &event);
            assert_eq!(
                filter.apply(&mut record),
                kept,
                "{expression} on {source} {event}"
            );
            assert_eq!(
                counter.load(Ordering::Relaxed),
                u64::from(!kept),
                "{expression}"
            );
        }
    }

    fn mask_rule(
        expression: &str,
        field: &str,
        pattern: &str,
        replace: Option<&str>,
    ) -> FilterSection {
        FilterSection {
            action: FilterActionSection::Mask,
            field: Some(field.into()),
            pattern: Some(pattern.into()),
            replace: replace.map(Into::into),
            ..FilterSection::drop(expression)
        }
    }

    #[test]
    fn a_mask_rewrites_its_field_where_its_expression_matches_and_a_later_drop_sees_it() {
        let password = r"(?i)(-password\s+)\S+";
        // (rules, event, kept, event after)
        let cases = [
            (
                vec![mask_rule(
                    "event.id == 4688",
                    "event.data.cmd",
                    password,
                    Some("${1}***"),
                )],
                json!({"id": 4688, "data": {"cmd": "tool -Password hunter2 -x"}}),
                true,
                json!({"id": 4688, "data": {"cmd": "tool -Password *** -x"}}),
            ),
            (
                vec![mask_rule(
                    "event.id == 4688",
                    "event.data.cmd",
                    password,
                    None,
                )],
                json!({"id": 4688, "data": {"cmd": "tool -password a"}}),
                true,
                json!({"id": 4688, "data": {"cmd": "tool ***"}}),
            ),
            (
                vec![mask_rule(
                    "event.id == 4688",
                    "event.data.cmd",
                    password,
                    None,
                )],
                json!({"id": 4624, "data": {"cmd": "tool -password a"}}),
                true,
                json!({"id": 4624, "data": {"cmd": "tool -password a"}}),
            ),
            (
                vec![mask_rule(
                    "event.id == 4688",
                    "event.data.cmd",
                    password,
                    None,
                )],
                json!({"id": 4688, "data": {"cmd": 7}}),
                true,
                json!({"id": 4688, "data": {"cmd": 7}}),
            ),
            (
                vec![mask_rule("event.id == 800", "event.data", password, None)],
                json!({"id": 800, "data": ["tool -Password hunter2", 7, "x"]}),
                true,
                json!({"id": 800, "data": ["tool ***", 7, "x"]}),
            ),
            (
                vec![mask_rule(
                    "event.id == 4688",
                    "event.missing",
                    password,
                    None,
                )],
                json!({"id": 4688}),
                true,
                json!({"id": 4688}),
            ),
            (
                vec![
                    mask_rule("event.id == 4688", "event.data.cmd", password, None),
                    rule(r#"event.data.cmd.contains("hunter2")"#),
                ],
                json!({"id": 4688, "data": {"cmd": "tool -Password hunter2"}}),
                true,
                json!({"id": 4688, "data": {"cmd": "tool ***"}}),
            ),
            (
                vec![
                    mask_rule("event.id == 4688", "event.data.cmd", password, None),
                    rule(r#"event.data.cmd == "tool ***""#),
                ],
                json!({"id": 4688, "data": {"cmd": "tool -Password hunter2"}}),
                false,
                json!({"id": 4688, "data": {"cmd": "tool ***"}}),
            ),
        ];
        for (rules, event, kept, after) in cases {
            let filter = RecordFilter::new(&rules, false, Arc::new(|| {}))
                .unwrap()
                .unwrap();
            let mut record = record("windows", &event);
            assert_eq!(filter.apply(&mut record), kept, "{event}");
            assert_eq!(record.event, after, "{event}");
        }
    }

    #[test]
    fn the_credential_masks_hide_passwords_on_command_lines() {
        let security = "Microsoft-Windows-Security-Auditing";
        let sysmon = "Microsoft-Windows-Sysmon";
        let command = "CommandLine";
        let parent = "ParentCommandLine";
        // (event id, provider, field, text, masked text), the text in the field and the message
        let cases = [
            (
                4688,
                security,
                command,
                r#"cmd /c "echo e2e -Password Hunter2e2e /token:Tok3ne2e""#,
                r#"cmd /c "echo e2e -Password [CREDENTIAL_FIELD_REDACTED] /token:[CREDENTIAL_FIELD_REDACTED]"#,
            ),
            (
                4688,
                security,
                command,
                r"tool.exe -Password hunter2 -Verbose",
                r"tool.exe -Password [CREDENTIAL_FIELD_REDACTED] -Verbose",
            ),
            (
                4688,
                security,
                command,
                r"mysql --password=hunter2 db",
                r"mysql --password=[CREDENTIAL_FIELD_REDACTED] db",
            ),
            (
                4688,
                security,
                command,
                r"runner.exe /token:abc123",
                r"runner.exe /token:[CREDENTIAL_FIELD_REDACTED]",
            ),
            (
                4688,
                security,
                command,
                r"Get-Thing -PassThru -Verbose",
                r"Get-Thing -PassThru -Verbose",
            ),
            (
                4688,
                security,
                command,
                r"ssh -p 22 host",
                r"ssh -p 22 host",
            ),
            (
                4688,
                security,
                command,
                r"tool -password -x",
                r"tool -password -x",
            ),
            (
                4688,
                security,
                command,
                r"sc.exe config svc obj= .\bob password= S3cret",
                r"sc.exe config svc obj= .\bob password= [CREDENTIAL_FIELD_REDACTED]",
            ),
            (
                4688,
                security,
                command,
                r"plink.exe -pw S3cret bob@host",
                r"plink.exe -pw [CREDENTIAL_FIELD_REDACTED] bob@host",
            ),
            (
                4688,
                security,
                command,
                r"git clone https://bob:S3cret@git.example/x.git",
                r"git clone https://bob:[CREDENTIAL_FIELD_REDACTED]@git.example/x.git",
            ),
            (
                4688,
                security,
                command,
                r"curl https://host:8443/a@b",
                r"curl https://host:8443/a@b",
            ),
            (
                4624,
                security,
                command,
                r"plink.exe -pw S3cret bob@host",
                r"plink.exe -pw S3cret bob@host",
            ),
            (
                1,
                sysmon,
                command,
                r"plink.exe -pw S3cret bob@host",
                r"plink.exe -pw [CREDENTIAL_FIELD_REDACTED] bob@host",
            ),
            (
                1,
                sysmon,
                parent,
                r"cmd.exe /c plink.exe -pw S3cret bob@host",
                r"cmd.exe /c plink.exe -pw [CREDENTIAL_FIELD_REDACTED] bob@host",
            ),
            (
                1,
                security,
                command,
                r"plink.exe -pw S3cret bob@host",
                r"plink.exe -pw S3cret bob@host",
            ),
        ];
        assert_masked_in_field_and_message(&cases);
    }

    #[test]
    fn the_credential_masks_hide_the_password_net_use_and_net_user_take() {
        let security = "Microsoft-Windows-Security-Auditing";
        let sysmon = "Microsoft-Windows-Sysmon";
        let command = "CommandLine";
        let parent = "ParentCommandLine";
        let cases = [
            (
                4688,
                security,
                command,
                r"net user bob S3cret! /add",
                r"net user bob [WINDOWS_NET_USER_PASSWORD_REDACTED] /add",
            ),
            (
                4688,
                security,
                command,
                r"net user bob 12345 /add",
                r"net user bob [WINDOWS_NET_USER_PASSWORD_REDACTED] /add",
            ),
            (
                4688,
                security,
                command,
                r#"net1.exe user "Bob Smith" "pa ss""#,
                r#"net1.exe user "Bob Smith" [WINDOWS_NET_USER_PASSWORD_REDACTED]"#,
            ),
            (
                1,
                sysmon,
                parent,
                r"cmd.exe /c net user bob S3cret!",
                r"cmd.exe /c net user bob [WINDOWS_NET_USER_PASSWORD_REDACTED]",
            ),
            (
                4688,
                security,
                command,
                r"net use \\srv\share S3cret /user:corp\bob",
                r"net use \\srv\share [WINDOWS_NET_USE_PASSWORD_REDACTED] /user:corp\bob",
            ),
            (
                4688,
                security,
                command,
                r"net.exe use Z: \\srv\share /user:corp\bob S3cret /persistent:no",
                r"net.exe use Z: \\srv\share /user:corp\bob [WINDOWS_NET_USE_PASSWORD_REDACTED] /persistent:no",
            ),
            (
                4688,
                security,
                command,
                r"net use /user:corp\bob \\srv\share S3cret",
                r"net use /user:corp\bob \\srv\share [WINDOWS_NET_USE_PASSWORD_REDACTED]",
            ),
            (
                4688,
                security,
                command,
                r"net use Z: /user:corp\bob \\srv\share S3cret",
                r"net use Z: /user:corp\bob \\srv\share [WINDOWS_NET_USE_PASSWORD_REDACTED]",
            ),
            (
                4688,
                security,
                command,
                r#"net use /user:"corp\bob smith" \\srv\share S3cret"#,
                r#"net use /user:"corp\bob smith" \\srv\share [WINDOWS_NET_USE_PASSWORD_REDACTED]"#,
            ),
            (
                4688,
                security,
                command,
                r"net user bob 'pa ss' /add",
                r"net user bob [WINDOWS_NET_USER_PASSWORD_REDACTED] /add",
            ),
            (
                4688,
                security,
                command,
                r"net user bob /delete",
                r"net user bob /delete",
            ),
            (
                4688,
                security,
                command,
                r"net user bob *",
                r"net user bob *",
            ),
            (
                4688,
                security,
                command,
                r"net use Z: /delete",
                r"net use Z: /delete",
            ),
            (
                4688,
                security,
                command,
                r"net use \\srv\share 12345 /persistent:no",
                r"net use \\srv\share [WINDOWS_NET_USE_PASSWORD_REDACTED] /persistent:no",
            ),
            (
                4688,
                security,
                command,
                r"net user bob 12345>nul",
                r"net user bob [WINDOWS_NET_USER_PASSWORD_REDACTED]>nul",
            ),
            (
                4688,
                security,
                command,
                r"net use \\srv\share *",
                r"net use \\srv\share *",
            ),
            (4688, security, command, r"net use", r"net use"),
            (
                4688,
                security,
                command,
                r"cmd /c net user bob S3cret /add & plink.exe -pw hunter2 bob@host",
                r"cmd /c net user bob [WINDOWS_NET_USER_PASSWORD_REDACTED] /add & plink.exe -pw [CREDENTIAL_FIELD_REDACTED] bob@host",
            ),
        ];
        assert_masked_in_field_and_message(&cases);
    }

    #[test]
    fn the_credential_masks_hide_passwords_in_script_blocks_and_pipeline_output() {
        let security = "Microsoft-Windows-Security-Auditing";
        let powershell = "Microsoft-Windows-PowerShell";
        let script = "ScriptBlockText";
        let cases = [
            (
                4104,
                powershell,
                script,
                r#"$pw = ConvertTo-SecureString "hunter2" -AsPlainText -Force"#,
                r"$pw = ConvertTo-SecureString [CREDENTIAL_FIELD_REDACTED] -AsPlainText -Force",
            ),
            (
                4104,
                powershell,
                script,
                r"$AdminPassword = 'hunter2'",
                r"$AdminPassword = [CREDENTIAL_FIELD_REDACTED]",
            ),
            (4104, powershell, script, r"$count = 3", r"$count = 3"),
            (
                4104,
                powershell,
                script,
                r"net user svc S3cret! /add",
                r"net user svc [WINDOWS_NET_USER_PASSWORD_REDACTED] /add",
            ),
            (
                4104,
                security,
                script,
                r#"$password = "x""#,
                r#"$password = "x""#,
            ),
            (
                4103,
                powershell,
                "Payload",
                "ParameterBinding(Connect-Thing): name=\"Name\"; value=\"bob\"\nParameterBinding(Connect-Thing): name=\"AdminPassword\"; value=\"hunter2\"",
                "ParameterBinding(Connect-Thing): name=\"Name\"; value=\"bob\"\nParameterBinding(Connect-Thing): name=\"AdminPassword\"; value=[CREDENTIAL_FIELD_REDACTED]",
            ),
            (
                4103,
                powershell,
                "ContextInfo",
                "Host Application = powershell.exe -File a.ps1 -Password hunter2\n        Engine Version = 5.1",
                "Host Application = powershell.exe -File a.ps1 -Password [CREDENTIAL_FIELD_REDACTED]\n        Engine Version = 5.1",
            ),
        ];
        assert_masked_in_field_and_message(&cases);
    }

    #[test]
    fn the_credential_masks_take_quoted_flags_piped_text_and_bindings_and_stop_at_the_line() {
        let powershell = "Microsoft-Windows-PowerShell";
        let (script, payload) = ("ScriptBlockText", "Payload");
        let masked = "[CREDENTIAL_FIELD_REDACTED]";
        // (event id, field, text, masked text with `@` for the mask)
        let cases = [
            (
                4103,
                payload,
                r#"ParameterBinding(ConvertTo-SecureString): name="String"; value="hunter2""#,
                r#"ParameterBinding(ConvertTo-SecureString): name="String"; value=@"#,
            ),
            (
                4103,
                payload,
                r#"ParameterBinding(Write-Host): name="String"; value="hello""#,
                r#"ParameterBinding(Write-Host): name="String"; value="hello""#,
            ),
            (
                4104,
                script,
                "'hunter2' | ConvertTo-SecureString -AsPlainText -Force",
                "@ | ConvertTo-SecureString -AsPlainText -Force",
            ),
            (
                4104,
                script,
                r#"$s = "hun ter2"|ConvertTo-SecureString -AsPlainText -Force"#,
                "$s = @|ConvertTo-SecureString -AsPlainText -Force",
            ),
            (
                4104,
                script,
                "'x' | Out-File a; 'hunter2' | ConvertTo-SecureString -Force",
                "'x' | Out-File a; @ | ConvertTo-SecureString -Force",
            ),
            (
                4104,
                script,
                r#"Start-Process plink -ArgumentList "-pw hunter2 bob""#,
                r#"Start-Process plink -ArgumentList "-pw @ bob""#,
            ),
            (
                4104,
                script,
                r#"tool.exe "-Password" "hunter2" -v"#,
                r#"tool.exe "-Password" @ -v"#,
            ),
            (
                4104,
                script,
                "Start-Process plink -ArgumentList '-pw', 'hunter2', 'bob'",
                "Start-Process plink -ArgumentList '-pw', @, 'bob'",
            ),
            (
                4104,
                script,
                "Start-Process plink -ArgumentList '-pw',\r\n  'hunter2'",
                "Start-Process plink -ArgumentList '-pw',\r\n  @",
            ),
            (
                4104,
                script,
                "$a = (\n  '-pw'\n\n  \"hunter2\"\n)",
                "$a = (\n  '-pw'\n\n  @\n)",
            ),
            (
                4104,
                script,
                "$a = '-pw', # plink password\n  'hunter2'",
                "$a = '-pw', # plink password\n  @",
            ),
            (
                4104,
                script,
                "$f = '-pw'\nInvoke-Thing",
                "$f = '-pw'\nInvoke-Thing",
            ),
            (
                4104,
                script,
                "('hunter2') | ConvertTo-SecureString -AsPlainText -Force",
                "(@) | ConvertTo-SecureString -AsPlainText -Force",
            ),
            (
                4104,
                script,
                "tool -Password `\r\n  hunter2 -v",
                "tool -Password `\r\n  @ -v",
            ),
            // The next line is a command, not the value.
            (
                4104,
                script,
                "$x | ConvertTo-SecureString -AsPlainText -Force\nInvoke-Thing",
                "$x | ConvertTo-SecureString -AsPlainText -Force\nInvoke-Thing",
            ),
            (
                4104,
                script,
                "# the flag is -pw\r\nInvoke-Thing",
                "# the flag is -pw\r\nInvoke-Thing",
            ),
        ];
        let wanted: Vec<String> = cases.iter().map(|c| c.3.replace('@', masked)).collect();
        let cases: Vec<_> = cases
            .iter()
            .zip(&wanted)
            .map(|(&(id, field, text, _), want)| (id, powershell, field, text, want.as_str()))
            .collect();
        assert_masked_in_field_and_message(&cases);
    }

    #[test]
    fn the_credential_masks_read_powershell_dashes_nested_quotes_and_parameter_prefixes() {
        let security = "Microsoft-Windows-Security-Auditing";
        let powershell = "Microsoft-Windows-PowerShell";
        let command = "CommandLine";
        let script = "ScriptBlockText";
        let line =
            |text: &'static str, masked: &'static str| (4688, security, command, text, masked);
        let block =
            |text: &'static str, masked: &'static str| (4104, powershell, script, text, masked);
        let cases = [
            line(
                "tool.exe \u{2013}Password hunter2 -x",
                "tool.exe \u{2013}Password [CREDENTIAL_FIELD_REDACTED] -x",
            ),
            line(
                "tool.exe \u{2014}Password hunter2 -x",
                "tool.exe \u{2014}Password [CREDENTIAL_FIELD_REDACTED] -x",
            ),
            line(
                "tool.exe \u{2015}Password hunter2 -x",
                "tool.exe \u{2015}Password [CREDENTIAL_FIELD_REDACTED] -x",
            ),
            line(
                "tool.exe -Password \u{201C}hunter 2\u{201D} -x",
                "tool.exe -Password [CREDENTIAL_FIELD_REDACTED] -x",
            ),
            line(
                "tool.exe -Password \u{2018}hunter 2\u{2019} -x",
                "tool.exe -Password [CREDENTIAL_FIELD_REDACTED] -x",
            ),
            line(
                "tool.exe -Password \u{201E}hunter 2\u{201C} -x",
                "tool.exe -Password [CREDENTIAL_FIELD_REDACTED] -x",
            ),
            line(
                "tool.exe -Password\u{A0}hunter2 -x",
                "tool.exe -Password\u{A0}[CREDENTIAL_FIELD_REDACTED] -x",
            ),
            line(
                r#"tool.exe -Password "hun`"ter 2" -x"#,
                "tool.exe -Password [CREDENTIAL_FIELD_REDACTED] -x",
            ),
            line(
                "tool.exe -Password 'it''s 2' -x",
                "tool.exe -Password [CREDENTIAL_FIELD_REDACTED] -x",
            ),
            line(
                r#"tool.exe -Password "open"#,
                "tool.exe -Password [CREDENTIAL_FIELD_REDACTED]",
            ),
            line(
                r#"powershell -c "tool.exe -Password ""hunter 2"" -x""#,
                r#"powershell -c "tool.exe -Password [CREDENTIAL_FIELD_REDACTED] -x""#,
            ),
            line(
                "powershell -c 'tool.exe -Password ''hunter 2'' -x'",
                "powershell -c 'tool.exe -Password [CREDENTIAL_FIELD_REDACTED] -x'",
            ),
            line(
                "powershell -c 'tool.exe -Password ''it''''s 2'' -x'",
                "powershell -c 'tool.exe -Password [CREDENTIAL_FIELD_REDACTED] -x'",
            ),
            line(
                r#"powershell -c "tool.exe -Password """hunter 2""" -x""#,
                r#"powershell -c "tool.exe -Password [CREDENTIAL_FIELD_REDACTED]"#,
            ),
            line(
                r#"powershell -c "tool.exe -Password \"hunter 2\" -x""#,
                r#"powershell -c "tool.exe -Password [CREDENTIAL_FIELD_REDACTED] -x""#,
            ),
            line(
                r#"powershell -c "tool.exe -Password `"hunter 2`" -x""#,
                r#"powershell -c "tool.exe -Password [CREDENTIAL_FIELD_REDACTED] -x""#,
            ),
            line(
                r#"tool.exe -Password "hun""ter 2" -x"#,
                "tool.exe -Password [CREDENTIAL_FIELD_REDACTED] -x",
            ),
            line(
                r#"tool.exe -Password "" -x "foo""#,
                r#"tool.exe -Password [CREDENTIAL_FIELD_REDACTED] -x "foo""#,
            ),
            line(
                r#"cmd /c "mysql ""--password=hunter 2"" db""#,
                r#"cmd /c "mysql ""--password=[CREDENTIAL_FIELD_REDACTED]"" db""#,
            ),
            line(
                r#"cmd /c "mysql \"--password=hunter 2\" db""#,
                r#"cmd /c "mysql \"--password=[CREDENTIAL_FIELD_REDACTED]" db""#,
            ),
            block(
                "powershell -c 'ConvertTo-SecureString ''hunter2'' -AsPlainText'",
                "powershell -c 'ConvertTo-SecureString [CREDENTIAL_FIELD_REDACTED] -AsPlainText'",
            ),
            block(
                "powershell -c '$AdminPassword = ''hunter2'''",
                "powershell -c '$AdminPassword = [CREDENTIAL_FIELD_REDACTED]'",
            ),
            block(
                "$login = @{ password=''}; $name = 'x'",
                "$login = @{ password=[CREDENTIAL_FIELD_REDACTED]}; $name = 'x'",
            ),
            block(
                r#"$password = ""; $name = "x""#,
                r#"$password = [CREDENTIAL_FIELD_REDACTED]; $name = "x""#,
            ),
            line(
                "tool.exe -Passw hunter2 -x",
                "tool.exe -Passw [CREDENTIAL_FIELD_REDACTED] -x",
            ),
            line("tool.exe -PassThru -x", "tool.exe -PassThru -x"),
            line(
                r#"{"c":"cmd /c \"tool.exe -Password \"\"hunter 2\"\" -x\""}"#,
                r#"{"c":"cmd /c \"tool.exe -Password [CREDENTIAL_FIELD_REDACTED]"#,
            ),
            line(
                r#"{"c":"powershell -c \"tool.exe -Password \\\"hunter 2\\\" -x\""}"#,
                r#"{"c":"powershell -c \"tool.exe -Password [CREDENTIAL_FIELD_REDACTED]"#,
            ),
            line(
                r#"{"c":"powershell -c \"tool.exe -Password `\"hunter 2`\" -x\""}"#,
                r#"{"c":"powershell -c \"tool.exe -Password [CREDENTIAL_FIELD_REDACTED]"#,
            ),
            line(
                r#"{"c":"tool.exe -Password \"hunter 2\" -x"}"#,
                r#"{"c":"tool.exe -Password [CREDENTIAL_FIELD_REDACTED] -x"}"#,
            ),
            line(
                r#"{"c":"tool.exe -Password \"\" -x"}"#,
                r#"{"c":"tool.exe -Password [CREDENTIAL_FIELD_REDACTED] -x"}"#,
            ),
            line(
                r#"{"c":"tool.exe -Password \"\"","d":"kept"}"#,
                r#"{"c":"tool.exe -Password [CREDENTIAL_FIELD_REDACTED]","d":"kept"}"#,
            ),
            line(
                r#"{"c":"cmd /c \"mysql \"\"--password=hunter 2\"\" db\""}"#,
                r#"{"c":"cmd /c \"mysql \"\"--password=[CREDENTIAL_FIELD_REDACTED]"\" db\""}"#,
            ),
            line(
                r#"mysql "--password=hunter 2" db"#,
                r#"mysql "--password=[CREDENTIAL_FIELD_REDACTED]" db"#,
            ),
            line(r#"mysql "--user=bob" db"#, r#"mysql "--user=bob" db"#),
            block(
                "$env:PGPASSWORD = 'hunter2'",
                "$env:PGPASSWORD = [CREDENTIAL_FIELD_REDACTED]",
            ),
            block(
                "$cred.Password = 'hunter2'",
                "$cred.Password = [CREDENTIAL_FIELD_REDACTED]",
            ),
            block(
                "$AdminPassword = \u{201C}hunter 2\u{201D}",
                "$AdminPassword = [CREDENTIAL_FIELD_REDACTED]",
            ),
            block(
                "ConvertTo-SecureString -AsPlainText -Force -String 'hunter2'",
                "ConvertTo-SecureString -AsPlainText -Force -String [CREDENTIAL_FIELD_REDACTED]",
            ),
        ];
        assert_masked_in_field_and_message(&cases);
    }

    #[test]
    fn the_credential_masks_read_a_whole_value_past_escapes_casts_and_switches() {
        let line = |text: &'static str, masked: &'static str| {
            let provider = "Microsoft-Windows-Security-Auditing";
            (4688, provider, "CommandLine", text, masked)
        };
        let block = |text: &'static str, masked: &'static str| {
            let provider = "Microsoft-Windows-PowerShell";
            (4104, provider, "ScriptBlockText", text, masked)
        };
        let cases = [
            line(
                r#"tool.exe -Password "hunt\"er2 secret" -x"#,
                r"tool.exe -Password [CREDENTIAL_FIELD_REDACTED] -x",
            ),
            line(
                r#"tool.exe --password="hunt\"er2 secret" -x"#,
                r"tool.exe --password=[CREDENTIAL_FIELD_REDACTED] -x",
            ),
            line(
                r#"mysql "--password=hunt\"er2 secret" db"#,
                r#"mysql "--password=[CREDENTIAL_FIELD_REDACTED]" db"#,
            ),
            line(
                r#"tool.exe -Password hunt"er 2" -x"#,
                r"tool.exe -Password [CREDENTIAL_FIELD_REDACTED] -x",
            ),
            line(
                r"tool.exe -Password hunt'er 2' -x",
                r"tool.exe -Password [CREDENTIAL_FIELD_REDACTED] -x",
            ),
            line(
                r#"tool.exe -Password "hunt"er2 -x"#,
                r"tool.exe -Password [CREDENTIAL_FIELD_REDACTED] -x",
            ),
            line(
                r#"schtasks /tr "tool.exe -Password hunter2" /sc daily"#,
                r#"schtasks /tr "tool.exe -Password [CREDENTIAL_FIELD_REDACTED] /sc daily"#,
            ),
            line(
                r"mysql --password=/Hunter2 db",
                r"mysql --password=[CREDENTIAL_FIELD_REDACTED] db",
            ),
            line(
                r"runner.exe /token:-Hunter2 -x",
                r"runner.exe /token:[CREDENTIAL_FIELD_REDACTED] -x",
            ),
            line(
                r"sc.exe config svc password= /Hunter2",
                r"sc.exe config svc password= [CREDENTIAL_FIELD_REDACTED]",
            ),
            line(r"mysql --password= -u root", r"mysql --password= -u root"),
            line(
                r"git clone https://bob:p@ssHunter2@git.example/x.git",
                r"git clone https://bob:[CREDENTIAL_FIELD_REDACTED]@git.example/x.git",
            ),
            line(
                r"curl ftp://bob@corp.example:Hunter2@files.example/x",
                r"curl ftp://bob@corp.example:[CREDENTIAL_FIELD_REDACTED]@files.example/x",
            ),
            line(
                r"redis-cli -u redis://:Hunter2@cache.example",
                r"redis-cli -u redis://:[CREDENTIAL_FIELD_REDACTED]@cache.example",
            ),
            line(
                r#"{"a":"https://bob:Hunter2@git.example","to":"x@mail.example"}"#,
                r#"{"a":"https://bob:[CREDENTIAL_FIELD_REDACTED]@git.example","to":"x@mail.example"}"#,
            ),
            block(
                r"$password = [string]'Hunter 2'",
                r"$password = [CREDENTIAL_FIELD_REDACTED]",
            ),
            block(
                r"$password = ('Hunter 2')",
                r"$password = [CREDENTIAL_FIELD_REDACTED])",
            ),
            block(
                r"$password = ( [string] 'Hunter 2' )",
                r"$password = [CREDENTIAL_FIELD_REDACTED] )",
            ),
            block(
                r"ConvertTo-SecureString -AsPlainText 'Hunter2' -Force",
                r"ConvertTo-SecureString -AsPlainText [CREDENTIAL_FIELD_REDACTED] -Force",
            ),
            block(
                r"ConvertTo-SecureString -Force:$true -AsPlainText 'Hunter 2'",
                r"ConvertTo-SecureString -Force:$true -AsPlainText [CREDENTIAL_FIELD_REDACTED]",
            ),
            block(
                r"ConvertTo-SecureString -Key (1, 2, 3) 'Hunter 2'",
                r"ConvertTo-SecureString -Key (1, 2, 3) [CREDENTIAL_FIELD_REDACTED]",
            ),
            block(
                r"ConvertTo-SecureString -Key ([byte[]] (1..16)) -String 'Hunter 2'",
                r"ConvertTo-SecureString -Key ([byte[]] (1..16)) -String [CREDENTIAL_FIELD_REDACTED]",
            ),
            block(
                r"ConvertTo-SecureString -String:'Hunter 2' -AsPlainText",
                r"ConvertTo-SecureString -String:[CREDENTIAL_FIELD_REDACTED] -AsPlainText",
            ),
        ];
        assert_masked_in_field_and_message(&cases);
    }

    #[test]
    fn the_credential_masks_read_a_hostile_line_in_linear_time() {
        // A mask that rereads the line after each match needs minutes for one of these.
        let limit = Duration::from_secs(60);
        let started = std::time::Instant::now();
        let patterns: HashSet<String> = credential_masks()
            .into_iter()
            .filter_map(|r| r.pattern)
            .collect();
        for pattern in patterns {
            let pattern = Regex::new(&pattern).unwrap();
            for unit in [
                "convertto-securestring -a -pw x ",
                "convertto-securestring -k ( -pw x ",
                "convertto-securestring x -pw x ",
                "://a:b -pw x ",
                "-pw ( ( ",
                "/token:----",
                "-pw a\"b ",
            ] {
                let line = unit.repeat((512 << 10) / unit.len());
                let _ = pattern.replace_all(&line, "x");
                assert!(started.elapsed() < limit, "{unit:?} took over {limit:?}");
            }
        }
    }

    /// Each `(event id, provider, field, text, masked text)` with the text in `event_data` and
    /// in the message, both masked as given by the default masks.
    fn assert_masked_in_field_and_message(cases: &[(u64, &str, &str, &str, &str)]) {
        let filter = RecordFilter::new(&credential_masks(), false, Arc::new(|| {}))
            .unwrap()
            .unwrap();
        let message =
            |text: &str| format!("Process Information:\r\n\tLine:\t{text}\r\n\r\nNext: x");
        for &(id, provider, field, text, masked) in cases {
            let event = json!({
                "system": {"event_id": id, "provider": provider},
                "event_data": {field: text},
                "message": message(text),
            });
            let mut record = record("windows", &event);
            assert!(filter.apply(&mut record), "{text}");
            assert_eq!(record.event["event_data"][field], masked, "{id} {text}");
            assert_eq!(record.event["message"], message(masked), "{id} {text}");
        }
    }

    #[test]
    fn the_credential_masks_hide_a_password_only_in_the_message_or_the_unparsed_xml() {
        let security = "Microsoft-Windows-Security-Auditing";
        let powershell = "Microsoft-Windows-PowerShell";
        // (event, the path below `event`, masked text)
        let cases = [
            (
                json!({
                    "system": {"event_id": 4688, "provider": security},
                    "event_data": {"CommandLine": "cmd.exe"},
                    "message": "Process Command Line:\tplink.exe -pw S3cret bob@host\r\n\r\nToken Elevation Type",
                }),
                "message",
                "Process Command Line:\tplink.exe -pw [CREDENTIAL_FIELD_REDACTED] bob@host\r\n\r\nToken Elevation Type",
            ),
            (
                json!({
                    "system": {"event_id": 4104, "provider": powershell},
                    "message": "Creating Scriptblock text (1 of 1):\r\n$AdminPassword = 'hunter2'\r\n\r\nScriptBlock ID: 1",
                }),
                "message",
                "Creating Scriptblock text (1 of 1):\r\n$AdminPassword = [CREDENTIAL_FIELD_REDACTED]\r\n\r\nScriptBlock ID: 1",
            ),
            (
                json!({
                    "system": {"event_id": 4624, "provider": security},
                    "message": "Process Command Line:\tplink.exe -pw S3cret bob@host",
                }),
                "message",
                "Process Command Line:\tplink.exe -pw S3cret bob@host",
            ),
            (
                json!({
                    "xml": "<Event><EventData><Data Name='CommandLine'>tool -Password hunter2 -x</Data>",
                    "parse_error": "unexpected end of stream",
                    "channel": "Security",
                }),
                "xml",
                "<Event><EventData><Data Name='CommandLine'>tool -Password [CREDENTIAL_FIELD_REDACTED] -x</Data>",
            ),
        ];
        let filter = RecordFilter::new(&credential_masks(), false, Arc::new(|| {}))
            .unwrap()
            .unwrap();
        for (event, path, masked) in cases {
            let mut record = record("windows", &event);
            assert!(filter.apply(&mut record), "{event}");
            assert_eq!(record.event[path], masked, "{event}");
        }
    }

    #[test]
    fn the_credential_masks_hide_passwords_in_the_windows_powershell_logs_unnamed_data() {
        let engine = |command: &str| {
            format!(
                "\tHostName=ConsoleHost\r\n\tHostApplication=powershell.exe -File a.ps1 {command}\r\n\tEngineVersion=5.1\r\n\tCommandLine="
            )
        };
        let pipeline = |command: &str, value: &str| {
            [
                format!("Connect-Thing {command}\r\n"),
                format!(
                    "\tUserId=CORP\\bob\r\n\tHostApplication=powershell.exe -Command $AdminPassword = {value}\r\n\tCommandLine=Connect-Thing {command}\r\n"
                ),
                format!(
                    "CommandInvocation(Connect-Thing): \"Connect-Thing\"\r\nParameterBinding(Connect-Thing): name=\"Token\"; value={value}\r\n"
                ),
            ]
        };
        // (event id, provider, data, masked data)
        let cases = [
            (
                400,
                "PowerShell",
                vec![
                    "Available".into(),
                    "None".into(),
                    engine("-Password hunter2"),
                ],
                vec![
                    "Available".into(),
                    "None".into(),
                    engine("-Password [CREDENTIAL_FIELD_REDACTED]"),
                ],
            ),
            (
                403,
                "PowerShell",
                vec!["Stopped".into(), "Available".into(), engine("-pw hunter2")],
                vec![
                    "Stopped".into(),
                    "Available".into(),
                    engine("-pw [CREDENTIAL_FIELD_REDACTED]"),
                ],
            ),
            (
                600,
                "PowerShell",
                vec!["Registry".into(), "Started".into(), engine("/token:abc123")],
                vec![
                    "Registry".into(),
                    "Started".into(),
                    engine("/token:[CREDENTIAL_FIELD_REDACTED]"),
                ],
            ),
            (
                800,
                "PowerShell",
                pipeline("-Token abc123", "\"hunter2\"").to_vec(),
                pipeline(
                    "-Token [CREDENTIAL_FIELD_REDACTED]",
                    "[CREDENTIAL_FIELD_REDACTED]",
                )
                .to_vec(),
            ),
            (
                800,
                "Microsoft-Windows-PowerShell",
                pipeline("-Token abc123", "\"hunter2\"").to_vec(),
                pipeline("-Token abc123", "\"hunter2\"").to_vec(),
            ),
            (
                401,
                "PowerShell",
                vec![engine("-Password hunter2")],
                vec![engine("-Password hunter2")],
            ),
        ];
        let filter = RecordFilter::new(&credential_masks(), false, Arc::new(|| {}))
            .unwrap()
            .unwrap();
        let message = |data: &[String]| format!("Details:\r\n{}", data.join("\r\n"));
        for (id, provider, data, masked) in cases {
            let event = json!({
                "system": {"event_id": id, "provider": provider},
                "data": data,
                "message": message(&data),
            });
            let mut record = record("windows", &event);
            assert!(filter.apply(&mut record), "{id} {data:?}");
            assert_eq!(record.event["data"], json!(masked), "{id} {data:?}");
            assert_eq!(record.event["message"], message(&masked), "{id} {data:?}");
        }
    }

    #[test]
    fn a_rule_acts_on_a_record_of_any_size() {
        // A ternary is one of the expressions the general engine runs, which has the limit.
        let when = r#"source.name == "logs" ? true : false"#;
        let large = format!("{} S3cret", "x".repeat(2 << 20));
        for (action, sent) in [
            (FilterActionSection::Mask, true),
            (FilterActionSection::Drop, false),
        ] {
            let mask = action == FilterActionSection::Mask;
            let rule = FilterSection {
                action,
                field: mask.then(|| "event.message".into()),
                pattern: mask.then(|| "S3cret".into()),
                ..FilterSection::drop(when)
            };
            let filter = RecordFilter::new(&[rule], true, Arc::new(|| {}))
                .unwrap()
                .unwrap();
            let mut record = record("logs", &json!({ "message": large }));
            assert_eq!(filter.apply(&mut record), sent, "{action:?}");
            assert!(!sent || !record.event["message"].as_str().unwrap().contains("S3cret"));
        }
    }

    #[test]
    fn a_label_is_read_by_the_rules_and_a_keep_rule_cannot_take_its_field_first() {
        let tables = Arc::new(Tables::builtin());
        let record = |line: &str| {
            let mut record = crate::record::tests_support::record(line);
            record.stamp = record.stamp.with(|s| "file".clone_into(&mut s.source.kind));
            record
        };
        let keep = FilterSection {
            action: FilterActionSection::Keep,
            fields: vec!["event.path".into()],
            ..FilterSection::drop("true")
        };
        let drop = rule(r#"has(threat.technique) && "T1548" in threat.technique.id"#);
        let label = FilterSection {
            action: FilterActionSection::Label,
            techniques: vec!["T1078".into()],
            ..FilterSection::drop(r#"event.message.contains("hello")"#)
        };
        // With labels off, a label rule is checked and runs nothing.
        let off =
            RecordFilter::with_labels(slice::from_ref(&label), true, Arc::new(|| {}), None, None);
        assert!(off.unwrap().is_none());
        for (rules, line, sent, labelled) in [
            (vec![label], "app: hello", true, true),
            (vec![], "sudo: root ; COMMAND=/bin/ls", true, true),
            (vec![keep], "sudo: root ; COMMAND=/bin/ls", true, true),
            (
                vec![drop.clone()],
                "sudo: root ; COMMAND=/bin/ls",
                false,
                true,
            ),
            (vec![drop], "sudo: hello", true, false),
        ] {
            let filter =
                RecordFilter::with_labels(&rules, true, Arc::new(|| {}), None, Some(&tables))
                    .unwrap()
                    .unwrap();
            let mut record = record(line);
            assert_eq!(filter.apply(&mut record), sent, "{line} {rules:?}");
            assert_eq!(record.threat.is_some(), labelled, "{line} {rules:?}");
        }
    }

    #[test]
    fn the_buffer_of_a_large_record_is_not_kept_whether_it_was_sent_or_dropped() {
        let site = FilterSection {
            action: FilterActionSection::Label,
            techniques: vec!["T1053".into()],
            ..rule(r#"source.name == "none""#)
        };
        let tables = Arc::new(Tables::builtin());
        for (rules, sent) in [
            (vec![site.clone()], true),
            (vec![site.clone(), rule("event.x == 1")], true),
            (vec![site, rule(r#"event.message.startsWith("x")"#)], false),
        ] {
            let filter =
                RecordFilter::with_labels(&rules, false, Arc::new(|| {}), None, Some(&tables))
                    .unwrap()
                    .unwrap();
            let mut record = crate::record::tests_support::record(&"x".repeat(1 << 20));
            assert_eq!(filter.apply(&mut record), sent, "{rules:?}");
            let kept = filter.buffers.lock().unwrap().json.capacity();
            assert!(kept <= KEPT_JSON_BYTES, "{kept} bytes, {rules:?}");
        }
    }

    /// True for a parsed DNS record, and false where `dns` is missing.
    const DNS_RECORD: &str = r#"event.dns.type == "query" || event.dns.type == "answer""#;

    #[test]
    fn a_keep_rule_cuts_a_sent_record_to_its_fields_after_the_drops_have_read_it() {
        let keep = |expression: &str| FilterSection {
            action: FilterActionSection::Keep,
            fields: vec![
                "event.dns.type".into(),
                "event.dns.question.name".into(),
                "event.source.ip".into(),
                "event.missing.field".into(),
            ],
            ..FilterSection::drop(expression)
        };
        let full = json!({
            "message": "raw line",
            "dns": {"type": "query", "id": 7, "question": {"name": "a.example", "type": "A"}},
            "network": {"direction": "inbound"},
            "source": {"ip": "10.0.0.5"},
        });
        let lean = json!({
            "dns": {"type": "query", "question": {"name": "a.example"}},
            "source": {"ip": "10.0.0.5"},
        });
        // (rules, event, kept, event after)
        let cases = [
            (vec![keep(DNS_RECORD)], full.clone(), true, lean.clone()),
            (
                vec![
                    rule(r#"event.network.direction == "outbound""#),
                    keep(DNS_RECORD),
                ],
                full.clone(),
                true,
                lean,
            ),
            (
                vec![
                    rule(r#"event.network.direction == "inbound""#),
                    keep(DNS_RECORD),
                ],
                full.clone(),
                false,
                full,
            ),
            (
                vec![keep(DNS_RECORD)],
                json!({"message": "x", "parse_error": "bad"}),
                true,
                json!({"message": "x", "parse_error": "bad"}),
            ),
            // `!=` on a missing field is no match, so the rule passes over the record.
            (
                vec![rule(r#"event.dns.type != """#)],
                json!({"message": "x"}),
                true,
                json!({"message": "x"}),
            ),
            (
                vec![rule(r#"!has(event.dns.type) || event.dns.type == "a""#)],
                json!({"message": "x"}),
                false,
                json!({"message": "x"}),
            ),
        ];
        for (rules, event, kept, after) in cases {
            let filter = RecordFilter::new(&rules, false, Arc::new(|| {}))
                .unwrap()
                .unwrap();
            let mut record = record("dns-debug", &event);
            assert_eq!(filter.apply(&mut record), kept, "{event}");
            assert_eq!(record.event, after, "{event}");
        }
        let refused = [
            (
                FilterSection {
                    action: FilterActionSection::Keep,
                    ..rule("true")
                },
                "`keep` needs `fields`",
            ),
            (
                FilterSection {
                    fields: vec!["event.a".into()],
                    ..rule("true")
                },
                "`fields` goes with `action: keep`",
            ),
            (
                FilterSection {
                    action: FilterActionSection::Keep,
                    fields: vec!["source.name".into()],
                    ..rule("true")
                },
                "is not under `event.`",
            ),
            (
                FilterSection {
                    action: FilterActionSection::Keep,
                    fields: vec!["event.a".into(), "event..".into()],
                    ..rule("true")
                },
                "names no field",
            ),
        ];
        for (rule, needle) in refused {
            let (_, why) = RecordFilter::check(std::slice::from_ref(&rule), false).unwrap_err();
            assert!(why.contains(needle), "{rule:?}: {why}");
        }
    }

    #[test]
    fn a_stray_dot_in_a_field_still_names_the_field() {
        for field in ["event.a.b", "event.a.b.", "event.a..b", "event..a.b"] {
            let masked = mask_rule("true", field, "s3cret", None);
            let filter = RecordFilter::new(&[masked], false, Arc::new(|| {}));
            let mut r = record("s", &json!({ "a": { "b": "x s3cret" } }));
            assert!(filter.unwrap().unwrap().apply(&mut r));
            assert_eq!(r.event["a"]["b"], "x ***", "{field}");
        }
    }

    #[test]
    fn a_mask_rule_needs_a_field_under_event_and_a_pattern_and_a_drop_takes_neither() {
        let cases = [
            (mask_rule("true", "event.a", "x", None), None),
            (
                mask_rule("true", "source.name", "x", None),
                Some("is not under `event.`"),
            ),
            (
                mask_rule("true", "event.", "x", None),
                Some("is not under `event.`"),
            ),
            (
                mask_rule("true", "event.a", "(", None),
                Some("`pattern` does not compile"),
            ),
            (
                FilterSection {
                    pattern: None,
                    ..mask_rule("true", "event.a", "x", None)
                },
                Some("needs `field` and `pattern`"),
            ),
            (
                FilterSection {
                    field: Some("event.a".into()),
                    ..rule("true")
                },
                Some("go with `action: mask`"),
            ),
            (scrub_rule("true", Some(ScrubModeSection::Off)), None),
            (
                FilterSection {
                    pattern: Some("x".into()),
                    ..scrub_rule("true", None)
                },
                Some("go with `action: mask`"),
            ),
            (
                FilterSection {
                    mode: Some(ScrubModeSection::Observe),
                    ..rule("true")
                },
                Some("`mode` goes with `action: scrub`"),
            ),
        ];
        for (rule, refused) in cases {
            let got = RecordFilter::check(std::slice::from_ref(&rule), false).err();
            match refused {
                None => assert!(got.is_none(), "{rule:?}: {got:?}"),
                Some(needle) => {
                    let (_, why) = got.unwrap_or_else(|| panic!("{rule:?} was accepted"));
                    assert!(why.contains(needle), "{rule:?}: {why}");
                }
            }
        }
    }

    #[test]
    fn a_rule_that_does_not_compile_or_needs_the_complex_tier_is_refused_by_index() {
        // (rules, complex allowed, the index refused)
        let cases: [(&[&str], bool, Option<usize>); 4] = [
            (&[r#"event.level == "debug""#], false, None),
            (
                &[r#"event.level == "debug""#, "event.level =="],
                false,
                Some(1),
            ),
            (&[r#"event.msg.matches("^a")"#], false, Some(0)),
            (&[r#"event.msg.matches("^a")"#], true, None),
        ];
        for (rules, complex, refused) in cases {
            let rules: Vec<FilterSection> = rules.iter().map(|r| rule(r)).collect();
            let got = RecordFilter::check(&rules, complex).err().map(|(i, _)| i);
            assert_eq!(got, refused, "{rules:?}");
        }
        assert!(
            RecordFilter::new(&[], false, Arc::new(|| {}))
                .unwrap()
                .is_none()
        );
    }

    fn scrub_rule(expression: &str, mode: Option<ScrubModeSection>) -> FilterSection {
        FilterSection {
            action: FilterActionSection::Scrub,
            mode,
            ..FilterSection::drop(expression)
        }
    }

    // Test tokens are split so secret scanners of this repo pass them over.
    const PAT: &str = concat!("ghp_", "R2b9Kq7LmX4vT8zW1nY6pC3sD5fG0hJ2kQ9w");
    const AWS_KEY: &str = concat!("AKIA", "Z7Q3VN4L2XK6PW5M");
    const CARD: &str = "4111 1111 1111 1111";

    #[test]
    fn a_scrub_rule_or_else_the_default_says_how_a_record_is_scrubbed() {
        use crate::config::{AllowValuesSection, DEFAULT_SCRUB_EXCEPTIONS, ScrubSection};
        use crate::scrub::{Scrubbers, Tally};

        let shipped_tally = Arc::new(Tally::default());
        let shipped = Arc::new(
            Scrubbers::new(&ScrubSection::default(), None, Arc::clone(&shipped_tally)).unwrap(),
        );
        let site_tally = Arc::new(Tally::default());
        let site = ScrubSection {
            except_fields: DEFAULT_SCRUB_EXCEPTIONS
                .iter()
                .map(|p| (*p).to_owned())
                .chain(["event.app.trace".to_owned()])
                .collect(),
            allow_values: vec![
                AllowValuesSection {
                    stopwords: vec!["r2b9kq7".into()],
                    rules: vec!["github-pat".into()],
                    ..AllowValuesSection::default()
                },
                AllowValuesSection {
                    stopwords: vec!["example.org".into()],
                    ..AllowValuesSection::default()
                },
            ],
            exclude_rules: vec!["aws-access-token".into(), "credit-card".into()],
            ..ScrubSection::default()
        };
        let site = Arc::new(Scrubbers::new(&site, None, Arc::clone(&site_tally)).unwrap());
        let message = |text: &str| json!({ "message": text });
        let plain = format!("login ok, pushed with {PAT}, paid by card {CARD}");
        let scrubbed =
            "login ok, pushed with [GITHUB_PAT_REDACTED], paid by card [CREDIT_CARD_REDACTED]";
        let aws: &str = &format!("signed with {AWS_KEY} today");
        let enforce = Some(ScrubModeSection::Enforce);
        let on_app = r#"source.name == "app""#;
        // (scrubbers, rules, fallback, event, event after, kind, how many more of it)
        let cases = [
            (
                &shipped,
                vec![],
                enforce,
                json!({ "user": { "password": "hunter2" }, "note": format!("pushed with {PAT} by card {CARD}") }),
                json!({ "user": { "password": "[CREDENTIAL_FIELD_REDACTED]" },
                    "note": "pushed with [GITHUB_PAT_REDACTED] by card [CREDIT_CARD_REDACTED]" }),
                "redacted",
                3,
            ),
            (
                &shipped,
                vec![],
                enforce,
                message(&plain),
                message(scrubbed),
                "redacted",
                2,
            ),
            (
                &shipped,
                vec![],
                enforce,
                message(aws),
                message("signed with [AWS_ACCESS_TOKEN_REDACTED] today"),
                "redacted",
                1,
            ),
            (
                &shipped,
                vec![scrub_rule("true", Some(ScrubModeSection::Observe))],
                enforce,
                message(&plain),
                message(&plain),
                "observed",
                2,
            ),
            (
                &shipped,
                vec![scrub_rule(on_app, Some(ScrubModeSection::Off))],
                enforce,
                message(&plain),
                message(&plain),
                "redacted",
                0,
            ),
            (
                &shipped,
                vec![scrub_rule(
                    r#"source.name == "other""#,
                    Some(ScrubModeSection::Off),
                )],
                enforce,
                message(&plain),
                message(scrubbed),
                "redacted",
                2,
            ),
            (
                &shipped,
                vec![scrub_rule(on_app, None)],
                None,
                message(&plain),
                message(scrubbed),
                "redacted",
                2,
            ),
            (
                &shipped,
                vec![scrub_rule(r#"source.name == "other""#, None)],
                None,
                message(&plain),
                message(&plain),
                "redacted",
                0,
            ),
            (
                &shipped,
                vec![],
                enforce,
                json!({ "event_data": { "SubjectLogonId": "0x3e7", "Hashes": format!("SHA256={PAT}"),
                    "CommandLine": format!("git push {PAT}") } }),
                json!({ "event_data": { "SubjectLogonId": "0x3e7", "Hashes": format!("SHA256={PAT}"),
                    "CommandLine": "git push [GITHUB_PAT_REDACTED]" } }),
                "excepted_field",
                1,
            ),
            (
                &site,
                vec![],
                enforce,
                json!({ "app": { "trace": "mail bob@corp.test" } }),
                json!({ "app": { "trace": "mail bob@corp.test" } }),
                "excepted_field",
                1,
            ),
            (
                &site,
                vec![],
                enforce,
                message("mail alice@example.org"),
                message("mail alice@example.org"),
                "allowlisted_value",
                1,
            ),
            (
                &site,
                vec![],
                enforce,
                message(&format!("paid by card {CARD}")),
                message(&format!("paid by card {CARD}")),
                "redacted",
                0,
            ),
            (
                &site,
                vec![],
                enforce,
                message(&format!("pushed with {PAT}")),
                message(&format!("pushed with {PAT}")),
                "allowlisted_value",
                1,
            ),
            (
                &site,
                vec![],
                enforce,
                message(aws),
                message(aws),
                "redacted",
                0,
            ),
        ];
        for (scrubbers, rules, fallback, event, after, kind, more) in cases {
            let tally = if Arc::ptr_eq(scrubbers, &shipped) {
                &shipped_tally
            } else {
                &site_tally
            };
            let before = tally.summary()[kind].as_u64().unwrap();
            let scrubbing = Scrubbing {
                scrubbers: Arc::clone(scrubbers),
                fallback,
            };
            let filter =
                RecordFilter::with_scrubbing(&rules, false, Arc::new(|| {}), Some(scrubbing))
                    .unwrap()
                    .unwrap();
            let mut record = record("app", &event);
            assert!(filter.apply(&mut record), "{event}");
            assert_eq!(record.event, after, "{rules:?} on {event}");
            let counted = tally.summary()[kind].as_u64().unwrap() - before;
            assert_eq!(counted, more, "{kind} for {rules:?} on {event}");
        }
        let off = Scrubbing {
            scrubbers: shipped,
            fallback: Some(ScrubModeSection::Off),
        };
        assert!(
            RecordFilter::with_scrubbing(&[], false, Arc::new(|| {}), Some(off))
                .unwrap()
                .is_none(),
            "nothing to do builds no filter"
        );
    }

    #[test]
    fn a_source_counts_its_tokens_by_name_and_a_sink_does_not() {
        for (fallback, want) in [
            (Some(ScrubModeSection::Enforce), json!("app")),
            (None, json!(null)),
        ] {
            let tally = Arc::new(crate::scrub::Tally::default());
            let section = crate::config::ScrubSection::default();
            let scrubbers = Scrubbers::new(&section, None, Arc::clone(&tally)).unwrap();
            let scrubbing = Scrubbing {
                scrubbers: Arc::new(scrubbers),
                fallback,
            };
            let rules = [scrub_rule("true", None)];
            let filter =
                RecordFilter::with_scrubbing(&rules, false, Arc::new(|| {}), Some(scrubbing))
                    .unwrap()
                    .unwrap();
            let mut record = record("app", &json!({ "message": PAT }));
            assert!(filter.apply(&mut record));
            let summary = tally.summary();
            assert_eq!(summary["redacted"], 1, "{fallback:?}");
            let source = summary.pointer("/by_source/0/source");
            assert_eq!(source.unwrap_or(&json!(null)), &want, "{fallback:?}");
        }
    }

    #[test]
    fn a_scrub_rule_reads_a_field_that_a_keep_rule_removes() {
        let rules = [
            FilterSection {
                action: FilterActionSection::Keep,
                fields: vec!["event.message".into()],
                ..rule("true")
            },
            scrub_rule(r#"event.kind == "secret""#, None),
        ];
        let scrub = crate::config::ScrubSection::default();
        let scrubbing = Scrubbing {
            scrubbers: Arc::new(
                crate::scrub::Scrubbers::new(&scrub, None, Arc::default()).unwrap(),
            ),
            fallback: Some(ScrubModeSection::Off),
        };
        let filter = RecordFilter::with_scrubbing(&rules, false, Arc::new(|| {}), Some(scrubbing))
            .unwrap()
            .unwrap();
        for (kind, message) in [
            ("secret", "pushed with [GITHUB_PAT_REDACTED]".to_owned()),
            ("other", format!("pushed with {PAT}")),
        ] {
            let mut record = record(
                "app",
                &json!({ "message": format!("pushed with {PAT}"), "kind": kind }),
            );
            assert!(filter.apply(&mut record), "{kind}");
            assert_eq!(record.event, json!({ "message": message }), "{kind}");
        }
    }

    /// The log lines written while a test holds the subscriber.
    #[derive(Clone, Default)]
    struct Logged(Arc<Mutex<Vec<u8>>>);

    impl io::Write for Logged {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn only_a_drop_rule_is_logged_as_a_drop() {
        let keep = FilterSection {
            action: FilterActionSection::Keep,
            fields: vec!["event.a".into()],
            ..rule("true")
        };
        for (rules, drops) in [
            (vec![mask_rule("true", "event.a", "x", None)], 0),
            (vec![keep, scrub_rule("true", None)], 0),
            (vec![rule("event.a == 1"), scrub_rule("true", None)], 1),
        ] {
            let logged = Logged::default();
            let writer = logged.clone();
            let subscriber = tracing_subscriber::fmt()
                .with_writer(move || writer.clone())
                .finish();
            tracing::subscriber::with_default(subscriber, || {
                RecordFilter::new(&rules, false, Arc::new(|| {})).unwrap();
            });
            let text = String::from_utf8(logged.0.lock().unwrap().clone()).unwrap();
            assert_eq!(
                text.matches("Transport filter configured").count(),
                drops,
                "{rules:?}: {text}"
            );
        }
    }

    #[test]
    fn a_record_that_panics_the_filter_is_sent_without_its_content_and_the_next_is_whole() {
        let filter = RecordFilter::new(
            &[rule(r#"event.message == "bad""#)],
            false,
            Arc::new(|| panic!("a rule failed on hunter2")),
        )
        .unwrap()
        .unwrap();
        for (message, whole) in [("bad", false), ("good", true)] {
            let mut record = record("app", &json!({ "message": message, "note": "hunter2" }));
            assert!(filter.apply(&mut record), "{message} is sent");
            assert_eq!(record.event.get("note").is_some(), whole, "{message}");
            assert_eq!(record.event.get("parse_error").is_some(), !whole);
            assert!(whole || !record.event.to_string().contains("hunter2"));
        }
    }

    /// Answers each delivery with the next of its answers, keeping the messages it was given.
    struct Answers {
        answers: Mutex<Vec<Delivery>>,
        given: Arc<Mutex<Vec<Vec<String>>>>,
    }

    impl Sink for Answers {
        fn deliver<'a>(&'a self, batch: &'a [Record], _deadline: Instant) -> DeliveryFuture<'a> {
            let messages = batch
                .iter()
                .map(|r| r.event["message"].as_str().unwrap().to_owned())
                .collect();
            self.given.lock().unwrap().push(messages);
            let answer = self.answers.lock().unwrap().remove(0);
            Box::pin(std::future::ready(answer))
        }
    }

    #[tokio::test]
    async fn a_filtered_sink_masks_and_drops_counts_a_drop_once_and_passes_the_start_record() {
        let refused = |reason: &str| Delivery::Reject {
            reason: reason.into(),
        };
        let retry = Delivery::Retry {
            after: None,
            reason: "later".into(),
        };
        let given = Arc::new(Mutex::new(Vec::new()));
        let inner = Arc::new(Answers {
            answers: Mutex::new(vec![
                refused("first"),
                retry.clone(),
                Delivery::Delivered,
                Delivery::Delivered,
                refused("bad"),
            ]),
            given: Arc::clone(&given),
        });
        let counter = Arc::new(AtomicU64::new(0));
        let drops = Arc::clone(&counter);
        let sink = FilteredSink::wrap(
            inner,
            &[
                mask_rule("true", "event.message", "hunter2", None),
                rule(r#"event.message.startsWith("noise") || source.name == "start""#),
            ],
            false,
            Arc::new(move || {
                drops.fetch_add(1, Ordering::Relaxed);
            }),
            Arc::new(
                Scrubbers::new(
                    &crate::config::ScrubSection::default(),
                    None,
                    Arc::default(),
                )
                .unwrap(),
            ),
        )
        .unwrap();
        let message = |text: &str| record("app", &json!({ "message": text }));
        let batch = [message("pass hunter2"), message("noise 1"), message("kept")];
        // A batch dropped whole says nothing of the receiver.
        sink.deliver(&batch[1..2], Instant::now()).await;
        let unconfirmed = Delivery::Unconfirmed {
            reason: "first".into(),
        };
        assert_eq!(sink.deliver(&batch[2..], Instant::now()).await, unconfirmed);
        let before = counter.swap(0, Ordering::Relaxed);
        assert_eq!(before, 1);
        assert_eq!(sink.deliver(&batch, Instant::now()).await, retry);
        assert_eq!(
            counter.load(Ordering::Relaxed),
            0,
            "nothing is delivered yet"
        );
        assert_eq!(
            sink.deliver(&batch, Instant::now()).await,
            Delivery::Delivered
        );
        assert_eq!(counter.load(Ordering::Relaxed), 1);

        let mut start = record("start", &json!({ "message": "agent started" }));
        start.stamp = start.stamp.with(|s| s.source.kind = "agent".into());
        sink.deliver(&[start], Instant::now()).await;
        // Every record dropped sends nothing, and the batch is done with.
        assert_eq!(
            sink.deliver(&batch[1..2], Instant::now()).await,
            Delivery::Delivered
        );
        assert_eq!(
            sink.deliver(&batch[2..], Instant::now()).await,
            refused("bad")
        );
        assert_eq!(
            *given.lock().unwrap(),
            [
                vec!["kept"],
                vec!["pass ***", "kept"],
                vec!["pass ***", "kept"],
                vec!["agent started"],
                vec!["kept"],
            ]
        );
    }

    /// Sends its envelopes, then stops.
    struct Fixed(Vec<Envelope>);

    impl Source for Fixed {
        fn name(&self) -> &'static str {
            "fixed"
        }

        fn owns(&self, _stream: &StreamId) -> bool {
            true
        }

        fn spawn(&self, ctx: SourceCtx) -> JoinHandle<Result<(), SourceError>> {
            let envelopes = self.0.clone();
            tokio::spawn(async move {
                for envelope in envelopes {
                    let _ = ctx.out.send(envelope).await;
                }
                Ok(())
            })
        }
    }

    #[tokio::test]
    async fn a_source_that_filters_its_own_records_alone_leaves_the_ones_under_another_name() {
        for (own_alone, kept) in [(false, [false, false]), (true, [false, true])] {
            let envelope = |name: &str| Envelope {
                stream: StreamId("s".into()),
                record: Some(record(name, &json!({"message": "drop"}))),
                cursor: Cursor(Bytes::from_static(b"1")),
                start_no: 1,
            };
            let inner = Arc::new(Fixed(vec![envelope("fixed"), envelope("other")]));
            let rules = [rule(r#"event.message == "drop""#)];
            let filter = RecordFilter::new(&rules, false, Arc::new(|| {}));
            let mut source = FilteredSource::new(inner, filter.unwrap().unwrap());
            if own_alone {
                source = source.own_alone();
            }
            let (out, mut rx) = mpsc::channel(8);
            let ctx = SourceCtx {
                cursors: Cursors::new(),
                stored: crate::cursor::StoredCursors::default(),
                out,
                shutdown: tokio_util::sync::CancellationToken::new(),
                start_no: 1,
                registry: Arc::default(),
            };
            source.spawn(ctx).await.unwrap().unwrap();
            let got = [rx.recv().await, rx.recv().await].map(|e| e.unwrap().record.is_some());
            assert_eq!(got, kept, "{own_alone}");
        }
    }

    #[tokio::test]
    async fn a_dropped_record_keeps_its_envelope_and_cursor_in_order() {
        let envelopes: Vec<Envelope> = ["keep", "drop", "keep"]
            .iter()
            .enumerate()
            .map(|(i, word)| Envelope {
                stream: StreamId("s".into()),
                record: Some(record("app", &json!({"message": word}))),
                cursor: Cursor(Bytes::from(vec![u8::try_from(i).unwrap()])),
                start_no: 1,
            })
            .collect();
        let filter = RecordFilter::new(
            &[rule(r#"event.message == "drop""#)],
            false,
            Arc::new(|| {}),
        )
        .unwrap()
        .unwrap();
        let source = FilteredSource::new(Arc::new(Fixed(envelopes)), filter);
        let (out, mut rx) = mpsc::channel(8);
        let ctx = SourceCtx {
            cursors: Cursors::new(),
            stored: crate::cursor::StoredCursors::default(),
            out,
            shutdown: tokio_util::sync::CancellationToken::new(),
            start_no: 1,
            registry: Arc::default(),
        };
        source.spawn(ctx).await.unwrap().unwrap();
        let mut got = Vec::new();
        while let Some(envelope) = rx.recv().await {
            got.push((envelope.cursor.0.to_vec(), envelope.record.is_some()));
        }
        assert_eq!(got, [(vec![0], true), (vec![1], false), (vec![2], true)]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_filtered_source_ends_only_once_its_last_envelope_has_moved_on() {
        let envelopes: Vec<Envelope> = (0..3_u8)
            .map(|i| Envelope {
                stream: StreamId("s".into()),
                record: Some(record("app", &json!({ "n": i }))),
                cursor: Cursor(Bytes::from(vec![i])),
                start_no: 1,
            })
            .collect();
        let filter = RecordFilter::new(&[rule("event.n == 9")], false, Arc::new(|| {}))
            .unwrap()
            .unwrap();
        let source = FilteredSource::new(Arc::new(Fixed(envelopes)), filter);
        // One envelope waits here, one with the task that forwards, and one between the two.
        let (out, mut rx) = mpsc::channel(1);
        let mut running = source.spawn(SourceCtx {
            cursors: Cursors::new(),
            stored: crate::cursor::StoredCursors::default(),
            out,
            shutdown: tokio_util::sync::CancellationToken::new(),
            start_no: 1,
            registry: Arc::default(),
        });
        // The clock is paused, so the hour passes only once every task is waiting.
        let early = tokio::time::timeout(Duration::from_hours(1), &mut running).await;
        assert!(early.is_err(), "the source ended with envelopes on the way");
        for i in 0..3_u8 {
            assert_eq!(rx.recv().await.unwrap().cursor.0.to_vec(), [i]);
        }
        running.await.unwrap().unwrap();
    }
}

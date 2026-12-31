// Project:   hyperi-agent
// File:      crates/agent-core/src/catalogue/found.rs
// Purpose:   The logs step 3 finds in one config, and the log folder check they pass
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The logs step 3 finds in one config, and the log folder check they pass.
//!
//! A log folder is named by a config that passed the file trust check, so any account may own
//! it, and it is refused only when it or a folder above it is writable by anyone without the
//! sticky bit. Links in a log path, and the owner a config read through `config_owners` holds
//! its logs to, are left to the file tail's own checks.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use super::conf::Passed;
use super::probe::Probe;
use crate::config::{FileSection, JournaldSection, SourceSection, StartSection};
use crate::discover::{LogSource, Logs, Missing, escape_glob};
use crate::file_tail::literal_name;
use crate::tags::Dataset;

/// The label of the journal a config sends a log to.
const SENT: &str = "journal";

/// The logs found in one config, and what was passed over.
#[derive(Default)]
pub struct Found {
    logs: Vec<LogSource>,
    /// The place in the definition of the log being read, where one is.
    place: Option<usize>,
    /// Whether that log is one a container runtime writes.
    in_container: bool,
    passed: Vec<String>,
    passed_in_containers: Vec<String>,
    off: Vec<String>,
    /// The config didn't parse, so what it says of any log isn't known.
    pub(super) is_broken: bool,
}

impl Found {
    /// Has each log found from here on take the rules of the definition's log at `place`.
    pub(super) const fn reading(&mut self, place: usize, in_container: bool) {
        self.place = Some(place);
        self.in_container = in_container;
    }

    /// A file log: `pattern` joins the log source labelled `part`.
    pub fn file(&mut self, part: &str, pattern: String) {
        self.tuned(part, pattern, |_| {});
    }

    /// A file log that `tune` sets up when `part` is new, else `pattern` joins it.
    pub fn tuned(&mut self, part: &str, pattern: String, tune: impl FnOnce(&mut FileSection)) {
        for log in &mut self.logs {
            if log.part == part
                && let SourceSection::File(file) = &mut log.section
            {
                if !file.paths.contains(&pattern) {
                    file.paths.push(pattern);
                }
                hold(&mut log.logs, self.place);
                return;
            }
        }
        let mut section = FileSection::new("", vec![pattern]);
        tune(&mut section);
        self.log(part, SourceSection::File(section));
    }

    /// A log of any type, as it is.
    pub fn log(&mut self, part: &str, section: SourceSection) {
        self.logs.push(LogSource {
            part: part.to_owned(),
            section,
            logs: self.place.into_iter().collect(),
        });
    }

    /// A log the agent passed over, and why.
    pub fn pass(&mut self, why: impl Into<String>) {
        let why = why.into();
        let passed = if self.in_container {
            &mut self.passed_in_containers
        } else {
            &mut self.passed
        };
        if !passed.contains(&why) {
            passed.push(why);
        }
    }

    /// A log that is switched off, and why. Said only when no log is found at all, as the reason
    /// the config names none.
    pub fn off(&mut self, why: impl Into<String>) {
        let why = why.into();
        if !self.off.contains(&why) {
            self.off.push(why);
        }
    }

    /// Whether a log labelled `part` was found.
    #[must_use]
    pub fn has(&self, part: &str) -> bool {
        self.logs.iter().any(|log| log.part == part)
    }

    /// The journal of `units`, once however many logs go there. It is labelled `part`, or by the
    /// log that is always the journal, so its name stays as the config changes. With no unit to
    /// match, it passes over the journal instead of reading the whole of it.
    pub fn journal_as(&mut self, part: &str, units: &[String], reason: &str) {
        for log in &mut self.logs {
            if matches!(&log.section, SourceSection::Journald(journal) if journal.units == units) {
                hold(&mut log.logs, self.place);
                if log.part == SENT {
                    part.clone_into(&mut log.part);
                }
                return;
            }
        }
        if self.has(part) {
            return;
        }
        if units.is_empty() {
            // The journal is the host's own, whatever part the log is in.
            let why = format!("{reason}, but no systemd unit of this service is installed");
            if !self.passed.contains(&why) {
                self.passed.push(why);
            }
            return;
        }
        self.log(
            part,
            SourceSection::Journald(JournaldSection {
                name: String::new(),
                matches: Vec::new(),
                units: units.to_vec(),
                start: StartSection::default(),
                filters: Vec::new(),
                in_place_of: None,
                takes_over: Vec::new(),
                dataset: None,
                unit_journals: None,
            }),
        );
    }

    /// Gives the journal the dataset of the log that was sent there. Entries of several logs can't
    /// be told apart, so the first one's name is kept.
    pub(super) fn name_journal(&mut self, dataset: Option<&str>) {
        for log in &mut self.logs {
            if let SourceSection::Journald(journal) = &mut log.section {
                let named = || dataset.map(Dataset::named);
                journal.dataset = journal.dataset.or_else(named);
            }
        }
    }

    /// The journal of `units`, labelled `journal`.
    pub fn journal(&mut self, units: &[String], reason: &str) {
        self.journal_as(SENT, units, reason);
    }

    /// The logs whose folders pass the log folder check, or the reasons there are none.
    /// `read` is what reading the config passed over. All of it, and every target passed over, is
    /// named in `refused` beside the logs that were found.
    ///
    /// # Errors
    ///
    /// Every reason the config yields no log, joined. It is sure where a folder fails the check, as
    /// a config that names no log may be half written.
    pub fn done(mut self, host: &dyn Probe, read: Passed) -> Result<Logs, Missing> {
        let Passed { notes, mut refused } = read;
        let mut is_sure = false;
        for log in &mut self.logs {
            let part = &log.part;
            if let SourceSection::File(file) = &mut log.section {
                let named = if file.format.is_container() {
                    &mut self.passed_in_containers
                } else {
                    &mut refused
                };
                file.paths
                    .retain(|pattern| match host.trust_folder(&log_folder(host, pattern)) {
                        Ok(()) => true,
                        Err(why) => {
                            is_sure = true;
                            named.push(format!(
                                "{part} log {pattern} not read: its folder fails the log folder check: {why}"
                            ));
                            false
                        }
                    });
            }
        }
        self.logs.retain(
            |log| !matches!(&log.section, SourceSection::File(file) if file.paths.is_empty()),
        );
        if self.logs.is_empty() {
            let in_containers = !self.is_broken
                && !self.passed_in_containers.is_empty()
                && self.passed.is_empty()
                && refused.is_empty()
                && notes.is_empty();
            let mut why = self.passed;
            why.extend(self.passed_in_containers);
            why.extend(self.off);
            why.extend(refused);
            why.extend(notes);
            let why = if why.is_empty() {
                "it names no log".to_owned()
            } else {
                why.join("; ")
            };
            return Err(Missing {
                why,
                is_sure,
                in_containers,
            });
        }
        let mut named = self.passed;
        let mut in_containers = self.passed_in_containers;
        if self.is_broken {
            named.append(&mut in_containers);
        }
        named.extend(refused);
        named.extend(notes);
        Ok(Logs {
            sources: self.logs,
            refused: named,
            refused_in_containers: in_containers,
        })
    }
}

/// Adds `place` to the places in `logs`, once.
fn hold(logs: &mut Vec<usize>, place: Option<usize>) {
    if let Some(place) = place
        && !logs.contains(&place)
    {
        logs.push(place);
    }
}

/// The first folder on the way to `dir`, as written and with its links resolved, that anyone
/// may write and that has no sticky bit.
#[cfg(unix)]
#[must_use]
pub fn open_folder(dir: &Path) -> Option<String> {
    use std::os::unix::fs::PermissionsExt;

    let real = std::fs::canonicalize(dir).ok();
    let paths = std::iter::once(dir).chain(real.as_deref());
    paths.flat_map(Path::ancestors).find_map(|folder| {
        let mode = std::fs::metadata(folder).ok()?.permissions().mode();
        open_to_others(mode).then(|| {
            format!(
                "{} is writable by others without the sticky bit (mode {:o})",
                folder.display(),
                mode & 0o7777
            )
        })
    })
}

/// Systems without Unix modes leave log folders to the file tail.
#[cfg(not(unix))]
#[must_use]
pub const fn open_folder(_dir: &Path) -> Option<String> {
    None
}

/// Whether a folder of `mode` lets anyone create or replace the files in it.
#[cfg(unix)]
const fn open_to_others(mode: u32) -> bool {
    mode & 0o002 != 0 && mode & 0o1000 == 0
}

/// The folder a log pattern's files are written to: the deepest one named without a wildcard,
/// or the nearest folder above it that exists, as only who can write that one can create it.
fn log_folder(host: &dyn Probe, pattern: &str) -> PathBuf {
    let segments: Vec<&str> = pattern.split('/').filter(|s| !s.is_empty()).collect();
    let mut folder = PathBuf::from("/");
    for segment in &segments[..segments.len().saturating_sub(1)] {
        match literal_name(OsStr::new(segment)) {
            Some(name) => folder.push(name),
            None => break,
        }
    }
    while !host.exists(&folder) && folder.pop() {}
    folder
}

/// A glob matching what `raw` names, with `*` for each variable and other glob characters escaped.
///
/// `variable` gives the length of the variable at the start of its argument, 0 for none. Variables
/// side by side share one `*`, as a glob rejects `**` inside a name.
#[must_use]
pub fn glob_pattern(raw: &str, variable: fn(&str) -> usize) -> String {
    let mut out = String::new();
    let mut rest = raw;
    let mut after_variable = false;
    while let Some(c) = rest.chars().next() {
        let len = variable(rest);
        if len > 0 {
            if !after_variable {
                out.push('*');
            }
            rest = &rest[len..];
        } else {
            out.push_str(&escape_glob(&c.to_string()));
            rest = &rest[c.len_utf8()..];
        }
        after_variable = len > 0;
    }
    out
}

/// Whether a `/` or `\` separated segment of `raw` is nothing but variables.
///
/// `variable` finds them. The first segment is whole only when `starts` says nothing precedes it
/// in its path, and the last only when `ends` says nothing follows it.
#[must_use]
pub fn whole_segment(raw: &str, variable: fn(&str) -> usize, starts: bool, ends: bool) -> bool {
    let segments: Vec<&str> = raw.split(['/', '\\']).collect();
    let last = segments.len() - 1;
    segments.iter().enumerate().any(|(i, segment)| {
        (i > 0 || starts) && (i < last || ends) && only_variables(segment, variable)
    })
}

/// Whether `text` is one or more variables and nothing else.
fn only_variables(mut text: &str, variable: fn(&str) -> usize) -> bool {
    if text.is_empty() {
        return false;
    }
    while !text.is_empty() {
        let len = variable(text);
        if len == 0 {
            return false;
        }
        text = &text[len..];
    }
    true
}

/// The length of a `$name` or `${name}` at the start of `rest`, or 0.
#[must_use]
pub fn dollar_variable(rest: &str) -> usize {
    let Some(after) = rest.strip_prefix('$') else {
        return 0;
    };
    if let Some(braced) = after.strip_prefix('{') {
        return braced.find('}').map_or_default(|end| end + 3);
    }
    let name = after
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(after.len());
    if name == 0 { 0 } else { name + 1 }
}

/// The length of a `%x` at the start of `rest`, or 0.
#[must_use]
pub fn percent_variable(rest: &str) -> usize {
    rest.strip_prefix('%')
        .and_then(|after| after.chars().next())
        .map_or_default(|c| 1 + c.len_utf8())
}

/// Linux paths built on Windows take `\`, so these run on Unix.
#[cfg(all(test, unix))]
mod tests {
    use super::super::probe::Unread;
    use super::*;

    #[test]
    fn variables_become_wildcards_and_everything_else_is_literal() {
        let dollar = [
            ("/v/log/$host.access.log", "/v/log/*.access.log"),
            ("/v/${site}/a.log", "/v/*/a.log"),
            ("/v/[old]/a$.log", "/v/[[]old[]]/a$.log"),
            ("/v/${unclosed", "/v/${unclosed"),
            ("/v/$year$month${day}.log", "/v/*.log"),
            ("/v/*$a", "/v/[*]*"),
        ];
        for (raw, want) in dollar {
            assert_eq!(glob_pattern(raw, dollar_variable), want, "{raw}");
        }
        let percent = [
            ("/v/log.%m", "/v/log.*"),
            ("postgresql-%Y-%m-%d.log", "postgresql-*-*-*.log"),
            // PostgreSQL's own default.
            ("postgresql-%Y-%m-%d_%H%M%S.log", "postgresql-*-*-*_*.log"),
            ("/v/100%", "/v/100%"),
        ];
        for (raw, want) in percent {
            assert_eq!(glob_pattern(raw, percent_variable), want, "{raw}");
            assert!(glob::Pattern::new(want).is_ok(), "{want}");
        }
    }

    #[test]
    fn a_variable_filling_a_whole_segment_is_found_and_one_inside_a_name_is_not() {
        // (raw, starts, ends, whole)
        let cases = [
            ("/v/log/$host/a.log", true, true, true),
            ("/v/log/${host}/a.log", true, true, true),
            ("/v/log/$a$b/a.log", true, true, true),
            ("/v/log/$host.access.log", true, true, false),
            ("/v/log/a-$host/x.log", true, true, false),
            ("/v/log/$host", true, true, true),
            ("/v/log/$host", true, false, false),
            ("$host/a.log", true, true, true),
            ("$host/a.log", false, true, false),
            ("/v/log/a.log", true, true, false),
            ("/v//$ /a.log", true, true, false),
        ];
        for (raw, starts, ends, want) in cases {
            let got = whole_segment(raw, dollar_variable, starts, ends);
            assert_eq!(got, want, "{raw} starts {starts} ends {ends}");
        }
        assert!(whole_segment("/v/%Y/a.log", percent_variable, true, true));
        assert!(!whole_segment("/v/a-%Y.log", percent_variable, true, true));
    }

    /// A host where only the folders listed exist, and a folder fails the trust check when its
    /// name starts with `open`.
    struct Folders(&'static [&'static str]);

    impl Probe for Folders {
        fn exists(&self, path: &Path) -> bool {
            path == Path::new("/") || self.0.iter().any(|dir| Path::new(dir) == path)
        }

        fn read_text(&self, _path: &Path) -> Result<String, Unread> {
            Err(Unread::Failed("no files".to_owned()))
        }

        fn list_dir(&self, _path: &Path) -> Result<Vec<String>, String> {
            Err("no listing".to_owned())
        }

        fn trust_folder(&self, dir: &Path) -> Result<(), String> {
            let open = dir
                .file_name()
                .is_some_and(|name| name.to_string_lossy().starts_with("open"));
            if open {
                Err(format!("{} is open", dir.display()))
            } else {
                Ok(())
            }
        }

        fn var(&self, _name: &str) -> Option<String> {
            None
        }
    }

    #[test]
    fn a_target_passed_over_is_named_beside_the_logs_found_and_a_switched_off_log_is_not() {
        let host = Folders(&["/v"]);
        let mut found = Found::default();
        found.file("access", "/v/a.log".to_owned());
        found.pass("a log goes to a remote host");
        found.off("the slow log is unset");
        let logs = found.done(&host, Passed::default()).unwrap();
        assert_eq!(logs.refused, ["a log goes to a remote host"]);

        let mut found = Found::default();
        found.pass("a log goes to a remote host");
        found.off("the slow log is unset");
        let none = found.done(&host, Passed::default()).unwrap_err();
        let want = "a log goes to a remote host; the slow log is unset";
        assert_eq!(none, Missing::from(want.to_owned()));
    }

    #[test]
    fn the_journal_is_never_read_whole_for_want_of_a_unit() {
        let host = Folders(&[]);
        let mut found = Found::default();
        found.journal(&[], "it logs to syslog");
        let none = found.done(&host, Passed::default()).unwrap_err();
        assert!(none.why.contains("no systemd unit"), "{none}");

        let mut found = Found::default();
        found.journal(&["a.service".into()], "it logs to syslog");
        found.journal(&["a.service".into()], "again");
        let logs = found.done(&host, Passed::default()).unwrap();
        assert_eq!(logs.sources.len(), 1);
    }

    #[test]
    fn a_log_folder_is_refused_only_when_anyone_may_write_it_without_the_sticky_bit() {
        // (mode, refused): any owner, group writes allowed, as /var/log is root:syslog 0775.
        let cases = [
            (0o40_755, false),
            (0o40_750, false),
            (0o40_775, false),
            (0o41_777, false),
            (0o40_777, true),
            (0o40_757, true),
            (0o40_702, true),
        ];
        for (mode, refused) in cases {
            assert_eq!(open_to_others(mode), refused, "{mode:o}");
        }
    }

    #[test]
    fn a_log_folder_is_its_deepest_literal_folder_that_exists() {
        let host = Folders(&["/v", "/v/log", "/v/[old]", "/v/a*b"]);
        let cases = [
            ("/v/log/a.log", "/v/log"),
            ("/v/log/*.log", "/v/log"),
            ("/v/*/a.log", "/v"),
            ("/v/[[]old]/a.log", "/v/[old]"),
            ("/v/[[]old[]]/a.log", "/v/[old]"),
            ("/v/a[*]b/a.log", "/v/a*b"),
            ("/v/[ab]/a.log", "/v"),
            ("/v/log/new/deeper/a.log", "/v/log"),
            ("/nowhere/a.log", "/"),
            ("/a.log", "/"),
        ];
        for (pattern, want) in cases {
            assert_eq!(log_folder(&host, pattern), Path::new(want), "{pattern}");
        }
    }

    #[test]
    fn a_log_whose_folder_fails_the_check_is_dropped_and_named() {
        let host = Folders(&["/v", "/v/ok", "/v/open"]);
        let mut found = Found::default();
        found.file("access", "/v/ok/a.log".to_owned());
        found.file("access", "/v/open/a.log".to_owned());
        found.file("error", "/v/open/new/e.log".to_owned());
        let read = Passed {
            notes: vec!["a note".to_owned()],
            refused: vec!["config file /v/x.conf not read".to_owned()],
        };
        let logs = found.done(&host, read).unwrap();
        assert_eq!(logs.sources.len(), 1, "the error log had no folder left");
        let SourceSection::File(file) = &logs.sources[0].section else {
            panic!("the access log is a file")
        };
        assert_eq!(file.paths, ["/v/ok/a.log"]);
        assert_eq!(
            logs.refused,
            [
                "config file /v/x.conf not read",
                "access log /v/open/a.log not read: its folder fails the log folder check: /v/open is open",
                "error log /v/open/new/e.log not read: its folder fails the log folder check: /v/open is open",
                "a note",
            ]
        );

        let mut found = Found::default();
        found.file("error", "/v/open/e.log".to_owned());
        found.pass("a log goes to a remote host");
        let none = found.done(&host, Passed::default()).unwrap_err();
        let want = "a log goes to a remote host; error log /v/open/e.log not read: its folder fails the log folder check: /v/open is open";
        assert_eq!(none, Missing::sure(want));
    }
}

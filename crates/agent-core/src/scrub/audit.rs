// Project:   hyperi-agent
// File:      crates/agent-core/src/scrub/audit.rs
// Purpose:   Command lines in auditd's records, scrubbed an argument at a time
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Command lines in auditd's records, scrubbed an argument at a time.
//!
//! auditd writes `mysql --password x` as `a0="mysql" a1="--password" a2="x"`, where no text rule
//! sees the flag beside its value. A value with a space, a quote or a control character goes out
//! as upper-case hex, and so does the whole command line in `proctitle=`.

use std::borrow::Cow;

use memchr::memchr_iter;
use scalo::grippo::scrub::field::is_credential_name;
use scalo::grippo::scrub::{Report, ScrubScratch, Scrubber};
use serde_json::{Map, Value};

use crate::cursor::{from_hex, to_hex};

/// The `type` of a record of a program's arguments, and the kernel's number for it.
const ARGUMENTS: [&str; 2] = ["EXECVE", "1309"];

/// How the same record starts where journald has it.
const JOURNAL: &str = "EXECVE ";

/// The fields that hold a command line or what was typed: of any program, sudo and a terminal.
const COMMANDS: [&str; 3] = ["proctitle", "cmd", "data"];

/// The flags curl takes `user:password` after.
const USER_FLAGS: [&str; 4] = ["-u", "--user", "-U", "--proxy-user"];

/// The names PowerShell takes the first letters of, as `-Passw`.
const PASSWORDS: [&str; 4] = ["password", "passphrase", "passcode", "passwd"];

/// Words that end as a password's name can.
const WORDS: [&str; 3] = ["bypass", "compass", "multipass"];

/// An audit record with what its command line held masked.
pub(super) struct Masked {
    pub line: String,
    values: Vec<Changed>,
}

/// A field whose value changed.
struct Changed {
    name: String,
    /// The value as it was written, and as it is now.
    old: String,
    new: String,
}

impl Masked {
    /// What `value` becomes where journald keeps a masked field by itself under `key`.
    pub(super) fn split_field(&self, key: &str, value: &str) -> Option<Cow<'_, str>> {
        let mut values = self.values.iter();
        if key == "_CMDLINE" {
            let title = values.find(|one| one.name == "proctitle")?;
            let is_it = !value.is_empty() && title_text(&title.old).trim_end() == value.trim_end();
            return is_it.then(|| title_text(&title.new).into());
        }
        let key = key.strip_prefix('_').unwrap_or(key);
        let name = key.strip_prefix("AUDIT_FIELD_")?;
        let found = values.find(|one| one.name.eq_ignore_ascii_case(name) && one.old == value);
        found.map(|one| one.new.as_str().into())
    }
}

/// A title in hex as journald writes it out, with a space for each control character. One cut short
/// can end in half a byte.
fn title_text(hex: &str) -> String {
    let bytes = hex.get(..hex.len() & !1).and_then(from_hex);
    let bytes = bytes.unwrap_or_default();
    String::from_utf8_lossy(&bytes).replace(|c| c < ' ', " ")
}

/// The line the fields journald split out of one came from, or `None` with none of them.
pub(super) fn joined(fields: &Map<String, Value>) -> Option<String> {
    let mut parts: Vec<(u32, String)> = fields
        .iter()
        .filter_map(|(key, value)| {
            let key = key.strip_prefix('_').unwrap_or(key);
            let name = key.strip_prefix("AUDIT_FIELD_")?.to_ascii_lowercase();
            let at = match Holds::argument(&name) {
                Some(Holds::Argument(number)) => number,
                _ => COMMANDS.contains(&name.as_str()).then_some(u32::MAX)?,
            };
            Some((at, format!("{name}={}", value.as_str()?)))
        })
        .collect();
    parts.sort();
    let line = parts.iter().map(|(_, field)| field.as_str());
    (!parts.is_empty()).then(|| format!("{JOURNAL}{}", line.collect::<Vec<_>>().join(" ")))
}

/// Whether `line` is a record of arguments, and whether it has a field of [`COMMANDS`]. It looks at
/// each `=` alone, as every line of every source comes through here.
fn holds(line: &str) -> (bool, bool) {
    let line = line.as_bytes();
    let (mut has_arguments, mut has_command) = (line.starts_with(JOURNAL.as_bytes()), false);
    for at in memchr_iter(b'=', line) {
        let (before, after) = line.split_at(at);
        // `type` and each of `COMMANDS` end in one of these, and most other names don't.
        if !matches!(before.last(), Some(b'a' | b'd' | b'e')) {
            continue;
        }
        let is_field = |name: &&str| {
            let head = before.strip_suffix(name.as_bytes());
            let in_word = |b: &u8| b.is_ascii_alphanumeric() || *b == b'_' || !b.is_ascii();
            head.is_some_and(|head| !head.last().is_some_and(in_word))
        };
        let is_kind = |kind: &&str| after[1..].starts_with(kind.as_bytes());
        has_arguments |= is_field(&"type") && ARGUMENTS.iter().any(is_kind);
        has_command |= COMMANDS.iter().any(is_field);
    }
    (has_arguments, has_command)
}

/// Scrubs the command line in `line`, or `None` with nothing to mask or no command line.
pub(super) fn scrub(
    scrubber: &Scrubber,
    line: &str,
    scratch: &mut ScrubScratch,
    report: &mut Report,
) -> Option<Masked> {
    let (has_arguments, has_command) = holds(line);
    if !has_arguments && !has_command {
        return None;
    }
    let mut command = Command {
        scrubber,
        scratch,
        report,
        may_be_curl: true,
    };
    let (mut masked, mut values, mut copied) = (String::new(), Vec::new(), 0);
    let mut before: Option<Cow<'_, [u8]>> = None;
    let mut last: Option<(u32, Cow<'_, [u8]>)> = None;
    let (mut end, written) = (0, line.trim_end().len());
    for word in line.split_inclusive(' ') {
        let start = end;
        end += word.len();
        let Some(mut field) = Field::read(word, has_arguments, end >= written) else {
            continue;
        };
        let bytes = std::mem::take(&mut field.bytes);
        let found = match field.holds {
            Holds::Argument(number) => {
                command.runs(number == 0, &bytes);
                // A long one comes in parts, `a2[0]` and `a2[1]`, all after the same flag.
                let is_part = last.as_ref().is_some_and(|(before, _)| *before == number);
                if !is_part {
                    // None where the one before couldn't be read, or is the program's own name.
                    let adjacent = |n: u32| n > 0 && n.checked_add(1) == Some(number);
                    before = last.take().filter(|(n, _)| adjacent(*n)).map(|one| one.1);
                }
                let found = command.argument(before.as_deref(), &bytes);
                if !is_part {
                    last = Some((number, bytes));
                }
                found
            }
            Holds::Title => command.title(&bytes),
            Holds::Text => command.text(&bytes),
        };
        if let Some(new) = found.map(|found| field.written(&found)) {
            masked.extend([&line[copied..start], field.before, &new, field.after]);
            copied = end;
            values.push(Changed {
                name: field.name.to_owned(),
                old: field.value.to_owned(),
                new,
            });
        }
    }
    (!values.is_empty()).then(|| {
        masked.push_str(&line[copied..]);
        Masked {
            line: masked,
            values,
        }
    })
}

/// One command being scrubbed.
struct Command<'a> {
    scrubber: &'a Scrubber,
    scratch: &'a mut ScrubScratch,
    report: &'a mut Report,
    /// Whether it runs curl, or its program's name isn't in the record.
    may_be_curl: bool,
}

impl Command<'_> {
    /// Notes the program an argument names, the command's own (`is_first`) or one it starts.
    fn runs(&mut self, is_first: bool, argument: &[u8]) {
        let is_curl = argument.rsplit(|byte| *byte == b'/').next() == Some(b"curl");
        self.may_be_curl = is_curl || (self.may_be_curl && !is_first);
    }

    fn text(&mut self, text: &[u8]) -> Option<Vec<u8>> {
        self.scrubber
            .scrub_text_with(text, self.scratch, self.report)
    }

    /// Scrubs `value`, an argument after the argument `before`.
    fn argument(&mut self, before: Option<&[u8]>, value: &[u8]) -> Option<Vec<u8>> {
        let flag = before.and_then(|before| self.names_next(before));
        let is_named = flag.is_some_and(|flag| is_secret(flag) || self.is_user(flag));
        let found = match pair(value).filter(|_| !is_named) {
            None => self.after(flag, value)?,
            Some((key, rest)) => {
                let name = Some(key).filter(|key| is_secret(key) || self.is_user(key));
                let Some(found) = name.and_then(|name| self.after(Some(name), rest.as_bytes()))
                else {
                    return self.text(value);
                };
                [&value[..=key.len()], &found].concat()
            }
        };
        // `-u token:x` has its second half masked alone.
        Some(self.text(&found).unwrap_or(found))
    }

    /// Scrubs `value` by what `flag` says it is.
    fn after(&mut self, flag: Option<&str>, value: &[u8]) -> Option<Vec<u8>> {
        self.scrubber
            .scrub_argument_with(flag, value, self.scratch, self.report)
    }

    /// Whether curl takes `user:password` after `flag`, in a command that may be curl's.
    fn is_user(&self, flag: &str) -> bool {
        self.may_be_curl && USER_FLAGS.contains(&flag)
    }

    /// `argument` as the name of the one after it. A bare word is most often a program or what it is
    /// to do, as in `sudo passwd alice`, but for `mysqladmin`'s `password`. Only a secret's flag and
    /// curl's keep their dashes, because grippo reads a dashed one as PowerShell does, `-connect` as
    /// `-connectionstring`, and takes any program's `-u` for curl's.
    fn names_next<'b>(&self, argument: &'b [u8]) -> Option<&'b str> {
        let argument = str::from_utf8(argument).ok()?;
        let name = argument.trim_start_matches('-');
        if name.len() == argument.len() {
            let is_name = argument.ends_with(['=', ':']) || argument == "password";
            return is_name.then_some(argument);
        }
        let keeps_dashes = is_secret(argument) || self.is_user(argument);
        let named = if keeps_dashes { argument } else { name };
        // `docker login --password-stdin` takes no password after it.
        (!name.ends_with("stdin")).then_some(named)
    }

    /// Scrubs a process's title, the arguments it started with, each but the last ended by a NUL.
    fn title(&mut self, bytes: &[u8]) -> Option<Vec<u8>> {
        let parts: Vec<&[u8]> = bytes.split(|byte| *byte == 0).collect();
        let mut is_masked = false;
        let mut scrubbed: Vec<Cow<'_, [u8]>> = Vec::with_capacity(parts.len());
        for (n, part) in parts.iter().enumerate() {
            self.runs(n == 0, part);
            let before = parts.get(1..n).and_then(<[_]>::last).copied();
            let found = self.argument(before, part);
            is_masked |= found.is_some();
            scrubbed.push(found.map_or(Cow::Borrowed(*part), Cow::Owned));
        }
        is_masked.then(|| scrubbed.join(&0))
    }
}

/// Whether `flag` names a password or another secret, whole, by its first letters or as `-storepass`
/// does.
fn is_secret(flag: &str) -> bool {
    let name = flag.trim_start_matches(['-', '/']);
    let name = name.trim_end_matches(['=', ':']);
    // A path isn't a name, as in `-Isrc/auth`, and neither is text.
    if !is_name(name) || name.ends_with("stdin") {
        return false;
    }
    let is_start = |term: &&str| {
        let start = term.get(..name.len());
        start.is_some_and(|start| start.eq_ignore_ascii_case(name))
    };
    let is_end = |term: &&str| {
        let cut = name.len().checked_sub(term.len());
        let end = cut.and_then(|cut| name.get(cut..));
        end.is_some_and(|end| end.eq_ignore_ascii_case(term))
    };
    (name.len() >= "pass".len() && PASSWORDS.iter().any(is_start))
        || (["pass", "pw"].iter().any(is_end) && !WORDS.iter().any(is_end))
        || is_credential_name(name, "")
}

/// Whether `text` has only what a flag's name is made of.
fn is_name(text: &str) -> bool {
    let is_part = |c: char| c.is_alphanumeric() || "_-.".contains(c);
    !text.is_empty() && text.chars().all(is_part)
}

/// An argument that holds a name and its value, `-name=value`. A path such as `/secrets:/run` reads
/// as one too, to grippo's PowerShell rules.
fn pair(argument: &[u8]) -> Option<(&str, &str)> {
    let argument = str::from_utf8(argument).ok()?;
    let (key, value) = argument.split_once(['=', ':'])?;
    let name = key.trim_start_matches(['-', '/']);
    let is_pair = name.len() < key.len() && is_name(name) && !value.is_empty();
    is_pair.then_some((key, value))
}

/// What a field holds.
#[derive(Clone, Copy)]
enum Holds {
    /// The argument of this number, or part of it. The first, 0, is the program's own name.
    Argument(u32),
    Title,
    Text,
}

/// One field of a record that holds a command line or part of one.
struct Field<'a> {
    name: &'a str,
    /// The name too.
    before: &'a str,
    holds: Holds,
    /// As written, the quotes too.
    value: &'a str,
    bytes: Cow<'a, [u8]>,
    after: &'a str,
}

impl<'a> Field<'a> {
    /// The field `word` is, with arguments read where the record `has_arguments`. Only the last of a
    /// line can be cut short.
    fn read(word: &'a str, has_arguments: bool, is_last: bool) -> Option<Self> {
        // A program's own record is between single quotes.
        let named = word.strip_prefix("msg='").unwrap_or(word);
        let (name, text) = named.split_once('=')?;
        let holds = match name {
            "proctitle" => Holds::Title,
            "cmd" | "data" => Holds::Text,
            _ if has_arguments => Holds::argument(name)?,
            _ => return None,
        };
        // A line cut short can end before the quote, or in half a byte.
        let (value, bytes) = if let Some(quoted) = text.strip_prefix('"') {
            // The scan of the whole line reads a quoted command.
            matches!(holds, Holds::Argument(_)).then_some(())?;
            let (inside, quotes) = match quoted.find('"') {
                Some(end) => (quoted.get(..end)?, 2),
                None => (is_last.then(|| quoted.trim_end())?, 1),
            };
            let value = text.get(..inside.len() + quotes)?;
            (value, Cow::Borrowed(inside.as_bytes()))
        } else {
            let end = text.find(|c: char| !matches!(c, '0'..='9' | 'A'..='F'));
            let value = text.get(..end.unwrap_or(text.len()))?;
            let whole = value.get(..value.len() & !1)?;
            let bytes = from_hex(whole).filter(|bytes| !bytes.is_empty())?;
            (value, Cow::Owned(bytes))
        };
        let after = text.get(value.len()..)?;
        if after.starts_with(|c: char| c.is_ascii_alphanumeric()) {
            return None;
        }
        let before = word.get(..word.len() - text.len())?;
        Some(Self {
            name,
            before,
            holds,
            value,
            bytes,
            after,
        })
    }

    /// `found` as the field had its value. A mask has nothing in it that needs hex.
    fn written(&self, found: &[u8]) -> String {
        let Some(quoted) = self.value.strip_prefix('"') else {
            return to_hex(found).to_ascii_uppercase();
        };
        let end = if quoted.ends_with('"') { "\"" } else { "" };
        format!("\"{}{end}", String::from_utf8_lossy(found))
    }
}

impl Holds {
    /// What the argument called `name` holds, such as `a1`, or `a1[0]` for part of a long one.
    fn argument(name: &str) -> Option<Self> {
        let number = name.strip_prefix('a')?;
        let number = number.split_once('[').map_or(number, |(number, _)| number);
        let is_number = number.starts_with(|c: char| c.is_ascii_digit());
        number
            .parse()
            .ok()
            .filter(|_| is_number)
            .map(Self::Argument)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use serde_json::json;

    use super::super::{Scrubbers, Tally, Work};
    use super::*;
    use crate::config::{RedactionSection, ScrubModeSection, ScrubSection};

    /// Split so secret scanners of this repo pass it over.
    const PAT: &str = concat!("ghp_", "R2b9Kq7LmX4vT8zW1nY6pC3sD5fG0hJ2kQ9w");
    const TOKEN: &str = "[GITHUB_PAT_REDACTED]";
    const FIELD: &str = "[CREDENTIAL_FIELD_REDACTED]";

    fn hex(text: &str) -> String {
        to_hex(text.as_bytes()).to_ascii_uppercase()
    }

    /// `event` after a scrub in `mode`, and how many finds it counted, of any kind.
    fn event(section: &ScrubSection, mode: ScrubModeSection, mut event: Value) -> (Value, u64) {
        let tally = Arc::new(Tally::default());
        let scrubbers = Scrubbers::new(section, None, Arc::clone(&tally)).unwrap();
        scrubbers.scrub(mode, &mut event, &mut Work::default(), None);
        let masks = matches!(mode, ScrubModeSection::Enforce);
        let rows = tally.rows();
        let rows = rows.iter().filter(|row| row.kind != "skipped_rule");
        let wrong = if masks { "observed" } else { "redacted" };
        let found = rows.inspect(|row| assert_ne!(row.kind, wrong));
        (event, found.map(|row| row.count).sum())
    }

    /// The same of a file's `line`.
    fn scrubbed(section: &ScrubSection, mode: ScrubModeSection, line: &str) -> (String, u64) {
        let (event, found) = event(section, mode, json!({ "message": line }));
        (event["message"].as_str().unwrap().to_owned(), found)
    }

    #[test]
    fn a_secret_in_a_command_line_is_masked_as_the_field_was_written() {
        let enforce =
            |line: &str| scrubbed(&ScrubSection::default(), ScrubModeSection::Enforce, line).0;
        let quoted =
            |value: &str| format!("a0=\"mysql\" a1=\"--password\" a2=\"{value}\" a3=\"db\"");
        let spaced = |value: &str| format!("a0=\"mysql\" a1=\"--password\" a2={}", hex(value));
        let shell =
            |value: &str| format!("a0=\"sh\" a1=\"-c\" a2={}", hex(&format!("push {value}")));
        let pair = |value: &str| format!("a0=\"curl\" a1=\"-u\" a2=\"al:{value}\"");
        let title = |value: &str| hex(&format!("mysql\0--password\0{value}\0db"));
        let sudo = |value: &str| {
            let cmd = hex(&format!("mysql --password {value} db"));
            format!("pid=9 uid=1000 msg='cwd=\"/\" cmd={cmd} terminal=pts/0 res=success'")
        };
        let typed = |value: &str| {
            format!(
                "tty=3 comm=\"bash\" data={}",
                hex(&format!("export T={value}\r"))
            )
        };
        for (head, fields, secret, mask) in [
            (
                "type=EXECVE msg=audit(1.0:2): argc=4",
                &quoted as &dyn Fn(&str) -> String,
                "hunter2",
                FIELD,
            ),
            (
                "node=a type=EXECVE msg=audit(1.0:2):",
                &quoted,
                "hunter2",
                FIELD,
            ),
            // The journal's, and the kernel's own with no auditd.
            ("EXECVE argc=4", &quoted, "hunter2", FIELD),
            (
                "audit: type=1309 audit(1.0:2): argc=4",
                &quoted,
                "hunter2",
                FIELD,
            ),
            (
                "type=EXECVE msg=audit(1.0:2): argc=3",
                &spaced,
                "hunter 2",
                FIELD,
            ),
            // Records joined into one event, and a log that puts its own fields first.
            (
                "type=CWD msg=audit(1.0:2): cwd=\"/\"\ntype=EXECVE argc=4",
                &quoted,
                "hunter2",
                FIELD,
            ),
            ("12:01:02\ttype=EXECVE argc=4", &quoted, "hunter2", FIELD),
            ("<13>type=EXECVE argc=4", &quoted, "hunter2", FIELD),
            ("type=EXECVE msg=audit(1.0:2): argc=3", &shell, PAT, TOKEN),
            (
                "type=EXECVE msg=audit(1.0:2): argc=3",
                &pair,
                "hunter2",
                FIELD,
            ),
            ("type=USER_CMD msg=audit(1.0:2):", &sudo, "hunter2", FIELD),
            ("type=TTY msg=audit(1.0:2):", &typed, PAT, TOKEN),
        ] {
            // auditd adds its reading of the fields after this byte.
            for tail in ["", "\x1dUID=\"root\" AUID=\"al\""] {
                let line = |value| format!("{head} {}{tail}", fields(value));
                assert_eq!(enforce(&line(secret)), line(mask));
            }
        }
        // What follows the password in a command stays.
        let typed = |value: &str| {
            let text = format!("--password={value} && rm -rf /tmp/x\r");
            format!("type=TTY msg=audit(1.0:2): data={}", hex(&text))
        };
        assert_eq!(enforce(&typed("hunter2")), typed(FIELD));
        // Cut short, in two parts, and what `mysqladmin` takes with no dash.
        for (before, fields, masked) in [
            (
                "--password",
                format!("a2={}F", hex("hunter2")),
                format!("a2={}", hex(FIELD)),
            ),
            (
                "--password",
                "a2=\"hunt".to_owned(),
                format!("a2=\"{FIELD}"),
            ),
            (
                "--password",
                "a2=\"hunt \n".to_owned(),
                format!("a2=\"{FIELD} \n"),
            ),
            (
                "--password",
                "a2_len=9000 a2[0]=\"one\" a2[1]=\"two\"".to_owned(),
                format!("a2_len=9000 a2[0]=\"{FIELD}\" a2[1]=\"{FIELD}\""),
            ),
            (
                "password",
                "a2=\"hunter2\"".to_owned(),
                format!("a2=\"{FIELD}\""),
            ),
            // A password can look like a flag with a value, and one can be a flag's value.
            (
                "--password",
                "a2=\"-x=y1\"".to_owned(),
                format!("a2=\"{FIELD}\""),
            ),
            (
                "-storePASS",
                "a2=\"-x=y1\" a3=\"--rootpw=x1y2\"".to_owned(),
                format!("a2=\"{FIELD}\" a3=\"--rootpw={FIELD}\""),
            ),
            (
                "-u",
                "a2=\"-al:x1y2\"".to_owned(),
                format!("a2=\"-al:{FIELD}\""),
            ),
            // PowerShell's short form, and a Windows program's.
            (
                "-Passw",
                "a2=\"hunter2\"".to_owned(),
                format!("a2=\"{FIELD}\""),
            ),
            (
                "-v",
                "a2=\"-Passw=hunter2\"".to_owned(),
                format!("a2=\"-Passw={FIELD}\""),
            ),
            (
                "-v",
                format!("a2={}", hex("/TargetPassword:correct horse, x")),
                format!("a2={}", hex(&format!("/TargetPassword:{FIELD}"))),
            ),
            (
                "-v",
                "a2=\"-Dspring.password=x1y2\"".to_owned(),
                format!("a2=\"-Dspring.password={FIELD}\""),
            ),
            // curl started by another program.
            (
                "/usr/bin/curl",
                "a2=\"--user=al:x1y2\" a3=\"-U\" a4=\"al:x1y2\"".to_owned(),
                format!("a2=\"--user=al:{FIELD}\" a3=\"-U\" a4=\"al:{FIELD}\""),
            ),
        ] {
            let program = if before == "-u" { "curl" } else { "x" };
            let line = |fields| format!("type=EXECVE a0=\"{program}\" a1=\"{before}\" {fields}");
            assert_eq!(enforce(&line(fields)), line(masked));
        }
        // The text a program wrote itself can hold spaces and quotes, whole or cut short.
        for text in [
            "app: cmd=\"PGPASSWORD='correct horse' psql\" done",
            "app: data=\"auth=Bearer abcdefghij0123456789 ok\"",
            r#"app: cmd="{\"password\":\"correct horse\"}""#,
            "app: cmd=\"run --password 'correct horse",
        ] {
            let sent = enforce(text);
            let kept = ["correct", "horse", "abcdefghij0123456789"];
            assert!(!kept.iter().any(|part| sent.contains(part)), "{sent}");
        }
        // Each half of a pair is looked at.
        let pair = format!("curl -u {PAT}:x-oauth");
        let sent = enforce(&format!("type=USER_CMD cmd={}", hex(&pair)));
        assert!(!sent.contains(&hex(PAT)), "{sent}");
        let sent = enforce(&format!("type=EXECVE a1=\"-u\" a2=\"{PAT}:x-oauth\""));
        assert!(!sent.contains(PAT), "{sent}");
        for head in ["type=PROCTITLE msg=audit(1.0:2): ", "PROCTITLE ", ""] {
            let line = |value| format!("{head}proctitle={}", title(value));
            assert_eq!(enforce(&line("hunter2")), line(FIELD));
        }
    }

    #[test]
    fn a_record_with_no_secret_goes_byte_for_byte() {
        for line in [
            "type=EXECVE msg=audit(1.0:2): argc=2 a0=\"passwd\" a1=\"alice\"",
            "type=EXECVE msg=audit(1.0:2): argc=3 a0=\"sudo\" a1=\"passwd\" a2=\"alice\"",
            "type=EXECVE msg=audit(1.0:2): a0=\"kubectl\" a1=\"get\" a2=\"secret\" a3=\"db\"",
            "type=PROCTITLE msg=audit(1.0:2): proctitle=7375646F0070617373776400616C696365",
            "type=EXECVE msg=audit(1.0:2): argc=2 a0=\"echo\" a1=6869207468657265",
            // Flags that only start as a secret's name does, or are curl's in curl alone.
            "type=EXECVE a0=\"openssl\" a1=\"s_client\" a2=\"-connect\" a3=\"203.0.113.9:4444\"",
            "type=EXECVE a0=\"git\" a1=\"log\" a2=\"--author\" a3=\"alice\" a4=\"--author=alice\"",
            "type=EXECVE a0=\"gcc\" a1=\"-shared\" a2=\"-o\" a3=\"x.so\"",
            "type=EXECVE a0=\"spark-submit\" a1=\"--master\" a2=\"yarn\" a3=\"--master=yarn\"",
            "type=EXECVE a0=\"docker\" a1=\"login\" a2=\"--password-stdin\" a3=\"registry.example\"",
            "type=EXECVE a0=\"docker\" a1=\"run\" a2=\"-u\" a3=\"0:0\" a4=\"--user=1000:1000\"",
            "type=EXECVE a0=\"docker\" a1=\"--password-file\" a2=\"--user=1000:1000\"",
            "type=EXECVE a0=\"date\" a1=\"-u\" a2=\"+%H:%M:%S\"",
            "type=EXECVE a0=\"gcc\" a1=\"-Isrc/auth\" a2=\"-c\" a3=\"login.c\"",
            // `git commit -m "- rotate the API token" deploy.yml`.
            "type=EXECVE a0=\"git\" a1=\"-m\" a2=2D20726F746174652074686520415049\
             20746F6B656E a3=\"deploy.yml\"",
            "type=EXECVE a0=\"docker\" a1=\"--env=API_TOKEN\" a2=\"--user=1000:1000\"",
            "type=EXECVE a0=\"docker\" a1=\"login\" a2=\"--password-stdin=true\"",
            "type=EXECVE a0=\"x\" a1=\"--proxy-bypass=localhost\" a2=\"--bypass\" a3=\"--author=al\"",
            // `docker run -u 0:0`.
            "type=PROCTITLE proctitle=646F636B65720072756E002D7500303A30",
            // Parts of a long argument, an odd length, a word that only starts as hex, no value.
            "type=EXECVE msg=audit(1.0:2): a1_len=9000 a1[0]=6869 a1[1]=\"there\"",
            "type=EXECVE msg=audit(1.0:2): argc=4 a0=686 a1=68xy a2= a3=\"open",
            "type=SYSCALL msg=audit(1.0:2): arch=c000003e a0=7ffd1c a1=0 key=\"T1078_x\"",
            "type=PROCTITLE msg=audit(1.0:2): proctitle=\"/usr/sbin/sshd\"",
            "type=PROCTITLE msg=audit(1.0:2): proctitle=737368643A20616C696365205B707269765D",
            "type=EXECVE msg=audit(1.0:2): a0=\"x\" a1=\"--password\" a2= a3=\"db\"",
            "type=EXECVE a0=\"x\" a1_len=9000 a1[0]=\"body\" a1[1]=\"--password\" a2=\"db\"",
            "GET /run?cmd=6869 data=\"\"  two  spaces \n",
            "app: data=70617373776f72643d68756e74657232 SYS_EXECVE a1=\"--password\" a2=\"db\"",
        ] {
            for mode in [ScrubModeSection::Enforce, ScrubModeSection::Observe] {
                let (sent, found) = scrubbed(&ScrubSection::default(), mode, line);
                assert_eq!((sent.as_str(), found), (line, 0));
            }
        }
    }

    #[test]
    fn a_long_line_of_blanks_takes_no_longer_a_blank() {
        let line = format!("type=EXECVE a0=\"x\"{}", " ".repeat(1 << 20));
        let started = std::time::Instant::now();
        let (sent, found) = scrubbed(&ScrubSection::default(), ScrubModeSection::Enforce, &line);
        assert!(sent == line && found == 0);
        assert!(started.elapsed().as_secs() < 30);
    }

    #[test]
    fn observe_counts_what_enforce_masks_and_changes_nothing() {
        let card = "4111111111111111";
        for (fields, count) in [
            (format!("a1=\"{PAT}\" a2=\"--password\" a3=\"x1y2\""), 2),
            (format!("a1=\"--token\" a2=\"{PAT}\""), 1),
            (format!("a1=\"card\" a2=\"--number\" a3=\"{card}\""), 1),
            ("a1=\"--password=x1y2\"".to_owned(), 1),
            (format!("a1={}", hex("login --password=x1y2 now")), 1),
        ] {
            let line = format!("type=EXECVE msg=audit(1.0:2): a0=\"git\" {fields}");
            for redaction in [RedactionSection::Mask, RedactionSection::Hash] {
                let section = ScrubSection {
                    redaction,
                    ..ScrubSection::default()
                };
                let (sent, found) = scrubbed(&section, ScrubModeSection::Enforce, &line);
                let kept = [PAT, card, "x1y2"];
                assert!(
                    sent != line && !kept.iter().any(|part| sent.contains(part)),
                    "{sent}"
                );
                assert_eq!(found, count, "{line} as {sent}");
                let observed = scrubbed(&section, ScrubModeSection::Observe, &line);
                assert_eq!(observed, (line.clone(), count));
            }
        }
    }

    #[test]
    fn an_excepted_message_is_left_alone_and_another_excepted_field_spares_no_argument() {
        let line = "type=EXECVE msg=audit(1.0:2): a0=\"x\" a1=\"--password\" a2=\"x1y2\"";
        for (path, is_spared) in [("event.message", true), ("event.password", false)] {
            let section = ScrubSection {
                except_fields: vec![path.to_owned()],
                ..ScrubSection::default()
            };
            for (mode, is_left) in [
                (ScrubModeSection::Enforce, is_spared),
                (ScrubModeSection::Observe, true),
            ] {
                let (sent, found) = scrubbed(&section, mode, line);
                let want = (is_left, u64::from(!is_spared));
                assert_eq!((sent == line, found), want, "{path}");
            }
        }
        // The other name a line goes by is masked all the same.
        let section = ScrubSection {
            except_fields: vec!["event.message".to_owned()],
            ..ScrubSection::default()
        };
        let both = json!({ "message": line, "MESSAGE": line });
        let (sent, _) = event(&section, ScrubModeSection::Enforce, both);
        assert_eq!(sent["message"], line);
        assert_eq!(sent["MESSAGE"], line.replace("x1y2", FIELD));
    }

    #[test]
    fn fields_journald_split_out_are_masked_with_no_line_and_a_title_as_one() {
        let enforce = |sent| event(&ScrubSection::default(), ScrubModeSection::Enforce, sent).0;
        let split = |ten: &str, other: &str| {
            json!({
                "_AUDIT_FIELD_A9": "\"--password\"",
                "_AUDIT_FIELD_A10": ten,
                "_AUDIT_FIELD_A11": hex(&format!("a {other}")),
                "_AUDIT_FIELD_ARCH": "c000003e",
            })
        };
        let quoted = format!("\"{FIELD}\"");
        assert_eq!(enforce(split("\"x1y2\"", PAT)), split(&quoted, TOKEN));
        let title = |password: &str| {
            let text = format!("mysql\0--password\0{password}");
            let half = if password == FIELD { "" } else { "F" };
            json!({
                "MESSAGE": format!("PROCTITLE proctitle={}{half}", hex(&text)),
                "_CMDLINE": text.replace('\0', " "),
            })
        };
        assert_eq!(enforce(title("correct horse")), title(FIELD));
        // The same with no line, and a command sudo ran.
        let bare = |password: &str, cmd: &str| {
            let mut event = title(password);
            let line = event["MESSAGE"].take();
            let value = line.as_str().unwrap().split_once('=').unwrap().1;
            event["_AUDIT_FIELD_PROCTITLE"] = value.into();
            event["AUDIT_FIELD_CMD"] = hex(&format!("mysql --password {cmd} db")).into();
            event
        };
        let sent = bare("correct horse", "hunter2");
        assert_eq!(enforce(sent), bare(FIELD, FIELD));
        let mut empty = title("correct horse");
        empty["_CMDLINE"] = "".into();
        assert_eq!(enforce(empty)["_CMDLINE"], "");
    }

    #[test]
    fn a_journal_entry_is_masked_in_its_text_and_in_the_fields_journald_splits_it_into() {
        // The same value with a token in it, and then as a password.
        let value = hex(&format!("hunter2 {PAT}"));
        let entry = |one: &str, two: &str, cmd: &str| {
            let fields = format!("a0=\"x\" a1={one} a2=\"--password\" a3={two} cmd={cmd}");
            json!({
                "MESSAGE": format!("EXECVE argc=4 {fields}"),
                "_AUDIT_FIELD_A0": "\"x\"",
                "_AUDIT_FIELD_A1": one,
                "_AUDIT_FIELD_A2": "\"--password\"",
                "_AUDIT_FIELD_A3": two,
                "AUDIT_FIELD_CMD": cmd,
                "other": value,
            })
        };
        let sent = entry(&value, &value, &value);
        let token = hex(&format!("hunter2 {TOKEN}"));
        let masked = entry(&token, &hex(FIELD), &token);
        let spares = |path: &str| ScrubSection {
            except_fields: vec![path.to_owned()],
            ..ScrubSection::default()
        };
        let enforce = ScrubModeSection::Enforce;
        let section = ScrubSection::default();
        assert_eq!(event(&section, enforce, sent.clone()), (masked.clone(), 3));
        let observed = event(&section, ScrubModeSection::Observe, sent.clone());
        assert_eq!(observed, (sent.clone(), 3));
        for path in ["MESSAGE", "_AUDIT_FIELD_A3"] {
            let mut want = masked.clone();
            want[path] = sent[path].clone();
            let (got, _) = event(&spares(&format!("event.{path}")), enforce, sent.clone());
            assert_eq!(got, want, "{path}");
        }
    }
}

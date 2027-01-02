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
use scalo::grippo::scrub::{Report, ScrubScratch, Scrubber};
use serde_json::{Map, Value};

use crate::cursor::{from_hex, to_hex};

/// The `type` of a record of a program's arguments, and the kernel's number for it.
const ARGUMENTS: [&str; 2] = ["EXECVE", "1309"];

/// How the same record starts where journald has it.
const JOURNAL: &str = "EXECVE ";

/// The fields that hold a command line or what was typed: of any program, sudo and a terminal.
const COMMANDS: [&str; 3] = ["proctitle", "cmd", "data"];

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

/// The line the arguments journald split out of one came from, or `None` with none of them.
pub(super) fn joined(fields: &Map<String, Value>) -> Option<String> {
    let mut arguments: Vec<(u32, String)> = fields
        .iter()
        .filter_map(|(key, value)| {
            let name = key.strip_prefix("_AUDIT_FIELD_")?.to_ascii_lowercase();
            let Holds::Argument(number) = Holds::argument(&name)? else {
                return None;
            };
            Some((number, format!("{name}={}", value.as_str()?)))
        })
        .collect();
    arguments.sort();
    let line = arguments.iter().map(|(_, field)| field.as_str());
    (!arguments.is_empty()).then(|| format!("{JOURNAL}{}", line.collect::<Vec<_>>().join(" ")))
}

/// Whether `line` is a record of arguments, and whether it has a field of [`COMMANDS`]. It looks at
/// each `=` alone, as every line of every source comes through here.
fn holds(line: &str) -> (bool, bool) {
    let (mut has_arguments, mut has_command) = (line.starts_with(JOURNAL), false);
    for at in memchr_iter(b'=', line.as_bytes()) {
        let (before, after) = (&line[..at], &line[at + 1..]);
        has_arguments |=
            before.ends_with("type") && ARGUMENTS.iter().any(|kind| after.starts_with(kind));
        has_command |= COMMANDS.iter().any(|name| before.ends_with(name));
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
    let argument = |flag: Option<&str>, value: &[u8], scratch: &mut _, report: &mut _| {
        let found = scrubber.scrub_argument_with(flag, value, scratch, report)?;
        // `-u token:x` has its second half masked alone.
        let again = scrubber.scrub_text_with(&found, scratch, report);
        Some(again.unwrap_or(found))
    };
    let (mut masked, mut values) = (String::with_capacity(line.len()), Vec::new());
    let (mut flag, mut last): (Option<String>, Option<(u32, Vec<u8>)>) = (None, None);
    let mut rest = line;
    for word in line.split_inclusive(' ') {
        rest = rest.get(word.len()..).unwrap_or_default();
        let is_last = rest.trim_end().is_empty();
        let Some(mut field) = Field::read(word, has_arguments, is_last) else {
            masked.push_str(word);
            continue;
        };
        let bytes = std::mem::take(&mut field.bytes);
        let found = match field.holds {
            Holds::Argument(number) => {
                // A long one comes in parts, `a2[0]` and `a2[1]`, all after the same flag.
                let is_part = last.as_ref().is_some_and(|(before, _)| *before == number);
                if !is_part {
                    // None where the one before couldn't be read, or is the program's own name.
                    let before = last.take();
                    let before = before.filter(|(n, _)| *n > 0 && n.checked_add(1) == Some(number));
                    flag = before.and_then(|(_, before)| names_next(&before).map(str::to_owned));
                }
                let found = argument(flag.as_deref(), &bytes, scratch, report);
                if !is_part {
                    last = Some((number, bytes));
                }
                found
            }
            Holds::Title => title(&bytes, &mut |flag, part| {
                argument(flag, part, scratch, report)
            }),
            Holds::Text => scrubber.scrub_text_with(&bytes, scratch, report),
        };
        let value = found.map(|found| field.written(&found));
        masked.extend([
            field.before,
            value.as_deref().unwrap_or(field.value),
            field.after,
        ]);
        values.extend(value.map(|new| Changed {
            name: field.name.to_owned(),
            old: field.value.to_owned(),
            new,
        }));
    }
    (!values.is_empty()).then_some(Masked {
        line: masked,
        values,
    })
}

/// `argument` where it can name the one after it. A bare word is most often a program or what it is
/// to do, as in `sudo passwd alice`, but for `mysqladmin`'s `password`.
fn names_next(argument: &[u8]) -> Option<&str> {
    let is_flag = argument.starts_with(b"-")
        || argument.ends_with(b"=")
        || argument.ends_with(b":")
        || argument == b"password";
    str::from_utf8(argument).ok().filter(|_| is_flag)
}

/// Scrubs a process's title, the arguments it started with, each but the last ended by a NUL.
fn title(
    bytes: &[u8],
    argument: &mut impl FnMut(Option<&str>, &[u8]) -> Option<Vec<u8>>,
) -> Option<Vec<u8>> {
    let parts: Vec<&[u8]> = bytes.split(|byte| *byte == 0).collect();
    let mut is_masked = false;
    let scrubbed: Vec<Vec<u8>> = (0..)
        .zip(&parts)
        .map(|(n, part)| {
            let before = parts.get(1..n).and_then(<[_]>::last);
            let found = argument(before.and_then(|before| names_next(before)), part);
            is_masked |= found.is_some();
            found.unwrap_or_else(|| part.to_vec())
        })
        .collect();
    is_masked.then(|| scrubbed.join(&0))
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
    bytes: Vec<u8>,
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
            (value, inside.as_bytes().to_vec())
        } else {
            let end = text.find(|c: char| !matches!(c, '0'..='9' | 'A'..='F'));
            let value = text.get(..end.unwrap_or(text.len()))?;
            let whole = value.get(..value.len() & !1)?;
            (value, from_hex(whole).filter(|bytes| !bytes.is_empty())?)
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
        ] {
            let line = |fields| format!("type=EXECVE a0=\"x\" a1=\"{before}\" {fields}");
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

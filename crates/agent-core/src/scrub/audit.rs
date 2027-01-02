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

use memchr::memmem;
use scalo::grippo::scrub::{Report, ScrubScratch, Scrubber};

use crate::cursor::{from_hex, to_hex};

/// A record of a program's arguments, by its name and by the kernel's number for it.
const ARGUMENTS: [&str; 2] = ["EXECVE", "type=1309"];

/// The fields that hold a command line or what was typed: of any program, sudo and a terminal.
const COMMANDS: [&str; 3] = ["proctitle=", "cmd=", "data="];

/// An audit record's command line, scrubbed.
pub(super) struct Line {
    /// The record with what was found masked. None when it stays as it was.
    pub masked: Option<String>,
    /// The record without its quoted arguments, so a scan that masks nothing counts each once.
    pub rest: String,
}

/// Scrubs the command line in `line`, or `None` when it isn't a record that has one.
pub(super) fn scrub(
    scrubber: &Scrubber,
    line: &str,
    scratch: &mut ScrubScratch,
    report: &mut Report,
) -> Option<Line> {
    let has = |name: &&str| memmem::find(line.as_bytes(), name.as_bytes()).is_some();
    let has_arguments = ARGUMENTS.iter().any(has);
    if !has_arguments && !COMMANDS.iter().any(has) {
        return None;
    }
    let mut argument = |flag: Option<&str>, value: &[u8]| {
        scrubber.scrub_argument_with(flag, value, scratch, report)
    };
    let (mut masked, mut rest) = (String::with_capacity(line.len()), String::new());
    let (mut is_masked, mut flag) = (false, None);
    for word in line.split_inclusive(' ') {
        let Some(field) = Field::read(word, has_arguments) else {
            masked.push_str(word);
            rest.push_str(word);
            continue;
        };
        let bytes = &field.bytes;
        let found = match field.holds {
            Holds::Program | Holds::Argument => argument(flag.as_deref(), bytes),
            Holds::Title => title(bytes, &mut argument),
            Holds::Text => argument(None, bytes),
        };
        // The program's own name is no flag, as in `passwd alice`.
        flag = matches!(field.holds, Holds::Argument)
            .then(|| String::from_utf8_lossy(bytes).into_owned());
        let value = found.map(|found| field.written(&found));
        is_masked |= value.is_some();
        masked.extend([
            field.before,
            value.as_deref().unwrap_or(field.value),
            field.after,
        ]);
        let unread = if field.is_quoted() { "" } else { field.value };
        rest.extend([field.before, unread, field.after]);
    }
    Some(Line {
        masked: is_masked.then_some(masked),
        rest,
    })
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
            let flag = before.map(|flag| String::from_utf8_lossy(flag));
            let found = argument(flag.as_deref(), part);
            is_masked |= found.is_some();
            found.unwrap_or_else(|| part.to_vec())
        })
        .collect();
    is_masked.then(|| scrubbed.join(&0))
}

/// What a field holds.
enum Holds {
    /// The first argument, the program's own name.
    Program,
    Argument,
    Title,
    Text,
}

/// One field of a record that holds a command line or part of one.
struct Field<'a> {
    before: &'a str,
    holds: Holds,
    /// As written, the quotes too.
    value: &'a str,
    bytes: Vec<u8>,
    after: &'a str,
}

impl<'a> Field<'a> {
    /// The field `word` is, with arguments read where the record `has_arguments`.
    fn read(word: &'a str, has_arguments: bool) -> Option<Self> {
        // A program's own record is between single quotes.
        let named = word.strip_prefix("msg='").unwrap_or(word);
        let (name, text) = named.split_once('=')?;
        let holds = match name {
            "proctitle" => Holds::Title,
            "cmd" | "data" => Holds::Text,
            _ if has_arguments => Holds::argument(name)?,
            _ => return None,
        };
        let (value, bytes) = if let Some(quoted) = text.strip_prefix('"') {
            let inside = quoted.get(..quoted.find('"')?)?;
            let value = text.get(..inside.len() + 2)?;
            (value, inside.as_bytes().to_vec())
        } else {
            let end = text.find(|c: char| !c.is_ascii_hexdigit());
            let value = text.get(..end.unwrap_or(text.len()))?;
            (value, from_hex(value).filter(|bytes| !bytes.is_empty())?)
        };
        let after = text.get(value.len()..)?;
        if after.starts_with(|c: char| c.is_ascii_alphanumeric()) {
            return None;
        }
        let before = word.get(..word.len() - text.len())?;
        Some(Self {
            before,
            holds,
            value,
            bytes,
            after,
        })
    }

    fn is_quoted(&self) -> bool {
        self.value.starts_with('"')
    }

    /// `found` as the field had its value. A mask has nothing in it that needs hex.
    fn written(&self, found: &[u8]) -> String {
        if self.is_quoted() {
            format!("\"{}\"", String::from_utf8_lossy(found))
        } else {
            to_hex(found).to_ascii_uppercase()
        }
    }
}

impl Holds {
    /// What the argument called `name` holds, such as `a1`, or `a1[0]` for part of a long one.
    fn argument(name: &str) -> Option<Self> {
        let number = name.strip_prefix('a')?;
        let number = number.split_once('[').map_or(number, |(number, _)| number);
        let is_number = !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit());
        is_number.then_some(if number == "0" {
            Self::Program
        } else {
            Self::Argument
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use serde_json::json;

    use super::super::{Scrubbers, Tally, Work};
    use super::*;
    use crate::config::{ScrubModeSection, ScrubSection};

    /// Split so secret scanners of this repo pass it over.
    const PAT: &str = concat!("ghp_", "R2b9Kq7LmX4vT8zW1nY6pC3sD5fG0hJ2kQ9w");
    const TOKEN: &str = "[GITHUB_PAT_REDACTED]";
    const FIELD: &str = "[CREDENTIAL_FIELD_REDACTED]";

    fn hex(text: &str) -> String {
        to_hex(text.as_bytes()).to_ascii_uppercase()
    }

    /// `line` after a scrub in `mode`, and how many finds it masked or observed.
    fn scrubbed(section: &ScrubSection, mode: ScrubModeSection, line: &str) -> (String, u64) {
        let tally = Arc::new(Tally::default());
        let scrubbers = Scrubbers::new(section, None, Arc::clone(&tally)).unwrap();
        let mut event = json!({ "message": line });
        scrubbers.scrub(mode, &mut event, &mut Work::default(), None);
        let rows = tally.rows();
        let found = rows
            .iter()
            .filter(|row| matches!(row.kind, "redacted" | "observed"));
        let found = found.map(|row| row.count).sum();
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
        for head in ["type=PROCTITLE msg=audit(1.0:2): ", "PROCTITLE ", ""] {
            let line = |value| format!("{head}proctitle={}", title(value));
            assert_eq!(enforce(&line("hunter2")), line(FIELD));
        }
    }

    #[test]
    fn a_record_with_no_secret_goes_byte_for_byte() {
        for line in [
            "type=EXECVE msg=audit(1.0:2): argc=2 a0=\"passwd\" a1=\"alice\"",
            "type=EXECVE msg=audit(1.0:2): argc=2 a0=\"echo\" a1=6869207468657265",
            // Parts of a long argument, an odd length, a word that only starts as hex, no value.
            "type=EXECVE msg=audit(1.0:2): a1_len=9000 a1[0]=6869 a1[1]=\"there\"",
            "type=EXECVE msg=audit(1.0:2): argc=4 a0=686 a1=68xy a2= a3=\"open",
            "type=SYSCALL msg=audit(1.0:2): arch=c000003e a0=7ffd1c a1=0 key=\"T1078_x\"",
            "type=PROCTITLE msg=audit(1.0:2): proctitle=\"/usr/sbin/sshd\"",
            "type=PROCTITLE msg=audit(1.0:2): proctitle=737368643A20616C696365205B707269765D",
            "GET /run?cmd=6869 data=\"\"  two  spaces \n",
        ] {
            for mode in [ScrubModeSection::Enforce, ScrubModeSection::Observe] {
                let (sent, found) = scrubbed(&ScrubSection::default(), mode, line);
                assert_eq!((sent.as_str(), found), (line, 0));
            }
        }
    }

    #[test]
    fn observe_counts_each_find_once_and_an_excepted_message_is_left_alone() {
        let observe = ScrubModeSection::Observe;
        let line = format!(
            "type=EXECVE msg=audit(1.0:2): a0=\"git\" a1=\"{PAT}\" a2=\"--password\" a3=\"x1y2\""
        );
        let section = ScrubSection::default();
        assert_eq!(scrubbed(&section, observe, &line), (line.clone(), 2));
        let section = ScrubSection {
            except_fields: vec!["event.message".to_owned()],
            ..ScrubSection::default()
        };
        let enforce = ScrubModeSection::Enforce;
        assert_eq!(scrubbed(&section, enforce, &line), (line.clone(), 0));
    }
}

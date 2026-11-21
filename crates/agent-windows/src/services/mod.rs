// Project:   hyperi-agent
// File:      crates/agent-windows/src/services/mod.rs
// Purpose:   The Windows services the catalogue finds, and what each one reads from the host
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The Windows services the catalogue finds.
//!
//! Each service answers the three discovery steps from the host: is it registered, where is its
//! config, and which logs does that config name. What the host holds is read through
//! [`Machine`], so the parsing and the choices between logs run on any OS against fixtures,
//! and only the registry reader touches Windows. A service with a definition in
//! `catalogue/windows/` is found by the core's engine, with the handler its definition names
//! where data cannot read the logs.

use std::sync::Arc;

use agent_core::catalogue::{Catalogue, Handler, Handlers};
use agent_core::config::{ConfigError, FileSection, SourceSection};
use agent_core::discover::{LogSource, Service};

pub mod iis;
#[cfg(windows)]
mod registry;

#[cfg(windows)]
pub use registry::RegistryMachine;

/// What a service's discovery reads from the host.
pub use agent_core::catalogue::Probe as Machine;
/// `%NAME%` replaced by `env`.
pub use agent_core::catalogue::expand_percent as expand;

/// Every Windows service `catalogue` holds, in its order.
///
/// # Errors
///
/// A definition names a handler this build does not have.
pub fn catalogue(
    catalogue: &Catalogue,
    machine: &Arc<dyn Machine>,
) -> Result<Vec<Arc<dyn Service>>, ConfigError> {
    let handlers: Handlers = [("iis", Arc::new(iis::IisLogs) as Arc<dyn Handler>)].into();
    catalogue.services("windows", Vec::new(), machine, &handlers)
}

/// A drive path or a UNC path.
#[must_use]
pub fn is_absolute(path: &str) -> bool {
    let bytes = path.as_bytes();
    path.starts_with(r"\\")
        || (bytes.len() > 2
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && (bytes[2] == b'\\' || bytes[2] == b'/'))
}

/// `dir` and `tail` joined with a backslash.
#[must_use]
pub fn join(dir: &str, tail: &str) -> String {
    format!("{}\\{tail}", dir.trim_end_matches(['\\', '/']))
}

/// A directory from the registry or a config, expanded, and refused unless absolute.
pub(crate) fn absolute_dir(
    raw: &str,
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<String, String> {
    let dir = expand(raw.trim(), env)?;
    if is_absolute(&dir) {
        Ok(dir)
    } else {
        Err(format!("`{dir}` is not an absolute path"))
    }
}

/// A source reading `patterns`, which discovery names.
pub(crate) fn file_log(part: &str, patterns: Vec<String>) -> LogSource {
    LogSource {
        part: part.to_owned(),
        section: SourceSection::File(FileSection::new("", patterns)),
    }
}

/// A text file's characters: UTF-16 by its byte order mark, otherwise UTF-8.
#[must_use]
pub fn decode_text(bytes: &[u8]) -> String {
    let units = |rest: &[u8], little: bool| -> Vec<u16> {
        rest.as_chunks::<2>()
            .0
            .iter()
            .map(|pair| {
                if little {
                    u16::from_le_bytes(*pair)
                } else {
                    u16::from_be_bytes(*pair)
                }
            })
            .collect()
    };
    match bytes {
        [0xFF, 0xFE, rest @ ..] => String::from_utf16_lossy(&units(rest, true)),
        [0xFE, 0xFF, rest @ ..] => String::from_utf16_lossy(&units(rest, false)),
        [0xEF, 0xBB, 0xBF, rest @ ..] => String::from_utf8_lossy(rest).into_owned(),
        _ => String::from_utf8_lossy(bytes).into_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(name: &str) -> Option<String> {
        match name.to_ascii_lowercase().as_str() {
            "systemdrive" => Some("C:".into()),
            "systemroot" => Some(r"C:\Windows".into()),
            _ => None,
        }
    }

    #[test]
    fn expand_replaces_known_variables_and_names_an_unknown_one() {
        let cases: [(&str, Result<&str, &str>); 6] = [
            (r"%SystemDrive%\inetpub", Ok(r"C:\inetpub")),
            (r"%systemroot%\System32", Ok(r"C:\Windows\System32")),
            (r"D:\logs", Ok(r"D:\logs")),
            (r"D:\100%", Ok(r"D:\100%")),
            (r"D:\a%%b", Ok(r"D:\a%b")),
            (r"%Nope%\x", Err("%Nope% is not set")),
        ];
        for (raw, want) in cases {
            let want = want.map(str::to_owned).map_err(str::to_owned);
            assert_eq!(expand(raw, &env), want, "{raw}");
        }
    }

    #[test]
    fn absolute_means_a_drive_or_unc_path() {
        for (path, want) in [
            (r"C:\logs", true),
            (r"c:/logs", true),
            (r"\\server\share", true),
            ("logs", false),
            (r"\logs", false),
            ("C:logs", false),
            ("", false),
        ] {
            assert_eq!(is_absolute(path), want, "{path}");
        }
    }

    #[test]
    fn a_trailing_slash_is_dropped_before_a_join() {
        assert_eq!(join(r"D:\logs\", "x.log"), r"D:\logs\x.log");
        assert_eq!(join(r"D:\logs/", "x.log"), r"D:\logs\x.log");
    }

    #[test]
    fn text_is_decoded_by_its_byte_order_mark() {
        let utf16: Vec<u8> = [0xFF, 0xFE]
            .into_iter()
            .chain("hi".encode_utf16().flat_map(u16::to_le_bytes))
            .collect();
        assert_eq!(decode_text(&utf16), "hi");
        assert_eq!(decode_text(b"\xEF\xBB\xBFhi"), "hi");
        assert_eq!(decode_text(b"hi"), "hi");
    }
}

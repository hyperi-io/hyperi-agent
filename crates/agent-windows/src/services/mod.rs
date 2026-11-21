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
//! and only the registry reader touches Windows.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use agent_core::config::{FileSection, SourceSection, StartSection, WindowsEventLogSection};
use agent_core::discover::{Installed, LogSource, Service};

pub mod adcs;
pub mod adfs;
pub mod dhcp;
pub mod exchange;
pub mod iis;
pub mod mssql;
pub mod nps;
#[cfg(windows)]
mod registry;

#[cfg(windows)]
pub use registry::RegistryMachine;

/// What a service's discovery reads from the host. Registry keys are under `HKEY_LOCAL_MACHINE`
/// and written with backslashes, and names and keys match without regard to case.
pub trait Machine: Send + Sync {
    /// Whether the registry key exists.
    fn key_exists(&self, key: &str) -> bool;

    /// A string value, not expanded. `None` for a missing key or value, or another type.
    fn string(&self, key: &str, name: &str) -> Option<String>;

    /// A `DWORD` value. `None` for a missing key or value, or another type.
    fn dword(&self, key: &str, name: &str) -> Option<u32>;

    /// Every string value of a key. `None` when the key is missing.
    fn string_values(&self, key: &str) -> Option<Vec<(String, String)>>;

    /// An environment variable of the agent's process.
    fn var(&self, name: &str) -> Option<String>;

    /// Whether a file or folder exists.
    fn exists(&self, path: &Path) -> bool;

    /// A text file, decoded by its byte order mark.
    ///
    /// # Errors
    ///
    /// Why the file could not be read.
    fn read_text(&self, path: &Path) -> Result<String, String>;
}

/// Every Windows catalogue service, in catalogue order.
#[must_use]
pub fn catalogue(machine: &Arc<dyn Machine>) -> Vec<Arc<dyn Service>> {
    vec![
        Arc::new(iis::Iis::new(Arc::clone(machine))),
        Arc::new(mssql::SqlServer::new(Arc::clone(machine))),
        Arc::new(adcs::AdCs::new(Arc::clone(machine))),
        Arc::new(adfs::AdFs::new(Arc::clone(machine))),
        Arc::new(dhcp::Dhcp::new(Arc::clone(machine))),
        Arc::new(nps::Nps::new(Arc::clone(machine))),
        Arc::new(exchange::Exchange::new(Arc::clone(machine))),
    ]
}

/// `%NAME%` replaced by `env`.
///
/// # Errors
///
/// Names the first variable `env` does not know.
pub fn expand(raw: &str, env: &dyn Fn(&str) -> Option<String>) -> Result<String, String> {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let Some(end) = after.find('%') else {
            out.push_str(&rest[start..]);
            return Ok(out);
        };
        let name = &after[..end];
        if name.is_empty() {
            out.push('%');
        } else {
            out.push_str(&env(name).ok_or_else(|| format!("%{name}% is not set"))?);
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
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

/// `text` as a literal in a glob, so a folder named `[old]` is not read as a character class.
#[must_use]
pub fn escape_glob(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '*' | '?' | '[' => {
                out.push('[');
                out.push(c);
                out.push(']');
            }
            c => out.push(c),
        }
    }
    out
}

/// The registry key of a service, under `HKLM`.
#[must_use]
pub fn service_key(name: &str) -> String {
    format!(r"SYSTEM\CurrentControlSet\Services\{name}")
}

/// The one copy of a service the host registers under `name`.
pub(crate) fn registered_service(
    machine: &dyn Machine,
    name: &str,
) -> Result<Vec<Installed>, String> {
    let key = service_key(name);
    if machine.key_exists(&key) {
        Ok(vec![Installed {
            instance: None,
            detail: format!("service {name} is registered in HKLM\\{key}"),
        }])
    } else {
        Err(format!("no service {name}: HKLM\\{key} is absent"))
    }
}

/// A config that is a registry key, shown as `HKLM\<key>`.
pub(crate) fn registry_config(key: &str) -> PathBuf {
    PathBuf::from(format!("HKLM\\{key}"))
}

/// The registry key a [`registry_config`] names.
pub(crate) fn key_of(config: &Path, id: &str) -> Result<String, String> {
    config
        .to_str()
        .and_then(|text| text.strip_prefix("HKLM\\"))
        .map(str::to_owned)
        .ok_or_else(|| {
            format!(
                "{} is a file, and this service's config is a registry key: set \
                 discover.overrides.{id}.paths to name its logs",
                config.display()
            )
        })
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
pub(crate) fn file_log(part: &'static str, patterns: Vec<String>) -> LogSource {
    LogSource {
        part,
        section: SourceSection::File(FileSection::new("", patterns)),
    }
}

/// A source reading one Event Log channel, narrowed by `xpath`.
pub(crate) fn channel_log(
    part: &'static str,
    channel: &str,
    xpath: Option<&str>,
    optional: bool,
) -> LogSource {
    LogSource {
        part,
        section: SourceSection::WindowsEventLog(WindowsEventLogSection {
            name: String::new(),
            channel: Some(channel.to_owned()),
            query: xpath.map(str::to_owned),
            query_list: None,
            optional_channels: if optional {
                vec![channel.to_owned()]
            } else {
                Vec::new()
            },
            start: StartSection::default(),
        }),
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
    fn a_glob_special_in_a_folder_name_is_escaped_and_a_trailing_slash_dropped() {
        assert_eq!(escape_glob(r"D:\[old]\a*b?"), r"D:\[[]old]\a[*]b[?]");
        assert_eq!(join(r"D:\logs\", "x.log"), r"D:\logs\x.log");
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

    #[test]
    fn a_file_config_is_refused_for_a_registry_service() {
        assert_eq!(key_of(&registry_config(r"A\B"), "x").as_deref(), Ok(r"A\B"));
        let why = key_of(Path::new(r"C:\x.conf"), "dhcp").unwrap_err();
        assert!(why.contains("discover.overrides.dhcp.paths"), "{why}");
    }
}

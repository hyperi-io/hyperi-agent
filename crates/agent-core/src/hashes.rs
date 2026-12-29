// Project:   hyperi-agent
// File:      crates/agent-core/src/hashes.rs
// Purpose:   SHA-256 of the running config and binary, for the start record and heartbeat
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! SHA-256 of the running config and binary, for the start record and the heartbeat.
//!
//! The config hash covers the config as loaded, written out with its keys in order, so
//! whitespace, comments and key order in the file don't change it. The `log` section is left
//! out, because a reload that changes only the log level keeps the running pipeline and its
//! heartbeat. Credentials, header values and the user info of a URL are replaced before
//! hashing: a hash of a short password is one an observer of the heartbeat could test guesses
//! against. A rotated credential therefore leaves the hash alone. Service definition files the
//! config points at aren't covered.

use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::config::AgentConfig;
use crate::http_sink::without_userinfo;

/// Stands in for a credential in the text that is hashed.
const SECRET: &str = "<secret>";

/// Where the binary's hash is kept once [`set_binary`] has computed it.
static BINARY: OnceLock<String> = OnceLock::new();

/// What the heartbeat and the start record say is running.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Hashes {
    config: Option<String>,
    binary: Option<String>,
}

impl Hashes {
    /// Hashes already worked out: the config's and the binary's.
    #[must_use]
    pub const fn new(config: Option<String>, binary: Option<String>) -> Self {
        Self { config, binary }
    }

    /// The hash of `config`, and of the binary when [`set_binary`] has run.
    #[must_use]
    pub fn of(config: &AgentConfig) -> Self {
        Self::new(config_hash(config), BINARY.get().cloned())
    }

    /// The running binary's hash, when it is known.
    #[must_use]
    pub fn binary(&self) -> Option<&str> {
        self.binary.as_deref()
    }

    /// Adds `config_hash` and `binary_hash` to `event`, for each one that is known.
    pub fn add_to(&self, event: &mut Value) {
        for (key, hash) in [("config_hash", &self.config), ("binary_hash", &self.binary)] {
            if let Some(hash) = hash {
                event[key] = hash.as_str().into();
            }
        }
    }
}

/// Hashes the running binary and keeps the result for [`Hashes::of`]. Reads the file, so call
/// it from a blocking thread, once, at start.
///
/// # Errors
///
/// Returns the error that stopped the binary being read.
pub fn set_binary() -> io::Result<()> {
    let hash = file_hash(&running_binary()?)?;
    let _ = BINARY.set(hash);
    Ok(())
}

/// Linux names the running image through `/proc/self/exe`, which still reads it after a
/// package upgrade has replaced the file on disk.
fn running_binary() -> io::Result<PathBuf> {
    if cfg!(target_os = "linux") {
        Ok(PathBuf::from("/proc/self/exe"))
    } else {
        std::env::current_exe()
    }
}

/// The hex SHA-256 of the file at `path`.
///
/// # Errors
///
/// Returns the error that stopped the file being read.
pub fn file_hash(path: &Path) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; 64 << 10];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            let digest = hasher.finalize();
            return Ok(hex(&digest[..]));
        }
        hasher.update(&buffer[..read]);
    }
}

/// The hex SHA-256 of `path` as spelled, for a file name that stands for it.
#[must_use]
pub fn path_hash(path: &Path) -> String {
    let digest = Sha256::digest(path.as_os_str().as_encoded_bytes());
    hex(&digest[..])
}

/// The hex SHA-256 of `config` as loaded, without its `log` section and with its credentials
/// replaced. None when it can't be written out.
#[must_use]
pub fn config_hash(config: &AgentConfig) -> Option<String> {
    let mut value = serde_json::to_value(config).ok()?;
    value.as_object_mut()?.remove("log");
    redact(&mut value);
    Some(value_hash(&value))
}

/// The hex SHA-256 of `value` as JSON with its keys in order.
pub(crate) fn value_hash(value: &Value) -> String {
    let mut canonical = String::new();
    write_canonical(value, &mut canonical);
    text_hash(&canonical)
}

/// The hex SHA-256 of `text`.
pub(crate) fn text_hash(text: &str) -> String {
    hex(&Sha256::digest(text.as_bytes())[..])
}

fn hex(digest: &[u8]) -> String {
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

/// Replaces passwords, tokens, header values and URL user info.
fn redact(value: &mut Value) {
    match value {
        Value::Object(map) => {
            for (key, child) in map.iter_mut() {
                match (key.as_str(), child) {
                    ("password" | "token", Value::String(secret)) => {
                        *secret = SECRET.into();
                    }
                    ("header_files", Value::Object(files)) => {
                        let prefixes = files.values_mut().filter_map(|one| one.get_mut("prefix"));
                        prefixes.for_each(|prefix| *prefix = SECRET.into());
                    }
                    ("headers", Value::Object(headers)) => {
                        headers.values_mut().for_each(|v| *v = SECRET.into());
                    }
                    ("url" | "endpoint" | "proxy", Value::String(url)) => {
                        *url = without_userinfo(url);
                    }
                    (_, child) => redact(child),
                }
            }
        }
        Value::Array(items) => items.iter_mut().for_each(redact),
        _ => {}
    }
}

/// JSON with every object's keys in sorted order, whatever order the map held them in.
fn write_canonical(value: &Value, out: &mut String) {
    match value {
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by_key(|(key, _)| *key);
            out.push('{');
            for (n, (key, child)) in entries.into_iter().enumerate() {
                if n > 0 {
                    out.push(',');
                }
                out.push_str(&Value::from(key.as_str()).to_string());
                out.push(':');
                write_canonical(child, out);
            }
            out.push('}');
        }
        Value::Array(items) => {
            out.push('[');
            for (n, child) in items.iter().enumerate() {
                if n > 0 {
                    out.push(',');
                }
                write_canonical(child, out);
            }
            out.push(']');
        }
        other => out.push_str(&other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn canonical(json: &str) -> String {
        let value: Value = serde_json::from_str(json).unwrap();
        let mut out = String::new();
        write_canonical(&value, &mut out);
        out
    }

    #[test]
    fn the_canonical_form_orders_keys_at_every_depth() {
        assert_eq!(
            canonical(r#"{"b": [ {"y": 1, "x": "q\"r"}, 2 ], "a": null}"#),
            r#"{"a":null,"b":[{"x":"q\"r","y":1},2]}"#
        );
        assert_eq!(
            canonical(r#"{"a":1,"b":2}"#),
            canonical(r#"{ "b" : 2, "a" : 1 }"#)
        );
    }

    #[test]
    fn credentials_are_replaced_wherever_they_sit() {
        let mut value: Value = serde_json::json!({
            "sink": { "type": "routes", "routes": [{
                "url": "https://user:pw@hub.example/in",
                "endpoint": "https://otlpuser:otlppw@collector.example:4317",
                "auth": { "type": "bearer", "token": "tok-1" },
                "headers": { "X-Api-Key": "key-1" },
                "header_files": { "X-Other": { "path": "/run/other", "prefix": "Key key-2" } },
                "proxy": "http://pxuser:pxpass@proxy.example:3128",
            }, {
                "auth": { "type": "basic", "username": "bob", "password": "basicpw" },
                "proxy": "pxuser:barepx@bare.example:3128",
            }]},
            "other": { "password": null, "name": "kept", "prefix": "east" },
        });
        redact(&mut value);
        let text = value.to_string();
        for fake in [
            "user:pw", "otlppw", "tok-1", "key-1", "key-2", "pxpass", "basicpw", "barepx",
        ] {
            assert!(!text.contains(fake), "{fake} survived: {text}");
        }
        for kept in [
            "hub.example/in",
            "collector.example:4317",
            "X-Api-Key",
            "proxy.example",
            "/run/other",
            "kept",
            "east",
        ] {
            assert!(text.contains(kept), "{kept} was lost: {text}");
        }
    }

    #[test]
    fn a_config_hash_follows_the_config_and_not_its_credentials_layout_or_log_level() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.yaml");
        let hash = |text: &str| {
            std::fs::write(&path, text).unwrap();
            config_hash(&AgentConfig::load(&path).unwrap()).unwrap()
        };
        let config = |url: &str, secret: &str, log: &str| {
            format!(
                "log: {{ level: {log} }}\nsources:\n  - {{ type: file, name: logs, paths: ['/x/*.log'] }}\n\
                 sink:\n  type: http\n  headers: {{ X-Api-Key: '{secret}' }}\n  endpoints:\n    \
                 - url: '{url}'\n    - url: 'https://hub.example/b'\n      \
                 auth: {{ type: bearer, token: '{secret}' }}\n"
            )
        };
        let base = hash(&config("https://u:one@hub.example/in", "tok-one", "info"));
        assert_eq!(base.len(), 64);
        let same = [
            (
                "another credential",
                config("https://u:one@hub.example/in", "tok-two", "info"),
            ),
            (
                "another URL password",
                config("https://u:two@hub.example/in", "tok-one", "info"),
            ),
            (
                "another log level",
                config("https://u:one@hub.example/in", "tok-one", "debug"),
            ),
            (
                "a comment",
                format!(
                    "# note\n{}",
                    config("https://u:one@hub.example/in", "tok-one", "info")
                ),
            ),
        ];
        for (what, text) in same {
            assert_eq!(hash(&text), base, "{what}");
        }
        let other = hash(&config("https://u:one@other.example/in", "tok-one", "info"));
        assert_ne!(other, base, "another host");
    }

    #[test]
    fn a_file_hashes_to_its_sha256_in_hex() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("bin");
        std::fs::write(&file, b"abc").unwrap();
        assert_eq!(
            file_hash(&file).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        std::fs::write(&file, vec![7_u8; 200_000]).unwrap();
        assert_eq!(file_hash(&file).unwrap().len(), 64, "past one buffer");
        assert!(file_hash(&dir.path().join("none")).is_err());
    }

    #[test]
    fn the_running_binary_hashes() {
        let hash = file_hash(&running_binary().unwrap()).unwrap();
        assert!(hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()));
    }
}

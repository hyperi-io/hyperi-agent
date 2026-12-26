// Project:   hyperi-agent
// File:      crates/agent-core/src/checks/defaults.rs
// Purpose:   What a stock OS's TLS libraries use, and the facts on an OS target
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! What a stock OS's TLS libraries use, and the facts on a target of [`Kind::Os`].

use std::collections::BTreeMap;

use serde::Deserialize;

use super::facts::{Fact, Found, Kind, Method, Target, TargetId, Unreadable};
use super::{Axis, Version};

/// What an OS target is checked on, each with its check.
pub const OS_CHECKS: [(Axis, &str); 4] = [
    (Axis::Versions, "tls.versions"),
    (Axis::Ciphers, "tls.ciphers"),
    (Axis::Groups, "tls.groups"),
    (Axis::Signatures, "tls.signatures"),
];

/// The measured defaults in `compliance/defaults`, by OS.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct Defaults(BTreeMap<String, Os>);

#[derive(Debug, Clone, Deserialize)]
struct Os {
    targets: BTreeMap<String, Rows>,
}

/// The rows of one library, by what tells them apart.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "by", rename_all = "snake_case")]
enum Rows {
    /// The OS's exact version.
    Os { rows: BTreeMap<String, Row> },
    /// The library's own exact version.
    Library { rows: BTreeMap<String, Row> },
    /// The distribution, both versions and the library's config.
    Host { rows: Vec<HostRow> },
}

#[derive(Debug, Clone, Deserialize)]
struct HostRow {
    os: Vec<String>,
    version: String,
    library: String,
    config: Vec<String>,
    #[serde(flatten)]
    row: Row,
}

/// What one version uses with nothing set.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct Row {
    versions: Vec<String>,
    ciphers: Vec<String>,
    groups: Vec<String>,
    signatures: Vec<String>,
}

impl Row {
    fn get(&self, axis: Axis) -> &[String] {
        match axis {
            Axis::Versions => &self.versions,
            Axis::Ciphers => &self.ciphers,
            Axis::Groups => &self.groups,
            Axis::Signatures => &self.signatures,
            Axis::Certificates => &[],
        }
    }
}

impl Defaults {
    /// What `target` uses on `os`, by the exact version its rows go by.
    #[must_use]
    pub fn row(&self, os: &str, target: &TargetId, of_os: &str, of_library: &str) -> Option<&Row> {
        match self.0.get(os)?.targets.get(target.as_str())? {
            Rows::Os { rows } => rows.get(of_os),
            Rows::Library { rows } => rows.get(of_library),
            Rows::Host { .. } => None,
        }
    }

    /// What `target` uses on a Linux distribution, whose `ID` is `os` and `VERSION_ID` is
    /// `of_os`. The row's versions fit the host's, and `is_same` takes the config lines it was
    /// measured with.
    pub fn host_row(
        &self,
        target: &TargetId,
        os: &str,
        of_os: &str,
        of_library: &str,
        is_same: impl Fn(&[String]) -> bool,
    ) -> Option<&Row> {
        let Rows::Host { rows } = self.0.get("linux")?.targets.get(target.as_str())? else {
            return None;
        };
        let row = rows.iter().find(|row| {
            row.os.iter().any(|id| id == os)
                && starts_with(of_os, &row.version)
                && starts_with(plain(of_library), plain(&row.library))
                && is_same(&row.config)
        });
        row.map(|found| &found.row)
    }
}

/// A library's version without the letter of a patch, as in 1.1.1k.
fn plain(version: &str) -> &str {
    version.trim_end_matches(|c: char| c.is_ascii_alphabetic())
}

/// The version of a library, whose patches can have a letter.
#[must_use]
pub fn library_version(text: &str) -> Option<Version> {
    Version::new(plain(text))
}

/// Whether `version` starts with the numbers of `row`, as 9.9 does with 9.
fn starts_with(version: &str, row: &str) -> bool {
    let numbers = |text: &str| {
        let numbers = text.split('.').map(|part| part.parse::<u32>().ok());
        numbers.collect::<Option<Vec<_>>>()
    };
    let of_row = numbers(row);
    of_row.is_some_and(|row| numbers(version).is_some_and(|version| version.starts_with(&row)))
}

/// The target `id`, by the name `os_targets` gives it.
#[must_use]
pub fn os_target(id: &str, os_targets: &BTreeMap<String, String>) -> Option<Target> {
    let name = os_targets.get(id)?.clone();
    Some(Target::new(TargetId::new(id)?, name, Kind::Os))
}

/// What `row` has for `axis`, or that it is not set where there is no row.
#[must_use]
pub fn default_of(row: Option<&Row>, axis: Axis) -> Found {
    row.map_or(Found::Unreadable(Unreadable::NotSet), |row| {
        Found::Values(row.get(axis).to_vec())
    })
}

/// A fact for each of `target`'s checks, on what `found` gives for it.
pub fn os_facts(target: &Target, method: Method, found: impl Fn(Axis) -> Found) -> Vec<Fact> {
    OS_CHECKS
        .iter()
        .map(|(axis, check)| Fact::new(target.clone(), *check, method, found(*axis)))
        .collect()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn a_linux_row_fits_later_patches_with_the_same_config() {
        let row = |os: &[&str], version: &str, library: &str, config: &[&str], group: &str| {
            json!({
                "os": os, "version": version, "library": library, "config": config,
                "build": "x", "versions": [], "ciphers": [], "groups": [group], "signatures": [],
            })
        };
        let rows = [
            row(&["rhel", "rocky"], "9", "3.5", &["a = 1"], "policy"),
            row(&["rhel", "rocky"], "9", "3.5", &[], "bare"),
            row(&["ubuntu"], "24.04", "1.1.1", &[], "old"),
        ];
        let table = json!({"linux": {"targets": {"os-openssl": {"by": "host", "rows": rows}}}});
        let defaults: Defaults = serde_json::from_value(table).unwrap();
        let openssl = TargetId::new("os-openssl").unwrap();
        for (os, version, library, config, expected) in [
            ("rocky", "9.9", "3.5.10", &["a = 1"][..], Some("policy")),
            ("rhel", "9", "3.5", &[], Some("bare")),
            ("rocky", "9.9", "3.5.10", &["a = 2"], None),
            ("rocky", "10.3", "3.5.10", &[], None),
            ("rocky", "90", "3.5.10", &[], None),
            ("rocky", "9.9", "3.50", &[], None),
            ("rocky", "9.9", "", &[], None),
            ("rocky", "", "3.5.10", &[], None),
            ("debian", "9.9", "3.5.10", &[], None),
            ("ubuntu", "24.04", "1.1.1w", &[], Some("old")),
            ("ubuntu", "24.10", "1.1.1w", &[], None),
            ("ubuntu", "24.04beta", "1.1.1w", &[], None),
        ] {
            let found = defaults.host_row(&openssl, os, version, library, |row| row == config);
            let group = found.map(|row| row.groups[0].as_str());
            assert_eq!(group, expected, "{os} {version} {library} {config:?}");
        }
        assert_eq!(defaults.row("linux", &openssl, "9", "3.5"), None);
    }
}

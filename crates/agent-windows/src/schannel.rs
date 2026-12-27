// Project:   hyperi-agent
// File:      crates/agent-windows/src/schannel.rs
// Purpose:   What Windows' own TLS stack is set to use
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! What Schannel, Windows' own TLS stack, is set to use, from the registry. What is set nowhere
//! follows Microsoft's table of protocol defaults.

use std::collections::BTreeMap;

use agent_core::checks::defaults::os_target;
use agent_core::checks::facts::{End, Fact, Found, Method, Target, Unreadable};

const SCHANNEL: &str = r"SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL";
/// The suites and curves a group policy sets, which win over the host's own.
const POLICY: &str = r"SOFTWARE\Policies\Microsoft\Cryptography\Configuration\SSL\00010002";
const SUITES: &str =
    r"SYSTEM\CurrentControlSet\Control\Cryptography\Configuration\Local\SSL\00010002";
const SIGNATURES: &str =
    r"SYSTEM\CurrentControlSet\Control\Cryptography\Configuration\Local\SSL\00010003";
/// Every suite this build has.
const PROVIDER: &str = r"SYSTEM\CurrentControlSet\Control\Cryptography\Providers\Microsoft SSL Protocol Provider\UM\00010002";
const WINDOWS: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";

/// Each version and its key, newest first.
const PROTOCOLS: [(&str, &str); 6] = [
    ("TLSv1.3", "TLS 1.3"),
    ("TLSv1.2", "TLS 1.2"),
    ("TLSv1.1", "TLS 1.1"),
    ("TLSv1.0", "TLS 1.0"),
    ("SSLv3", "SSL 3.0"),
    ("SSLv2", "SSL 2.0"),
];
/// Windows 10 1607 and Server 2016, the first build with SSL 3.0 off and no SSL 2.0.
const SSL_3_OFF: u32 = 14393;
/// The first build with TLS 1.3, Server 2022.
const HAS_1_3: u32 = 20348;
/// The last build whose TLS 1.0 and 1.1 are known to be on, by a handshake with Windows 11's
/// Schannel on its defaults.
const HAD_1_0: u32 = 26300;

/// What a registry value holds.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Data {
    Number(u32),
    /// A list, or a text with commas, which is how a policy writes one.
    Names(Vec<String>),
}

/// Reads a value under `HKEY_LOCAL_MACHINE`, by its key and name. None where it is not there.
type Read<'a> = &'a dyn Fn(&str, &str) -> Result<Option<Data>, Unreadable>;

fn number(read: Read<'_>, key: &str, name: &str) -> Result<Option<u32>, Unreadable> {
    match read(key, name)? {
        None => Ok(None),
        Some(Data::Number(number)) => Ok(Some(number)),
        Some(Data::Names(_)) => Err(Unreadable::Error),
    }
}

fn names(read: Read<'_>, key: &str, name: &str) -> Result<Option<Vec<String>>, Unreadable> {
    match read(key, name)? {
        None => Ok(None),
        Some(Data::Names(names)) => Ok(Some(names)),
        Some(Data::Number(_)) => Err(Unreadable::Error),
    }
}

/// The facts on Schannel. A server and a client have versions of their own, and share the rest.
fn facts(os_targets: &BTreeMap<String, String>, read: Read<'_>) -> Vec<Fact> {
    let Some(mut target) = os_target("os-schannel", os_targets) else {
        return Vec::new();
    };
    let build = names(read, WINDOWS, "CurrentBuildNumber").and_then(|text| {
        let build = text.and_then(|text| match text.as_slice() {
            [build] => build.parse().ok(),
            _ => None,
        });
        build.ok_or(Unreadable::Error)
    });
    if let Ok(build) = build {
        let update = number(read, WINDOWS, "UBR").ok().flatten();
        let update = update.map_or_else(String::new, |update| format!(".{update}"));
        target.version = format!("10.0.{build}{update}");
    }
    target.path = format!(r"HKLM\{SCHANNEL}");

    let mut facts = Vec::new();
    for (role, side) in [(End::Server, "Server"), (End::Client, "Client")] {
        let mut target = target.clone();
        target.role = Some(role);
        facts.extend(versions(&target, read, side, build));
    }
    let suites = |name| match names(read, POLICY, name) {
        Ok(None) => names(read, SUITES, name),
        set => set,
    };
    for (check, set) in [
        ("tls.ciphers", suites("Functions")),
        ("tls.groups", suites("EccCurves")),
        ("tls.signatures", names(read, SIGNATURES, "Functions")),
    ] {
        let found = match set {
            Ok(Some(names)) => Found::Values(names),
            Ok(None) => Found::Unreadable(Unreadable::NotSet),
            Err(why) => Found::Unreadable(why),
        };
        let mut fact = Fact::new(target.clone(), check, Method::Registry, found);
        let mut unread = None;
        if check == "tls.ciphers" {
            // A suite that is listed may not be one this build has.
            match names(read, PROVIDER, "Functions") {
                Ok(None) if matches!(fact.found, Found::Values(_)) => {
                    unread = Some(Found::Unreadable(Unreadable::NotSet));
                }
                Ok(all) => fact.available = all,
                Err(why) => unread = Some(Found::Unreadable(why)),
            }
        }
        facts.push(fact);
        facts.extend(unread.map(|found| Fact::new(target.clone(), check, Method::Registry, found)));
    }
    facts
}

/// The versions on for one side, and beside them that others are not known to be.
fn versions(
    target: &Target,
    read: Read<'_>,
    side: &str,
    build: Result<u32, Unreadable>,
) -> Vec<Fact> {
    let fact = |method, found| Fact::new(target.clone(), "tls.versions", method, found);
    let (mut on, mut unread, mut method) = (Vec::new(), None, Method::Default);
    for (version, key) in PROTOCOLS {
        let key = format!(r"{SCHANNEL}\Protocols\{key}\{side}");
        let set = number(read, &key, "Enabled")
            .and_then(|enabled| Ok((enabled, number(read, &key, "DisabledByDefault")?)));
        if set.is_ok_and(|(enabled, off)| enabled.or(off).is_some()) {
            method = Method::Registry;
        }
        match set.and_then(|(enabled, off)| is_on(version, build, enabled, off)) {
            Ok(true) => on.push(version.to_owned()),
            Ok(false) => {}
            Err(why) => {
                // A default nobody knows says less than a value that can't be read.
                if unread.is_none_or(|had| had == Unreadable::NotSet) {
                    unread = Some(why);
                }
            }
        }
    }
    let mut facts = Vec::new();
    if !on.is_empty() {
        let mut on = fact(method, Found::Values(on));
        on.available = build.ok().map(|build| {
            let versions = PROTOCOLS.into_iter().map(|(version, _)| version);
            let versions = versions.filter(|version| has(version, build));
            versions.map(str::to_owned).collect()
        });
        facts.push(on);
    } else if unread.is_none() {
        facts.push(fact(method, Found::Off));
    }
    if let Some(why) = unread {
        let method = if why == Unreadable::NotSet {
            Method::Default
        } else {
            Method::Registry
        };
        facts.push(fact(method, Found::Unreadable(why)));
    }
    facts
}

/// Whether `build` can use `version` at all, whatever its key says.
fn has(version: &str, build: u32) -> bool {
    match version {
        "TLSv1.3" => build >= HAS_1_3,
        "SSLv2" => build < SSL_3_OFF,
        _ => true,
    }
}

/// Whether `version` is on, given its two registry values, or why that is not known.
fn is_on(
    version: &str,
    build: Result<u32, Unreadable>,
    enabled: Option<u32>,
    off_by_default: Option<u32>,
) -> Result<bool, Unreadable> {
    if enabled == Some(0) || off_by_default.is_some_and(|off| off != 0) {
        return Ok(false);
    }
    let is_set = enabled.or(off_by_default).is_some();
    if is_set && !["TLSv1.3", "SSLv2"].contains(&version) {
        return Ok(true);
    }
    // No build has SSL 2.0 on by default.
    if !is_set && version == "SSLv2" {
        return Ok(false);
    }
    let build = build?;
    match version {
        "TLSv1.3" | "TLSv1.2" | "SSLv2" => Ok(has(version, build)),
        "TLSv1.1" | "TLSv1.0" if build <= HAD_1_0 => Ok(true),
        "SSLv3" => Ok(build < SSL_3_OFF),
        _ => Err(Unreadable::NotSet),
    }
}

#[cfg(windows)]
pub use host::os_facts;

#[cfg(windows)]
mod host {
    use agent_core::checks::facts::{Fact, Unreadable};

    use super::{BTreeMap, Data, facts};
    use crate::trusted_key::{self, value};

    /// The facts on this host's Schannel.
    pub fn os_facts(os_targets: &BTreeMap<String, String>) -> Vec<Fact> {
        facts(os_targets, &read)
    }

    fn read(path: &str, name: &str) -> Result<Option<Data>, Unreadable> {
        let texts = match value(path, name)? {
            None => return Ok(None),
            Some(trusted_key::Data::Number(number)) => return Ok(Some(Data::Number(number))),
            // No setting of Schannel's has this type.
            Some(trusted_key::Data::Long(_)) => return Err(Unreadable::Error),
            Some(trusted_key::Data::Text(text)) => vec![text],
            Some(trusted_key::Data::Texts(texts)) => texts,
        };
        let names = texts.iter().flat_map(|text| text.split(','));
        let names = names.map(|name| name.trim().to_owned());
        let names = names.filter(|name| !name.is_empty()).collect();
        Ok(Some(Data::Names(names)))
    }

    #[cfg(test)]
    mod tests {
        use agent_core::checks::Shared;
        use agent_core::checks::facts::Found;

        use super::*;

        #[test]
        fn a_stock_host_gives_every_check_a_value() {
            let facts = os_facts(&Shared::built_in().unwrap().os_targets);
            assert!(facts[0].target.version.starts_with("10.0."), "{facts:?}");
            for check in [
                "tls.versions",
                "tls.ciphers",
                "tls.groups",
                "tls.signatures",
            ] {
                let has_values =
                    |fact: &&Fact| matches!(&fact.found, Found::Values(v) if !v.is_empty());
                let fact = facts.iter().find(|fact| fact.check == check);
                assert!(fact.as_ref().is_some_and(has_values), "{check}: {fact:?}");
            }
            let suites = facts.iter().find(|fact| fact.check == "tls.ciphers");
            let suites = suites.and_then(|fact| fact.available.as_ref());
            assert!(suites.is_some_and(|suites| suites.len() > 10), "{suites:?}");
        }
    }
}

#[cfg(test)]
mod tests {
    use agent_core::checks::Shared;

    use super::*;

    /// What Schannel's facts are on `build`, with each of `set` as key, name and value.
    fn facts_with(build: &str, set: &[(&str, &str, Data)]) -> Vec<Fact> {
        let read = |key: &str, name: &str| {
            if (key, name) == (WINDOWS, "CurrentBuildNumber") {
                return Ok(Some(Data::Names(vec![build.to_owned()])));
            }
            let of_key = |(k, n, _): &&(&str, &str, Data)| key.ends_with(k) && *n == name;
            Ok(set.iter().find(of_key).map(|(.., data)| data.clone()))
        };
        facts(&Shared::built_in().unwrap().os_targets, &read)
    }

    fn list(names: &[&str]) -> Data {
        Data::Names(names.iter().map(|name| (*name).to_owned()).collect())
    }

    #[test]
    fn a_version_is_on_by_its_two_values_and_then_by_the_build() {
        let not_set = Found::Unreadable(Unreadable::NotSet);
        let error = Found::Unreadable(Unreadable::Error);
        let on = |versions: &str| Found::Values(versions.split(' ').map(str::to_owned).collect());
        let number = Data::Number;
        let (server_1_0, server_1_3) = (r"\TLS 1.0\Server", r"\TLS 1.3\Server");
        // (build, values set, the server's facts).
        for (build, set, expected) in [
            ("14393", vec![], vec![on("TLSv1.2 TLSv1.1 TLSv1.0")]),
            ("20348", vec![], vec![on("TLSv1.3 TLSv1.2 TLSv1.1 TLSv1.0")]),
            ("26300", vec![], vec![on("TLSv1.3 TLSv1.2 TLSv1.1 TLSv1.0")]),
            ("29000", vec![], vec![on("TLSv1.3 TLSv1.2"), not_set]),
            // SSL 3.0 is on in the releases before 1607.
            ("10586", vec![], vec![on("TLSv1.2 TLSv1.1 TLSv1.0 SSLv3")]),
            ("none", vec![], vec![error.clone()]),
            // TLS 1.3 turned on says nothing without the build.
            (
                "none",
                vec![
                    (server_1_3, "Enabled", number(1)),
                    (r"\TLS 1.2\Server", "Enabled", number(1)),
                    (r"\Server", "Enabled", number(0)),
                ],
                vec![on("TLSv1.2"), error.clone()],
            ),
            // No build before Server 2022 has TLS 1.3, whatever its key says.
            (
                "17763",
                vec![(server_1_3, "Enabled", number(1))],
                vec![on("TLSv1.2 TLSv1.1 TLSv1.0")],
            ),
            (
                "20348",
                vec![(server_1_0, "Enabled", number(0))],
                vec![on("TLSv1.3 TLSv1.2 TLSv1.1")],
            ),
            (
                "20348",
                vec![
                    (server_1_0, "Enabled", number(u32::MAX)),
                    (server_1_0, "DisabledByDefault", number(1)),
                ],
                vec![on("TLSv1.3 TLSv1.2 TLSv1.1")],
            ),
            (
                "20348",
                vec![
                    (r"\SSL 3.0\Server", "Enabled", number(1)),
                    (server_1_0, "DisabledByDefault", number(0)),
                ],
                vec![on("TLSv1.3 TLSv1.2 TLSv1.1 TLSv1.0 SSLv3")],
            ),
            (
                "20348",
                vec![(server_1_0, "Enabled", list(&["1"]))],
                vec![on("TLSv1.3 TLSv1.2 TLSv1.1"), error.clone()],
            ),
            (
                "29000",
                vec![(server_1_0, "Enabled", list(&["1"]))],
                vec![on("TLSv1.3 TLSv1.2"), error],
            ),
            (
                "20348",
                vec![(r"\Server", "Enabled", number(0))],
                vec![Found::Off],
            ),
        ] {
            let facts = facts_with(build, &set);
            let of = |role| {
                let facts = facts.iter().filter(move |f| f.target.role == Some(role));
                facts.map(|f| f.found.clone()).collect::<Vec<_>>()
            };
            assert_eq!(of(End::Server), expected, "{build} {set:?}");
            let stock = facts_with(build, &[]);
            let client = stock.iter().filter(|f| f.target.role == Some(End::Client));
            let client: Vec<Found> = client.map(|f| f.found.clone()).collect();
            assert_eq!(of(End::Client), client, "{build} {set:?}");
        }
    }

    #[test]
    fn a_build_says_which_versions_it_could_be_set_to() {
        let set = [(r"\TLS 1.2\Server", "Enabled", Data::Number(1))];
        for (build, has_1_3) in [
            ("17763", Some(false)),
            ("20348", Some(true)),
            ("none", None),
        ] {
            let facts = facts_with(build, &set);
            let available = facts[0].available.as_ref();
            let told = available.map(|all| all.iter().any(|version| version == "TLSv1.3"));
            assert_eq!(told, has_1_3, "{build}");
        }
    }

    #[test]
    fn a_policy_wins_over_the_hosts_own_lists() {
        let set = |policy: bool| {
            let mut set = vec![
                (SUITES, "Functions", list(&["TLS_AES_128_GCM_SHA256"])),
                (SUITES, "EccCurves", list(&["curve25519"])),
                (SIGNATURES, "Functions", list(&["RSA/SHA256"])),
                (PROVIDER, "Functions", list(&["TLS_AES_256_GCM_SHA384"])),
            ];
            if policy {
                set.push((POLICY, "Functions", list(&["TLS_AES_256_GCM_SHA384"])));
            }
            facts_with("20348", &set)
        };
        for (policy, suite) in [
            (false, "TLS_AES_128_GCM_SHA256"),
            (true, "TLS_AES_256_GCM_SHA384"),
        ] {
            let facts = set(policy);
            let found: Vec<_> = facts
                .iter()
                .rev()
                .take(3)
                .map(|f| f.found.clone())
                .collect();
            let values = |name: &str| Found::Values(vec![name.to_owned()]);
            assert_eq!(
                found,
                [values("RSA/SHA256"), values("curve25519"), values(suite)]
            );
            let ciphers = facts.iter().find(|f| f.check == "tls.ciphers").unwrap();
            let available = ciphers.available.as_deref();
            assert_eq!(available, Some(&["TLS_AES_256_GCM_SHA384".to_owned()][..]));
        }
        // What isn't known to be there can't be said to be there.
        let one = list(&["TLS_AES_256_GCM_SHA384"]);
        for (key, value, why) in [
            (PROVIDER, Data::Number(1), Unreadable::Error),
            (SUITES, one.clone(), Unreadable::NotSet),
            (POLICY, one, Unreadable::NotSet),
        ] {
            let odd = facts_with("20348", &[(key, "Functions", value)]);
            let mut suites = odd.iter().filter(|f| f.check == "tls.ciphers");
            let last = suites.next_back().unwrap();
            assert_eq!(last.found, Found::Unreadable(why), "{key}");
        }
        let bare = facts_with("20348", &[]);
        let not_set = Found::Unreadable(Unreadable::NotSet);
        assert!(bare.iter().rev().take(3).all(|f| f.found == not_set));
    }
}

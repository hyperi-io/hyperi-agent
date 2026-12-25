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
const PROTOCOLS: [(&str, &str); 5] = [
    ("TLSv1.3", "TLS 1.3"),
    ("TLSv1.2", "TLS 1.2"),
    ("TLSv1.1", "TLS 1.1"),
    ("TLSv1.0", "TLS 1.0"),
    ("SSLv3", "SSL 3.0"),
];
/// The first build with TLS 1.3, Server 2022.
const HAS_1_3: u32 = 20348;
/// The last build whose TLS 1.0 and 1.1 are known to be on, Server 2025.
const HAD_1_0: u32 = 26100;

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
    let build = names(read, WINDOWS, "CurrentBuildNumber").ok().flatten();
    let build = build.and_then(|text| text.first()?.parse().ok());
    if let Some(build) = build {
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
        if check == "tls.ciphers" {
            fact.available = names(read, PROVIDER, "Functions").ok().flatten();
        }
        facts.push(fact);
    }
    facts
}

/// The versions on for one side, and beside them that others are not known to be.
fn versions(target: &Target, read: Read<'_>, side: &str, build: Option<u32>) -> Vec<Fact> {
    let fact = |method, found| Fact::new(target.clone(), "tls.versions", method, found);
    let (mut on, mut is_known, mut method) = (Vec::new(), true, Method::Default);
    for (version, key) in PROTOCOLS {
        let key = format!(r"{SCHANNEL}\Protocols\{key}\{side}");
        let set = number(read, &key, "Enabled")
            .and_then(|enabled| Ok((enabled, number(read, &key, "DisabledByDefault")?)));
        let (enabled, off_by_default) = match set {
            Ok(set) => set,
            Err(why) => return vec![fact(Method::Registry, Found::Unreadable(why))],
        };
        if enabled.or(off_by_default).is_some() {
            method = Method::Registry;
        }
        match is_on(version, build, enabled, off_by_default) {
            Some(true) => on.push(version.to_owned()),
            Some(false) => {}
            None => is_known = false,
        }
    }
    let mut facts = Vec::new();
    if !on.is_empty() {
        facts.push(fact(method, Found::Values(on)));
    } else if is_known {
        facts.push(fact(method, Found::Off));
    }
    if !is_known {
        facts.push(fact(Method::Default, Found::Unreadable(Unreadable::NotSet)));
    }
    facts
}

/// Whether `version` is on, given its two registry values. None where neither is set and
/// `build`'s default is not known.
fn is_on(
    version: &str,
    build: Option<u32>,
    enabled: Option<u32>,
    off_by_default: Option<u32>,
) -> Option<bool> {
    let is_1_3 = version == "TLSv1.3";
    if is_1_3 && build.is_some_and(|build| build < HAS_1_3) {
        return Some(false);
    }
    if enabled == Some(0) || off_by_default.is_some_and(|off| off != 0) {
        return Some(false);
    }
    if enabled.or(off_by_default).is_some() {
        return Some(true);
    }
    let build = build?;
    match version {
        "TLSv1.3" | "TLSv1.2" => Some(true),
        "TLSv1.1" | "TLSv1.0" => (build <= HAD_1_0).then_some(true),
        _ => Some(false),
    }
}

#[cfg(windows)]
pub use host::os_facts;

#[cfg(windows)]
mod host {
    use agent_core::checks::facts::{Fact, Unreadable};
    use windows_registry::{Key, LOCAL_MACHINE, Type};

    use super::{BTreeMap, Data, WINDOWS, facts};
    use crate::acl::check_key;

    /// `ERROR_FILE_NOT_FOUND` and `ERROR_ACCESS_DENIED`, as an `HRESULT`.
    const MISSING: i32 = 0x8007_0002_u32.cast_signed();
    const DENIED: i32 = 0x8007_0005_u32.cast_signed();
    /// Cryptographic Operators, who can write the suites on a stock host.
    const CRYPTO_OPERATORS: &str = "S-1-5-32-569";
    const LOCAL_SSL: &str =
        r"SYSTEM\CurrentControlSet\Control\Cryptography\Configuration\Local\SSL";
    /// `NT SERVICE\sppsvc`, which can write the version key on a stock host.
    const LICENSING: &str = "S-1-5-80-123231216-2592883651-3715271367-3753151631-4175906628";

    /// The facts on this host's Schannel.
    pub fn os_facts(os_targets: &BTreeMap<String, String>) -> Vec<Fact> {
        facts(os_targets, &read)
    }

    fn read(path: &str, name: &str) -> Result<Option<Data>, Unreadable> {
        let Some(key) = open(path)? else {
            return Ok(None);
        };
        let value = match key.get_value(name) {
            Err(e) if e.code().0 == MISSING => return Ok(None),
            value => value.map_err(|e| reason(e.code().0))?,
        };
        let failed = |_| Unreadable::Error;
        let texts = match value.ty() {
            Type::U32 => return Ok(Some(Data::Number(value.try_into().map_err(failed)?))),
            Type::String => vec![key.get_string(name).map_err(failed)?],
            Type::MultiString => key.get_multi_string(name).map_err(failed)?,
            _ => return Err(Unreadable::Error),
        };
        let names = texts.iter().flat_map(|text| text.split(','));
        let names = names.map(|name| name.trim().to_owned());
        let names = names.filter(|name| !name.is_empty()).collect();
        Ok(Some(Data::Names(names)))
    }

    /// The key at `path`, which administrators alone can change. Where it is missing the check
    /// is on the nearest key above it, as whoever can write that one could add it.
    fn open(path: &str) -> Result<Option<Key>, Unreadable> {
        let mut at = path;
        loop {
            match LOCAL_MACHINE.open(at) {
                Ok(key) => {
                    let also = match at {
                        WINDOWS => Some(LICENSING),
                        _ if at.starts_with(LOCAL_SSL) => Some(CRYPTO_OPERATORS),
                        _ => None,
                    };
                    check_key(key.as_raw(), at, also).map_err(|e| {
                        tracing::debug!("a check could not trust this registry key: {e}");
                        Unreadable::Untrusted
                    })?;
                    return Ok((at == path).then_some(key));
                }
                Err(e) if e.code().0 == MISSING => {
                    (at, _) = at.rsplit_once('\\').ok_or(Unreadable::NotFound)?;
                }
                Err(e) => return Err(reason(e.code().0)),
            }
        }
    }

    const fn reason(code: i32) -> Unreadable {
        match code {
            MISSING => Unreadable::NotFound,
            DENIED => Unreadable::PermissionDenied,
            _ => Unreadable::Error,
        }
    }

    #[cfg(test)]
    mod tests {
        use agent_core::checks::Shared;
        use agent_core::checks::facts::Found;
        use windows_registry::CURRENT_USER;

        use super::super::SCHANNEL;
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
            let suites = facts.iter().find_map(|fact| fact.available.as_ref());
            assert!(suites.is_some_and(|suites| suites.len() > 10), "{suites:?}");
        }

        #[test]
        fn a_key_a_user_can_write_is_not_trusted() {
            let own = CURRENT_USER.open("Software").unwrap();
            check_key(own.as_raw(), "Software", None).unwrap_err();
            let system = LOCAL_MACHINE.open(SCHANNEL).unwrap();
            check_key(system.as_raw(), SCHANNEL, None).unwrap();
            let missing = format!(r"{SCHANNEL}\Protocols\none\Server");
            assert_eq!(read(&missing, "Enabled"), Ok(None));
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
        let on = |versions: &str| Found::Values(versions.split(' ').map(str::to_owned).collect());
        let number = Data::Number;
        let (server_1_0, server_1_3) = (r"\TLS 1.0\Server", r"\TLS 1.3\Server");
        // (build, values set, the server's facts).
        for (build, set, expected) in [
            ("14393", vec![], vec![on("TLSv1.2 TLSv1.1 TLSv1.0")]),
            ("20348", vec![], vec![on("TLSv1.3 TLSv1.2 TLSv1.1 TLSv1.0")]),
            ("26100", vec![], vec![on("TLSv1.3 TLSv1.2 TLSv1.1 TLSv1.0")]),
            (
                "29000",
                vec![],
                vec![on("TLSv1.3 TLSv1.2"), not_set.clone()],
            ),
            ("none", vec![], vec![not_set]),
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
                vec![Found::Unreadable(Unreadable::Error)],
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
        let bare = facts_with("20348", &[]);
        let not_set = Found::Unreadable(Unreadable::NotSet);
        assert!(bare.iter().rev().take(3).all(|f| f.found == not_set));
    }
}

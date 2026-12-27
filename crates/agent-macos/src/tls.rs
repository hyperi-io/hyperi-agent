// Project:   hyperi-agent
// File:      crates/agent-macos/src/tls.rs
// Purpose:   What macOS's TLS libraries use, and the Mac's LocalHostName
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! What macOS's own TLS libraries use, from the measured defaults, and the Mac's
//! `LocalHostName`.

use std::collections::BTreeMap;
#[cfg(target_os = "macos")]
use std::ffi::{CStr, c_char, c_void};
use std::path::Path;
#[cfg(target_os = "macos")]
use std::ptr;

use agent_core::catalogue::read_for_check;
use agent_core::checks::defaults::{self, Defaults, default_of, os_target};
use agent_core::checks::facts::{End, Fact, Found, Method, Unreadable};
use agent_core::platform::os_version;

/// Apple's build of `LibreSSL`'s program, whose version is the library's.
const OPENSSL: &str = "/usr/bin/openssl";

/// The facts on Apple's TLS stack and on `LibreSSL`.
pub fn os_facts(os_targets: &BTreeMap<String, String>, defaults: &Defaults) -> Vec<Fact> {
    let version = os_version().unwrap_or_default();
    // The program names its version, so the file is read and never started.
    let libressl = read_for_check(Path::new(OPENSSL), &[]).map(|bytes| libressl_version(&bytes));
    facts_at(&version, libressl, os_targets, defaults)
}

fn facts_at(
    os: &str,
    libressl: Result<String, Unreadable>,
    os_targets: &BTreeMap<String, String>,
    defaults: &Defaults,
) -> Vec<Fact> {
    let mut facts = Vec::new();
    let apple = (!os.is_empty()).then(|| os.to_owned());
    let apple = apple.ok_or(Unreadable::Error);
    for (id, version) in [("os-apple", apple), ("os-libressl", libressl)] {
        let Some(mut target) = os_target(id, os_targets) else {
            continue;
        };
        // Both were measured by what a client offers.
        target.role = Some(End::Client);
        let library = version.as_deref().unwrap_or_default();
        library.clone_into(&mut target.version);
        let row = defaults.row("macos", &target.id, os, library);
        facts.extend(defaults::os_facts(&target, Method::Default, |axis| {
            version
                .as_ref()
                .map_or_else(|why| Found::Unreadable(*why), |_| default_of(row, axis))
        }));
    }
    facts
}

/// The version in the text `LibreSSL 3.3.6` of a program, empty where it has none.
fn libressl_version(program: &[u8]) -> String {
    const NAME: &[u8] = b"LibreSSL ";
    let versions = program
        .windows(NAME.len())
        .enumerate()
        .filter(|(_, text)| *text == NAME)
        .map(|(at, _)| {
            let digits = program[at + NAME.len()..].iter().take(16);
            digits
                .take_while(|b| b.is_ascii_digit() || **b == b'.')
                .map(|b| char::from(*b))
                .collect::<String>()
        });
    versions
        .into_iter()
        .find(|version| version.contains('.'))
        .unwrap_or_default()
}

/// The Mac's `LocalHostName`, else `name` up to its first dot, as `hostname -s` gives.
pub fn local_host_name(name: &str) -> String {
    #[cfg(target_os = "macos")]
    if let Some(local) = set_name() {
        return local;
    }
    name.split('.').next().unwrap_or(name).to_owned()
}

#[cfg(target_os = "macos")]
#[link(name = "SystemConfiguration", kind = "framework")]
#[allow(unsafe_code, reason = "declares Apple framework functions")]
unsafe extern "C" {
    fn SCDynamicStoreCopyLocalHostName(store: *const c_void) -> *const c_void;
}

#[cfg(target_os = "macos")]
#[link(name = "CoreFoundation", kind = "framework")]
#[allow(unsafe_code, reason = "declares Apple framework functions")]
unsafe extern "C" {
    fn CFStringGetCString(
        text: *const c_void,
        buffer: *mut c_char,
        size: isize,
        encoding: u32,
    ) -> u8;
    fn CFRelease(object: *const c_void);
}

/// `LocalHostName` as System Settings has it. None where it is not set.
#[cfg(target_os = "macos")]
fn set_name() -> Option<String> {
    /// `kCFStringEncodingUTF8`.
    const UTF8: u32 = 0x0800_0100;
    let mut buffer = [0_u8; 256];
    #[allow(unsafe_code, reason = "calls System Configuration")]
    // SAFETY: a null store asks for a session of the call's own. The name is released once,
    // here, and the buffer is written to its own length at most.
    let copied = unsafe {
        let name = SCDynamicStoreCopyLocalHostName(ptr::null());
        if name.is_null() {
            return None;
        }
        let copied = CFStringGetCString(name, buffer.as_mut_ptr().cast(), 256, UTF8);
        CFRelease(name);
        copied
    };
    let name = CStr::from_bytes_until_nul(&buffer).ok()?.to_str().ok()?;
    (copied != 0 && !name.is_empty()).then(|| name.to_owned())
}

#[cfg(test)]
mod tests {
    use agent_core::checks::Shared;

    use super::*;

    #[test]
    fn a_mac_gets_the_row_of_its_exact_version_or_not_set() {
        let shared = Shared::built_in().unwrap();
        let not_set = Found::Unreadable(Unreadable::NotSet);
        // (macOS, LibreSSL, whether Apple's facts have values, what LibreSSL's have).
        for (os, libressl, apple, library) in [
            ("27.2.1", Ok("3.3.6"), true, None),
            ("27.2.2", Ok("3.3.6"), false, None),
            ("27.2.1", Ok(""), true, Some(&not_set)),
            (
                "15.8.3",
                Err(Unreadable::Untrusted),
                true,
                Some(&Found::Unreadable(Unreadable::Untrusted)),
            ),
        ] {
            let facts = facts_at(
                os,
                libressl.map(str::to_owned),
                &shared.os_targets,
                &shared.defaults,
            );
            assert_eq!(facts.len(), 8, "{os}");
            assert!(facts.iter().all(|f| f.target.role == Some(End::Client)));
            let has_values = |fact: &Fact| matches!(&fact.found, Found::Values(v) if !v.is_empty());
            for fact in &facts[..4] {
                assert_eq!(fact.target.version, os);
                assert_eq!(has_values(fact), apple, "{os} {}", fact.check);
                assert!(apple || fact.found == not_set, "{os} {}", fact.check);
            }
            for fact in &facts[4..] {
                match library {
                    Some(found) => assert_eq!(&fact.found, found, "{os} {}", fact.check),
                    None => assert!(has_values(fact), "{os} {}", fact.check),
                }
            }
        }
    }

    #[test]
    fn a_program_names_its_libressl() {
        for (program, version) in [
            (&b"\0LibreSSL %s\0..LibreSSL 3.3.6\0"[..], "3.3.6"),
            (b"OpenSSL 3.5.0", ""),
            (b"LibreSSL ", ""),
        ] {
            assert_eq!(libressl_version(program), version);
        }
    }

    #[test]
    fn a_name_the_network_gave_loses_its_domain() {
        let name = local_host_name("mac.example.net");
        assert!(!name.is_empty() && !name.contains('.'), "{name}");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn this_mac_has_facts_on_both_libraries() {
        let shared = Shared::built_in().unwrap();
        let facts = os_facts(&shared.os_targets, &shared.defaults);
        assert_eq!(facts.len(), 8);
        assert!(
            facts.iter().all(|f| !f.target.version.is_empty()),
            "{facts:?}"
        );
        assert!(set_name().is_some());
    }
}

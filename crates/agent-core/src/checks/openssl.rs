// Project:   hyperi-agent
// File:      crates/agent-core/src/checks/openssl.rs
// Purpose:   How OpenSSL reads its lists of suites, groups and signatures
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! How OpenSSL reads its lists of suites, groups and signatures, as its `ssl/ssl_ciph.c` and
//! `ssl/t1_lib.c` do.

use super::facts::Unreadable;
use super::names::{Axis, Index};
use super::service::{MAX_VALUES, is_tls13};
use super::version::Version;

/// Most words one list may be written in.
pub const MAX_WORDS: usize = 1024;

/// OpenSSL's classes of cipher suites, from `cipher_aliases` in its `ssl/ssl_ciph.c` and in 1.0.2's,
/// each with the parts of an IANA name that put a suite in it.
const CLASSES: &[(&str, &[&str])] = &[
    ("aNULL", &["_ANON_"]),
    ("ADH", &["_DH_ANON_"]),
    ("AECDH", &["_ECDH_ANON_"]),
    ("eNULL", &["_NULL_"]),
    ("NULL", &["_NULL_"]),
    ("EXP", &["_EXPORT_"]),
    ("EXPORT", &["_EXPORT_"]),
    ("EXPORT40", &["_EXPORT_"]),
    ("SSLv2", &[]),
    // Those for export have DES40 or 40 in their name, and are not in it.
    ("LOW", &["_WITH_DES_CBC_SHA_", "_WITH_DES_CBC_MD5_"]),
    (
        "MEDIUM",
        &["_RC4_128_", "_SEED_", "_IDEA_", "_3DES_", "_CCM_8_"],
    ),
    ("DES", &["_DES_"]),
    ("3DES", &["_3DES_"]),
    ("RC2", &["_RC2_"]),
    ("RC4", &["_RC4_"]),
    ("IDEA", &["_IDEA_"]),
    ("SEED", &["_SEED_"]),
    ("ARIA", &["_ARIA_"]),
    ("ARIA128", &["_ARIA_128_"]),
    ("ARIA256", &["_ARIA_256_"]),
    ("ARIAGCM", &["_ARIA_128_GCM_", "_ARIA_256_GCM_"]),
    ("CAMELLIA", &["_CAMELLIA_"]),
    ("CAMELLIA128", &["_CAMELLIA_128_"]),
    ("CAMELLIA256", &["_CAMELLIA_256_"]),
    ("CHACHA20", &["_CHACHA20_"]),
    ("AES", &["_AES_"]),
    ("AES128", &["_AES_128_"]),
    ("AES256", &["_AES_256_"]),
    ("AESGCM", &["_AES_128_GCM_", "_AES_256_GCM_"]),
    ("AESCCM", &["_CCM_"]),
    ("AESCCM8", &["_CCM_8_"]),
    ("CBC", &["_CBC_"]),
    ("MD5", &["_MD5_"]),
    ("SHA", &["_SHA_"]),
    ("SHA1", &["_SHA_"]),
    ("SHA256", &["_CBC_SHA256_", "_NULL_SHA256_"]),
    ("SHA384", &["_CBC_SHA384_", "_NULL_SHA384_"]),
    ("PSK", &["_PSK_"]),
    ("aPSK", &["_TLS_PSK_", "_DHE_PSK_", "_ECDHE_PSK_"]),
    ("kPSK", &["_TLS_PSK_WITH_"]),
    ("kRSAPSK", &["_RSA_PSK_"]),
    ("kDHEPSK", &["_DHE_PSK_", "_PSK_DHE_"]),
    ("kECDHEPSK", &["_ECDHE_PSK_"]),
    ("SRP", &["_SRP_"]),
    ("kSRP", &["_SRP_"]),
    ("KRB5", &["_KRB5_"]),
    ("DSS", &["_DHE_DSS_", "_SHA_DSS_"]),
    ("aDSS", &["_DHE_DSS_", "_SHA_DSS_"]),
    ("ECDSA", &["_ECDHE_ECDSA_"]),
    ("aECDSA", &["_ECDHE_ECDSA_"]),
    (
        "aRSA",
        &["_TLS_RSA_", "_DHE_RSA_", "_ECDHE_RSA_", "_SHA_RSA_"],
    ),
    ("kRSA", &["_TLS_RSA_WITH_", "_TLS_RSA_EXPORT_"]),
    ("RSA", &["_TLS_RSA_WITH_", "_TLS_RSA_EXPORT_"]),
    ("DHE", &["_DHE_RSA_", "_DHE_DSS_"]),
    ("EDH", &["_DHE_RSA_", "_DHE_DSS_"]),
    ("DH", &["_DHE_RSA_", "_DHE_DSS_", "_DH_ANON_"]),
    ("kDHE", &["_DHE_RSA_", "_DHE_DSS_", "_DH_ANON_"]),
    ("kEDH", &["_DHE_RSA_", "_DHE_DSS_", "_DH_ANON_"]),
    ("ECDHE", &["_ECDHE_RSA_", "_ECDHE_ECDSA_"]),
    ("EECDH", &["_ECDHE_RSA_", "_ECDHE_ECDSA_"]),
    ("ECDH", &["_ECDHE_RSA_", "_ECDHE_ECDSA_", "_ECDH_ANON_"]),
    ("kECDHE", &["_ECDHE_RSA_", "_ECDHE_ECDSA_", "_ECDH_ANON_"]),
    ("kEECDH", &["_ECDHE_RSA_", "_ECDHE_ECDSA_", "_ECDH_ANON_"]),
    ("aECDH", &["_ECDH_RSA_", "_ECDH_ECDSA_"]),
];
/// The OpenSSL whose class may take in a part of a name and the first that always does, for the
/// classes that didn't always.
const SINCE: [(&str, &str, [&str; 2]); 3] = [
    ("CBC", "_CBC_", ["3.0.0", "3.0.0"]),
    // From 1.0.2i, and a version here has no letter.
    ("MEDIUM", "_3DES_", ["1.0.2", "1.0.3"]),
    ("MEDIUM", "_CCM_8_", ["3.2.0", "3.2.0"]),
];
/// The first OpenSSL that takes a suite by its IANA name in a cipher list.
const IANA_NAMES: &str = "3.2.0";
/// The parts of a name that put a suite among those 1.1.0 took out: export, single DES, Kerberos,
/// and Diffie-Hellman with a fixed key.
const GONE: [&str; 7] = [
    "_EXPORT_",
    "_WITH_DES_CBC_",
    "TLS_KRB5_",
    "TLS_DH_RSA_",
    "TLS_DH_DSS_",
    "TLS_ECDH_RSA_",
    "TLS_ECDH_ECDSA_",
];
const GONE_SINCE: &str = "1.1.0";

/// What a list comes to.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Given {
    /// The names, as they are written.
    pub values: Vec<String>,
    /// The library adds nothing of its own.
    pub is_whole: bool,
    /// A word in it may do more or less than `values` says.
    pub is_unsure: bool,
}

/// One OpenSSL, by what it takes in a list.
#[derive(Debug, Clone, Copy)]
pub struct OpenSsl<'a> {
    pub(super) names: &'a Index,
    /// Its version, or None where that isn't known.
    pub(super) version: Option<&'a Version>,
}

impl OpenSsl<'_> {
    /// Whether it is `version` or later, or None where its own isn't known.
    fn is_since(self, version: &str) -> Option<bool> {
        Some(self.version? >= &Version::new(version)?)
    }

    pub(super) fn find(self, axis: Axis, name: &str) -> Option<String> {
        self.names.find(axis, name)
    }

    /// The IANA name of a cipher suite.
    pub(super) fn suite(self, name: &str) -> Option<String> {
        self.find(Axis::Ciphers, name)
    }

    /// The IANA name of a signature algorithm.
    #[must_use]
    pub fn signature(self, name: &str) -> Option<String> {
        self.find(Axis::Signatures, name)
    }

    /// Whether a cipher list takes `word`, or passes over it as a suite spelled another way. None
    /// where that isn't known.
    pub(super) fn takes(self, word: &str) -> Option<bool> {
        let named = self.suite(word);
        named.map_or(Some(true), |named| self.is_taken(word, &named))
    }

    /// Whether `word`, a spelling of the suite `named`, names it in a cipher list, which takes
    /// each letter for letter and never one of TLS 1.3's. None where that isn't known.
    fn is_taken(self, word: &str, named: &str) -> Option<bool> {
        let is_gone = GONE.iter().any(|part| named.contains(part));
        if is_tls13(named) {
            Some(false)
        } else if self.names.is_openssl(word) {
            if is_gone {
                self.is_since(GONE_SINCE).map(|is_gone| !is_gone)
            } else {
                Some(true)
            }
        } else if word == named && !is_gone {
            self.is_since(IANA_NAMES)
        } else {
            Some(false)
        }
    }

    /// Takes each suite `word` stands for out of `values`. False where nobody can tell whether it
    /// stands for one of them.
    pub(super) fn take_out(self, word: &str, values: &mut Vec<String>) -> bool {
        let mut is_sure = true;
        values.retain(|name| {
            let is_out = self.stands_for(word, name);
            is_sure &= is_out.is_some();
            is_out != Some(true)
        });
        is_sure
    }

    /// Whether `word`, a suite, a class or several with a `+`, takes in the suite `name`, or None
    /// where that isn't known. OpenSSL passes over a word it doesn't have.
    fn stands_for(self, word: &str, name: &str) -> Option<bool> {
        // A keyword such as HIGH stays, as the judge never passes it. OpenSSL knows DEFAULT at the
        // start of a list alone, so nothing takes that out.
        let Some(suite) = self.suite(name) else {
            return Some(word == name && word != "DEFAULT");
        };
        if let Some(named) = self.suite(word) {
            return if named == suite {
                self.is_taken(word, &named)
            } else {
                Some(false)
            };
        }
        let suite = format!("_{}_", suite.to_ascii_uppercase());
        let holds = |class: &str| {
            let known = CLASSES.iter().find(|(name, _)| *name == class);
            // No class has a dash, so this is a suite `names.yaml` doesn't have.
            if known.is_none() && class.contains('-') {
                return Some(false);
            }
            let mut answer = Some(false);
            for part in known?.1.iter().filter(|part| suite.contains(**part)) {
                let since = SINCE
                    .iter()
                    .find(|(name, of, _)| (name, of) == (&class, part));
                match since.map(|(.., from)| from.map(|from| self.is_since(from))) {
                    None | Some([_, Some(true)]) => return Some(true),
                    Some([Some(false), _]) => {}
                    Some(_) => answer = None,
                }
            }
            answer
        };
        let each: Vec<Option<bool>> = word.split('+').map(holds).collect();
        if each.contains(&Some(false)) {
            return Some(false);
        }
        (!each.contains(&None)).then_some(true)
    }

    /// The suites and classes of a `CipherString`, for the versions before TLS 1.3.
    #[must_use]
    pub fn cipher_string(self, list: &str) -> Given {
        let mut given = Given {
            is_whole: true,
            ..Given::default()
        };
        let mut banned = Vec::new();
        for item in list.split([':', ',', ';', ' ']) {
            // `@SECLEVEL=2` is no name.
            let item = item.split('@').next().unwrap_or_default();
            // `+` reorders. `-` takes a suite out, and one after `!` can't come back.
            if let Some(word) = item.strip_prefix(['!', '-']) {
                given.is_unsure |= !self.take_out(word, &mut given.values);
                banned.extend(item.starts_with('!').then_some(word));
            } else if item == "DEFAULT" {
                given.is_whole = false;
            } else if !item.is_empty() && !item.starts_with('+') {
                let is_taken = self.takes(item);
                given.is_unsure |= is_taken.is_none();
                let mut one = vec![item.to_owned()];
                for word in &banned {
                    given.is_unsure |= !self.take_out(word, &mut one);
                }
                given
                    .values
                    .extend(one.into_iter().filter(|_| is_taken != Some(false)));
            }
        }
        given
    }

    /// Whether a `Ciphersuites` can take `word`, one of TLS 1.3's or one nothing here knows.
    pub(super) fn is_tls13_word(self, word: &str) -> bool {
        let is_name = |b: u8| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_';
        word.bytes().all(is_name)
            && self
                .suite(word)
                .is_none_or(|named| named == word && is_tls13(&named))
    }

    /// The suites of a `Ciphersuites`, for TLS 1.3. It takes IANA names alone, with no operators,
    /// and versions differ on what a word that isn't one does to the others.
    #[must_use]
    pub fn cipher_suites(self, list: &str) -> Given {
        let words = list
            .split(':')
            .map(str::trim)
            .filter(|word| !word.is_empty());
        let (values, others): (Vec<_>, Vec<_>) =
            (words.map(str::to_owned)).partition(|word| self.is_tls13_word(word));
        Given {
            values,
            is_whole: true,
            is_unsure: !others.is_empty(),
        }
    }

    /// The groups or signature algorithms taken from `list`. A name the library lacks makes it
    /// drop the whole list for its own, unless a `?` says to pass over that name.
    ///
    /// # Errors
    ///
    /// The library drops the list, or may.
    pub fn offered(self, axis: Axis, list: &str) -> Result<Given, Unreadable> {
        let is_groups = axis == Axis::Groups;
        // `?` came with 3.3, though Red Hat's 3.2 has it. The others came with ML-KEM and ML-DSA.
        let (takes_optional, is_new_enough) = (self.is_since("3.3"), self.is_since("3.5"));
        let (separators, marks): (&[char], &[char]) = if is_groups && is_new_enough != Some(false) {
            (&[':', '/'], &['?', '*', '-'])
        } else {
            (&[':'], &['?'])
        };
        if list.split(separators).nth(MAX_VALUES).is_some() {
            return Err(Unreadable::TooLarge);
        }
        let is_name = |b: u8| b.is_ascii_alphanumeric() || b"+-_.".contains(&b);
        let mut given = Given {
            is_whole: is_new_enough == Some(true) || !list.contains(['*', '/']),
            ..Given::default()
        };
        for item in list.split(separators).map(str::trim) {
            let name = item.trim_start_matches(marks);
            let marks = item.strip_suffix(name).unwrap_or_default();
            let is_twice = |mark: char| marks.matches(mark).count() > 1;
            if !name.starts_with(|c: char| c.is_ascii_alphanumeric())
                || !name.bytes().all(is_name)
                || ['?', '*', '-'].into_iter().any(is_twice)
            {
                return Err(Unreadable::Error);
            }
            // Groups alone have it, from 3.5 and with no other mark than `*`.
            if name.eq_ignore_ascii_case("DEFAULT") {
                if !is_groups || is_new_enough == Some(false) || marks.contains(['?', '-']) {
                    return Err(Unreadable::Error);
                }
                given.is_unsure |= is_new_enough.is_none();
                given.is_whole = false;
                continue;
            }
            let named = self.find(axis, name);
            let is_it = |held: &String| {
                held.eq_ignore_ascii_case(name)
                    || (named.is_some() && self.find(axis, held) == named)
            };
            let is_optional = marks.contains('?');
            if named
                .as_ref()
                .is_some_and(|named| !self.has(axis, name, named))
            {
                if !is_optional {
                    return Err(Unreadable::Error);
                }
                given.is_whole &= takes_optional == Some(true);
                continue;
            }
            if marks.contains('-') {
                given.values.retain(|held| !is_it(held));
                given.is_whole &= named.is_some() && is_new_enough == Some(true);
                continue;
            }
            // From 3.3 on a name that is there twice is passed over.
            if takes_optional != Some(true) && given.values.iter().any(is_it) {
                return Err(Unreadable::Error);
            }
            // A provider can lack a new one, as one for FIPS does, and a `?` passes over it.
            let is_new = is_new(name);
            given.is_unsure |= is_groups && is_since_3(name) && self.is_since("3.0").is_none();
            given.is_whole &= !is_optional || (takes_optional == Some(true) && !is_new);
            given.is_whole &= !is_new || is_new_enough == Some(true);
            // One a provider adds may not be there.
            given.is_unsure |= named.is_some_and(|named| !is_own(axis, &named));
            given.values.push(name.to_owned());
        }
        Ok(given)
    }

    /// Whether the library has the spelling `name` of the group or signature `named`. Other
    /// programs have more of them, and OpenSSL takes its own in any case from 3.5 alone.
    fn has(self, axis: Axis, name: &str, named: &str) -> bool {
        let is_before_3 = self.is_since("3.0") == Some(false);
        let is_any_case = self.is_since("3.5") == Some(true);
        let is_it =
            |text: &str, one: &str| text == one || is_any_case && text.eq_ignore_ascii_case(one);
        if is_new(name) && self.is_since("3.5") == Some(false) {
            return false;
        }
        if axis == Axis::Signatures {
            return is_it(name, named)
                || name.split_once('+').is_some_and(|(kind, hash)| {
                    let mut kinds = ["RSA", "RSA-PSS", "PSS", "DSA", "ECDSA"].iter();
                    kinds.any(|one| is_it(kind, one))
                        && hash.get(..3).is_some_and(|start| is_it(start, "SHA"))
                });
        }
        if is_before_3 && is_since_3(name) {
            return false;
        }
        let mut others = ["prime256v1", "prime192v1", "X25519", "X448"].iter();
        let is_nist = |start: &str| ["P-", "K-", "B-"].iter().any(|kind| is_it(start, kind));
        is_it(name, named)
            || name.get(..2).is_some_and(is_nist)
            || others.any(|one| is_it(name, one))
    }
}

/// Whether OpenSSL 3.0 was the first to take a group by this name.
fn is_since_3(name: &str) -> bool {
    ["secp256r1", "secp192r1", "x25519", "x448"].contains(&name) || name.starts_with("ffdhe")
}

/// Whether OpenSSL has the group or signature `named` itself, in some version.
fn is_own(axis: Axis, named: &str) -> bool {
    let is_any = |starts: &[&str]| starts.iter().any(|start| named.starts_with(start));
    if axis == Axis::Signatures {
        return !is_any(&["bign", "eccsi", "gost", "iso", "slhdsa", "sm2"]);
    }
    let hybrids = ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"];
    let pure = ["MLKEM512", "MLKEM768", "MLKEM1024", "x25519", "x448"];
    hybrids.contains(&named)
        || pure.contains(&named)
        || is_any(&["secp", "sect", "brainpool", "ffdhe"])
}

/// Whether a group or signature came with OpenSSL 3.5.
fn is_new(name: &str) -> bool {
    let plain = name.to_ascii_lowercase().replace(['-', '_', '.'], "");
    plain.contains("mlkem") || plain.contains("mldsa")
}

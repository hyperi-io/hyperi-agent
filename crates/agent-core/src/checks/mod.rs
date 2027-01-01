// Project:   hyperi-agent
// File:      crates/agent-core/src/checks/mod.rs
// Purpose:   Periodic checks: facts about the host, judged against data and reported
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Periodic checks: facts about the host, judged against data and reported.
//!
//! `compliance/README.md` is the contract, which the edge integrations share. A platform's
//! readers find the [`facts`]. The [`judge`] compares them with a reporting profile or with a
//! site's own [`Check`]s, and reads and runs nothing. The [`source`] does both each interval,
//! and holds the trust check that comes before.

use std::collections::BTreeMap;
use std::path::Path;

use serde_json::Value;

mod conf_tree;
pub mod defaults;
pub mod facts;
pub mod judge;
pub(crate) mod live;
mod names;
pub mod openssl;
mod profile;
pub mod service;
pub mod site;
pub mod source;
mod spec;
pub mod state;
#[cfg(test)]
mod test_host;
mod verdict;
mod version;

pub use conf_tree::{Files, HostFiles};
pub use names::Axis;
pub use spec::{
    Check, FileAspect, FileProperty, Format, Listed, Package, Place, Read, Registry, ServiceAspect,
    ServiceProperty, Setting, Severity, Want,
};

pub use version::Version;

use defaults::Defaults;
use facts::{Fact, Found, Unreadable};
use names::{Index, NameRows, clean};
use openssl::OpenSsl;
use profile::Profile;

use crate::secret::Distrust;

/// The built-in profiles, the names and the TLS checks, as every reporter has them.
const SHARED: &str = include_str!("../../../../compliance/compliance.json");

/// The code of a profile that can't be used.
const PROFILE_ERROR: &str = "profile_error";
/// The code of a site's checks that can't be used.
const CHECKS_ERROR: &str = "checks_error";

/// A group of checks that are scanned together.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Set {
    /// The TLS settings, against a reporting profile.
    Tls,
    /// A site's own checks.
    Site,
}

impl Set {
    /// The set as it starts a check's id.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tls => "tls",
            Self::Site => "site",
        }
    }
}

/// The data every reporter shares.
#[derive(Debug)]
pub struct Shared {
    profiles: BTreeMap<String, Value>,
    names: Index,
    titles: BTreeMap<String, String>,
    checks: Vec<Check>,
    /// The name of each target of [`facts::Kind::Os`], by id.
    pub os_targets: BTreeMap<String, String>,
    /// What the TLS libraries of a stock OS use, by OS, as `compliance/defaults` has it.
    pub defaults: Defaults,
    /// Where a service keeps its settings, by service, as `compliance/services` has it.
    pub services: BTreeMap<String, service::Service>,
}

impl Shared {
    /// How an OpenSSL of `version` reads its lists.
    #[must_use]
    pub const fn openssl<'a>(&'a self, version: Option<&'a Version>) -> OpenSsl<'a> {
        OpenSsl {
            names: &self.names,
            version,
        }
    }

    /// Drops the groups and signatures none of its TLS versions takes from each library in
    /// `facts`, as one left in could meet a rule that asks for it.
    pub fn drop_unused(&self, facts: &mut [Fact]) {
        let library = |fact: &Fact| (fact.target.id.clone(), fact.target.version.clone());
        let versions = || facts.iter().filter(|fact| fact.check == "tls.versions");
        // OpenSSL's newest version is known where any is. Windows' may be one that isn't told.
        let is_bounded = |fact: &Fact| {
            let is_openssl = fact.target.id.as_str() == service::OPENSSL;
            is_openssl
                && versions().any(|one| {
                    let is_same =
                        library(one) == library(fact) && one.target.role == fact.target.role;
                    is_same && matches!(one.found, Found::Values(_))
                })
        };
        // What each library may use at either end.
        let mut may_use = BTreeMap::new();
        for fact in versions() {
            let (tls12, tls13) = match &fact.found {
                Found::Values(values) => {
                    let is_13 = |version: &String| version == "TLSv1.3";
                    (!values.iter().all(is_13), values.iter().any(is_13))
                }
                Found::Off => (false, false),
                Found::Unreadable(Unreadable::NotSet) => (true, !is_bounded(fact)),
                Found::Unreadable(_) => (true, true),
            };
            let none = names::Uses {
                tls12: false,
                tls13: false,
            };
            let uses = may_use.entry(library(fact)).or_insert(none);
            uses.tls12 |= tls12;
            uses.tls13 |= tls13;
        }
        for fact in facts {
            let axis = service::tls13_axis(&fact.check);
            let (Some(axis), Some(&uses)) = (axis, may_use.get(&library(fact))) else {
                continue;
            };
            // The names give OpenSSL's versions alone. GnuTLS takes ffdhe in any version of TLS.
            let version = (fact.target.id.as_str() == service::OPENSSL)
                .then(|| defaults::library_version(&fact.target.version))
                .flatten();
            // A list that is too long stays so.
            if let Found::Values(values) = &mut fact.found
                && values.len() <= verdict::MAX_VALUES
            {
                values.retain(|name| self.names.is_used(axis, name, version.as_ref(), uses));
                if values.is_empty() {
                    fact.found = Found::Unreadable(Unreadable::Error);
                }
            }
        }
    }

    /// The data compiled into this build.
    ///
    /// # Errors
    ///
    /// Says which part of the data does not have the form the schemas give it.
    pub fn built_in() -> Result<Self, String> {
        fn part<T: serde::de::DeserializeOwned>(doc: &mut Value, path: &str) -> Result<T, String> {
            let value = doc.pointer_mut(path).map_or_default(Value::take);
            serde_json::from_value(value).map_err(|e| format!("compliance.json {path}: {e}"))
        }
        let mut doc: Value =
            serde_json::from_str(SHARED).map_err(|e| format!("compliance.json: {e}"))?;
        if let Some(names) = doc.pointer_mut("/names").and_then(Value::as_object_mut) {
            names.remove("schema");
        }
        Ok(Self {
            profiles: part(&mut doc, "/profiles")?,
            names: Index::of(&part::<NameRows>(&mut doc, "/names")?),
            titles: part(&mut doc, "/checks/sets")?,
            checks: part(&mut doc, "/checks/checks")?,
            os_targets: part(&mut doc, "/checks/targets")?,
            defaults: part(&mut doc, "/defaults")?,
            services: part(&mut doc, "/services")?,
        })
    }

    fn title(&self, set: Set) -> String {
        let id = set.as_str();
        self.titles.get(id).map_or(id, String::as_str).to_owned()
    }
}

/// What a scan of one set compares its facts with.
#[derive(Debug, Clone)]
pub struct Plan {
    set: Set,
    title: String,
    checks: BTreeMap<String, Check>,
    /// The site's checks in the order written, for the readers.
    written: Vec<Check>,
    profile: Profile,
    reference: Reference,
}

/// What a record says it was compared with.
#[derive(Debug, Clone, Default)]
struct Reference {
    name: String,
    version: String,
    hash: String,
}

/// Why a set is not checked. One summary says so, and collection carries on.
#[derive(Debug, Clone)]
pub struct Refusal {
    set: Set,
    title: String,
    code: &'static str,
    /// What can't be used, as the summary's message names it.
    what: String,
    /// The first mistake.
    pub detail: String,
    reference: Reference,
}

impl Plan {
    /// The TLS checks against `profile`, a built-in's name or a whole profile.
    ///
    /// # Errors
    ///
    /// The profile's first mistake.
    pub fn tls(shared: &Shared, profile: &Value) -> Result<Self, Box<Refusal>> {
        let named = profile
            .as_str()
            .map(|name| (name, shared.profiles.get(name)));
        let loaded = match named {
            Some((_, Some(built_in))) => Profile::load(built_in, shared),
            Some((_, None)) => Err("this reporter has no profile of that name".to_owned()),
            None => Profile::load(profile, shared),
        };
        let title = shared.title(Set::Tls);
        match loaded {
            Ok(profile) => Ok(Self {
                set: Set::Tls,
                title,
                checks: by_id(&shared.checks),
                written: Vec::new(),
                reference: Reference {
                    name: profile.name.clone(),
                    version: profile.version.clone(),
                    hash: profile.digest(),
                },
                profile,
            }),
            Err(detail) => {
                let label = |key: &str, limit: usize| match &profile[key] {
                    Value::String(text) => clean(text, limit),
                    Value::Number(n) => clean(&n.to_string(), limit),
                    _ => String::new(),
                };
                let name = named.map_or_else(
                    || label("name", names::MAX_NAME),
                    |(name, _)| clean(name, names::MAX_NAME),
                );
                Err(Box::new(Refusal {
                    set: Set::Tls,
                    title,
                    code: PROFILE_ERROR,
                    what: format!("profile {name}"),
                    detail,
                    reference: Reference {
                        name,
                        version: label("version", 32),
                        hash: String::new(),
                    },
                }))
            }
        }
    }

    /// A site's own `checks`, a list of them, which hash to `hash`.
    ///
    /// # Errors
    ///
    /// The list's first mistake.
    pub fn site(shared: &Shared, checks: &Value, hash: String) -> Result<Self, Box<Refusal>> {
        let title = shared.title(Set::Site);
        let reference = |hash| Reference {
            name: title.clone(),
            version: String::new(),
            hash,
        };
        let known = |written: Vec<Check>| {
            let unknown = written.iter().find_map(|check| {
                let service = check.service()?;
                (!shared.services.contains_key(service)).then(|| {
                    format!(
                        "{} reads `{service}`, which is no service the checks know",
                        check.id
                    )
                })
            });
            unknown.map_or(Ok(written), Err)
        };
        match spec::site_checks(checks).and_then(known) {
            Ok(written) => Ok(Self {
                set: Set::Site,
                checks: by_id(&written),
                written,
                profile: Profile::default(),
                reference: reference(hash),
                title,
            }),
            Err(detail) => Err(Box::new(Refusal {
                set: Set::Site,
                code: CHECKS_ERROR,
                what: "the check file".to_owned(),
                detail,
                reference: reference(String::new()),
                title,
            })),
        }
    }
}

/// A file in use that an administrator may not control alone.
#[derive(Debug, Clone, Copy)]
pub struct Loose<'a> {
    /// The config, the program or another file the checks rely on.
    pub path: &'a Path,
    /// Whether others can change it, it is a link, it couldn't be looked at or it is another one.
    pub why: Distrust,
}

impl Loose<'_> {
    /// The path, cut to fit, and what is wrong with it, as a record says it.
    fn says(self) -> String {
        let why = match self.why {
            Distrust::Writable => "can be changed by an account that is not an administrator",
            Distrust::Link => "is a link",
            Distrust::Unread => "could not be looked at",
            Distrust::Mismatch => "is not the one this version came with",
        };
        let path = self.path.to_string_lossy();
        let path = clean(&path, verdict::MAX_DETAIL - why.len() - 1);
        format!("{path} {why}")
    }
}

fn by_id(checks: &[Check]) -> BTreeMap<String, Check> {
    checks.iter().map(|c| (c.id.clone(), c.clone())).collect()
}

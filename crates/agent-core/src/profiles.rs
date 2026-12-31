// Project:   hyperi-agent
// File:      crates/agent-core/src/profiles.rs
// Purpose:   The names a config may choose its collection by
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The names a config may choose its collection by: levels, overlays and services.
//!
//! They come from `rules/profiles/`, which the Linux, Windows and macOS endpoint integrations
//! copy, so one name means one thing in all of them.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use serde::Deserialize;

use crate::config::Level;

/// The overlay that turns the TLS check on.
pub const TLS_CHECK: &str = "tls-check";

/// Each level by its name, lowest first.
const LEVELS: [(&str, Level); 3] = [
    ("low", Level::Low),
    ("medium", Level::Medium),
    ("high", Level::High),
];

#[derive(Deserialize)]
struct Labels {
    labels: Vec<Label>,
}

/// A level or an overlay. A level is known by [`LEVELS`].
#[derive(Deserialize)]
struct Label {
    overlay: Option<String>,
    /// The OSes of an overlay that stands for no services.
    #[serde(default)]
    os: Vec<String>,
}

#[derive(Deserialize)]
struct Services {
    services: Vec<Service>,
}

#[derive(Deserialize)]
struct Service {
    id: String,
    overlays: Vec<String>,
    /// Too common to turn on where it is found.
    #[serde(default)]
    by_name_only: bool,
    on: BTreeMap<String, On>,
}

/// What a service has on one OS.
#[derive(Deserialize)]
struct On {
    /// The agent's own definitions of it.
    #[serde(default)]
    catalogue: Vec<String>,
}

/// Both files, held to their schema by `scripts/profiles.py`.
struct Names {
    overlays: Vec<Label>,
    services: Vec<Service>,
}

static NAMES: LazyLock<Names> = LazyLock::new(|| {
    let read = || -> serde_json::Result<Names> {
        let labels: Labels =
            serde_json::from_str(include_str!("../../../rules/profiles/labels.json"))?;
        let services: Services =
            serde_json::from_str(include_str!("../../../rules/profiles/services.json"))?;
        Ok(Names {
            overlays: labels.labels,
            services: services.services,
        })
    };
    read().unwrap_or_else(|e| unreachable!("a test reads the files as built in: {e}"))
});

/// Every name there is: the levels, the overlays and the services.
pub fn names() -> impl Iterator<Item = &'static str> {
    let overlays = NAMES.overlays.iter().filter_map(|l| l.overlay.as_deref());
    let services = NAMES.services.iter().map(|s| s.id.as_str());
    let levels = LEVELS.iter().map(|(name, _)| *name);
    levels.chain(overlays).chain(services)
}

/// The level called `name`.
#[must_use]
pub fn level(name: &str) -> Option<Level> {
    LEVELS
        .iter()
        .find(|(known, _)| *known == name)
        .map(|(_, level)| *level)
}

/// Whether `name` is a level, an overlay or a service, on any OS.
#[must_use]
pub fn is_known(name: &str) -> bool {
    level(name).is_some() || is_overlay(name) || service(name).is_some()
}

/// Whether `name` is an overlay, on any OS.
#[must_use]
pub fn is_overlay(name: &str) -> bool {
    overlay(name).is_some()
}

fn overlay(name: &str) -> Option<&'static Label> {
    let mut overlays = NAMES.overlays.iter();
    overlays.find(|label| label.overlay.as_deref() == Some(name))
}

fn service(name: &str) -> Option<&'static Service> {
    NAMES.services.iter().find(|service| service.id == name)
}

/// Whether the service `id` is on only where `profiles` names it or its overlay.
#[must_use]
pub fn is_by_name_only(id: &str) -> bool {
    service(id).is_some_and(|service| service.by_name_only)
}

/// What `name` turns on under `os`: an overlay's services, the service itself, or an overlay that
/// stands for none. Empty for a level, and where it has nothing there.
#[must_use]
pub fn stands_for(name: &str, os: &str) -> BTreeSet<&'static str> {
    let mut found: BTreeSet<&'static str> = NAMES
        .services
        .iter()
        .filter(|service| service.on.contains_key(os))
        .filter(|service| service.id == name || service.overlays.iter().any(|o| o == name))
        .map(|service| service.id.as_str())
        .collect();
    if let Some(label) = overlay(name)
        && label.os.iter().any(|one| one == os)
    {
        found.extend(label.overlay.as_deref());
    }
    found
}

/// The services `name` stands for on any OS, as a site can define one for an OS the agent
/// doesn't have it on.
pub fn members(name: &str) -> impl Iterator<Item = &'static str> {
    let services = NAMES.services.iter();
    let named =
        services.filter(move |one| one.id == name || one.overlays.iter().any(|o| o == name));
    named.map(|service| service.id.as_str())
}

/// The agent's own definitions of the service `id` on `os`.
#[must_use]
pub fn catalogue(id: &str, os: &str) -> &'static [String] {
    service(id)
        .and_then(|service| service.on.get(os))
        .map_or(&[], |on| &on.catalogue)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalogue::Catalogue;

    #[test]
    fn every_name_is_known_and_has_something_on_an_os() {
        let mut count = 0;
        for name in names().skip(LEVELS.len()) {
            assert!(is_known(name), "{name}");
            let on = ["linux", "windows", "macos"].map(|os| stands_for(name, os).len());
            assert_ne!(on, [0; 3], "{name}");
            count += 1;
        }
        assert!(count > 100, "{count} names");
        for (name, wanted) in LEVELS {
            assert!(is_known(name) && level(name) == Some(wanted), "{name}");
            assert!(stands_for(name, "linux").is_empty(), "{name}");
        }
        for name in ["", "Medium", "every-service", "webserver", "medium "] {
            assert!(!is_known(name), "{name:?}");
        }
    }

    #[test]
    fn an_overlay_stands_for_its_services_and_a_service_for_itself() {
        for (name, os, wanted) in [
            ("database", "windows", "mssql"),
            ("web", "linux", "nginx"),
            ("nginx", "linux", "nginx"),
            (TLS_CHECK, "macos", TLS_CHECK),
        ] {
            assert!(stands_for(name, os).contains(wanted), "{name} on {os}");
        }
        assert_eq!(stands_for("nginx", "linux").len(), 1);
        assert!(stands_for("nginx", "macos").is_empty());
        assert!(stands_for("compliance", "macos").is_empty());
    }

    /// A definition with no service couldn't be turned on by `profiles` or off by `leave_out`.
    #[test]
    fn the_services_name_every_definition_and_no_other() {
        let catalogue = Catalogue::built_in().unwrap();
        let defined = catalogue.entries().iter();
        let defined = defined.map(|entry| (entry.os.clone(), entry.id.clone()));
        let named = NAMES.services.iter().flat_map(|service| &service.on);
        let named =
            named.flat_map(|(os, on)| on.catalogue.iter().map(|id| (os.clone(), id.clone())));
        assert_eq!(
            named.collect::<BTreeSet<_>>(),
            defined.collect::<BTreeSet<_>>()
        );
    }
}

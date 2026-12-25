// Project:   hyperi-agent
// File:      crates/agent-core/tests/integration/checks_service.rs
// Purpose:   The service reader against the shared config cases
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The service reader against `compliance/config-cases`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use agent_core::checks::facts::{Found, Method, Unreadable};
use agent_core::checks::service::{Installed, read};
use agent_core::checks::{Files, Shared, Version};
use serde::Deserialize;
use serde_json::Value;

/// The files of a case, by path.
#[derive(Deserialize)]
struct Held(BTreeMap<String, Value>);

impl Held {
    fn get(&self, path: &Path, owners: &[String]) -> Result<String, Unreadable> {
        let file = self.0.get(path.to_str().unwrap());
        let file = file.ok_or(Unreadable::NotFound)?;
        if let Some(text) = file.as_str() {
            return Ok(text.to_owned());
        }
        if let Some(owner) = file["owner"].as_str() {
            let is_trusted = owners.iter().any(|one| one == owner);
            let text = file["text"].as_str().unwrap().to_owned();
            return if is_trusted {
                Ok(text)
            } else {
                Err(Unreadable::Untrusted)
            };
        }
        let why = [
            ("denied", Unreadable::PermissionDenied),
            ("writable", Unreadable::Untrusted),
            ("fill", Unreadable::TooLarge),
        ];
        Err(why
            .into_iter()
            .find(|(key, _)| file.get(key).is_some())
            .unwrap()
            .1)
    }
}

impl Files for Held {
    fn text(&self, path: &Path, owners: &[String]) -> Result<String, Unreadable> {
        self.get(path, owners)
    }

    fn certificate(&self, path: &Path) -> Result<Vec<u8>, Unreadable> {
        self.get(path, &[]).map(String::into_bytes)
    }

    fn list(&self, dir: &Path) -> Result<Vec<String>, Unreadable> {
        let names: BTreeSet<String> = (self.0.keys())
            .filter_map(|path| Path::new(path).strip_prefix(dir).ok())
            .filter_map(|rest| rest.iter().next())
            .map(|name| name.to_str().unwrap().to_owned())
            .collect();
        if names.is_empty() {
            return Err(Unreadable::NotFound);
        }
        Ok(names.into_iter().collect())
    }
}

/// A fact as one line, for a readable difference.
fn line(check: &str, method: Method, found: &Found) -> String {
    format!("{check} {method:?} {found:?}")
}

#[test]
fn the_reader_gives_the_facts_of_every_config_case() {
    let shared = Shared::built_in().unwrap();
    let cases = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../compliance/config-cases");
    let (mut count, mut wrong) = (0, Vec::new());
    for entry in fs::read_dir(cases).unwrap() {
        let path = entry.unwrap().path();
        let case: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        let text = |key: &str| case[key].as_str().unwrap();
        let library = case.get("library").map(BTreeMap::deserialize);
        let files = Held::deserialize(&case["files"]).unwrap();
        let facts = read(
            &shared.services[text("service")],
            &shared,
            &files,
            &Installed {
                version: Version::new(text("version")).as_ref(),
                package: text("package"),
                config: Path::new(text("config")),
                library: &library.transpose().unwrap().unwrap_or_default(),
            },
        );
        let mut given: Vec<String> = (facts.iter())
            .map(|one| line(&one.check, one.method, &one.found))
            .collect();
        let mut wanted: Vec<String> = (case["facts"].as_array().unwrap().iter())
            .map(|fact| {
                let found = if fact["off"] == true {
                    Found::Off
                } else if let Some(why) = fact.get("unreadable") {
                    Found::Unreadable(Unreadable::deserialize(why).unwrap())
                } else {
                    Found::Values(Vec::deserialize(&fact["values"]).unwrap())
                };
                let method = Method::deserialize(&fact["method"]).unwrap();
                line(fact["check"].as_str().unwrap(), method, &found)
            })
            .collect();
        given.sort();
        wanted.sort();
        count += 1;
        if given != wanted {
            let name = path.file_stem().unwrap().to_string_lossy().into_owned();
            wrong.push(format!("{name}\n  gives {given:#?}\n  wants {wanted:#?}"));
        }
    }
    assert!(count >= 36, "{count} cases");
    assert!(
        wrong.is_empty(),
        "{} of {count} differ:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

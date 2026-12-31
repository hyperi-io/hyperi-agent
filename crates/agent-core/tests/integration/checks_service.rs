// Project:   hyperi-agent
// File:      crates/agent-core/tests/integration/checks_service.rs
// Purpose:   The service reader against the shared config cases
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The service reader against `compliance/config-cases`.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use agent_core::checks::defaults::library_version;
use agent_core::checks::facts::{End, Fact, Found, Kind, Method, Target, TargetId, Unreadable};
use agent_core::checks::service::{Copied, Installed, Library, OnHost, Package, facts, read};
use agent_core::checks::{Files, Shared, Version};
use agent_core::config::ServiceOverride;
use agent_core::discover;
use serde::Deserialize;
use serde_json::{Value, json};

/// How long a scan may read.
const SCAN: Duration = Duration::from_secs(45);

/// The files of a case, by path.
#[derive(Deserialize)]
struct Held(BTreeMap<String, Value>);

impl Held {
    fn get(&self, path: &Path, owners: &[String]) -> Result<String, Unreadable> {
        // A name joined to a folder on Windows has a backslash between them.
        let is_key = path.extension().is_some_and(|end| end == "key");
        let path = path.to_str().unwrap().replace('\\', "/");
        assert!(!is_key, "a private key was opened: {path}");
        let is_folder = || {
            self.0
                .keys()
                .any(|one| one.starts_with(&format!("{path}/")))
        };
        let missing = || {
            if is_folder() {
                Unreadable::Error
            } else {
                Unreadable::NotFound
            }
        };
        let file = self.0.get(&path).ok_or_else(missing)?;
        // The host's reader takes no more of a file.
        let whole = |text: String| {
            let is_small = text.len() <= 4 << 20;
            is_small.then_some(text).ok_or(Unreadable::TooLarge)
        };
        if let Some(text) = file.as_str() {
            return whole(text.to_owned());
        }
        if let Some(owner) = file["owner"].as_str() {
            let is_trusted = owners.iter().any(|one| one == owner);
            let text = file["text"].as_str().unwrap().to_owned();
            return if is_trusted {
                whole(text)
            } else {
                Err(Unreadable::Untrusted)
            };
        }
        if let Some(size) = file["fill"].as_u64() {
            // A byte past the limit says as much as the rest.
            let size = size.min((4 << 20) + 1);
            return whole("#".repeat(usize::try_from(size).unwrap()));
        }
        let why = [
            ("denied", Unreadable::PermissionDenied),
            ("writable", Unreadable::Untrusted),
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
        let name = path.to_str().unwrap().replace('\\', "/");
        let owner = self.0.get(&name).and_then(|file| file["owner"].as_str());
        let owners: Vec<String> = owner.map(str::to_owned).into_iter().collect();
        self.get(path, &owners).map(String::into_bytes)
    }

    fn list(&self, dir: &Path) -> Result<Option<Vec<String>>, Unreadable> {
        let name = dir.to_str().unwrap().replace('\\', "/");
        if let Some(file) = self.0.get(&name) {
            let is_denied = file.get("denied").is_some();
            return (!is_denied)
                .then_some(None)
                .ok_or(Unreadable::PermissionDenied);
        }
        let names: BTreeSet<String> = (self.0.keys())
            .filter_map(|path| Path::new(path).strip_prefix(dir).ok())
            .filter_map(|rest| rest.iter().next())
            .map(|name| name.to_str().unwrap().to_owned())
            .collect();
        if names.is_empty() {
            return Err(Unreadable::NotFound);
        }
        // Nor of a folder.
        let is_small = names.len() <= 10_000;
        let names = is_small.then(|| names.into_iter().collect());
        names.map(Some).ok_or(Unreadable::TooLarge)
    }
}

/// Files that can be read, with a time limit that runs out after some looks at it.
struct Late(Held, Cell<usize>);

impl Files for Late {
    fn text(&self, path: &Path, owners: &[String]) -> Result<String, Unreadable> {
        self.0.text(path, owners)
    }

    fn certificate(&self, path: &Path) -> Result<Vec<u8>, Unreadable> {
        self.0.certificate(path)
    }

    fn list(&self, dir: &Path) -> Result<Option<Vec<String>>, Unreadable> {
        self.0.list(dir)
    }

    fn in_time(&self) -> Result<(), Unreadable> {
        let left = self.1.get().checked_sub(1).ok_or(Unreadable::Timeout)?;
        self.1.set(left);
        Ok(())
    }
}

/// Each config case, by its file's name.
fn cases() -> Vec<(String, Value)> {
    let cases = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../compliance/config-cases");
    let paths = fs::read_dir(cases)
        .unwrap()
        .map(|entry| entry.unwrap().path());
    let paths = paths.filter(|path| path.extension().is_some_and(|end| end == "json"));
    let case = |path: PathBuf| {
        let name = path.file_stem().unwrap().to_string_lossy().into_owned();
        let text = fs::read_to_string(&path).unwrap();
        (name, serde_json::from_str(&text).unwrap())
    };
    paths.map(case).collect()
}

/// A fact as one line, for a readable difference.
fn line(check: &str, method: Method, found: &Found) -> String {
    format!("{check} {method:?} {found:?}")
}

#[test]
fn the_reader_gives_the_facts_of_every_config_case() {
    let shared = Shared::built_in().unwrap();
    let (mut count, mut wrong) = (0, Vec::new());
    for (name, case) in cases() {
        let text = |key: &str| case[key].as_str().unwrap();
        let uses = case.get("library").map(BTreeMap::deserialize);
        let library = Library {
            version: case["library_version"].as_str().and_then(library_version),
            uses: uses.transpose().unwrap().unwrap_or_default(),
        };
        let files = Held::deserialize(&case["files"]).unwrap();
        let facts = read(
            &shared.services[text("service")],
            &shared,
            &files,
            &Installed {
                version: Version::new(text("version")).as_ref(),
                package: text("package"),
                release: case.get("release").map_or("", |one| one.as_str().unwrap()),
                config: Path::new(text("config")),
                library: &library,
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
        // Its include has a backslash in it, which is a separator on Windows.
        let is_unix_path = name == "nginx-include-escaped-folder";
        if given != wanted && !(cfg!(windows) && is_unix_path) {
            wrong.push(format!("{name}\n  gives {given:#?}\n  wants {wanted:#?}"));
        }
    }
    assert_eq!(count, 147, "a case was added or lost");
    assert!(
        wrong.is_empty(),
        "{} of {count} differ:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

#[test]
fn a_command_for_openssl_that_can_change_the_versions_leaves_an_error() {
    let shared = Shared::built_in().unwrap();
    let nginx = |line: &str| {
        format!(
            "http {{ server {{ listen 443 ssl; ssl_protocols TLSv1.3; ssl_conf_command {line}; }} }}"
        )
    };
    let apache =
        |line: &str| format!("SSLEngine on\nSSLProtocol TLSv1.3\nSSLOpenSSLConfCmd {line}\n");
    for (command, is_read) in [
        ("Protocol ALL", false),
        ("MinProtocol TLSv1", false),
        ("MaxProtocol TLSv1.2", false),
        ("Curves P-384", true),
    ] {
        for (id, text) in [("nginx", nginx(command)), ("apache", apache(command))] {
            let files = Held::deserialize(json!({ "/etc/main": text })).unwrap();
            let facts = read(
                &shared.services[id],
                &shared,
                &files,
                &Installed {
                    version: None,
                    package: "",
                    release: "",
                    config: Path::new("/etc/main"),
                    library: &Library::default(),
                },
            );
            let versions: Vec<_> = (facts.iter())
                .filter(|fact| fact.check == "tls.versions")
                .map(|fact| &fact.found)
                .collect();
            let set = Found::Values(vec!["TLSv1.3".to_owned()]);
            let wanted = if is_read {
                set
            } else {
                Found::Unreadable(Unreadable::Error)
            };
            assert_eq!(versions, [&wanted], "{id} {command}");
        }
    }
}

#[test]
fn a_sites_check_gets_every_value_a_services_key_is_given() {
    let shared = Shared::built_in().unwrap();
    let mut count = 0;
    for (name, case) in cases() {
        let service = &shared.services[case["service"].as_str().unwrap()];
        let files = Held::deserialize(&case["files"]).unwrap();
        let config = Path::new(case["config"].as_str().unwrap());
        for setting in case["settings"].as_array().into_iter().flatten() {
            let key = setting["key"].as_str().unwrap();
            let why = setting.get("unreadable").map(Unreadable::deserialize);
            let wanted = (
                Vec::deserialize(&setting["values"]).unwrap(),
                why.transpose().unwrap(),
            );
            let given = service.setting(&files, config, setting["section"].as_str(), key);
            assert_eq!(given, wanted, "{key} in {name}");
            count += 1;
        }
    }
    assert_eq!(count, 17, "a setting was added or lost");
}

#[test]
fn a_sites_check_reads_each_copy_of_a_service() {
    let shared = Shared::built_in().unwrap();
    let service = &shared.services["postgresql"];
    let files = json!({
        "/a/postgresql.conf": "port = 1", "/a/PG_VERSION": "16",
        "/b/postgresql.conf": "port = 2", "/b/PG_VERSION": "17",
    });
    let port = |copies: Vec<Copy>| {
        let found: Arc<dyn discover::Service> = Arc::new(FoundService("postgresql", copies));
        let host = OnHost {
            live: false,
            found: &[found],
            overrides: &BTreeMap::new(),
            files: &Held::deserialize(&files).unwrap(),
            packages: &|_| Err(Unreadable::Error),
            is_running: &|_| false,
            ends: Instant::now() + SCAN,
        };
        host.setting(service, None, "port")
    };
    let a = (Some("a"), Ok("/a/postgresql.conf"));
    let b = (Some("b"), Ok("/b/postgresql.conf"));
    let both = vec!["1".to_owned(), "2".to_owned()];
    assert_eq!(port(vec![a, b]), (both.clone(), None));
    let gone = (Some("c"), Err("gone"));
    let not_found = Some(Unreadable::NotFound);
    assert_eq!(port(vec![a, gone, b]), (both, not_found));
    assert_eq!(port(vec![]), (Vec::new(), not_found));
    // The first 32 are read, and one more says there are others.
    let many = |count: usize| port(vec![a; count]);
    assert_eq!(many(32), (vec!["1".to_owned(); 32], None));
    let too_large = Some(Unreadable::TooLarge);
    assert_eq!(many(33), (vec!["1".to_owned(); 32], too_large));
}

#[test]
fn a_copy_goes_by_its_configs_own_version_ahead_of_the_packages() {
    let shared = Shared::built_in().unwrap();
    let service = &shared.services["postgresql"];
    let conf = json!({ "owner": "postgres", "text": "ssl = on\n" });
    let files = Held::deserialize(json!({
        "/etc/postgresql/11/main/postgresql.conf": conf,
        "/etc/postgresql/11/main/PG_VERSION": "11\n",
        "/var/lib/pgsql/data/postgresql.conf": conf,
        "/var/lib/pgsql/data/PG_VERSION": { "owner": "postgres", "text": "13\n" },
        "/srv/pg/postgresql.conf": conf,
        "/srv/pg/PG_VERSION": "12",
    }))
    .unwrap();
    let packages = BTreeMap::from([("postgresql-17".to_owned(), vec![package("17.2")])]);
    let both = ["TLSv1.2", "TLSv1.3"].map(str::to_owned).to_vec();
    let library = Library {
        uses: BTreeMap::from([("tls.versions".to_owned(), both)]),
        ..Library::default()
    };
    let versions = |config: &str, instance: Option<&str>, files: &Held| {
        let copy = Copied {
            instance,
            config: Ok(Path::new(config)),
        };
        let facts = facts(service, &shared, files, copy, &packages, &library);
        let fact = facts.iter().find(|fact| fact.check == "tls.versions");
        let fact = fact.unwrap();
        assert_eq!(fact.target.role, Some(End::Server));
        assert_eq!(fact.target.path, config);
        let Found::Values(values) = &fact.found else {
            return (
                fact.target.id.as_str().to_owned(),
                fact.target.version.clone(),
                0,
            );
        };
        (
            fact.target.id.as_str().to_owned(),
            fact.target.version.clone(),
            values.len(),
        )
    };
    let given = |id: &str, version: &str, count: usize| (id.to_owned(), version.to_owned(), count);
    let debian = "/etc/postgresql/11/main/postgresql.conf";
    // Version 11 has no setting for the lowest version, so nothing is known of it.
    assert_eq!(
        versions(debian, Some("11-main"), &files),
        given("postgresql:11-main", "11", 0)
    );
    let red_hat = "/var/lib/pgsql/data/postgresql.conf";
    assert_eq!(
        versions(red_hat, None, &files),
        given("postgresql", "13", 2)
    );
    // A place the entry doesn't list has the package's.
    assert_eq!(
        versions("/srv/pg/postgresql.conf", None, &files),
        given("postgresql", "17.2", 2)
    );
    // Alpine's config can name another data folder than the highest there.
    let alpine = "/etc/postgresql/postgresql.conf";
    let at = |named: &str| {
        let files = json!({
            (alpine): format!("ssl = on\n{named}"),
            "/var/lib/postgresql/14/data/PG_VERSION": "14",
            "/var/lib/postgresql/16/data/PG_VERSION": "16",
        });
        versions(alpine, None, &Held::deserialize(files).unwrap())
    };
    assert_eq!(at(""), given("postgresql", "16", 2));
    let named = "data_directory = '/var/lib/postgresql/14/data'";
    assert_eq!(at(named), given("postgresql", "14", 2));
    let hostile = Held::deserialize(json!({
        "/var/lib/pgsql/data/postgresql.conf": conf,
        "/var/lib/pgsql/data/PG_VERSION": { "owner": "postgres", "text": "s3cret" },
    }))
    .unwrap();
    assert_eq!(
        versions(red_hat, None, &hostile),
        given("postgresql", "17.2", 2)
    );
}

#[test]
fn a_config_past_a_limit_says_so_beside_what_was_read() {
    let shared = Shared::built_in().unwrap();
    let on = "listen 443 ssl; ssl_protocols TLSv1.3;";
    let suites =
        |count: usize| format!("{on} ssl_ciphers {};", vec!["AES256-SHA"; count].join(":"));
    let signed = |count: usize| {
        let names: Vec<String> = (0..count).map(|n| format!("n{n}")).collect();
        format!(
            "{on} ssl_conf_command SignatureAlgorithms {};",
            names.join(":")
        )
    };
    // The last word is a group that TLS 1.2 can't use.
    let groups = |count: usize| {
        let names = vec!["X25519"; count - 1].join(":");
        format!("listen 443 ssl; ssl_protocols TLSv1.2; ssl_ecdh_curve {names}:MLKEM1024;")
    };
    let words = |count: usize| {
        let words = vec!["!AESCCM"; count - 1].join(":");
        format!("listen 443 ssl; ssl_protocols TLSv1.2; ssl_ciphers AES256-SHA:{words};")
    };
    let keys = |count: usize| format!("{on} {}", "ssl_certificate /none;".repeat(count));
    for (own, check, is_whole) in [
        (signed(512), "tls.signatures", true),
        (signed(513), "tls.signatures", false),
        (groups(512), "tls.groups", true),
        (groups(513), "tls.groups", false),
        (words(1024), "tls.ciphers", true),
        (words(1025), "tls.ciphers", false),
        (
            suites(1100).replace("TLSv1.3", "TLSv1.2"),
            "tls.ciphers",
            false,
        ),
        (keys(512), "tls.certificate", true),
        (keys(513), "tls.certificate", false),
        (format!("{on} listen 1-1000;"), "tls.versions", true),
        (format!("{on} listen 1-1001;"), "tls.versions", false),
    ] {
        let conf = format!("http {{ server {{ {own} }} }}");
        let files = Held::deserialize(json!({ "/etc/nginx/nginx.conf": conf })).unwrap();
        let version = Version::new("1.24.0");
        let at = Installed {
            version: version.as_ref(),
            package: "nginx",
            release: "",
            config: Path::new("/etc/nginx/nginx.conf"),
            library: &Library::default(),
        };
        let facts = read(&shared.services["nginx"], &shared, &files, &at);
        let too_large = Found::Unreadable(Unreadable::TooLarge);
        let is_told = (facts.iter()).any(|one| one.check == check && one.found == too_large);
        assert_eq!(!is_told, is_whole, "{check}: {}", conf.len());
    }
}

#[test]
fn hosts_that_may_each_be_the_first_are_counted_up_to_a_limit() {
    let shared = Shared::built_in().unwrap();
    let known = Library {
        version: Version::new("3.0.13"),
        ..Library::default()
    };
    let own = "SSLProtocol -all +TLSv1.3\n";
    for (count, set, library, is_whole) in [
        (400, "", &Library::default(), true),
        (20_000, "", &Library::default(), false),
        // A host that takes nothing from the first isn't counted.
        (1_000, own, &known, true),
        (1_000, own, &Library::default(), false),
    ] {
        let host = format!("<VirtualHost *:443>\n{set}</VirtualHost>\n").repeat(count);
        let conf = format!("SSLEngine on\n<IfVersion >= 2.4>\n{host}</IfVersion>\n");
        let files = Held::deserialize(json!({ "/etc/apache2/apache2.conf": conf })).unwrap();
        let version = Version::new("2.4.58");
        let at = Installed {
            version: version.as_ref(),
            package: "apache2",
            release: "",
            config: Path::new("/etc/apache2/apache2.conf"),
            library,
        };
        let facts = read(&shared.services["apache"], &shared, &files, &at);
        let too_large = Found::Unreadable(Unreadable::TooLarge);
        for check in [
            "tls.versions",
            "tls.ciphers",
            "tls.groups",
            "tls.signatures",
            "tls.certificate",
        ] {
            let is_told = (facts.iter()).any(|one| one.check == check && one.found == too_large);
            assert_eq!(!is_told, is_whole, "{count} {set} {check}");
        }
    }
}

#[test]
fn a_scan_out_of_time_says_so_wherever_it_stopped() {
    let shared = Shared::built_in().unwrap();
    let host = "<VirtualHost *:443>\nSSLEngine on\nSSLProtocol -all +TLSv1.2\n</VirtualHost>\n";
    let conf = json!({ "/etc/apache2/apache2.conf": host.repeat(3) });
    let version = Version::new("2.4.58");
    let at = Installed {
        version: version.as_ref(),
        package: "apache2",
        release: "",
        config: Path::new("/etc/apache2/apache2.conf"),
        library: &Library::default(),
    };
    let facts_after = |looks: usize| {
        let files = Late(Held::deserialize(&conf).unwrap(), Cell::new(looks));
        read(&shared.services["apache"], &shared, &files, &at)
    };
    let whole = facts_after(usize::MAX);
    let late = Found::Unreadable(Unreadable::Timeout);
    assert!(whole.iter().all(|one| one.found != late));
    let mut looks = 0;
    while facts_after(looks) != whole {
        let is_told = facts_after(looks).iter().any(|one| one.found == late);
        assert!(is_told, "{looks}");
        looks += 1;
    }
    // Each check of each host looks at the time.
    assert!(looks > 3, "{looks}");
}

#[test]
fn a_packages_release_picks_its_builders_default() {
    let shared = Shared::built_in().unwrap();
    let conf = json!({ "/etc/nginx/nginx.conf": "http { server { listen 443 ssl; } }" });
    let files = Held::deserialize(conf).unwrap();
    let library = Library {
        uses: BTreeMap::from([("tls.versions".to_owned(), vec!["TLSv1.3".to_owned()])]),
        ..Library::default()
    };
    // Red Hat's follows the library, and a plus is one of the marks between two parts.
    for (release, count) in [
        ("32.el9_9.2", 1),
        ("9.module+el8.4.0+542+81547229", 1),
        ("1.el9.ngx", 3),
        ("6ubuntu14.25", 3),
        ("1.xel9", 3),
        ("", 3),
    ] {
        let copy = Copied {
            instance: None,
            config: Ok(Path::new("/etc/nginx/nginx.conf")),
        };
        let nginx = Package {
            release: release.to_owned(),
            ..package("1.20.1")
        };
        let packages = BTreeMap::from([("nginx".to_owned(), vec![nginx])]);
        let service = &shared.services["nginx"];
        let facts = facts(service, &shared, &files, copy, &packages, &library);
        let fact = facts.iter().find(|fact| fact.check == "tls.versions");
        let Found::Values(values) = &fact.unwrap().found else {
            panic!("{release}: no versions")
        };
        assert_eq!(values.len(), count, "{release}: {values:?}");
    }
}

#[test]
fn a_copy_whose_config_cant_be_told_is_unknown_on_each_check() {
    let shared = Shared::built_in().unwrap();
    let files = Held(BTreeMap::new());
    let (packages, library) = (BTreeMap::new(), Library::default());
    for service in shared.services.values() {
        let copy = Copied {
            instance: Some("no such id"),
            config: Err(Unreadable::NotFound),
        };
        let facts = facts(service, &shared, &files, copy, &packages, &library);
        assert_eq!(facts.len(), 5, "{}", service.id);
        for fact in facts {
            assert_eq!(fact.found, Found::Unreadable(Unreadable::NotFound));
            assert_eq!(fact.target.id.as_str(), service.id);
        }
    }
}

fn package(version: &str) -> Package {
    Package {
        version: version.to_owned(),
        release: String::new(),
    }
}

/// A copy of a service that can't be looked for.
pub const CLOSED: Copy = (None, Err("closed"));

/// A service discovery finds, with a config or why it has none.
pub struct FoundService(pub &'static str, pub Vec<Copy>);

/// A copy's instance and config.
pub type Copy = (Option<&'static str>, Result<&'static str, &'static str>);

impl discover::Service for FoundService {
    fn id(&self) -> &str {
        self.0
    }

    fn installed(&self) -> Result<Vec<discover::Installed>, discover::Missing> {
        let copy = |(instance, _): &Copy| discover::Installed {
            instance: instance.map(str::to_owned),
            detail: String::new(),
        };
        if self.1.is_empty() {
            return Err(discover::Missing::sure("not here"));
        }
        if self.1 == [CLOSED] {
            return Err("its folder is closed".to_owned().into());
        }
        Ok(self.1.iter().map(copy).collect())
    }

    fn config_of(&self, copy: &discover::Installed) -> Result<PathBuf, String> {
        let mut copies = self.1.iter();
        let one = copies.find(|(instance, _)| *instance == copy.instance.as_deref());
        one.unwrap().1.map(PathBuf::from).map_err(str::to_owned)
    }

    fn logs_from(
        &self,
        _: &discover::Installed,
        _: &Path,
    ) -> Result<discover::Logs, discover::Missing> {
        unimplemented!("a check reads no log")
    }
}

/// The facts on `found`, as `target version path check values`, with one site override for nginx,
/// which runs.
fn on_host(found: Vec<FoundService>, os: &[Fact], nginx: Option<&str>) -> Vec<String> {
    on_host_where(true, found, os, nginx)
}

fn on_host_where(
    runs: bool,
    found: Vec<FoundService>,
    os: &[Fact],
    nginx: Option<&str>,
) -> Vec<String> {
    let shared = Shared::built_in().unwrap();
    let conf = "http { server { listen 443 ssl; ssl_protocols TLSv1.3; } }";
    let files = json!({ "/etc/nginx/nginx.conf": conf, "/opt/nginx.conf": conf });
    let site = ServiceOverride {
        config: nginx.map(PathBuf::from),
        ..ServiceOverride::default()
    };
    let services: Vec<Arc<dyn discover::Service>> = (found.into_iter())
        .map(|one| Arc::new(one) as Arc<dyn discover::Service>)
        .collect();
    let host = OnHost {
        live: false,
        found: &services,
        overrides: &BTreeMap::from([("nginx".to_owned(), site)]),
        files: &Held::deserialize(&files).unwrap(),
        packages: &|names| {
            assert!(names.contains(&"nginx-core"), "{names:?}");
            Ok(BTreeMap::from([(
                "nginx-core".to_owned(),
                vec![package("1.28.0")],
            )]))
        },
        is_running: &|service| runs && service.id == "nginx",
        ends: Instant::now() + SCAN,
    };
    let facts = host.facts(&shared, os).into_iter().map(|fact| {
        let Target {
            id, version, path, ..
        } = &fact.target;
        format!(
            "{} {version} {path} {} {:?}",
            id.as_str(),
            fact.check,
            fact.found
        )
    });
    facts.collect()
}

#[test]
fn a_detected_service_has_its_config_version_and_library() {
    let nginx = || {
        vec![FoundService(
            "nginx",
            vec![(None, Ok("/etc/nginx/nginx.conf"))],
        )]
    };
    let is_told = |facts: &[String], line: &str| facts.iter().any(|fact| fact == line);

    let facts = on_host(nginx(), &[], None);
    let versions = r#"nginx 1.28.0 /etc/nginx/nginx.conf tls.versions Values(["TLSv1.3"])"#;
    assert!(is_told(&facts, versions), "{facts:#?}");

    let facts = on_host(nginx(), &[], Some("/opt/nginx.conf"));
    let versions = versions.replace("/etc/nginx/", "/opt/");
    assert!(is_told(&facts, &versions), "{facts:#?}");

    // One that runs where discovery can't place it is told of, and a site can say where it is.
    let unplaced = || vec![FoundService("nginx", vec![])];
    let facts = on_host(unplaced(), &[], None);
    let lost = "nginx 1.28.0  tls.versions Unreadable(NotFound)";
    assert!(is_told(&facts, lost), "{facts:#?}");
    let facts = on_host(unplaced(), &[], Some("/opt/nginx.conf"));
    assert!(is_told(&facts, &versions), "{facts:#?}");

    // One that can't be looked for is never taken for one that isn't there.
    let closed = || vec![FoundService("nginx", vec![CLOSED])];
    for runs in [true, false] {
        let facts = on_host_where(runs, closed(), &[], None);
        let unread = "nginx 1.28.0  tls.versions Unreadable(Error)";
        assert!(is_told(&facts, unread), "{facts:#?}");
        let facts = on_host_where(runs, closed(), &[], Some("/opt/nginx.conf"));
        assert!(is_told(&facts, &versions), "{facts:#?}");
    }
    assert_eq!(on_host_where(false, unplaced(), &[], None), [""; 0]);

    // Groups that nginx leaves alone are the library's, where one fact says what those are.
    let of = |found: Found| {
        let id = TargetId::new("os-openssl").unwrap();
        let target = Target::new(id, "OpenSSL default".to_owned(), Kind::Os);
        Fact::new(target, "tls.groups", Method::Default, found)
    };
    let known = of(Found::Values(vec!["X25519MLKEM768".to_owned()]));
    let groups = |os: &[Fact]| {
        let facts = on_host(nginx(), os, None);
        let mut all = facts
            .into_iter()
            .filter(|fact| fact.contains(" tls.groups "));
        (all.next().unwrap(), all.next())
    };
    let (told, more) = groups(std::slice::from_ref(&known));
    assert!(told.ends_with(r#"Values(["X25519MLKEM768"])"#), "{told}");
    assert_eq!(more, None);
    let partly = of(Found::Unreadable(Unreadable::NotSet));
    for os in [
        vec![],
        vec![known.clone(), partly],
        vec![known.clone(), known],
    ] {
        assert!(groups(&os).0.ends_with("Unreadable(NotSet)"));
    }
}

#[test]
fn a_library_with_tls_1_3_off_has_none_of_its_groups_or_signatures() {
    let shared = Shared::built_in().unwrap();
    let of = |id: &str, version: &str, check: &str, found: Found| {
        let mut target = Target::new(TargetId::new(id).unwrap(), id.to_owned(), Kind::Os);
        target.version = version.to_owned();
        Fact::new(target, check, Method::Config, found)
    };
    let fact = |version: &str, check: &str, found: Found| of("os-openssl", version, check, found);
    let values = |names: &str| Found::Values(names.split(' ').map(str::to_owned).collect());
    let (all, error) = (
        "X25519MLKEM768 x25519",
        Found::Unreadable(Unreadable::Error),
    );
    // (what the library's versions are, its groups, what is left of them)
    for (versions, groups, left) in [
        (vec![values("TLSv1.2")], all, values("x25519")),
        (
            vec![values("TLSv1.2"), values("TLSv1.1")],
            all,
            values("x25519"),
        ),
        (vec![values("TLSv1.2")], "p384_mlkem1024", error),
        (vec![values("TLSv1.3 TLSv1.2")], all, values(all)),
        // One end of the two still has it.
        (vec![values("TLSv1.2"), values("TLSv1.3")], all, values(all)),
        (
            vec![Found::Unreadable(Unreadable::NotSet)],
            all,
            values(all),
        ),
        // A newest version is set and no oldest.
        (
            vec![values("TLSv1.2"), Found::Unreadable(Unreadable::NotSet)],
            all,
            values("x25519"),
        ),
        (
            vec![
                values("TLSv1.2"),
                Found::Unreadable(Unreadable::PermissionDenied),
            ],
            all,
            values(all),
        ),
        (vec![], all, values(all)),
    ] {
        let mut facts: Vec<Fact> = (versions.iter())
            .map(|found| fact("3.5.5", "tls.versions", found.clone()))
            .collect();
        facts.push(fact("3.5.5", "tls.groups", values(groups)));
        // A second copy of the library stands alone.
        facts.push(fact("1.1.1", "tls.groups", values(all)));
        shared.drop_unused(&mut facts);
        let told: Vec<&Found> = (facts.iter())
            .filter(|fact| fact.check == "tls.groups")
            .map(|fact| &fact.found)
            .collect();
        assert_eq!(told, [&left, &values(all)], "{versions:?} {groups}");
    }

    // OpenSSL takes ffdhe before TLS 1.3 from 4.0 on, and GnuTLS always has.
    for (id, version, left) in [
        ("os-openssl", "3.5.5", "x25519"),
        ("os-openssl", "4.0.0", "x25519 ffdhe3072"),
        ("os-openssl", "", "x25519 ffdhe3072"),
        ("os-gnutls", "3.8.9", "x25519 ffdhe3072"),
    ] {
        let mut facts = [
            of(id, version, "tls.versions", values("TLSv1.2")),
            of(id, version, "tls.groups", values("x25519 ffdhe3072")),
        ];
        shared.drop_unused(&mut facts);
        assert_eq!(facts[1].found, values(left), "{id} {version}");
    }

    let mut facts = [
        fact("3.5.5", "tls.versions", values("TLSv1.2")),
        fact(
            "3.5.5",
            "tls.signatures",
            values("mldsa87 ecdsa_secp384r1_sha384"),
        ),
    ];
    shared.drop_unused(&mut facts);
    assert_eq!(facts[1].found, values("ecdsa_secp384r1_sha384"));
}

#[test]
fn a_service_takes_the_librarys_groups_and_suites_by_its_own_versions() {
    let shared = Shared::built_in().unwrap();
    let os = |check: &str, names: &str| {
        let id = TargetId::new("os-openssl").unwrap();
        let mut target = Target::new(id, "OpenSSL default".to_owned(), Kind::Os);
        target.version = "1.1.1w".to_owned();
        let names = names.split(' ').map(str::to_owned).collect();
        Fact::new(target, check, Method::Config, Found::Values(names))
    };
    let all = "X25519MLKEM768 x25519 ffdhe2048";
    let conf = "http {\nserver { listen 443 ssl; ssl_protocols TLSv1.3; }\n\
                server { listen 444 ssl; ssl_protocols TLSv1.2; } }";
    let copies = vec![(None, Ok("/etc/nginx/nginx.conf"))];
    let nginx: Arc<dyn discover::Service> = Arc::new(FoundService("nginx", copies));
    let host = OnHost {
        live: false,
        found: &[nginx],
        overrides: &BTreeMap::new(),
        files: &Held::deserialize(json!({ "/etc/nginx/nginx.conf": conf })).unwrap(),
        packages: &|_| {
            let nginx = vec![package("1.28.0")];
            Ok(BTreeMap::from([("nginx".to_owned(), nginx)]))
        },
        is_running: &|_| false,
        ends: Instant::now() + SCAN,
    };
    let facts = host.tls_facts(
        &shared,
        vec![
            os("tls.versions", "TLSv1.2"),
            os("tls.groups", all),
            os("tls.ciphers", "ECDHE-RSA-AES256-GCM-SHA384"),
        ],
    );
    // The library has no suite of TLS 1.3's to give the server that uses it.
    let not_known = Found::Unreadable(Unreadable::NotSet);
    let mut suites = facts.iter().filter(|fact| fact.check == "tls.ciphers");
    assert!(
        suites.any(|fact| fact.target.id.as_str() == "nginx" && fact.found == not_known),
        "{facts:#?}"
    );
    let groups: Vec<String> = (facts.iter())
        .filter(|fact| fact.check == "tls.groups")
        .map(|fact| match &fact.found {
            Found::Values(names) => format!("{} {}", fact.target.id.as_str(), names.join(" ")),
            found => format!("{found:?}"),
        })
        .collect();
    let whole = format!("nginx {all}");
    assert_eq!(groups, ["os-openssl x25519", &whole, "nginx x25519"]);
}

#[test]
fn a_service_that_is_not_here_or_has_no_config_is_told_apart() {
    let none: Vec<String> = Vec::new();
    let not_here = vec![FoundService("postgresql", vec![])];
    assert_eq!(on_host(not_here, &[], None), none);
    let no_entry = vec![FoundService("bind", vec![(None, Ok("/x"))])];
    assert_eq!(on_host(no_entry, &[], None), none);

    let copies = vec![
        (Some("16-main"), Err("gone")),
        (Some("17-Main"), Err("gone")),
    ];
    let services = vec![FoundService("nginx", copies)];
    let facts = on_host(services, &[], None);
    for id in ["nginx:16-main", "nginx:17-main"] {
        let mine = facts
            .iter()
            .filter(|fact| fact.starts_with(&format!("{id} ")));
        let mine: Vec<_> = mine.collect();
        assert_eq!(mine.len(), 5, "{facts:#?}");
        assert!(
            mine.iter()
                .all(|fact| fact.ends_with("Unreadable(NotFound)"))
        );
    }
}

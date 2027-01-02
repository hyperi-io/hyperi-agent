// Project:   hyperi-agent
// File:      crates/agent-core/src/checks/service.rs
// Purpose:   Reads a service's settings as compliance/services describes them
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Reads a service's settings as `compliance/services` describes them.
//!
//! The rules are in `compliance/services/README.md`, with each format's in `format-rules.md`, and
//! `compliance/config-cases` has the facts for each. `conf_tree` reads the files.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Deserialize;

use super::conf_tree::{Files, Given, Level, Snapshot, Standing, Syntax, Tree, expand, joined};
use super::defaults::library_version;
use super::facts::{End, Fact, Found, Kind, Method, Target, TargetId, Unreadable};
use super::live::{self, Door};
use super::names::{Axis, Index, Uses, norm};
use super::openssl::{MAX_WORDS, OpenSsl};
use super::{Shared, Version};
use crate::catalogue::conf::shell_setting;
use crate::config::ServiceOverride;
use crate::discover::{self, Service as Discovered};

/// What `range` counts between, in order.
const VERSIONS: [&str; 4] = ["TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"];
/// Most copies of one service read, as the service's own account can make more.
const MAX_COPIES: usize = 32;
/// How long into a scan its services may be read.
pub(super) const READING: Duration = Duration::from_secs(45);

/// Most addresses taken from one config, which can list any number.
const MAX_ADDRESSES: usize = 64;
/// Most blocks of one config that are judged, and most listeners they may have in all.
const MAX_BLOCKS: usize = 20_000;
const MAX_LISTENERS: usize = 100_000;
/// Most ports one listener may name.
const MAX_PORTS: u16 = 1000;
/// Most values of one list, as the judge takes no more.
pub(super) const MAX_VALUES: usize = 512;

/// The check whose values say which cipher suites count.
const VERSIONS_CHECK: &str = "tls.versions";
const CIPHERS_CHECK: &str = "tls.ciphers";
/// Ends the address of a listener for datagrams.
const DATAGRAM: &str = " udp";

/// The axis of a check whose values can be names that only TLS 1.3 uses.
pub(super) fn tls13_axis(check: &str) -> Option<Axis> {
    match check {
        "tls.groups" => Some(Axis::Groups),
        "tls.signatures" => Some(Axis::Signatures),
        _ => None,
    }
}
/// The target of the library that services use.
pub(super) const OPENSSL: &str = "os-openssl";
/// The address of a server that names none.
const NO_ADDRESS: &str = "80";

/// One entry of `compliance/services`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Service {
    #[serde(rename = "schema")]
    _schema: u8,
    /// Its target id, the same as its catalogue file's.
    pub id: String,
    /// Its name, for people.
    pub name: String,
    /// The packages that hold the program.
    pub packages: Vec<String>,
    /// The names its processes run under.
    #[serde(default)]
    pub processes: Vec<String>,
    /// Accounts besides root whose own config is read.
    #[serde(default)]
    pub owners: Vec<String>,
    /// Where its config can be.
    pub config: Vec<Place>,
    #[serde(rename = "format")]
    syntax: Syntax,
    each: Option<String>,
    flags: Option<Flags>,
    when: Option<Vec<When>>,
    listener: Option<Listener>,
    first: Option<First>,
    live: Option<Live>,
    checks: BTreeMap<String, Vec<Part>>,
}

/// One place a config can be.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Place {
    /// A path in which a `*` is one folder or a part of its name.
    pub path: String,
    /// Where the version is when the package can't say.
    pub version: Option<VersionAt>,
    /// The data folder of a config that names none.
    pub folder: Option<String>,
    /// A file the service reads after its config, where there is one.
    pub last: Option<PathBuf>,
}

/// Where a service's version is.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum VersionAt {
    /// What the `*` of this number stands for.
    Star(usize),
    /// A file beside the config.
    File(String),
}

/// Where a distribution keeps the names Apache starts with defined.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Flags {
    file: PathBuf,
    key: String,
    /// The names its start script adds.
    #[serde(default)]
    always: Vec<String>,
}

impl Flags {
    /// The names, or None where the file doesn't say.
    fn read(&self, files: &dyn Files) -> Option<BTreeSet<String>> {
        let text = (files.text(&self.file, &[]))
            .inspect_err(|why| {
                tracing::debug!(file = %self.file.display(), ?why, "a service's start flags were not read");
            })
            .ok()?;
        let set = shell_setting(&text, &self.key).ok()??;
        if set.contains(['$', '`']) {
            return None;
        }
        let own = (set.split_whitespace())
            .map(|word| word.strip_prefix("-D").unwrap_or(word).to_owned())
            .filter(|name| !name.is_empty());
        Some(own.chain(self.always.iter().cloned()).collect())
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct When {
    key: Key,
    #[serde(default)]
    word: Vec<String>,
    #[serde(default)]
    is: Vec<String>,
    /// What turns it off, where the service refuses any other word.
    #[serde(default)]
    is_off: Vec<String>,
    without: Option<Key>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Listener {
    key: Key,
    default: Vec<String>,
    /// The words that make it one for UDP, which is another listener than TCP's at that address.
    #[serde(default)]
    datagram: Vec<String>,
    before: Version,
    checks: BTreeSet<String>,
}

/// The settings a block takes from the first one at its address.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct First {
    key: Key,
    /// Below this version it takes them whatever its own are.
    before: Version,
    /// The same of the OpenSSL it uses.
    library: Version,
    checks: BTreeSet<String>,
}

/// Where a service takes TLS connections, for the live test.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Live {
    address: Key,
    word: Option<String>,
    ports: Option<Key>,
    port: Option<u16>,
    name: Option<Key>,
    #[serde(default)]
    postgresql: bool,
}

/// A setting's name, and the words its value has to start with.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(from = "String")]
struct Key {
    name: String,
    lead: Vec<String>,
}

impl From<String> for Key {
    fn from(text: String) -> Self {
        let mut words = text.split(' ').map(str::to_ascii_lowercase);
        Self {
            name: words.next().unwrap_or_default(),
            lead: words.collect(),
        }
    }
}

impl Key {
    /// The words of `given` after this key's own, or None when it is another setting.
    fn value<'a>(&self, given: &'a Given) -> Option<&'a [String]> {
        let (lead, value) = given.words.split_at_checked(self.lead.len())?;
        let same = |(a, b): (&String, &String)| a.eq_ignore_ascii_case(b);
        (given.name == self.name && self.lead.iter().zip(lead).all(same)).then_some(value)
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(from = "OneOrMany")]
struct Keys(Vec<Key>);

#[derive(Deserialize)]
#[serde(untagged)]
enum OneOrMany {
    One(Key),
    Many(Vec<Key>),
}

impl From<OneOrMany> for Keys {
    fn from(keys: OneOrMany) -> Self {
        Self(match keys {
            OneOrMany::One(key) => vec![key],
            OneOrMany::Many(keys) => keys,
        })
    }
}

/// One part of a check's list.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Part {
    #[serde(default)]
    key: Keys,
    #[serde(default)]
    over: Vec<Key>,
    #[serde(default)]
    unread: Vec<Key>,
    #[serde(default)]
    kind: Shape,
    split: Option<String>,
    #[serde(default)]
    skip: Vec<char>,
    #[serde(default)]
    drop: Vec<String>,
    #[serde(default)]
    blank: bool,
    unless: Option<String>,
    suites: Option<Suites>,
    #[serde(default)]
    repeat: bool,
    #[serde(default)]
    all: Vec<Row>,
    min: Option<Bound>,
    max: Option<Bound>,
    #[serde(default)]
    library: Vec<String>,
    #[serde(default)]
    library_on: Vec<String>,
    relative_to: Option<Key>,
    curve_in: Option<Key>,
    none_when: Option<NoneWhen>,
    #[serde(default)]
    default: Vec<Row>,
}

/// A setting that leaves a block with nothing for a part to read.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct NoneWhen {
    key: Key,
    is: Vec<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Shape {
    #[default]
    List,
    Toggles,
    Range,
    Certificate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Suites {
    Tls12,
    Tls13,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Bound {
    key: Keys,
    #[serde(default)]
    blank: bool,
    default: Vec<Row>,
}

/// What a service uses when nothing sets it, for the versions, packages and releases it is for.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Row {
    from: Option<Version>,
    #[serde(default)]
    package: Vec<String>,
    #[serde(default)]
    release: Vec<String>,
    values: Option<Vec<String>>,
    #[serde(default)]
    library: bool,
}

/// An installed copy of a service.
#[derive(Debug, Clone, Copy)]
pub struct Installed<'a> {
    /// Its version, or None when it isn't known.
    pub version: Option<&'a Version>,
    /// The package it came from.
    pub package: &'a str,
    /// The package's release, which says who built it.
    pub release: &'a str,
    /// The config that is read first.
    pub config: &'a Path,
    /// The host's TLS library.
    pub library: &'a Library,
}

/// The TLS library a service uses.
#[derive(Debug, Clone, Default)]
pub struct Library {
    /// Its version, or None when it isn't known.
    pub version: Option<Version>,
    /// What it uses, by check. One left out isn't known.
    pub uses: BTreeMap<String, Vec<String>>,
}

/// One copy of a service on a host.
#[derive(Debug, Clone, Copy)]
pub struct Copied<'a> {
    /// What tells it from the others, where there can be several.
    pub instance: Option<&'a str>,
    /// Its config, or why that can't be told.
    pub config: Result<&'a Path, Unreadable>,
}

/// Where the services of a host are looked for.
pub struct OnHost<'a> {
    /// The services discovery can find.
    pub found: &'a [Arc<dyn Discovered>],
    /// Where a site says a service's config is, by service.
    pub overrides: &'a BTreeMap<String, ServiceOverride>,
    /// The host's files.
    pub files: &'a dyn Files,
    /// The installed copies of the packages it is asked for.
    pub packages: &'a dyn Fn(&[&str]) -> Result<Packages, Unreadable>,
    /// Whether a process of a service's runs on the host.
    pub is_running: &'a dyn Fn(&Service) -> bool,
    /// Whether to ask each running service what it accepts too.
    pub live: bool,
    /// When nothing more is read.
    pub ends: Instant,
}

/// An installed copy of a package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Package {
    /// Its version as its maintainer numbers it, with no epoch.
    pub version: String,
    /// What the one who built it adds, such as `32.el9_9.2`.
    pub release: String,
}

/// The installed copies of packages that differ, by name.
pub type Packages = BTreeMap<String, Vec<Package>>;

impl OnHost<'_> {
    /// The facts of each copy of each service in `shared` that is installed. `os` has the facts
    /// of the host's own TLS libraries.
    #[must_use]
    pub fn facts(&self, shared: &Shared, os: &[Fact]) -> Vec<Fact> {
        let installed: Vec<_> = (shared.services.values())
            .filter_map(|service| Some((service, self.copies(service, None)?)))
            .collect();
        if installed.is_empty() {
            return Vec::new();
        }
        let names = (installed.iter()).flat_map(|(service, _)| &service.packages);
        let names: Vec<&str> = names.map(String::as_str).collect();
        let packages = (self.packages)(&names).unwrap_or_else(|why| {
            tracing::debug!(?why, "the versions of the detected services are not known");
            Packages::new()
        });
        let library = library_of(os);
        let started = Instant::now();
        let own = if self.live {
            live::own_addresses()
        } else {
            Vec::new()
        };
        let mut facts = Vec::new();
        for (service, copies) in installed {
            // Another program can listen where a stopped service would.
            let is_asked = self.live && service.live.is_some() && (self.is_running)(service);
            for found in &copies {
                let copy = Copied {
                    instance: found.instance.as_deref(),
                    config: found.config.as_deref().map_err(|why| *why),
                };
                let files = Snapshot::new(self.files, self.ends);
                let mut told = self::facts(service, shared, &files, copy, &packages, &library);
                if let Ok(config) = copy.config
                    && is_asked
                {
                    let version = told.first().map(|fact| fact.target.version.as_str());
                    let version = version.and_then(Version::new);
                    let doors = service.doors(shared, &files, config, version.as_ref(), &own);
                    told.extend(live::facts(shared, &told, &doors, started + live::SCAN));
                }
                if found.is_overridden {
                    for fact in told.iter_mut().filter(|fact| fact.method != Method::Live) {
                        fact.found = Found::Unreadable(Unreadable::Error);
                    }
                }
                facts.append(&mut told);
            }
        }
        facts
    }

    /// The facts of the OS's libraries, `os`, and of its services. A service sets its own versions,
    /// so it takes a library's groups before those the library itself can't use are dropped.
    #[must_use]
    pub fn tls_facts(&self, shared: &Shared, mut os: Vec<Fact>) -> Vec<Fact> {
        let services = self.facts(shared, &os);
        shared.drop_unused(&mut os);
        os.extend(services);
        os
    }

    /// Each installed copy of `service` with its config, or None where there is none. One that
    /// runs and that discovery can't place has the config a site gives it, or none found, and so
    /// does one that can't be looked for. The first past the cap says that there are more.
    /// `setting` is the one to be read, or None for the TLS ones.
    fn copies(&self, service: &Service, setting: Option<&str>) -> Option<Vec<FoundCopy>> {
        let one = self.found.iter().find(|one| one.id() == service.id)?;
        let site = self.overrides.get(&service.id);
        let given = site.and_then(|site| site.config.as_ref());
        let copies = match one.installed() {
            Ok(copies) => copies,
            Err(none) => {
                let why = if !none.is_sure {
                    tracing::debug!(
                        service = service.id,
                        why = none.why,
                        "a service can't be looked for"
                    );
                    Unreadable::Error
                } else if (self.is_running)(service) {
                    Unreadable::NotFound
                } else {
                    return None;
                };
                let config = given.cloned().ok_or(why);
                let copy = discover::Installed {
                    instance: None,
                    detail: String::new(),
                };
                return Some(vec![found_copy(
                    service,
                    one.as_ref(),
                    copy,
                    config,
                    setting,
                )]);
            }
        };
        let copies = copies.into_iter().take(MAX_COPIES + 1).enumerate();
        let copies = copies.map(|(number, copy)| {
            if number == MAX_COPIES {
                return FoundCopy {
                    instance: copy.instance,
                    config: Err(Unreadable::TooLarge),
                    is_overridden: false,
                };
            }
            let config = given.map_or_else(|| one.config_of(&copy), |path| Ok(path.clone()));
            let config = config.map_err(|why| {
                tracing::debug!(
                    service = service.id,
                    why,
                    "a service's config was not found"
                );
                Unreadable::NotFound
            });
            found_copy(service, one.as_ref(), copy, config, setting)
        });
        Some(copies.collect())
    }

    /// Every value the config of each copy of `service` gives `key`, and why a part of one was
    /// not read.
    #[must_use]
    pub fn setting(
        &self,
        service: &Service,
        section: Option<&str>,
        key: &str,
    ) -> (Vec<String>, Option<Unreadable>) {
        let (mut values, mut unread) = (Vec::new(), None);
        if let Err(why) = self.files.in_time() {
            return (values, Some(why));
        }
        let Some(copies) = self.copies(service, Some(key)) else {
            return (values, Some(Unreadable::NotFound));
        };
        for copy in copies {
            if let Err(why) = self.files.in_time() {
                unread = unread.or(Some(why));
                break;
            }
            if copy.is_overridden {
                unread = unread.or(Some(Unreadable::Error));
                continue;
            }
            match copy.config {
                Ok(config) => {
                    let (given, why) = service.setting(self.files, &config, section, key);
                    values.extend(given);
                    unread = unread.or(why);
                }
                Err(why) => unread = unread.or(Some(why)),
            }
        }
        (values, unread)
    }
}

/// `copy` with its config, and whether it started with another value for `setting`.
fn found_copy(
    service: &Service,
    one: &dyn Discovered,
    copy: discover::Installed,
    config: Result<PathBuf, Unreadable>,
    setting: Option<&str>,
) -> FoundCopy {
    let found = config.as_deref().ok();
    let overridden = found.and_then(|config| one.overridden(&copy, config, setting));
    if let Some(why) = &overridden {
        tracing::debug!(
            service = service.id,
            why,
            "a service's config is overridden"
        );
    }
    FoundCopy {
        instance: copy.instance,
        config,
        is_overridden: overridden.is_some(),
    }
}

/// A copy discovery found.
struct FoundCopy {
    instance: Option<String>,
    /// Its config, or why that can't be told.
    config: Result<PathBuf, Unreadable>,
    /// Whether it started with settings in place of its config's.
    is_overridden: bool,
}

/// What the host's OpenSSL uses, by check, where one fact alone says so. With two of them
/// installed, nobody can say which one a service loads.
fn library_of(os: &[Fact]) -> Library {
    let mut all: BTreeMap<&str, Vec<&Found>> = BTreeMap::new();
    let mut versions = BTreeSet::new();
    for fact in os.iter().filter(|fact| fact.target.id.as_str() == OPENSSL) {
        all.entry(&fact.check).or_default().push(&fact.found);
        versions.insert(library_version(&fact.target.version));
    }
    let version = versions.pop_first().flatten();
    let uses = (all.into_iter())
        .filter_map(|(check, found)| match found.as_slice() {
            [Found::Values(values)] => Some((check.to_owned(), values.clone())),
            _ => None,
        })
        .collect();
    Library {
        version: version.filter(|_| versions.is_empty()),
        uses,
    }
}

/// What a service's files say of one check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reading {
    /// The check's id.
    pub check: String,
    /// Where the value came from.
    pub method: Method,
    /// The values, or why there are none.
    pub found: Found,
}

/// One block that is judged alone, as its settings and those round it.
struct Block {
    levels: Vec<Level>,
    /// It takes datagrams alone, which QUIC sends and with TLS 1.3 only.
    is_datagram: bool,
    /// The levels its settings of the listener's checks come from: its own, or a default or a
    /// first block's.
    shared: Vec<Vec<Level>>,
}

/// A value a setting has, or may have.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Candidate {
    /// Nothing sets it.
    Unset,
    /// It is set to nothing.
    Blank,
    Words(Vec<String>),
}

impl Candidate {
    fn of(words: &[String]) -> Self {
        if words.iter().all(String::is_empty) {
            Self::Blank
        } else {
            Self::Words(words.to_vec())
        }
    }
}

/// What one part of a check comes to.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Piece {
    values: Vec<String>,
    is_set: bool,
    /// Why some of it isn't known.
    faults: Vec<Unreadable>,
}

impl Piece {
    const fn set(values: Vec<String>) -> Self {
        Self {
            values,
            is_set: true,
            faults: Vec::new(),
        }
    }

    fn fault(why: Unreadable, is_set: bool) -> Self {
        Self {
            values: Vec::new(),
            is_set,
            faults: vec![why],
        }
    }

    const fn nothing() -> Self {
        Self {
            values: Vec::new(),
            is_set: false,
            faults: Vec::new(),
        }
    }

    fn note(&mut self, why: Unreadable) {
        if !self.faults.contains(&why) {
            self.faults.push(why);
        }
    }
}

/// The facts of `service`, whose files are read through `files`.
#[must_use]
pub fn read(
    service: &Service,
    shared: &Shared,
    files: &dyn Files,
    at: &Installed<'_>,
) -> Vec<Reading> {
    let tree = service.tree(files, at.config);
    let mut reader = Reader {
        service,
        names: &shared.names,
        files,
        at,
        is_whole: tree.faults.is_empty(),
        folder: tree.folder.clone(),
    };
    let mut out = Facts::default();
    let (blocks, is_cut) = reader.blocks(&tree);
    reader.is_whole &= !is_cut;
    let mut faults = tree.faults;
    faults.extend(is_cut.then_some(Unreadable::TooLarge));
    for block in &blocks {
        if let Err(why) = files.in_time() {
            faults.push(why);
            break;
        }
        reader.judge(block, &mut out);
    }
    if faults.is_empty() {
        for check in service.checks.keys() {
            // No block had anything for it.
            if out.0.iter().all(|one| one.check != *check) {
                out.add(check, Method::Config, Found::Off);
            }
        }
    }
    for check in service.checks.keys() {
        for why in &faults {
            out.add(check, Method::Config, Found::Unreadable(*why));
        }
    }
    out.0
}

/// The facts of one copy of `service`. `packages` has those that are installed,
/// and `library` is the host's TLS library.
#[must_use]
pub fn facts(
    service: &Service,
    shared: &Shared,
    files: &dyn Files,
    copy: Copied<'_>,
    packages: &Packages,
    library: &Library,
) -> Vec<Fact> {
    let target =
        |id: &str, name: String| Some(Target::new(TargetId::new(id)?, name, Kind::Service));
    let named = copy.instance.and_then(|instance| {
        let id = format!("{}:{}", service.id, instance.to_ascii_lowercase());
        target(&id, format!("{} {instance}", service.name))
    });
    let Some(mut target) = named.or_else(|| target(&service.id, service.name.clone())) else {
        return Vec::new();
    };
    target.role = Some(End::Server);
    let installed = (service.packages.iter())
        .find_map(|name| Some((name.as_str(), packages.get(name)?.first()?)));
    target.version = installed.map_or_else(String::new, |(_, copy)| copy.version.clone());
    let readings = match copy.config {
        Err(why) => (service.checks.keys())
            .map(|check| Reading {
                check: check.clone(),
                method: Method::Config,
                found: Found::Unreadable(why),
            })
            .collect(),
        Ok(config) => {
            target.path = config.display().to_string();
            // Its own account can write that file, so nothing but a version is taken from it.
            let own = service.version_at(files, config);
            if let Some(own) = own.filter(|own| Version::new(own).is_some()) {
                target.version = own;
            }
            let version = Version::new(&target.version);
            let at = Installed {
                version: version.as_ref(),
                package: installed.map_or("", |(name, _)| name),
                release: installed.map_or("", |(_, copy)| &copy.release),
                config,
                library,
            };
            read(service, shared, files, &at)
        }
    };
    (readings.into_iter())
        .map(|one| Fact::new(target.clone(), one.check, one.method, one.found))
        .collect()
}

impl Service {
    /// Every value the config at `config` gives `key`, wherever or in each block named
    /// `section`, and why a part was not read.
    #[must_use]
    pub fn setting(
        &self,
        files: &dyn Files,
        config: &Path,
        section: Option<&str>,
        key: &str,
    ) -> (Vec<String>, Option<Unreadable>) {
        if section.is_some() && self.syntax == Syntax::KeyValue {
            // Such a config has no sections, so the check can't be what its writer meant.
            return (Vec::new(), Some(Unreadable::Error));
        }
        let tree = self.tree(files, config);
        let key = Key::from(key.to_owned());
        if key.name.starts_with("include") {
            // What it includes stands in its place, so it can't be said to be absent.
            return (Vec::new(), Some(Unreadable::Error));
        }
        let settings = tree.every(section);
        let values = (settings.iter()).filter_map(|given| Some(key.value(given)?.join(" ")));
        // One past the most a check judges says that there are too many.
        let values = values.take(MAX_VALUES + 1);
        let why = tree.faults.first().or_else(|| tree.idle_faults.first());
        (values.collect(), why.copied())
    }

    /// Each address this host has where the config at `config` turns TLS on, in its order.
    /// PostgreSQL has one port with TLS or without, so it counts with TLS off too.
    pub(super) fn doors(
        &self,
        shared: &Shared,
        files: &dyn Files,
        config: &Path,
        version: Option<&Version>,
        own: &[IpAddr],
    ) -> Vec<Door> {
        let tree = self.tree(files, config);
        let reader = Reader {
            service: self,
            names: &shared.names,
            files,
            at: &Installed {
                version,
                package: "",
                release: "",
                config,
                library: &Library::default(),
            },
            is_whole: tree.faults.is_empty(),
            folder: tree.folder.clone(),
        };
        let (mut blocks, _) = reader.blocks(&tree);
        if blocks.is_empty() && self.live.as_ref().is_some_and(|live| live.postgresql) {
            let levels = tree.blocks(self.each.as_deref()).into_iter();
            blocks.extend(levels.map(|levels| Block {
                levels,
                is_datagram: false,
                shared: Vec::new(),
            }));
        }
        // One that rejects every handshake says nothing for another at its address.
        blocks.sort_by_key(|block| reader.rejects(&block.levels));
        let mut out: Vec<Door> = Vec::new();
        for block in blocks {
            for door in reader.doors(&block, own) {
                if out.len() == MAX_ADDRESSES {
                    return out;
                }
                if out.iter().all(|held| held.at != door.at) {
                    out.push(door);
                }
            }
        }
        out
    }

    fn tree(&self, files: &dyn Files, config: &Path) -> Tree {
        let flags = self.flags.as_ref().and_then(|flags| flags.read(files));
        let place = (self.config.iter()).find(|place| {
            config
                .to_str()
                .is_some_and(|path| stars(&place.path, path).is_some())
        });
        let last = place.and_then(|place| place.last.as_deref());
        let mut tree = Tree::read(
            files,
            self.syntax,
            &self.owners,
            config,
            last,
            flags,
            || self.data_folder(files, config),
        );
        let settings = tree.top(self.each.as_deref());
        // The last use of a key alone counts in PostgreSQL's format.
        let most = if self.syntax == Syntax::KeyValue {
            1
        } else {
            usize::MAX
        };
        let is_odd = |when: &When| {
            let said = (settings.iter().rev()).filter_map(|given| when.key.value(given));
            let mut said = said.take(most);
            let knows = |word: &String| is_one_of(word, &when.is) || is_one_of(word, &when.is_off);
            !when.is_off.is_empty() && said.any(|words| !words.iter().all(knows))
        };
        // A switch with nothing after it, which the service refuses.
        let every = match self.syntax {
            Syntax::KeyValue => Vec::new(),
            Syntax::Nginx | Syntax::Apache => tree.every_for_tls(),
        };
        // An nginx `map` can have an entry of a switch's name with an empty value.
        let is_apache = self.syntax == Syntax::Apache;
        let is_bare = |key: &Key| {
            let mut said = every.iter().filter_map(|given| key.value(given));
            said.any(|words| words.is_empty() || is_apache && words.iter().all(String::is_empty))
        };
        // Else the service keeps the value it had, which nothing here tells.
        let parts = self.checks.values().flatten();
        let mut stops = parts.filter_map(|part| part.none_when.as_ref());
        let mut switches = self.when.iter().flatten();
        if stops.any(|when| is_bare(&when.key))
            || switches.any(|when| is_odd(when) || when.word.is_empty() && is_bare(&when.key))
        {
            tree.faults.push(Unreadable::Error);
        }
        tree
    }

    /// The version the config at `config` says it is for, by its path, or a file in its data
    /// folder or beside it.
    fn version_at(&self, files: &dyn Files, config: &Path) -> Option<String> {
        let path = config.to_str()?;
        let (stars, at) = (self.config.iter())
            .find_map(|place| Some((stars(&place.path, path)?, place.version.as_ref()?)))?;
        match at {
            VersionAt::Star(number) => Some((*stars.get(number.checked_sub(1)?)?).to_owned()),
            VersionAt::File(name) => {
                let file = joined(&self.tree(files, config).folder, name).ok()?;
                let text = files.text(&file, &self.owners).ok()?;
                Some(text.trim().to_owned())
            }
        }
    }

    /// The data folder the entry gives a config that names none: the one of its own version, or
    /// the highest where its path has none. One without its version file has no data in it.
    ///
    /// # Errors
    ///
    /// Why the folders can't be listed.
    fn data_folder(&self, files: &dyn Files, config: &Path) -> Result<Option<PathBuf>, Unreadable> {
        let place = |place: &Place| {
            let stars = stars(&place.path, config.to_str()?)?;
            let stars: Vec<String> = stars.into_iter().map(str::to_owned).collect();
            Some((place.folder.clone()?, stars, place.version.clone()))
        };
        let Some((pattern, stars, version)) = self.config.iter().find_map(place) else {
            return Ok(None);
        };
        let own = stars.first().filter(|star| !star.is_empty());
        let pattern = own.map_or_else(|| pattern.clone(), |own| pattern.replacen('*', own, 1));
        let star = pattern.split('/').position(|part| part.contains('*'));
        let has_data = |path: &PathBuf| match &version {
            Some(VersionAt::File(name)) => {
                let file = files.text(&path.join(name), &self.owners);
                !matches!(file, Err(Unreadable::NotFound))
            }
            _ => true,
        };
        let folders = expand(files, Path::new(&pattern))?.into_iter();
        Ok(folders.filter(has_data).max_by_key(|path| {
            let name = star.and_then(|at| path.components().nth(at));
            name.and_then(|name| Version::new(&name.as_os_str().to_string_lossy()))
        }))
    }
}

/// Facts, each once. One that a setting gave any of has the method `config`.
#[derive(Default)]
struct Facts(Vec<Reading>);

impl Facts {
    fn add(&mut self, check: &str, method: Method, found: Found) {
        let same = |held: &&mut Reading| held.check == check && held.found == found;
        if let Some(held) = self.0.iter_mut().find(same) {
            if method == Method::Config {
                held.method = method;
            }
            return;
        }
        self.0.push(Reading {
            check: check.to_owned(),
            method,
            found,
        });
    }

    /// Adds one list of `pieces`, and each reason a part of it isn't known.
    fn add_row<'a>(&mut self, check: &str, pieces: impl Iterator<Item = &'a Piece>) {
        let method = |is_set: bool| {
            if is_set {
                Method::Config
            } else {
                Method::Default
            }
        };
        let (mut values, mut is_set) = (Vec::new(), false);
        for piece in pieces {
            if !piece.values.is_empty() {
                values.extend(piece.values.iter().cloned());
                is_set |= piece.is_set;
            }
            for why in &piece.faults {
                // A default nobody knows is one, whether or not a setting asked for it.
                let is_set = piece.is_set && *why != Unreadable::NotSet;
                self.add(check, method(is_set), Found::Unreadable(*why));
            }
        }
        if !values.is_empty() {
            self.add(check, method(is_set), Found::Values(values));
        }
    }
}

/// One address a block listens at.
struct At {
    address: String,
    /// Its own words turn TLS on.
    is_secure: bool,
    /// Its own words mark the block as the default there.
    is_default: bool,
}

struct Reader<'a> {
    service: &'a Service,
    names: &'a Index,
    files: &'a dyn Files,
    at: &'a Installed<'a>,
    /// Whether every file was read, so that a default can stand in.
    is_whole: bool,
    folder: PathBuf,
}

impl Reader<'_> {
    /// The blocks that are judged, and whether there are more than the caps let it look at.
    fn blocks(&self, tree: &Tree) -> (Vec<Block>, bool) {
        let service = self.service;
        let mut found = tree.blocks(service.each.as_deref());
        let mut is_cut = found.len() > MAX_BLOCKS;
        found.truncate(MAX_BLOCKS);
        let mut left = MAX_LISTENERS;
        let mut listeners = |levels: &Vec<Level>| {
            let (listeners, is_whole) = self.listeners(levels, left);
            left -= listeners.len();
            is_cut |= !is_whole;
            listeners
        };
        let listeners: Vec<Vec<At>> = found.iter().map(&mut listeners).collect();
        let mut secure = BTreeSet::new();
        // The first block on each address, or the one marked as its default.
        let mut defaults: BTreeMap<&str, (usize, bool)> = BTreeMap::new();
        for (i, all) in listeners.iter().enumerate() {
            for at in all {
                if at.is_secure {
                    secure.insert(at.address.as_str());
                }
                let held = defaults.entry(&at.address).or_insert((i, at.is_default));
                if at.is_default && !held.1 {
                    *held = (i, true);
                }
            }
        }
        // `ssl on` counts in that block alone.
        let is_on = |(i, _): &(usize, bool)| found.get(*i).is_some_and(|one| self.is_on_apart(one));
        let on = defaults.iter().filter(|(_, default)| is_on(default));
        secure.extend(on.map(|(address, _)| *address));
        // The blocks that can be the first at each address, up to one that is there for certain.
        let mut firsts: BTreeMap<String, (Vec<usize>, bool)> = BTreeMap::new();
        for (i, levels) in found.iter().enumerate() {
            let words = levels.last().and_then(|own| own.first());
            let is_there = words.is_some_and(|words| words.standing == Standing::Holds);
            for at in (service.first.iter()).flat_map(|first| first_words(levels, first)) {
                let (all, is_known) = firsts.entry(at).or_default();
                if !*is_known {
                    all.push(i);
                    *is_known = is_there;
                }
            }
        }
        let mut out = Vec::new();
        let mut room = MAX_LISTENERS;
        for (i, (levels, all)) in found.iter().zip(&listeners).enumerate() {
            let addresses = all.iter().map(|at| at.address.as_str());
            let secured: Vec<&str> = addresses.filter(|at| secure.contains(at)).collect();
            let has_none = secured.is_empty();
            if has_none && (service.listener.is_some() || !self.is_on(levels)) {
                continue;
            }
            let mut shared = Vec::new();
            if let Some(listener) = &service.listener
                && self.at.version.is_none_or(|v| *v < listener.before)
            {
                let from = secured.iter().filter_map(|at| defaults.get(at));
                let from: BTreeSet<usize> = from.map(|(i, _)| *i).collect();
                shared.extend(from.into_iter().filter_map(|i| found.get(i).cloned()));
            }
            if let Some(first) = &service.first {
                let is_forced = self.is_forced(first);
                let has_own = !self.may_lack(first, levels);
                // It takes nothing from a first host, so none is counted.
                let is_apart = is_forced == Some(false) && has_own;
                let most = if is_apart { 0 } else { room + 1 };
                let from = first_words(levels, first)
                    .filter_map(|at| firsts.get(&at))
                    .flat_map(|(all, _)| all.iter().take_while(|one| **one <= i));
                let from: Vec<usize> = from.copied().take(most).collect();
                is_cut |= from.len() > room;
                room = room.saturating_sub(from.len());
                let from: BTreeSet<usize> = from.into_iter().collect();
                for one in from.into_iter().filter_map(|one| found.get(one)) {
                    if is_forced != Some(false) {
                        shared.push(one.clone());
                    }
                    if is_forced != Some(true) && !has_own {
                        shared.push(one.last().into_iter().chain(levels).cloned().collect());
                    }
                }
                if is_forced != Some(true) && has_own {
                    shared.push(levels.clone());
                }
            }
            let may_differ = service.listener.is_some() && self.at.version.is_none();
            if shared.is_empty() || may_differ {
                shared.push(levels.clone());
            }
            out.push(Block {
                levels: levels.clone(),
                is_datagram: !secured.is_empty() && secured.iter().all(|at| at.ends_with(DATAGRAM)),
                shared,
            });
        }
        // Apache's main server has TLS where it is turned on outside every host.
        let main = vec![tree.top(service.each.as_deref())];
        if service.syntax == Syntax::Apache && self.is_said_on(&main) {
            out.push(Block {
                shared: vec![main.clone()],
                is_datagram: false,
                levels: main,
            });
        }
        (out, is_cut)
    }

    /// Up to `most` places the innermost of `levels` listens at, and whether that is all of them.
    fn listeners(&self, levels: &[Level], most: usize) -> (Vec<At>, bool) {
        let Some(listener) = &self.service.listener else {
            return (Vec::new(), true);
        };
        let given = levels.last().into_iter().flat_map(|level| level.iter());
        let mut uses: Vec<&[String]> = given
            .filter_map(|given| listener.key.value(given))
            .collect();
        let none = [NO_ADDRESS.to_owned()];
        if uses.is_empty() {
            uses.push(&none);
        }
        let mut out = Vec::new();
        for words in uses {
            let addresses = words
                .first()
                .map_or(Some(Vec::new()), |word| addresses(word));
            let Some(addresses) = addresses.filter(|more| out.len() + more.len() <= most) else {
                return (out, false);
            };
            let is_secure = self.turns_on(words);
            let has = |list: &[String]| words.iter().any(|word| list.contains(word));
            let is_default = has(&listener.default);
            let over = if has(&listener.datagram) {
                DATAGRAM
            } else {
                ""
            };
            out.extend(addresses.into_iter().map(|address| At {
                address: address + over,
                is_secure,
                is_default,
            }));
        }
        (out, true)
    }

    /// Where `block` takes TLS connections, of the addresses in `own` and loopback.
    fn doors(&self, block: &Block, own: &[IpAddr]) -> Vec<Door> {
        let Some(live) = &self.service.live else {
            return Vec::new();
        };
        let uses = |key: &Key| {
            let mut uses = every(&block.levels, std::slice::from_ref(key), Outer::Replaced);
            // Its last value alone counts in PostgreSQL's format.
            if self.service.syntax == Syntax::KeyValue {
                uses.drain(..uses.len() - 1);
            }
            let words = uses.into_iter().filter_map(|value| match value {
                Candidate::Words(words) => Some(words),
                // PostgreSQL listens nowhere then.
                Candidate::Blank => Some(Vec::new()),
                Candidate::Unset => None,
            });
            words.collect::<Vec<_>>()
        };
        let places = |uses: Vec<Vec<String>>| {
            let words = uses.concat();
            let words = words.iter().flat_map(|word| word.split([',', ' ', '\t']));
            let words = words.filter(|word| !word.is_empty());
            let words = words.flat_map(each_port).take(MAX_ADDRESSES);
            words.filter_map(|word| place(&word)).collect::<Vec<_>>()
        };
        let mut ports = places(live.ports.as_ref().map_or_default(uses));
        ports.retain(|(_, port)| port.is_some());
        if ports.is_empty() {
            ports.push((None, live.port));
        }
        let given = uses(&live.address);
        let at = if given.is_empty() && live.word.is_none() {
            ports.clone()
        } else {
            let is_tls = |words: &Vec<String>| {
                let wanted = live.word.as_ref();
                // `ssl on` turns it on at each address.
                wanted.is_none_or(|wanted| is_one_of(wanted, words))
                    || self.is_on_apart(&block.levels)
            };
            places(given.into_iter().filter(is_tls).collect())
        };
        let name = live.name.as_ref().map_or_default(uses).concat();
        let name = name.into_iter().next().filter(|name| is_host_name(name));
        let mut out = Vec::new();
        for (ip, port) in at {
            let mut here: Vec<_> = (ports.iter())
                .filter(|(_, one)| port.is_none() || *one == port)
                .map(|(there, port)| (ip.or(*there), *port))
                .collect();
            if here.is_empty() {
                here.push((ip, port));
            }
            for (ip, port) in here {
                let ip = ip.unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
                let Some(port) = port.filter(|_| ip.is_loopback() || own.contains(&ip)) else {
                    continue;
                };
                out.push(Door {
                    at: SocketAddr::new(ip, port),
                    name: name.clone(),
                    is_postgresql: live.postgresql,
                });
            }
        }
        out
    }

    /// Whether the words of a listener's setting turn TLS on for its address.
    fn turns_on(&self, words: &[String]) -> bool {
        let key = self.service.listener.as_ref().map(|listener| &listener.key);
        let conditions = self.service.when.iter().flatten();
        conditions
            .filter(|when| Some(&when.key) == key)
            .any(|when| words.iter().any(|word| is_one_of(word, &when.word)))
    }

    /// Whether a setting besides the listener's turns TLS on, which it does wherever the block
    /// listens.
    fn is_on_apart(&self, levels: &[Level]) -> bool {
        let key = self.service.listener.as_ref().map(|listener| &listener.key);
        let mut conditions = self.service.when.iter().flatten();
        conditions.any(|when| Some(&when.key) != key && self.holds(when, levels))
    }

    fn is_said_on(&self, levels: &[Level]) -> bool {
        let conditions = self.service.when.iter().flatten();
        conditions
            .filter(|when| !when.is.is_empty())
            .any(|when| self.holds(when, levels))
    }

    fn is_on(&self, levels: &[Level]) -> bool {
        let conditions = self.service.when.as_deref();
        conditions.is_none_or(|all| all.iter().any(|when| self.holds(when, levels)))
    }

    fn holds(&self, when: &When, levels: &[Level]) -> bool {
        let keys = std::slice::from_ref(&when.key);
        if !when.word.is_empty() {
            let given = levels.iter().flat_map(|level| level.iter());
            return given
                .filter_map(|given| when.key.value(given))
                .any(|words| words.iter().any(|word| is_one_of(word, &when.word)));
        }
        let values = self.candidates(levels, keys, None);
        let is_other_unset = when.without.as_ref().is_none_or(|other| {
            let others = self.candidates(levels, std::slice::from_ref(other), None);
            others.contains(&Candidate::Unset)
        });
        is_other_unset
            && values.iter().any(|value| match value {
                Candidate::Unset | Candidate::Blank => false,
                // A variable nobody knows may turn it on.
                Candidate::Words(words) => {
                    let said = words.join(" ");
                    when.is.is_empty() || is_one_of(&said, &when.is) || said.contains("${")
                }
            })
    }

    /// Each value the setting any of `keys` names has or may have, the last of them winning.
    fn candidates(&self, levels: &[Level], keys: &[Key], unless: Option<&str>) -> Vec<Candidate> {
        let mut held = vec![Candidate::Unset];
        let mut beside = Vec::new();
        for level in levels {
            // In nginx one use of a setting replaces every use of it round this block.
            let replaces = |key: &Key| {
                self.service.syntax == Syntax::Nginx
                    && !key.lead.is_empty()
                    && level.iter().any(|given| given.name == key.name)
            };
            if keys.iter().any(replaces) {
                held = vec![Candidate::Unset];
            }
            for given in level.iter() {
                let Some(words) = keys.iter().find_map(|key| key.value(given)) else {
                    continue;
                };
                let first = words.first().map(String::as_str);
                if unless.is_some_and(|word| first.is_some_and(|f| f.eq_ignore_ascii_case(word))) {
                    continue;
                }
                let value = Candidate::of(words);
                match given.standing {
                    Standing::Holds => held = vec![value],
                    Standing::MayHold => held.push(value),
                    Standing::Beside => beside.push(value),
                }
            }
        }
        held.append(&mut beside);
        held
    }

    /// The values of `part`, with those that win over it.
    fn values_of(&self, levels: &[Level], part: &Part) -> Vec<Candidate> {
        let own = || self.candidates(levels, &part.key.0, part.unless.as_deref());
        if part.over.is_empty() {
            return own();
        }
        let mut over = self.candidates(levels, &part.over, None);
        let may_be_unset = over.contains(&Candidate::Unset);
        over.retain(|value| *value != Candidate::Unset);
        if may_be_unset {
            let mut all = own();
            all.append(&mut over);
            return all;
        }
        over
    }

    fn judge(&self, block: &Block, out: &mut Facts) {
        let uses = self.uses(block);
        for (check, parts) in &self.service.checks {
            for levels in self.levels_for(check, block) {
                if let Err(why) = self.files.in_time() {
                    out.add(check, Method::Config, Found::Unreadable(why));
                    break;
                }
                if parts.iter().all(|part| self.is_none(part, levels)) {
                    continue;
                }
                let mut pieces: Vec<Vec<Piece>> = (parts.iter())
                    .filter(|part| !self.is_none(part, levels))
                    .filter(|part| match part.suites {
                        None => true,
                        Some(Suites::Tls12) => uses.tls12,
                        Some(Suites::Tls13) => uses.tls13,
                    })
                    .map(|part| self.pieces(check, part, levels))
                    .collect();
                if block.is_datagram && check == VERSIONS_CHECK {
                    let all = pieces.iter_mut().flatten();
                    all.for_each(|piece| self.keep_tls13(piece));
                }
                if let Some(axis) = tls13_axis(check) {
                    let all = pieces.iter_mut().flatten();
                    all.for_each(|piece| self.keep_used(axis, piece, uses));
                }
                let is_silent = |piece: &Piece| piece.values.is_empty() && piece.faults.is_empty();
                if self.is_whole && pieces.iter().flatten().all(is_silent) {
                    let why = Found::Unreadable(Unreadable::Error);
                    out.add(check, Method::Config, why);
                }
                // Each value of each part is in one of these at least.
                let most = pieces.iter().map(Vec::len).max().unwrap_or_default();
                for i in 0..most {
                    let row = pieces
                        .iter()
                        .filter_map(|all| all.get(i).or_else(|| all.last()));
                    out.add_row(check, row);
                }
            }
        }
    }

    /// Drops every version but TLS 1.3. With none left nobody knows what the service does.
    fn keep_tls13(&self, piece: &mut Piece) {
        let had_any = !piece.values.is_empty();
        piece.values.retain(|value| {
            let named = self.openssl().find(Axis::Versions, value);
            named.is_some_and(|named| named == "TLSv1.3")
        });
        if had_any && piece.values.is_empty() {
            piece.note(Unreadable::Error);
        }
    }

    /// Drops the names no version of `uses` takes, as one left in could meet a rule that asks for
    /// it. With none left nobody knows what the service does.
    fn keep_used(&self, axis: Axis, piece: &mut Piece, uses: Uses) {
        let had_any = !piece.values.is_empty();
        let version = self.at.library.version.as_ref();
        (piece.values).retain(|name| self.names.is_used(axis, name, version, uses));
        if had_any && piece.values.is_empty() {
            piece.faults.push(Unreadable::Error);
        }
    }

    /// Whether a block takes the checks of `first` whatever it sets, or None where nobody knows
    /// the version that tells.
    fn is_forced(&self, first: &First) -> Option<bool> {
        let service = self.at.version.map(|v| *v < first.before);
        let library = self.at.library.version.as_ref();
        let library = library.map(|v| *v < first.library);
        match (service, library) {
            (Some(true), _) | (_, Some(true)) => Some(true),
            (Some(false), Some(false)) => Some(false),
            _ => None,
        }
    }

    /// Whether `levels` may leave a setting of `first`'s checks to the first block.
    fn may_lack(&self, first: &First, levels: &[Level]) -> bool {
        let checks =
            (self.service.checks.iter()).filter(|(check, _)| first.checks.contains(*check));
        checks.flat_map(|(_, parts)| parts).any(|part| {
            let own = self.candidates(levels, &part.key.0, part.unless.as_deref());
            own.contains(&Candidate::Unset)
        })
    }

    fn levels_for<'b>(&self, check: &str, block: &'b Block) -> Vec<&'b [Level]> {
        let listener = self.service.listener.as_ref().map(|one| &one.checks);
        let first = self.service.first.as_ref().map(|one| &one.checks);
        if listener
            .or(first)
            .is_some_and(|checks| checks.contains(check))
        {
            return block.shared.iter().map(Vec::as_slice).collect();
        }
        vec![&block.levels]
    }

    /// Which versions `block` uses. Both when one of its values isn't a version we know, or when a
    /// part of the config wasn't read.
    fn uses(&self, block: &Block) -> Uses {
        let both = Uses {
            tls12: true,
            tls13: true,
        };
        let Some(parts) = self
            .service
            .checks
            .get(VERSIONS_CHECK)
            .filter(|_| self.is_whole)
        else {
            return both;
        };
        let mut uses = Uses {
            tls12: false,
            tls13: false,
        };
        for levels in self.levels_for(VERSIONS_CHECK, block) {
            for mut piece in parts
                .iter()
                .flat_map(|part| self.pieces(VERSIONS_CHECK, part, levels))
            {
                if block.is_datagram {
                    self.keep_tls13(&mut piece);
                }
                if !piece.faults.is_empty() {
                    return both;
                }
                for value in &piece.values {
                    match self.names.find(Axis::Versions, value).as_deref() {
                        Some("TLSv1.3") => uses.tls13 = true,
                        Some(_) => uses.tls12 = true,
                        None => return both,
                    }
                }
            }
        }
        uses
    }

    /// Whether a setting certainly leaves the block with no certificate to answer with.
    fn rejects(&self, levels: &[Level]) -> bool {
        let mut parts = self.service.checks.values().flatten();
        parts.any(|part| self.is_none(part, levels))
    }

    /// Whether a setting certainly leaves the block with nothing for `part` to read.
    fn is_none(&self, part: &Part, levels: &[Level]) -> bool {
        part.none_when.as_ref().is_some_and(|when| {
            let values = self.candidates(levels, std::slice::from_ref(&when.key), None);
            values.iter().all(|value| match value {
                Candidate::Words(words) => is_one_of(&words.join(" "), &when.is),
                Candidate::Unset | Candidate::Blank => false,
            })
        })
    }

    /// What `part` comes to, once for each value its setting has or may have.
    fn pieces(&self, check: &str, part: &Part, levels: &[Level]) -> Vec<Piece> {
        let mut unread = self.candidates(levels, &part.unread, None);
        let may_be_unset = unread.contains(&Candidate::Unset);
        unread.retain(|value| *value != Candidate::Unset);
        let mut out = match part.kind {
            _ if !may_be_unset => Vec::new(),
            Shape::List => self.lists(check, part, levels),
            Shape::Toggles => self.toggles(check, part, levels),
            Shape::Range => self.ranges(check, part, levels),
            Shape::Certificate => vec![self.certificates(check, part, levels)],
        };
        if !unread.is_empty() {
            out.push(Piece::fault(Unreadable::Error, true));
        }
        out
    }

    fn lists(&self, check: &str, part: &Part, levels: &[Level]) -> Vec<Piece> {
        (self.values_of(levels, part).into_iter())
            .map(|value| match value {
                Candidate::Words(words) => self.list(check, part, &words.join(" ")),
                Candidate::Blank if !part.blank => Piece::fault(Unreadable::Error, true),
                Candidate::Unset | Candidate::Blank => match self.curve_in(part, levels) {
                    Ok(false) => self.default(check, &part.default, part.suites),
                    Ok(true) => Piece::fault(Unreadable::Error, true),
                    Err(why) => Piece::fault(why, true),
                },
            })
            .collect()
    }

    /// The names of one list, less those its own words take out. One with nothing left is an
    /// error, as nobody knows what the service does with it.
    fn list(&self, check: &str, part: &Part, text: &str) -> Piece {
        let split: &str = part.split.as_deref().unwrap_or(" ");
        let mut piece = Piece::set(Vec::new());
        if let Some(axis) = tls13_axis(check).filter(|_| !is_one_of(text, &part.library)) {
            return match self.openssl().offered(axis, text) {
                Err(why) => Piece::fault(why, true),
                Ok(given) => {
                    piece.values = given.values;
                    if !given.is_whole || given.is_unsure || piece.values.is_empty() {
                        piece.note(Unreadable::Error);
                    }
                    piece
                }
            };
        }
        // What `!` takes out can't come back.
        let mut banned: Vec<&str> = Vec::new();
        let is_cipher_string = check == CIPHERS_CHECK && part.skip.contains(&'!');
        let words = text.split(|c| split.contains(c));
        let words = words.filter(|word| !word.is_empty() && !is_one_of(word, &part.drop));
        for (count, word) in words.enumerate() {
            if count == MAX_WORDS {
                return Piece::fault(Unreadable::TooLarge, true);
            }
            if check == VERSIONS_CHECK && self.is_misspelled(word) {
                piece.note(Unreadable::Error);
                continue;
            }
            // `HIGH@SECLEVEL=2` is `HIGH`.
            let word = match word.split_once('@') {
                Some((name, _)) if is_cipher_string && !name.is_empty() => name,
                _ => word,
            };
            if word.starts_with(part.skip.as_slice()) {
                if let Some(out) = word.strip_prefix(['!', '-']) {
                    if !self.openssl().take_out(out, &mut piece.values) {
                        piece.note(Unreadable::Error);
                    }
                    banned.extend(word.strip_prefix('!'));
                }
                continue;
            }
            let mut more = Piece::set(vec![word.to_owned()]);
            let is_library = is_one_of(word, &part.library);
            let is_tls13 = check == CIPHERS_CHECK && matches!(part.suites, Some(Suites::Tls13));
            if is_tls13 && !is_library && !self.openssl().is_tls13_word(word) {
                piece.note(Unreadable::Error);
                continue;
            }
            if is_cipher_string {
                match self.openssl().takes(word) {
                    Some(true) => {}
                    Some(false) => continue,
                    None => piece.note(Unreadable::Error),
                }
            }
            if is_library {
                let is_known = self.is_on_one_of(&part.library_on);
                let own = is_known.then(|| self.library(check, part.suites));
                more.values = own.flatten().unwrap_or_default();
                if more.values.is_empty() {
                    more.faults.push(Unreadable::NotSet);
                }
            }
            for word in &banned {
                if !self.openssl().take_out(word, &mut more.values) {
                    more.note(Unreadable::Error);
                }
            }
            piece.values.append(&mut more.values);
            if piece.values.len() > MAX_VALUES {
                return Piece::fault(Unreadable::TooLarge, true);
            }
            for why in more.faults {
                piece.note(why);
            }
        }
        if piece.values.is_empty() && piece.faults.is_empty() {
            piece.note(Unreadable::Error);
        }
        piece
    }

    /// Whether a certificate file the part names, one that may be the first, sets the one group in
    /// use.
    fn curve_in(&self, part: &Part, levels: &[Level]) -> Result<bool, Unreadable> {
        let Some(key) = &part.curve_in else {
            return Ok(false);
        };
        for given in levels.iter().rev().flat_map(|level| level.iter()) {
            let Some(words) = key.value(given) else {
                continue;
            };
            let path = words.first().map_or("", String::as_str);
            let pem = self.certificate_file(&self.folder, path)?;
            if pem_block(&pem, &["EC PARAMETERS"]).is_some() {
                return Ok(true);
            }
            if given.standing == Standing::Holds {
                break;
            }
        }
        Ok(false)
    }

    /// Whether the host is one of `distributions` or built from one, or there are none to be.
    fn is_on_one_of(&self, distributions: &[String]) -> bool {
        if distributions.is_empty() {
            return true;
        }
        let about = self.files.text(Path::new("/etc/os-release"), &[]);
        let about = about.unwrap_or_default();
        let names = ["ID", "ID_LIKE"].map(|key| {
            let set = shell_setting(&about, key).unwrap_or_default();
            set.unwrap_or_default()
        });
        (names.iter().flat_map(|names| names.split_whitespace()))
            .any(|name| is_one_of(name, distributions))
    }

    /// The library the service uses.
    const fn openssl(&self) -> OpenSsl<'_> {
        OpenSsl {
            names: self.names,
            version: self.at.library.version.as_ref(),
        }
    }

    /// Whether `name` is a version as a profile may write it and no service takes it, such as
    /// `TLS1.3`.
    fn is_misspelled(&self, name: &str) -> bool {
        let same = |known: &&str| known.eq_ignore_ascii_case(name);
        !VERSIONS.iter().chain(&["SSLv2", "SSLv3"]).any(same)
            && self.openssl().find(Axis::Versions, name).is_some()
    }

    /// Names that are turned on and off, a bare one turning off all before it.
    fn toggles(&self, check: &str, part: &Part, levels: &[Level]) -> Vec<Piece> {
        (self.values_of(levels, part).into_iter())
            .map(|value| {
                let words = match value {
                    Candidate::Words(words) => words,
                    Candidate::Blank if !part.blank => {
                        return Piece::fault(Unreadable::Error, true);
                    }
                    Candidate::Unset | Candidate::Blank => {
                        return self.default(check, &part.default, part.suites);
                    }
                };
                if words.len() > MAX_WORDS {
                    return Piece::fault(Unreadable::TooLarge, true);
                }
                let mut on: Vec<String> = Vec::new();
                for word in &words {
                    let name = word.strip_prefix(['+', '-']).unwrap_or(word);
                    if name.is_empty() || name.starts_with(['+', '-']) {
                        return Piece::fault(Unreadable::Error, true);
                    }
                    let is_all = name.eq_ignore_ascii_case("all");
                    if is_all && word.starts_with('-') {
                        on.clear();
                        continue;
                    }
                    if check == VERSIONS_CHECK && self.is_misspelled(name) {
                        return Piece::fault(Unreadable::Error, true);
                    }
                    let names = if is_all {
                        self.row(check, &part.all, part.suites)
                    } else {
                        Some(vec![name.to_owned()])
                    };
                    let Some(mut names) = names else {
                        return Piece::fault(Unreadable::NotSet, true);
                    };
                    let is_named = |held: &String| names.iter().any(|n| norm(n) == norm(held));
                    if word.starts_with('-') {
                        on.retain(|held| !is_named(held));
                        continue;
                    }
                    if !word.starts_with('+') {
                        on.clear();
                    }
                    on.retain(|held| !is_named(held));
                    on.append(&mut names);
                }
                if on.is_empty() {
                    return Piece::fault(Unreadable::Error, true);
                }
                Piece::set(on)
            })
            .collect()
    }

    /// Every version from the lowest to the highest.
    fn ranges(&self, check: &str, part: &Part, levels: &[Level]) -> Vec<Piece> {
        let ends = |bound: Option<&Bound>| -> Vec<Piece> {
            bound.map_or_default(|bound| {
                (self.candidates(levels, &bound.key.0, None).into_iter())
                    .map(|value| match value {
                        Candidate::Words(words) => Piece::set(words),
                        Candidate::Blank if !bound.blank => Piece::fault(Unreadable::Error, true),
                        Candidate::Unset | Candidate::Blank => {
                            self.default(check, &bound.default, None)
                        }
                    })
                    .collect()
            })
        };
        let (low, mut high) = (ends(part.min.as_ref()), ends(part.max.as_ref()));
        for bound in high.iter_mut().filter(|bound| !bound.is_set) {
            // The library's versions, of which the newest is the bound.
            let newest = bound.values.drain(..).max_by_key(|name| place_of(name));
            bound.values.extend(newest);
        }
        (0..low.len().max(high.len()))
            .filter_map(|i| {
                let low = low.get(i).or_else(|| low.last())?;
                let high = high.get(i).or_else(|| high.last())?;
                let mut ends = low.values.iter().chain(&high.values);
                Some(if ends.any(|name| self.is_misspelled(name)) {
                    Piece::fault(Unreadable::Error, true)
                } else {
                    between(low, high)
                })
            })
            .collect()
    }

    /// The key of each certificate, or why it can't be told.
    fn certificates(&self, check: &str, part: &Part, levels: &[Level]) -> Piece {
        let given = if part.repeat {
            let outer = if self.service.syntax == Syntax::Apache {
                Outer::ByPlace
            } else {
                Outer::Replaced
            };
            every(levels, &part.key.0, outer)
        } else {
            self.values_of(levels, part)
        };
        let base = (part.relative_to.as_ref())
            .and_then(|key| {
                let values = self.candidates(levels, std::slice::from_ref(key), None);
                values.into_iter().rev().find_map(|value| match value {
                    Candidate::Words(words) => words.into_iter().next().map(PathBuf::from),
                    Candidate::Unset | Candidate::Blank => None,
                })
            })
            .unwrap_or_else(|| self.folder.clone());
        if given.len() > MAX_VALUES {
            return Piece::fault(Unreadable::TooLarge, true);
        }
        let mut out = Piece::nothing();
        for value in given {
            let paths = match value {
                Candidate::Words(words) => {
                    out.is_set = true;
                    words.into_iter().take(1).collect()
                }
                Candidate::Blank => {
                    out.is_set = true;
                    out.note(Unreadable::Error);
                    Vec::new()
                }
                Candidate::Unset => {
                    let default = self.default(check, &part.default, None);
                    out.faults.extend(default.faults);
                    default.values
                }
            };
            for path in paths {
                match self.certificate(&base, &path) {
                    Ok(key) => out.values.push(key),
                    Err(why) => out.faults.push(why),
                }
            }
        }
        out
    }

    fn certificate(&self, base: &Path, path: &str) -> Result<String, Unreadable> {
        certificate_key(&self.certificate_file(base, path)?).ok_or(Unreadable::Error)
    }

    fn certificate_file(&self, base: &Path, path: &str) -> Result<Vec<u8>, Unreadable> {
        // `$name` is a variable, and `data:`, `engine:` and `pkcs11:` name no file.
        let has_scheme = path
            .split('/')
            .next()
            .is_some_and(|head| head.contains(':'));
        if path.contains('$') || has_scheme {
            return Err(Unreadable::Error);
        }
        self.files.certificate(&joined(base, path)?)
    }

    /// The default of a setting nothing sets. Nothing at all when a file that could set it wasn't
    /// read, as the reason is told on its own.
    fn default(&self, check: &str, rows: &[Row], suites: Option<Suites>) -> Piece {
        if !self.is_whole {
            return Piece::nothing();
        }
        self.row(check, rows, suites).map_or_else(
            || Piece::fault(Unreadable::NotSet, false),
            |values| Piece {
                values,
                is_set: false,
                faults: Vec::new(),
            },
        )
    }

    /// The values of the first row this installation fits, or None when that isn't known.
    fn row(&self, check: &str, rows: &[Row], suites: Option<Suites>) -> Option<Vec<String>> {
        let version = self.at.version;
        if version.is_none() && rows.iter().any(|row| row.from.is_some()) {
            return None;
        }
        let row = rows.iter().find(|row| {
            let is_new_enough =
                (row.from.as_ref()).is_none_or(|from| version.is_some_and(|v| v >= from));
            let is_package =
                row.package.is_empty() || row.package.iter().any(|name| name == self.at.package);
            let is_release = row.release.is_empty()
                || (self.at.release.split(['.', '+', '_']))
                    .any(|part| row.release.iter().any(|one| one == part));
            is_new_enough && is_package && is_release
        })?;
        if row.library {
            return self.library(check, suites);
        }
        row.values.clone()
    }

    /// What the TLS library uses, cut to one kind of cipher suite. One it has none of isn't known,
    /// as the library left it out for its own versions and not the service's.
    fn library(&self, check: &str, suites: Option<Suites>) -> Option<Vec<String>> {
        let is_tls13 =
            |name: &String| is_tls13(self.openssl().suite(name).as_ref().unwrap_or(name));
        let is_wanted = |name: &&String| match suites {
            None => true,
            Some(Suites::Tls12) => !is_tls13(name),
            Some(Suites::Tls13) => is_tls13(name),
        };
        let values = self.at.library.uses.get(check)?;
        let values: Vec<String> = values.iter().filter(is_wanted).cloned().collect();
        (!values.is_empty()).then_some(values)
    }
}

/// What each `*` of `pattern` stands for in `path`, or None when it doesn't fit.
fn stars<'a>(pattern: &str, path: &'a str) -> Option<Vec<&'a str>> {
    let (patterns, parts) = (pattern.split('/'), path.split('/'));
    if patterns.clone().count() != parts.clone().count() {
        return None;
    }
    let mut out = Vec::new();
    for (pattern, part) in patterns.zip(parts) {
        match pattern.split_once('*') {
            None if pattern == part => {}
            None => return None,
            Some((before, after)) => {
                out.push(part.strip_prefix(before)?.strip_suffix(after)?);
            }
        }
    }
    Some(out)
}

/// Most certificates of its own that `mod_ssl` puts in the place of one round it, one more than
/// its `CERTKEYS_IDX_MAX`.
const MAX_REPLACED: usize = 3;

/// What a block's own uses of a setting leave of those round it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outer {
    /// None of them.
    Replaced,
    /// All but the first ones, each of its own up to [`MAX_REPLACED`] taking the place of one.
    /// `mod_ssl` does so with certificates (`modssl_ctx_cfg_merge_certkeys_array`).
    ByPlace,
}

/// Every value of a setting whose uses all count, the innermost level's first. Those in blocks that
/// may not apply leave what is round them to count too.
fn every(levels: &[Level], keys: &[Key], outer: Outer) -> Vec<Candidate> {
    let mut out = Vec::new();
    let mut taken = 0;
    for level in levels.iter().rev() {
        let given = (level.iter())
            .filter_map(|given| Some((keys.iter().find_map(|key| key.value(given))?, given)));
        let mut sure = 0;
        for (place, (words, given)) in given.enumerate() {
            if place >= taken {
                out.push(Candidate::of(words));
            }
            sure += usize::from(given.standing == Standing::Holds);
        }
        taken = taken.max(match outer {
            Outer::Replaced => sure,
            Outer::ByPlace => sure.min(MAX_REPLACED),
        });
        if taken > 0 && outer == Outer::Replaced {
            break;
        }
    }
    if out.is_empty() {
        out.push(Candidate::Unset);
    }
    out
}

fn between(low: &Piece, high: &Piece) -> Piece {
    let mut out = Piece {
        values: Vec::new(),
        is_set: low.is_set || high.is_set,
        faults: Vec::new(),
    };
    for why in low.faults.iter().chain(&high.faults) {
        out.note(*why);
    }
    let is_newest = |name: &String| place_of(name) == Some(VERSIONS.len() - 1);
    if high.values.is_empty() && !high.is_set && low.values.first().is_some_and(is_newest) {
        // Nothing is above it.
        out.values.clone_from(&low.values);
        out.faults.clone_from(&low.faults);
        return out;
    }
    let (Some(from), Some(to)) = (low.values.first(), high.values.first()) else {
        // A bound with no value is one a part that wasn't read could set.
        let set = [low, high].into_iter().filter(|bound| bound.is_set);
        out.values = set.flat_map(|bound| bound.values.clone()).collect();
        return out;
    };
    out.values = match (place_of(from), place_of(to)) {
        (Some(from), Some(to)) => (VERSIONS.get(from..=to).unwrap_or_default().iter())
            .map(|name| (*name).to_owned())
            .collect(),
        // The judge says which of the two it doesn't know.
        _ => vec![from.clone(), to.clone()],
    };
    if out.values.is_empty() {
        out.faults.push(Unreadable::Error);
    }
    out
}

/// The place of a version, the oldest first.
fn place_of(name: &str) -> Option<usize> {
    (VERSIONS.iter()).position(|one| one.eq_ignore_ascii_case(name))
}

/// The addresses of a block, as `first` names them, each with its port or `*` for any.
fn first_words(levels: &[Level], first: &First) -> impl Iterator<Item = String> {
    let given = levels.last().into_iter().flat_map(|level| level.iter());
    let words = given.filter_map(|given| first.key.value(given)).flatten();
    words.map(|word| {
        let word = word.to_ascii_lowercase();
        // The colons of an IPv6 address are inside its brackets.
        let (host, port) = match word.rsplit_once(':') {
            Some((host, port)) if !port.contains(']') => (host, port),
            _ => (word.as_str(), "*"),
        };
        let ip = host.trim_matches(['[', ']']).parse::<IpAddr>();
        match ip {
            Ok(ip) if !ip.is_unspecified() => format!("{ip} {port}"),
            Err(_) if host != "_default_" => format!("{host} {port}"),
            // Apache takes each of these for `*`.
            _ => format!("* {port}"),
        }
    })
}

fn is_one_of(word: &str, list: &[String]) -> bool {
    list.iter().any(|one| one.eq_ignore_ascii_case(word))
}

/// Whether a cipher suite is one of TLS 1.3's, whose names say nothing of the key exchange.
pub(super) fn is_tls13(suite: &str) -> bool {
    let suite = norm(suite);
    suite.starts_with("tls_") && !suite.contains("_with_")
}

/// The address and port in one word of a setting. An address is None where it is any of the
/// host's, and loopback where it is any of its IPv6 ones. A name is never looked up.
fn place(word: &str) -> Option<(Option<IpAddr>, Option<u16>)> {
    let ip = |text: &str| {
        Some(match text.parse().ok()? {
            IpAddr::V4(ip) if ip.is_unspecified() => None,
            IpAddr::V6(ip) if ip.is_unspecified() => Some(Ipv6Addr::LOCALHOST.into()),
            ip => Some(ip),
        })
    };
    if let Ok(port) = word.parse() {
        return Some((None, Some(port)));
    }
    if let Some(ip) = ip(word) {
        return Some((ip, None));
    }
    let (host, port) = match word.rsplit_once(':') {
        Some((host, "*")) => (host, None),
        Some((host, port)) if !port.ends_with(']') => (host, Some(port.parse().ok()?)),
        _ => (word, None),
    };
    let any = ["*", "_default_", "localhost"];
    if any.iter().any(|any| any.eq_ignore_ascii_case(host)) {
        return Some((None, port));
    }
    let bare = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'));
    Some((ip(bare.unwrap_or(host))?, port))
}

/// `word` once for each port it names, or as it is with no range of them.
fn each_port(word: &str) -> Vec<String> {
    let (host, ports) = word.rsplit_once(':').unwrap_or(("", word));
    let ends = ports.split_once('-');
    let ends = ends.and_then(|(first, last)| Some((first.parse().ok()?, last.parse().ok()?)));
    let Some((first, last)): Option<(u16, u16)> = ends else {
        return vec![word.to_owned()];
    };
    let ports = (first..=last).take(MAX_ADDRESSES);
    ports
        .map(|port| match host {
            "" => port.to_string(),
            host => format!("{host}:{port}"),
        })
        .collect()
}

/// Whether `name` is one a client could ask for, with no pattern or variable in it.
fn is_host_name(name: &str) -> bool {
    name.len() < 254
        && name.contains(|c: char| c.is_ascii_alphabetic())
        && !name.starts_with('.')
        && (name.bytes()).all(|b| b.is_ascii_alphanumeric() || b"-.".contains(&b))
}

/// Each address and port of a `listen` value, spelled one way, or None for more than
/// [`MAX_PORTS`].
fn addresses(word: &str) -> Option<Vec<String>> {
    let is_ports = |text: &str| {
        text.starts_with(|c: char| c.is_ascii_digit())
            && text.bytes().all(|b| b.is_ascii_digit() || b == b'-')
    };
    let (host, ports) = match word.rsplit_once(':') {
        _ if is_ports(word) => ("*", word),
        Some((host, ports)) if is_ports(ports) => (host, ports),
        // The path of a socket has no port.
        _ if word.starts_with("unix:") => return Some(vec![word.to_owned()]),
        _ => (word, "80"),
    };
    let bare = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'));
    let host = match bare.unwrap_or(host).parse() {
        Ok(IpAddr::V4(ip)) if ip.is_unspecified() => "*".to_owned(),
        Ok(ip) => ip.to_string(),
        Err(_) => host.to_ascii_lowercase(),
    };
    let (first, last) = ports.split_once('-').unwrap_or((ports, ports));
    let (Ok(first), Ok(last)) = (first.parse::<u16>(), last.parse::<u16>()) else {
        return Some(vec![format!("{host} {ports}")]);
    };
    let ports = first..=last;
    (last.saturating_sub(first) < MAX_PORTS)
        .then(|| ports.map(|port| format!("{host} {port}")).collect())
}

/// `pem` from the first block that has one of `labels`, where that block ends as it started.
fn pem_block<'a>(pem: &'a [u8], labels: &[&str]) -> Option<&'a [u8]> {
    let starts = std::iter::once(0).chain((1..).zip(pem).filter_map(|(next, b)| {
        // The byte after a line's end starts the next.
        (*b == b'\n').then_some(next)
    }));
    let mut blocks = starts.filter_map(|start| pem.get(start..));
    let (block, end) = blocks.find_map(|text| {
        let label = first_line(text).strip_prefix(b"-----BEGIN ")?;
        let label = label.strip_suffix(b"-----")?;
        let label = labels.iter().find(|one| one.as_bytes() == label)?;
        Some((text, format!("-----END {label}-----")))
    })?;
    let at = block
        .windows(PEM_END.len())
        .position(|part| part == PEM_END)?;
    (first_line(block.get(at..)?) == end.as_bytes()).then_some(block)
}

/// The first line of `text`, with no white space at its end, as OpenSSL reads one.
fn first_line(text: &[u8]) -> &[u8] {
    let line = text.split(|b| *b == b'\n').next();
    line.unwrap_or_default().trim_ascii_end()
}

const PEM_END: &[u8] = b"-----END ";

/// The labels OpenSSL reads a certificate from.
const CERTIFICATE_LABELS: [&str; 3] = ["CERTIFICATE", "X509 CERTIFICATE", "TRUSTED CERTIFICATE"];

/// The key of the first certificate in `pem`, as a profile names it, or None where that one can't
/// be read. A block before it, such as a private key, is never decoded.
fn certificate_key(pem: &[u8]) -> Option<String> {
    use x509_parser::pem::Pem;
    use x509_parser::public_key::PublicKey;

    let from = pem_block(pem, &CERTIFICATE_LABELS)?;
    let first = Pem::iter_from_buffer(from).next()?.ok()?;
    let certificate = first.parse_x509().ok()?;
    let key = certificate.public_key();
    if let Ok(PublicKey::RSA(rsa)) = key.parsed() {
        let mut bytes = rsa.modulus.iter().skip_while(|byte| **byte == 0);
        let first = bytes.next()?.leading_zeros() as usize;
        return Some(format!("RSA-{}", 8 * (bytes.count() + 1) - first));
    }
    let curve = || key.algorithm.parameters.as_ref()?.as_oid().ok();
    let known = |oid: String| {
        Some(match oid.as_str() {
            "1.2.840.10045.3.1.7" => "EC-P256",
            "1.3.132.0.34" => "EC-P384",
            "1.3.132.0.35" => "EC-P521",
            "1.3.101.112" => "Ed25519",
            "1.3.101.113" => "Ed448",
            "2.16.840.1.101.3.4.3.17" => "ML-DSA-44",
            "2.16.840.1.101.3.4.3.18" => "ML-DSA-65",
            "2.16.840.1.101.3.4.3.19" => "ML-DSA-87",
            _ => return None,
        })
    };
    let algorithm = key.algorithm.algorithm.to_id_string();
    let named = known(algorithm.clone()).or_else(|| known(curve()?.to_id_string()));
    // The judge says it doesn't know a key that has a number and no name here.
    Some(named.map_or(algorithm, str::to_owned))
}

// Project:   hyperi-agent
// File:      crates/agent-core/src/checks/service.rs
// Purpose:   Reads a service's settings as compliance/services describes them
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Reads a service's settings as `compliance/services` describes them.
//!
//! The rules are in `compliance/services/README.md`, and `compliance/config-cases` has the facts
//! for each. [`super::conf_tree`] reads the files.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use serde::Deserialize;

use super::conf_tree::{Files, Given, Level, Standing, Syntax, Tree, expand, joined};
use super::facts::{End, Fact, Found, Kind, Method, Target, TargetId, Unreadable};
use super::live::{self, Door};
use super::names::{Axis, Index, Names, norm};
use super::{Shared, Version};
use crate::catalogue::conf::shell_setting;
use crate::config::ServiceOverride;
use crate::discover::Service as Discovered;

/// What `range` counts between, in order.
const VERSIONS: [&str; 4] = ["TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"];
/// Most copies of one service read, as the service's own account can make more.
const MAX_COPIES: usize = 32;

/// Most addresses taken from one config, which can list any number.
const MAX_ADDRESSES: usize = 64;

/// The check whose values say which cipher suites count.
const VERSIONS_CHECK: &str = "tls.versions";
/// The checks whose values can be names that only TLS 1.3 uses.
pub(super) const TLS13_NAMES: [&str; 2] = ["tls.groups", "tls.signatures"];
/// The target of the library that services use.
pub(super) const OPENSSL: &str = "os-openssl";
/// The address of a server that names none.
const NO_ADDRESS: &str = "*:80";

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
        let set = shell_setting(&text, &self.key)?;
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
    without: Option<Key>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Listener {
    key: Key,
    default: Vec<String>,
    before: Version,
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
    #[serde(default)]
    default: Vec<Row>,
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
            .filter_map(|service| Some((service, self.copies(service)?)))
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
        let ends = Instant::now() + live::SCAN;
        let own = if self.live {
            live::own_addresses()
        } else {
            Vec::new()
        };
        let mut facts = Vec::new();
        for (service, copies) in installed {
            for (number, (instance, config)) in copies.iter().take(MAX_COPIES + 1).enumerate() {
                // The first past the cap says that there are more.
                let config = if number < MAX_COPIES {
                    config.as_deref().map_err(|why| *why)
                } else {
                    Err(Unreadable::TooLarge)
                };
                let copy = Copied {
                    instance: instance.as_deref(),
                    config,
                };
                let mut told = self::facts(service, shared, self.files, copy, &packages, &library);
                if let Ok(config) = copy.config
                    && self.live
                    && service.live.is_some()
                {
                    let version = told.first().map(|fact| fact.target.version.as_str());
                    let version = version.and_then(Version::new);
                    let doors = service.doors(shared, self.files, config, version.as_ref(), &own);
                    told.extend(live::facts(shared, &told, &doors, ends));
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
    /// runs and that discovery can't place has the config a site gives it, or none found.
    fn copies(&self, service: &Service) -> Option<Vec<FoundCopy>> {
        let one = self.found.iter().find(|one| one.id() == service.id)?;
        let site = self.overrides.get(&service.id);
        let given = site.and_then(|site| site.config.as_ref());
        let Ok(copies) = one.installed() else {
            let is_running = (self.is_running)(service);
            let config = given.cloned().ok_or(Unreadable::NotFound);
            return is_running.then(|| vec![(None, config)]);
        };
        let copies = copies.into_iter().map(|copy| {
            let config = given.map_or_else(|| one.config_of(&copy), |path| Ok(path.clone()));
            let config = config.map_err(|why| {
                tracing::debug!(
                    service = service.id,
                    why,
                    "a service's config was not found"
                );
                Unreadable::NotFound
            });
            (copy.instance, config)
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
        let Some(copies) = self.copies(service) else {
            return (values, Some(Unreadable::NotFound));
        };
        for (_, config) in copies {
            match config {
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

/// A copy's instance, and its config or why that can't be told.
type FoundCopy = (Option<String>, Result<PathBuf, Unreadable>);

/// What the host's OpenSSL uses, by check, where one fact alone says so. With two of them
/// installed, nobody can say which one a service loads.
fn library_of(os: &[Fact]) -> Library {
    let mut all: BTreeMap<&str, Vec<&Found>> = BTreeMap::new();
    let mut versions = BTreeSet::new();
    for fact in os.iter().filter(|fact| fact.target.id.as_str() == OPENSSL) {
        all.entry(&fact.check).or_default().push(&fact.found);
        versions.insert(Version::new(&fact.target.version));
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
    /// The levels its settings of the listener's checks come from: its own, or a default block's.
    shared: Vec<Vec<Level>>,
}

/// A value a setting has, or may have.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Candidate {
    /// Nothing sets it.
    Unset,
    Words(Vec<String>),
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
}

/// Which TLS versions a block uses, as far as that is known.
#[derive(Debug, Clone, Copy)]
struct Uses {
    tls12: bool,
    tls13: bool,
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
    let reader = Reader {
        service,
        names: &shared.names,
        files,
        at,
        is_whole: tree.faults.is_empty(),
        folder: tree.folder.clone(),
    };
    let mut out = Facts::default();
    let blocks = reader.blocks(&tree);
    if blocks.is_empty() && reader.is_whole {
        for check in service.checks.keys() {
            out.add(check, Method::Config, Found::Off);
        }
    }
    for block in &blocks {
        reader.judge(block, &mut out);
    }
    for check in service.checks.keys() {
        for why in &tree.faults {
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
        let tree = self.tree(files, config);
        let key = Key::from(key.to_owned());
        let settings = tree.every(section);
        let values = (settings.iter()).filter_map(|given| Some(key.value(given)?.join(" ")));
        (values.collect(), tree.faults.first().copied())
    }

    /// Each address this host has where the config at `config` turns TLS on, in its order.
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
        let mut out: Vec<Door> = Vec::new();
        for block in reader.blocks(&tree) {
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
        Tree::read(
            files,
            self.syntax,
            &self.owners,
            config,
            last,
            flags,
            || self.data_folder(files, config),
        )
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
                let file = self.tree(files, config).folder.join(name);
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
    /// The blocks that are judged.
    fn blocks(&self, tree: &Tree) -> Vec<Block> {
        let service = self.service;
        let found = tree.blocks(service.each.as_deref());
        let listens = |levels: &Vec<Level>| {
            let key = service.listener.as_ref().map(|listener| &listener.key);
            let given: Vec<Vec<String>> = (levels.last().into_iter())
                .flat_map(|level| level.iter())
                .filter_map(|given| Some(key?.value(given)?.to_vec()))
                .collect();
            if given.is_empty() && key.is_some() {
                return vec![vec![NO_ADDRESS.to_owned()]];
            }
            given
        };
        let secure: BTreeSet<String> = (found.iter().flat_map(listens))
            .filter(|words| self.turns_on(words))
            .filter_map(|words| words.first().map(|word| address(word)))
            .collect();
        let mut out = Vec::new();
        for levels in &found {
            let secured: Vec<String> = (listens(levels).iter())
                .filter_map(|words| words.first().map(|word| address(word)))
                .filter(|address| secure.contains(address))
                .collect();
            if secured.is_empty() && !self.is_on(levels) {
                continue;
            }
            let mut shared = Vec::new();
            if let Some(listener) = &service.listener
                && self.at.version.is_none_or(|v| *v < listener.before)
            {
                for wanted in &secured {
                    let on_it = |levels: &&Vec<Level>, is_default: bool| {
                        listens(levels).iter().any(|words| {
                            words.first().is_some_and(|word| address(word) == *wanted)
                                && (!is_default
                                    || words.iter().any(|word| listener.default.contains(word)))
                        })
                    };
                    let default = (found.iter().find(|one| on_it(one, true)))
                        .or_else(|| found.iter().find(|one| on_it(one, false)));
                    shared.extend(default.cloned());
                }
            }
            if shared.is_empty() || self.at.version.is_none() {
                shared.push(levels.clone());
            }
            out.push(Block {
                levels: levels.clone(),
                shared,
            });
        }
        // Apache's main server has TLS where it is turned on outside every host.
        let main = vec![tree.top(service.each.as_deref())];
        if service.syntax == Syntax::Apache && self.is_said_on(&main) {
            out.push(Block {
                shared: vec![main.clone()],
                levels: main,
            });
        }
        out
    }

    /// Where `block` takes TLS connections, of the addresses in `own` and loopback.
    fn doors(&self, block: &Block, own: &[IpAddr]) -> Vec<Door> {
        let Some(live) = &self.service.live else {
            return Vec::new();
        };
        let uses = |key: &Key| {
            let mut uses = every(&block.levels, std::slice::from_ref(key));
            // Its last value alone counts in PostgreSQL's format.
            if self.service.syntax == Syntax::KeyValue {
                uses.drain(..uses.len() - 1);
            }
            let words = uses.into_iter().filter_map(|value| match value {
                Candidate::Words(words) => Some(words),
                Candidate::Unset => None,
            });
            words.collect::<Vec<_>>()
        };
        let places = |uses: Vec<Vec<String>>| {
            let words = uses.concat();
            let words = words.iter().flat_map(|word| word.split([',', ' ']));
            words.filter_map(place).collect::<Vec<_>>()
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
                wanted.is_none_or(|wanted| is_one_of(wanted, words))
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
        if let Some(other) = &when.without {
            let others = self.candidates(levels, std::slice::from_ref(other), None);
            return others.contains(&Candidate::Unset)
                && values.iter().any(|value| *value != Candidate::Unset);
        }
        values.iter().any(|value| match value {
            Candidate::Unset => false,
            // A variable nobody knows may turn it on.
            Candidate::Words(words) => {
                let said = words.join(" ");
                is_one_of(&said, &when.is) || said.contains("${")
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
                let value = if words.iter().all(String::is_empty) {
                    Candidate::Unset
                } else {
                    Candidate::Words(words.to_vec())
                };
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
                let mut pieces: Vec<Vec<Piece>> = (parts.iter())
                    .filter(|part| match part.suites {
                        None => true,
                        Some(Suites::Tls12) => uses.tls12,
                        Some(Suites::Tls13) => uses.tls13,
                    })
                    .map(|part| self.pieces(check, part, levels))
                    .collect();
                if TLS13_NAMES.contains(&check.as_str()) && !uses.tls13 {
                    pieces
                        .iter_mut()
                        .flatten()
                        .for_each(|piece| self.keep_tls12(piece));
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

    /// Drops the names TLS 1.3 alone uses, as one left in could meet a rule that asks for it.
    /// With none left nobody knows what the service does.
    fn keep_tls12(&self, piece: &mut Piece) {
        let had_any = !piece.values.is_empty();
        let version = self.at.library.version.as_ref();
        (piece.values).retain(|name| self.names.is_in_tls12(name, version));
        if had_any && piece.values.is_empty() {
            piece.faults.push(Unreadable::Error);
        }
    }

    fn levels_for<'b>(&self, check: &str, block: &'b Block) -> Vec<&'b [Level]> {
        let listener = self.service.listener.as_ref();
        if listener.is_some_and(|listener| listener.checks.contains(check)) {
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
        let own = Index::default();
        let names = Names {
            shared: self.names,
            own: &own,
        };
        let mut uses = Uses {
            tls12: false,
            tls13: false,
        };
        for levels in self.levels_for(VERSIONS_CHECK, block) {
            for piece in parts
                .iter()
                .flat_map(|part| self.pieces(VERSIONS_CHECK, part, levels))
            {
                if !piece.faults.is_empty() {
                    return both;
                }
                for value in &piece.values {
                    match names.find(Axis::Versions, value).as_deref() {
                        Some("TLSv1.3") => uses.tls13 = true,
                        Some(_) => uses.tls12 = true,
                        None => return both,
                    }
                }
            }
        }
        uses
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
        let split: &str = part.split.as_deref().unwrap_or(" ");
        (self.values_of(levels, part).into_iter())
            .map(|value| {
                let Candidate::Words(words) = value else {
                    return self.default(check, &part.default, part.suites);
                };
                let mut piece = Piece::set(Vec::new());
                let (mut banned, mut is_cut) = (Vec::new(), false);
                for name in words.join(" ").split(|c| split.contains(c)) {
                    if let Some(sign) = name.chars().next().filter(|c| part.skip.contains(c)) {
                        if matches!(sign, '!' | '-') {
                            let out = self.suite(&name[1..]);
                            let had = piece.values.len();
                            piece.values.retain(|held| self.suite(held) != out);
                            is_cut |= piece.values.len() < had;
                            // What `!` takes out can't come back.
                            banned.extend((sign == '!').then_some(out));
                        }
                        continue;
                    }
                    if name.is_empty() || is_one_of(name, &part.drop) {
                        continue;
                    }
                    let mut names = vec![name.to_owned()];
                    if is_one_of(name, &part.library) {
                        let is_known = self.is_on_one_of(&part.library_on);
                        let own = is_known.then(|| self.library(check, part.suites));
                        names = own.flatten().unwrap_or_default();
                        if names.is_empty() {
                            piece.faults.push(Unreadable::NotSet);
                        }
                    }
                    let had = names.len();
                    names.retain(|name| !banned.contains(&self.suite(name)));
                    is_cut |= names.len() < had;
                    piece.values.append(&mut names);
                }
                if is_cut && piece.values.is_empty() && piece.faults.is_empty() {
                    piece.faults.push(Unreadable::Error);
                }
                piece
            })
            .collect()
    }

    /// Whether the host is one of `distributions` or built from one, or there are none to be.
    fn is_on_one_of(&self, distributions: &[String]) -> bool {
        if distributions.is_empty() {
            return true;
        }
        let about = self.files.text(Path::new("/etc/os-release"), &[]);
        let about = about.unwrap_or_default();
        let names = ["ID", "ID_LIKE"].map(|key| shell_setting(&about, key).unwrap_or_default());
        (names.iter().flat_map(|names| names.split_whitespace()))
            .any(|name| is_one_of(name, distributions))
    }

    /// The one spelling of a cipher suite, to tell whether two names are the same.
    fn suite(&self, name: &str) -> String {
        let own = Index::default();
        let names = Names {
            shared: self.names,
            own: &own,
        };
        (names.find(Axis::Ciphers, name)).unwrap_or_else(|| norm(name))
    }

    /// Names that are turned on and off, a bare one turning off all before it.
    fn toggles(&self, check: &str, part: &Part, levels: &[Level]) -> Vec<Piece> {
        (self.values_of(levels, part).into_iter())
            .map(|value| {
                let Candidate::Words(words) = value else {
                    return self.default(check, &part.default, part.suites);
                };
                let mut on: Vec<String> = Vec::new();
                for word in &words {
                    let name = word.trim_start_matches(['+', '-']);
                    let is_all = name.eq_ignore_ascii_case("all");
                    if is_all && word.starts_with('-') {
                        on.clear();
                        continue;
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
                        Candidate::Unset => self.default(check, &bound.default, None),
                        Candidate::Words(words) => Piece::set(words),
                    })
                    .collect()
            })
        };
        let (low, high) = (ends(part.min.as_ref()), ends(part.max.as_ref()));
        (0..low.len().max(high.len()))
            .filter_map(|i| {
                let low = low.get(i).or_else(|| low.last())?;
                let high = high.get(i).or_else(|| high.last())?;
                Some(between(low, high))
            })
            .collect()
    }

    /// The key of each certificate, or why it can't be told.
    fn certificates(&self, check: &str, part: &Part, levels: &[Level]) -> Piece {
        let given = if part.repeat {
            every(levels, &part.key.0)
        } else {
            self.values_of(levels, part)
        };
        let base = (part.relative_to.as_ref())
            .and_then(|key| {
                let values = self.candidates(levels, std::slice::from_ref(key), None);
                values.into_iter().rev().find_map(|value| match value {
                    Candidate::Words(words) => words.into_iter().next().map(PathBuf::from),
                    Candidate::Unset => None,
                })
            })
            .unwrap_or_else(|| self.folder.clone());
        let mut out = Piece::nothing();
        for value in given {
            let paths = match value {
                Candidate::Words(words) => {
                    out.is_set = true;
                    words.into_iter().take(1).collect()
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
        // `$name` is a variable, and `data:`, `engine:` and `pkcs11:` name no file.
        let has_scheme = path
            .split('/')
            .next()
            .is_some_and(|head| head.contains(':'));
        if path.contains('$') || has_scheme {
            return Err(Unreadable::Error);
        }
        let pem = self.files.certificate(&joined(base, path)?)?;
        certificate_key(&pem).ok_or(Unreadable::Error)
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

/// Every value of a setting whose uses all count, from the nearest level that has any. Those in
/// blocks that may not apply leave what is round them to count too.
fn every(levels: &[Level], keys: &[Key]) -> Vec<Candidate> {
    let mut out = Vec::new();
    for level in levels.iter().rev() {
        let mut is_sure = false;
        for given in level.iter() {
            if let Some(words) = keys.iter().find_map(|key| key.value(given)) {
                out.push(Candidate::Words(words.to_vec()));
                is_sure |= given.standing == Standing::Holds;
            }
        }
        if is_sure {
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
        if !out.faults.contains(why) {
            out.faults.push(*why);
        }
    }
    let (Some(from), Some(to)) = (low.values.first(), high.values.first()) else {
        // A bound with no value is one a part that wasn't read could set.
        out.values.extend(
            low.values
                .iter()
                .chain(&high.values)
                .filter(|_| out.is_set)
                .cloned(),
        );
        return out;
    };
    let place = |name: &String| VERSIONS.iter().position(|known| norm(known) == norm(name));
    out.values = match (place(from), place(to)) {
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

fn is_one_of(word: &str, list: &[String]) -> bool {
    list.iter().any(|one| one.eq_ignore_ascii_case(word))
}

/// Whether a cipher suite is one of TLS 1.3's, whose names say nothing of the key exchange.
pub(super) fn is_tls13(suite: &str) -> bool {
    suite.starts_with("TLS_") && !suite.contains("_WITH_")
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

/// Whether `name` is one a client could ask for, with no pattern or variable in it.
fn is_host_name(name: &str) -> bool {
    name.len() < 254
        && name.contains(|c: char| c.is_ascii_alphabetic())
        && !name.starts_with('.')
        && (name.bytes()).all(|b| b.is_ascii_alphanumeric() || b"-.".contains(&b))
}

/// The address and port of a `listen` value, each spelled one way.
fn address(word: &str) -> String {
    if word.bytes().all(|b| b.is_ascii_digit()) {
        return format!("*:{word}");
    }
    if let Some(port) = word.strip_prefix("0.0.0.0:") {
        return format!("*:{port}");
    }
    let has_port = word.rfind(':') > word.rfind(']');
    if has_port {
        return word.to_ascii_lowercase();
    }
    format!("{}:80", word.to_ascii_lowercase())
}

/// The key of the first certificate in `pem`, as a profile names it.
fn certificate_key(pem: &[u8]) -> Option<String> {
    use x509_parser::pem::Pem;
    use x509_parser::public_key::PublicKey;

    let first = Pem::iter_from_buffer(pem)
        .filter_map(Result::ok)
        .find(|block| block.label == "CERTIFICATE")?;
    let certificate = first.parse_x509().ok()?;
    let key = certificate.public_key();
    if let Ok(PublicKey::RSA(rsa)) = key.parsed() {
        return Some(format!("RSA-{}", rsa.key_size()));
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

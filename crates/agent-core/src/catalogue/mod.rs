// Project:   hyperi-agent
// File:      crates/agent-core/src/catalogue/mod.rs
// Purpose:   The service catalogue: built-in and site definitions, and the services they make
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The service catalogue: built-in and site definitions, and the services they make.
//!
//! Built-in definitions are compiled in from `catalogue/<os>/<id>.yaml`. A site's own are read
//! from `services.d/*.yaml` beside the config and from `discover.definitions`, each held to
//! the config's trust check, since a definition decides which files the agent reads as its own
//! account, or as root on macOS. A site definition with a built-in's id replaces it.

pub mod conf;
pub mod definition;
mod engine;
pub mod found;
pub mod probe;
mod read;
#[cfg(test)]
mod tests;
pub mod unit;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::Deserialize;

pub use definition::Definition;
pub use engine::{DefinedService, expand_percent};
pub use probe::{Probe, Unread, unseen};
#[cfg(target_os = "linux")]
pub(crate) use read::holds_acl;
pub use read::{open_for_check, read_config, read_for_check, read_public, read_where};

use crate::config::{AgentConfig, Checker, ConfigError, FormatSection};
use crate::discover::{Installed, Logs, Missing, Service, escape_glob};
use crate::secret::{Readers, file_text, read_trusted_file};
use crate::tags::{self, check_site_dataset};
use definition::{
    ConfigFormat, ConfigLookup, Copies, Log, Lookup, OneOrMany, Os, Rule, Scalar, Selector, Skip,
};

/// The definitions compiled in, by the path each is read from in the repository.
const BUILT_IN: &[(&str, &str)] = &[
    (
        "catalogue/linux/nginx.yaml",
        include_str!("../../../../catalogue/linux/nginx.yaml"),
    ),
    (
        "catalogue/linux/apache.yaml",
        include_str!("../../../../catalogue/linux/apache.yaml"),
    ),
    (
        "catalogue/linux/postgresql.yaml",
        include_str!("../../../../catalogue/linux/postgresql.yaml"),
    ),
    (
        "catalogue/linux/mysql.yaml",
        include_str!("../../../../catalogue/linux/mysql.yaml"),
    ),
    (
        "catalogue/linux/haproxy.yaml",
        include_str!("../../../../catalogue/linux/haproxy.yaml"),
    ),
    (
        "catalogue/linux/squid.yaml",
        include_str!("../../../../catalogue/linux/squid.yaml"),
    ),
    (
        "catalogue/linux/bind.yaml",
        include_str!("../../../../catalogue/linux/bind.yaml"),
    ),
    (
        "catalogue/linux/postfix.yaml",
        include_str!("../../../../catalogue/linux/postfix.yaml"),
    ),
    (
        "catalogue/linux/dovecot.yaml",
        include_str!("../../../../catalogue/linux/dovecot.yaml"),
    ),
    (
        "catalogue/linux/openldap.yaml",
        include_str!("../../../../catalogue/linux/openldap.yaml"),
    ),
    (
        "catalogue/linux/samba.yaml",
        include_str!("../../../../catalogue/linux/samba.yaml"),
    ),
    (
        "catalogue/linux/samba-ad.yaml",
        include_str!("../../../../catalogue/linux/samba-ad.yaml"),
    ),
    (
        "catalogue/linux/tomcat.yaml",
        include_str!("../../../../catalogue/linux/tomcat.yaml"),
    ),
    (
        "catalogue/linux/php-fpm.yaml",
        include_str!("../../../../catalogue/linux/php-fpm.yaml"),
    ),
    (
        "catalogue/linux/redis.yaml",
        include_str!("../../../../catalogue/linux/redis.yaml"),
    ),
    (
        "catalogue/linux/valkey.yaml",
        include_str!("../../../../catalogue/linux/valkey.yaml"),
    ),
    (
        "catalogue/linux/exim.yaml",
        include_str!("../../../../catalogue/linux/exim.yaml"),
    ),
    (
        "catalogue/linux/vsftpd.yaml",
        include_str!("../../../../catalogue/linux/vsftpd.yaml"),
    ),
    (
        "catalogue/linux/freeradius.yaml",
        include_str!("../../../../catalogue/linux/freeradius.yaml"),
    ),
    (
        "catalogue/linux/389-ds.yaml",
        include_str!("../../../../catalogue/linux/389-ds.yaml"),
    ),
    (
        "catalogue/linux/krb5-kdc.yaml",
        include_str!("../../../../catalogue/linux/krb5-kdc.yaml"),
    ),
    (
        "catalogue/linux/proftpd.yaml",
        include_str!("../../../../catalogue/linux/proftpd.yaml"),
    ),
    (
        "catalogue/linux/lighttpd.yaml",
        include_str!("../../../../catalogue/linux/lighttpd.yaml"),
    ),
    (
        "catalogue/linux/openvpn.yaml",
        include_str!("../../../../catalogue/linux/openvpn.yaml"),
    ),
    (
        "catalogue/linux/kubelet.yaml",
        include_str!("../../../../catalogue/linux/kubelet.yaml"),
    ),
    (
        "catalogue/linux/containerd.yaml",
        include_str!("../../../../catalogue/linux/containerd.yaml"),
    ),
    (
        "catalogue/linux/cri-o.yaml",
        include_str!("../../../../catalogue/linux/cri-o.yaml"),
    ),
    (
        "catalogue/linux/etcd.yaml",
        include_str!("../../../../catalogue/linux/etcd.yaml"),
    ),
    (
        "catalogue/linux/etcd-pods.yaml",
        include_str!("../../../../catalogue/linux/etcd-pods.yaml"),
    ),
    (
        "catalogue/linux/keepalived.yaml",
        include_str!("../../../../catalogue/linux/keepalived.yaml"),
    ),
    (
        "catalogue/linux/k3s.yaml",
        include_str!("../../../../catalogue/linux/k3s.yaml"),
    ),
    (
        "catalogue/linux/rke2.yaml",
        include_str!("../../../../catalogue/linux/rke2.yaml"),
    ),
    (
        "catalogue/linux/docker.yaml",
        include_str!("../../../../catalogue/linux/docker.yaml"),
    ),
    (
        "catalogue/linux/docker-snap.yaml",
        include_str!("../../../../catalogue/linux/docker-snap.yaml"),
    ),
    (
        "catalogue/linux/coredns.yaml",
        include_str!("../../../../catalogue/linux/coredns.yaml"),
    ),
    (
        "catalogue/linux/rancher.yaml",
        include_str!("../../../../catalogue/linux/rancher.yaml"),
    ),
    (
        "catalogue/linux/kube-control-plane.yaml",
        include_str!("../../../../catalogue/linux/kube-control-plane.yaml"),
    ),
    (
        "catalogue/linux/kube-proxy.yaml",
        include_str!("../../../../catalogue/linux/kube-proxy.yaml"),
    ),
    (
        "catalogue/linux/calico.yaml",
        include_str!("../../../../catalogue/linux/calico.yaml"),
    ),
    (
        "catalogue/linux/cilium.yaml",
        include_str!("../../../../catalogue/linux/cilium.yaml"),
    ),
    (
        "catalogue/linux/flannel.yaml",
        include_str!("../../../../catalogue/linux/flannel.yaml"),
    ),
    (
        "catalogue/linux/ingress-nginx.yaml",
        include_str!("../../../../catalogue/linux/ingress-nginx.yaml"),
    ),
    (
        "catalogue/linux/traefik.yaml",
        include_str!("../../../../catalogue/linux/traefik.yaml"),
    ),
    (
        "catalogue/linux/falco.yaml",
        include_str!("../../../../catalogue/linux/falco.yaml"),
    ),
    (
        "catalogue/linux/falco-pods.yaml",
        include_str!("../../../../catalogue/linux/falco-pods.yaml"),
    ),
    (
        "catalogue/linux/tetragon.yaml",
        include_str!("../../../../catalogue/linux/tetragon.yaml"),
    ),
    (
        "catalogue/windows/dhcp-server.yaml",
        include_str!("../../../../catalogue/windows/dhcp-server.yaml"),
    ),
    (
        "catalogue/windows/dns-server.yaml",
        include_str!("../../../../catalogue/windows/dns-server.yaml"),
    ),
    (
        "catalogue/windows/iis.yaml",
        include_str!("../../../../catalogue/windows/iis.yaml"),
    ),
    (
        "catalogue/windows/ad-cs.yaml",
        include_str!("../../../../catalogue/windows/ad-cs.yaml"),
    ),
    (
        "catalogue/windows/ad-fs.yaml",
        include_str!("../../../../catalogue/windows/ad-fs.yaml"),
    ),
    (
        "catalogue/windows/mssql.yaml",
        include_str!("../../../../catalogue/windows/mssql.yaml"),
    ),
    (
        "catalogue/windows/nps.yaml",
        include_str!("../../../../catalogue/windows/nps.yaml"),
    ),
    (
        "catalogue/windows/exchange.yaml",
        include_str!("../../../../catalogue/windows/exchange.yaml"),
    ),
    (
        "catalogue/windows/docker.yaml",
        include_str!("../../../../catalogue/windows/docker.yaml"),
    ),
];

/// Code a definition names, for a service whose logs data cannot describe.
pub trait Handler: Send + Sync {
    /// Step 1, for a service whose copies the definition's probes cannot list: `None` leaves it
    /// to the definition.
    fn installed(&self, _probe: &dyn Probe) -> Option<Result<Vec<Installed>, Missing>> {
        None
    }

    /// Step 2, for a service whose config the definition's lookups cannot find: `None` leaves it
    /// to the definition.
    fn config_of(
        &self,
        _probe: &dyn Probe,
        _installed: &Installed,
    ) -> Option<Result<PathBuf, String>> {
        None
    }

    /// What [`Service::overridden`] gives.
    fn overridden(
        &self,
        _probe: &dyn Probe,
        _installed: &Installed,
        _config: &Path,
        _setting: Option<&str>,
    ) -> Option<String> {
        None
    }

    /// Step 3: the logs this copy writes, read out of its config.
    ///
    /// # Errors
    ///
    /// Why the config names none the agent can read.
    fn logs_from(
        &self,
        probe: &dyn Probe,
        installed: &Installed,
        config: &Path,
    ) -> Result<Logs, Missing>;
}

/// The handlers one OS build holds, by the name a definition gives.
pub type Handlers = BTreeMap<&'static str, Arc<dyn Handler>>;

/// Where a catalogue entry comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Origin {
    /// A definition compiled in, by its path in the repository.
    BuiltIn(&'static str),
    /// A site's definition file.
    Site(PathBuf),
}

impl fmt::Display for Origin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BuiltIn(path) => write!(f, "built in from {path}"),
            Self::Site(path) => path.display().fmt(f),
        }
    }
}

/// One service the catalogue knows.
#[derive(Debug, Clone)]
pub struct Entry {
    /// Used in config and in source names.
    pub id: String,
    /// `windows` or `linux`.
    pub os: String,
    /// For people.
    pub name: String,
    /// Where it comes from.
    pub origin: Origin,
    /// The built-in a site definition replaced.
    pub replaces: Option<Origin>,
    /// The built-in it replaced says what its metrics are read from, and it doesn't.
    pub loses_metrics: bool,
    /// The definition.
    pub definition: Arc<Definition>,
    /// The definition's YAML as written, comments kept.
    pub source: Arc<str>,
}

/// The one part of a config [`Catalogue::from_config`] reads.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Named {
    discover: NamedDiscover,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct NamedDiscover {
    definitions: Vec<String>,
}

/// Every service the agent can find, on any OS. Empty until loaded.
#[derive(Debug, Clone, Default)]
pub struct Catalogue {
    entries: Vec<Entry>,
}

impl Catalogue {
    /// The built-in definitions.
    ///
    /// # Errors
    ///
    /// A built-in definition does not parse or fails its checks.
    pub fn built_in() -> Result<Self, ConfigError> {
        let mut catalogue = Self::default();
        for (path, text) in BUILT_IN {
            let definition = parse(text, path)?;
            catalogue.add(definition, Origin::BuiltIn(path), Arc::from(*text))?;
        }
        Ok(catalogue)
    }

    /// The built-ins, then the site's own that the config file at `path` names, without
    /// reading the rest of that config: its `discover.definitions`, then `services.d/*.yaml`
    /// beside it. Environment overrides of `definitions` are not applied.
    ///
    /// # Errors
    ///
    /// The file fails the trust check or does not parse, or [`Catalogue::load`] fails.
    pub fn from_config(path: &Path) -> Result<Self, ConfigError> {
        let file = path.display().to_string();
        let bytes = read_trusted_file(path, Readers::Anyone)?;
        let text = file_text(bytes).ok_or_else(|| ConfigError::Invalid {
            file: file.clone(),
            key: String::new(),
            message: "not UTF-8, or UTF-16 with a byte order mark".into(),
        })?;
        let named =
            scalo::yaml::from_str_reporting::<Named>(&text, &file, scalo::yaml::Profile::Config)?;
        Self::load(path, &named.value.discover.definitions)
    }

    /// The built-ins, then the site's own: `services.d/*.yaml` beside `config`, then each path
    /// or glob in `definitions`.
    ///
    /// # Errors
    ///
    /// A definition file that fails the trust check, does not parse, fails its checks or
    /// defines an id another site file does, each naming the file and the key.
    pub fn load(config: &Path, definitions: &[String]) -> Result<Self, ConfigError> {
        let mut catalogue = Self::built_in()?;
        let file = config.display().to_string();
        let mut patterns: Vec<(String, String)> = Vec::new();
        let beside = std::path::absolute(config)
            .ok()
            .and_then(|path| Some(path.parent()?.join("services.d")));
        if let Some(dir) = beside
            && dir.is_dir()
        {
            let dir = escape_glob(&dir.display().to_string());
            patterns.push(("services.d".into(), format!("{dir}/*.yaml")));
        }
        for (i, pattern) in definitions.iter().enumerate() {
            patterns.push((format!("discover.definitions[{i}]"), pattern.clone()));
        }
        let mut read: Vec<PathBuf> = Vec::new();
        for (key, pattern) in patterns {
            let invalid = |message: String| ConfigError::Invalid {
                file: file.clone(),
                key: key.clone(),
                message,
            };
            if !crate::config::is_absolute(Path::new(&pattern)) {
                return Err(invalid(format!(
                    "`{pattern}` is relative: nothing resolves a path against the working directory"
                )));
            }
            let paths = glob::glob(&pattern).map_err(|e| invalid(e.to_string()))?;
            let mut matched = 0;
            for path in paths {
                let path = path.map_err(|e| invalid(e.to_string()))?;
                matched += 1;
                if !read.contains(&path) {
                    read.push(path);
                }
            }
            if matched == 0 && !pattern.contains(['*', '?', '[']) {
                return Err(invalid(format!("{pattern} does not exist")));
            }
        }
        for path in read {
            let shown = path.display().to_string();
            let bytes = read_trusted_file(&path, Readers::Anyone)?;
            let text = file_text(bytes).ok_or_else(|| ConfigError::Invalid {
                file: shown.clone(),
                key: String::new(),
                message: "not UTF-8, or UTF-16 with a byte order mark".into(),
            })?;
            let mut definition = parse(&text, &shown)?;
            let id = &definition.id;
            if crate::profiles::level(id).is_some() || crate::profiles::is_overlay(id) {
                return Err(ConfigError::Invalid {
                    file: shown,
                    key: "id".into(),
                    message: format!("`{id}` is a level or an overlay in `profiles`"),
                });
            }
            for log in (definition.logs.iter_mut()).filter(|log| log.eventlog.is_none()) {
                let custom = || tags::sources().custom_file.as_str().to_owned();
                log.dataset.get_or_insert_with(custom);
            }
            catalogue.add(definition, Origin::Site(path), Arc::from(text))?;
        }
        Ok(catalogue)
    }

    /// Adds a definition, replacing the built-in of the same id and OS.
    fn add(
        &mut self,
        definition: Definition,
        origin: Origin,
        source: Arc<str>,
    ) -> Result<(), ConfigError> {
        let entry = Entry {
            id: definition.id.clone(),
            os: definition.os.as_str().to_owned(),
            name: definition.name.clone(),
            origin,
            replaces: None,
            loses_metrics: false,
            definition: Arc::new(definition),
            source,
        };
        let is_same = |e: &Entry| e.id == entry.id && e.os == entry.os;
        let Some(at) = self.entries.iter().position(is_same) else {
            self.entries.push(entry);
            return Ok(());
        };
        if let Origin::Site(earlier) = &self.entries[at].origin {
            return Err(ConfigError::Invalid {
                file: entry.origin.to_string(),
                key: "id".into(),
                message: format!("`{}` is defined in {} too", entry.id, earlier.display()),
            });
        }
        let replaced = std::mem::replace(&mut self.entries[at], entry);
        let entry = &mut self.entries[at];
        entry.loses_metrics =
            replaced.definition.metrics.is_some() && entry.definition.metrics.is_none();
        entry.replaces = Some(replaced.origin);
        Ok(())
    }

    /// Every entry, built-ins in catalogue order, then a site's new ids in the order read.
    #[must_use]
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// Each file a site's own definition came from.
    pub fn site_files(&self) -> impl Iterator<Item = &Path> {
        self.entries.iter().filter_map(|entry| match &entry.origin {
            Origin::Site(path) => Some(path.as_path()),
            Origin::BuiltIn(_) => None,
        })
    }

    /// Each OS a site's own definition of `id` is for.
    pub fn site_oses(&self, id: &str) -> impl Iterator<Item = &str> {
        (self.entries.iter())
            .filter(move |entry| entry.id == id && matches!(entry.origin, Origin::Site(_)))
            .map(|entry| entry.os.as_str())
    }

    /// The ids under `os` of the site's own definitions that `name` turns on: the one with that
    /// id, or those of an overlay's services.
    #[must_use]
    pub fn sites<'a>(&'a self, name: &'a str, os: &str) -> BTreeSet<&'a str> {
        let mut ids: BTreeSet<&str> = crate::profiles::members(name).collect();
        ids.insert(name);
        ids.retain(|id| self.site_oses(id).any(|one| one == os));
        ids
    }

    /// The definition of `id` alone, so another that can't be used costs it nothing.
    #[must_use]
    pub fn only(&self, id: &str) -> Self {
        let entries = self.entries.iter().filter(|entry| entry.id == id);
        Self {
            entries: entries.cloned().collect(),
        }
    }

    /// The entry for `id`: this OS's own, else the first of another.
    #[must_use]
    pub fn entry(&self, id: &str) -> Option<&Entry> {
        self.entry_on(id, std::env::consts::OS)
            .or_else(|| self.entries.iter().find(|entry| entry.id == id))
    }

    /// The entry for `id` on `os`.
    #[must_use]
    pub fn entry_on(&self, id: &str, os: &str) -> Option<&Entry> {
        let mut entries = self.entries.iter();
        entries.find(|entry| entry.id == id && entry.os == os)
    }

    /// The services of `os` in catalogue order, each read through `probe` and `handlers`.
    ///
    /// # Errors
    ///
    /// A definition names a handler `handlers` does not hold.
    pub fn services(
        &self,
        os: &str,
        probe: &Arc<dyn Probe>,
        handlers: &Handlers,
    ) -> Result<Vec<Arc<dyn Service>>, ConfigError> {
        let services = self.defined(os, probe, handlers)?.into_iter();
        Ok(services
            .map(|one| Arc::new(one) as Arc<dyn Service>)
            .collect())
    }

    /// The services of [`Self::services`] as the checks read them.
    ///
    /// # Errors
    ///
    /// As [`Self::services`].
    pub fn services_for_checks(
        &self,
        os: &str,
        probe: &Arc<dyn Probe>,
        handlers: &Handlers,
    ) -> Result<Vec<Arc<dyn Service>>, ConfigError> {
        let services = self.defined(os, probe, handlers)?.into_iter();
        let services = services.map(DefinedService::for_checks);
        Ok(services
            .map(|one| Arc::new(one) as Arc<dyn Service>)
            .collect())
    }

    fn defined(
        &self,
        os: &str,
        probe: &Arc<dyn Probe>,
        handlers: &Handlers,
    ) -> Result<Vec<DefinedService>, ConfigError> {
        let mut out = Vec::new();
        for entry in self.entries.iter().filter(|entry| entry.os == os) {
            let definition = &entry.definition;
            let handler = match &definition.handler {
                None => None,
                Some(name) => Some(handlers.get(name.as_str()).cloned().ok_or_else(|| {
                    let held: Vec<&str> = handlers.keys().copied().collect();
                    ConfigError::Invalid {
                        file: entry.origin.to_string(),
                        key: "handler".into(),
                        message: format!(
                            "`{name}` is not a handler this build has. It has: {}",
                            if held.is_empty() {
                                "none".to_owned()
                            } else {
                                held.join(", ")
                            }
                        ),
                    }
                })?),
            };
            out.push(DefinedService::new(
                Arc::clone(definition),
                Arc::clone(probe),
                handler,
            ));
        }
        Ok(out)
    }
}

/// A definition from `text`, checked. `origin` names it in errors.
///
/// # Errors
///
/// The text does not parse, has a key the schema does not, or fails a check, naming the key.
pub fn parse(text: &str, origin: &str) -> Result<Definition, ConfigError> {
    let loaded =
        scalo::yaml::from_str_reporting::<Definition>(text, origin, scalo::yaml::Profile::Config)?;
    if !loaded.unknown_keys.is_empty() {
        return Err(ConfigError::UnknownKeys {
            file: origin.to_owned(),
            keys: loaded.unknown_keys,
        });
    }
    check(&loaded.value).map_err(|(key, message)| ConfigError::Invalid {
        file: origin.to_owned(),
        key,
        message,
    })?;
    Ok(loaded.value)
}

/// Why `def` has nowhere to read the metrics it names.
fn check_metrics(def: &Definition) -> Result<(), &'static str> {
    use definition::MetricsFrom::{Iis, ServerStatus, SqlServer, StubStatus};
    match def.metrics {
        Some(Iis | SqlServer) if def.os != Os::Windows => {
            Err("its performance counters are on Windows alone")
        }
        Some(Iis) if def.copies.is_some() => {
            Err("its counters are the host's own, so each copy would send them again")
        }
        Some(SqlServer) if def.copies.is_none() => {
            Err("each instance has its own counters: give `copies`")
        }
        Some(StubStatus | ServerStatus) if def.os != Os::Linux => {
            Err("its page is found by a Linux config")
        }
        Some(StubStatus | ServerStatus) if def.config.is_empty() => {
            Err("its page is found by its config: give `config`")
        }
        _ => Ok(()),
    }
}

/// What a definition's types cannot say, as the failing key and why.
fn check(def: &Definition) -> Result<(), (String, String)> {
    let named_ok = !def.id.is_empty()
        && !def.id.starts_with('-')
        && def
            .id
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
    if !named_ok {
        return Err((
            "id".into(),
            format!("`{}` is not lower case letters, digits and `-`", def.id),
        ));
    }
    if def.installed.is_empty() && def.copies.is_none() && def.handler.is_none() {
        return Err((
            "installed".into(),
            "give at least one probe, `copies` or a handler".into(),
        ));
    }
    match (&def.handler, def.logs.is_empty()) {
        (Some(_), false) => {
            return Err((
                "logs".into(),
                "the handler reads the logs: leave `logs` out".into(),
            ));
        }
        (None, true) => return Err(("logs".into(), "names no log".into())),
        _ => {}
    }
    for (i, owner) in def.config_owners.iter().enumerate() {
        let named_ok = (1..=32).contains(&owner.len())
            && owner != "root"
            && !owner.starts_with('-')
            && owner
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "_.-".contains(c));
        if !named_ok {
            return Err((
                format!("config_owners[{i}]"),
                format!("`{owner}` is not an account name other than root"),
            ));
        }
    }
    if def.os == Os::Windows {
        if !def.config_owners.is_empty() {
            return Err((
                "config_owners".into(),
                "names Linux accounts: a Windows config is checked by its ACL".into(),
            ));
        }
        if !matches!(
            def.format,
            ConfigFormat::None | ConfigFormat::Xml | ConfigFormat::Json | ConfigFormat::Ldif
        ) {
            return Err((
                "format".into(),
                "follows includes by paths that start at `/`, which a Windows path does not: use `xml`, `json`, `ldif` or `none`".into(),
            ));
        }
        if matches!(def.copies, Some(Copies::Glob(_))) {
            return Err((
                "copies".into(),
                "`glob` lists paths from `/`, which a Windows path does not: use `registry_values`"
                    .into(),
            ));
        }
    }
    check_metrics(def).map_err(|why| ("metrics".to_owned(), why.to_owned()))?;
    if def.config.is_empty() && def.format != ConfigFormat::None {
        return Err((
            "format".into(),
            "there is no config to parse: give `config`".into(),
        ));
    }
    let copy: &[&str] = if def.copies.is_some() { &["copy"] } else { &[] };
    for (i, lookup) in def.config.iter().enumerate() {
        let text = match lookup {
            ConfigLookup::File(t)
            | ConfigLookup::OptionalFile(t)
            | ConfigLookup::RegistryKey(t) => t,
            ConfigLookup::OptionalFiles(paths) => {
                if paths.is_empty() {
                    return Err((format!("config[{i}]"), "give a file".into()));
                }
                if !matches!(def.format, ConfigFormat::Ini | ConfigFormat::Keyvalue) {
                    let why = "`optional_files` reads `format: ini` or `keyvalue`";
                    return Err((format!("config[{i}]"), why.into()));
                }
                for text in paths {
                    names_only(text, copy).map_err(|m| (format!("config[{i}]"), m))?;
                }
                continue;
            }
            ConfigLookup::UnitEnv { unit, var, .. } => {
                for text in unit.all() {
                    names_only(text, copy).map_err(|m| (format!("config[{i}]"), m))?;
                }
                if unit.all().is_empty() || var.all().is_empty() {
                    let why = "give a unit and a variable";
                    return Err((format!("config[{i}]"), why.into()));
                }
                continue;
            }
            ConfigLookup::Registry { key, .. } => key,
            ConfigLookup::UnitArg {
                unit,
                flag,
                file,
                every,
            } => {
                for text in unit.all().iter().chain(file) {
                    names_only(text, copy).map_err(|m| (format!("config[{i}]"), m))?;
                }
                if unit.all().is_empty() || flag.all().is_empty() {
                    return Err((format!("config[{i}]"), "give a unit and a flag".into()));
                }
                if let Some(glob) = every {
                    let wrong = if def.format != ConfigFormat::Keyvalue {
                        Some("`every` reads `format: keyvalue`".to_owned())
                    } else if file.is_some() {
                        Some("give `file` or `every`, not both".to_owned())
                    } else {
                        glob::Pattern::new(glob).err().map(|e| e.to_string())
                    };
                    if let Some(why) = wrong {
                        return Err((format!("config[{i}]"), why));
                    }
                }
                continue;
            }
        };
        names_only(text, copy).map_err(|m| (format!("config[{i}]"), m))?;
    }
    if let Some(Copies::Glob(globs)) = &def.copies {
        if globs.is_empty() {
            return Err(("copies.glob".into(), "give a glob".into()));
        }
        for (i, glob) in globs.iter().enumerate() {
            for pattern in std::iter::once(&glob.pattern).chain(&glob.except) {
                if !pattern.starts_with('/') {
                    let why = format!("`{pattern}` is not an absolute path");
                    return Err((format!("copies.glob[{i}]"), why));
                }
                glob::Pattern::new(pattern)
                    .map_err(|e| (format!("copies.glob[{i}]"), format!("`{pattern}`: {e}")))?;
            }
        }
    }
    let mut known: Vec<&str> = def.values.keys().map(String::as_str).collect();
    known.extend(copy);
    if !def.config.is_empty() {
        known.extend(["config", "config_dir"]);
    }
    for (name, lookup) in &def.values {
        if lookup.split.is_some() {
            let why = "`split` can make more than one value, and a name has one: use it in `each`";
            return Err((format!("values.{name}"), why.into()));
        }
        check_lookup(def.format, lookup, &known, Use::Value)
            .map_err(|m| (format!("values.{name}"), m))?;
    }
    for (i, log) in def.logs.iter().enumerate() {
        check_log(def.format, log, &known).map_err(|(key, m)| (format!("logs[{i}]{key}"), m))?;
        // Complex rules are allowed here, as the config decides whether they run.
        crate::filter::RecordFilter::check(&log.filters, true)
            .map_err(|(j, m)| (format!("logs[{i}].filters[{j}]"), m))?;
        for (name, rules) in &log.profiles {
            crate::filter::RecordFilter::check(rules, true)
                .map_err(|(j, m)| (format!("logs[{i}].profiles.{name}[{j}]"), m))?;
        }
        if let Some(dataset) = &log.dataset {
            let checked = check_site_dataset(dataset).and_then(|()| {
                let by_channel = "an Event Log record has its channel's own name";
                let is_free = log.eventlog.is_none();
                is_free.then_some(()).ok_or_else(|| by_channel.to_owned())
            });
            checked.map_err(|m| (format!("logs[{i}].dataset"), m))?;
        }
        let custom = tags::sources().custom_file.as_str();
        let named = |log: &Log| log.dataset.clone().unwrap_or_else(|| custom.to_owned());
        let one_part = |other: &&Log| other.part == log.part && named(other) != named(log);
        if def.logs[..i].iter().any(|other| one_part(&other)) {
            let why = format!("part `{}` has two datasets: name each its own", log.part);
            return Err((format!("logs[{i}].dataset"), why));
        }
        if let Some(template) = &log.date_order {
            let mut with_value = known.clone();
            with_value.push("value");
            names_only(template, &with_value).map_err(|m| (format!("logs[{i}].date_order"), m))?;
        }
    }
    one_kind_each(&def.logs)?;
    if let Some(name) = &def.default_profile
        && !def.profile_names().contains(&name.as_str())
    {
        return Err((
            "default_profile".into(),
            format!("`{name}` is not a profile of any log"),
        ));
    }
    Ok(())
}

/// Refuses two kinds of log under one part, as each source needs a name of its own and
/// `discover.containers` picks whole sources.
fn one_kind_each(logs: &[Log]) -> Result<(), (String, String)> {
    let mut kinds: BTreeMap<&str, &str> = BTreeMap::new();
    for (i, log) in logs.iter().enumerate() {
        // With no rule, each value is itself the file.
        let files = log.file.is_some()
            || log.each.is_some() && log.rules.is_empty()
            || log.rules.iter().any(|rule| rule.file.is_some());
        let part = log.part.as_str();
        let in_container = (log.fields.as_ref()).is_some_and(FormatSection::is_container);
        let named = [
            (part, "file", files && !in_container),
            (part, "container", files && in_container),
            (part, "journal", log.journal),
            (part, "eventlog", log.eventlog.is_some()),
            (
                "journal",
                "journal",
                log.rules.iter().any(|rule| rule.journal),
            ),
        ];
        for (part, kind, _) in named.into_iter().filter(|(.., has)| *has) {
            let first = *kinds.entry(part).or_insert(kind);
            if first != kind {
                let hint = if (first, kind) == ("container", "file") {
                    ", or repeat `fields`"
                } else {
                    ""
                };
                return Err((
                    format!("logs[{i}].part"),
                    format!(
                        "part `{part}` has a {first} log and a {kind} log: name each its own{hint}"
                    ),
                ));
            }
        }
    }
    Ok(())
}

/// Where a [`Lookup`] is used.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Use {
    Value,
    Each,
    When,
}

fn check_lookup(
    format: ConfigFormat,
    lookup: &Lookup,
    known: &[&str],
    used: Use,
) -> Result<(), String> {
    let selector = lookup.selector()?;
    if lookup.section_as.as_deref() == Some("") {
        return Err("`section_as` is empty".into());
    }
    match (selector, format, used) {
        (Selector::Directive(..), ConfigFormat::Nginx, _)
        | (
            Selector::Setting(..),
            ConfigFormat::Keyvalue
            | ConfigFormat::Ini
            | ConfigFormat::Apache
            | ConfigFormat::Lighttpd
            | ConfigFormat::Xml
            | ConfigFormat::Json
            | ConfigFormat::Ldif
            | ConfigFormat::Yaml,
            _,
        )
        | (
            Selector::UnitArg(_)
            | Selector::Registry(_)
            | Selector::RegistryMatching(_)
            | Selector::RegistryDword(_)
            | Selector::Env(_)
            | Selector::Const(_)
            | Selector::Path(_)
            | Selector::Host(_),
            ..,
        )
        | (Selector::Value(_), _, Use::When | Use::Each) => {}
        (Selector::Value(_), ..) => {
            return Err("`value` names a value only in a `when` or an `each`".into());
        }
        (Selector::Directive(..), ..) => return Err("`directive` reads `format: nginx`".into()),
        (Selector::Setting(..), ..) => {
            return Err(
                "`setting` reads `format: keyvalue`, `ini`, `apache`, `lighttpd`, `xml`, `json`, `ldif` or `yaml`"
                    .into(),
            );
        }
    }
    if let Selector::Value(name) = selector
        && !known.contains(&name)
    {
        return Err(format!("no value is named {name}"));
    }
    if let Selector::Path(template) = selector {
        names_only(template, known)?;
    }
    if let Selector::UnitArg(from) = selector {
        if from.unit.all().is_empty() || from.flag.all().is_empty() {
            return Err("`unit_arg` needs a unit and a flag".into());
        }
        let copy: Vec<&str> = known.iter().copied().filter(|n| *n == "copy").collect();
        for unit in from.unit.all() {
            names_only(unit, &copy)?;
        }
    }
    if let Selector::RegistryMatching(pattern) = selector {
        glob::Pattern::new(pattern).map_err(|e| format!("`{pattern}` is not a glob: {e}"))?;
    }
    if lookup.tests() != (used == Use::When) {
        return Err(if used == Use::When {
            "give one test: is, equals, contains or not".into()
        } else {
            "is, equals, contains and not belong in a `when`".into()
        });
    }
    let tests = [
        lookup.is.is_some(),
        lookup.equals.is_some(),
        lookup.contains.is_some(),
        lookup.not.is_some(),
    ];
    if tests.iter().filter(|t| **t).count() > 1 {
        return Err("give one test, not several".into());
    }
    for base in lookup.relative_to.iter().flat_map(OneOrMany::all) {
        names_only(base, known)?;
    }
    if let Some(Scalar::Text(text)) = &lookup.default {
        names_only(text, known)?;
    }
    if lookup.registry_key.is_some()
        && !matches!(selector, Selector::Registry(_) | Selector::RegistryDword(_))
    {
        return Err("`registry_key` goes with `registry` or `registry_dword`".into());
    }
    if lookup.default_unless_in.is_some()
        && (!matches!(selector, Selector::Directive(..)) || lookup.default.is_none())
    {
        return Err("`default_unless_in` goes with `directive` and `default`".into());
    }
    if lookup.documented && !matches!(selector, Selector::Directive(..) | Selector::Setting(..)) {
        return Err("`documented` reads a `directive` or a `setting`".into());
    }
    if lookup.expand_settings && !matches!(format, ConfigFormat::Keyvalue | ConfigFormat::Ini) {
        return Err("`expand_settings` reads `format: keyvalue` or `ini`".into());
    }
    if lookup.split.is_some() && (used != Use::Each || matches!(selector, Selector::Value(_))) {
        return Err("`split` goes on an `each` that reads the setting itself".into());
    }
    if lookup.word == Some(0) {
        return Err("`word` counts from 1".into());
    }
    Ok(())
}

fn check_log(format: ConfigFormat, log: &Log, known: &[&str]) -> Result<(), (String, String)> {
    let at = |key: &str, m: String| (key.to_owned(), m);
    let part_ok = !log.part.is_empty()
        && log
            .part
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_');
    if !part_ok {
        return Err(at(
            ".part",
            format!(
                "`{}` is not lower case letters, digits, `-` and `_`",
                log.part
            ),
        ));
    }
    let outcomes = [log.file.is_some(), log.journal, log.eventlog.is_some()];
    let fixed = outcomes.iter().filter(|o| **o).count();
    let mut with_value: Vec<&str> = known.to_vec();
    if let Some(each) = &log.each {
        check_lookup(format, each, known, Use::Each).map_err(|m| at(".each", m))?;
        if log.journal || log.eventlog.is_some() {
            return Err(at(
                ".each",
                "a log built from `each` reads `file` or `rules`".into(),
            ));
        }
        with_value.push("value");
    } else if fixed != 1 || !log.rules.is_empty() {
        return Err(at(
            "",
            "give `each`, or exactly one of `file`, `journal` and `eventlog`".into(),
        ));
    }
    for (key, tests) in [(".when", &log.when), (".when_any", &log.when_any)] {
        for (j, test) in tests.iter().enumerate() {
            check_lookup(format, test, known, Use::When)
                .map_err(|m| at(&format!("{key}[{j}]"), m))?;
        }
    }
    for template in log.file.iter().flat_map(OneOrMany::all) {
        names_only(template, &with_value).map_err(|m| at(".file", m))?;
    }
    for (k, rule) in log.rules.iter().enumerate() {
        check_rule(rule, &with_value).map_err(|(key, m)| at(&format!(".rules[{k}]{key}"), m))?;
    }
    for (key, patterns) in [(".include", &log.include), (".exclude", &log.exclude)] {
        for (j, pattern) in patterns.iter().enumerate() {
            scalo::grippo::regex::Regex::new(pattern)
                .map_err(|e| at(&format!("{key}[{j}]"), e.to_string()))?;
        }
    }
    let checker = Checker { file: "" };
    if let Some(multiline) = &log.multiline {
        AgentConfig::validate_multiline(&checker, ".multiline", multiline).map_err(located)?;
    }
    if let Some(FormatSection::Csv(csv)) = &log.fields {
        AgentConfig::validate_csv(&checker, ".fields.csv", csv).map_err(located)?;
    }
    Ok(())
}

/// The key and message of a config check's error.
fn located(error: ConfigError) -> (String, String) {
    match error {
        ConfigError::Invalid { key, message, .. } => (key, message),
        other => (String::new(), other.to_string()),
    }
}

fn check_rule(rule: &Rule, known: &[&str]) -> Result<(), (String, String)> {
    let outcomes = [
        rule.file.is_some(),
        rule.journal,
        matches!(rule.skip, Some(Skip::Reason(_) | Skip::Quiet(true))),
        rule.quiet_skip.is_some(),
    ];
    if outcomes.iter().filter(|o| **o).count() != 1 {
        return Err((
            String::new(),
            "give exactly one of `file`, `journal`, `skip` and `quiet_skip`".into(),
        ));
    }
    for pattern in rule.pattern.iter().flat_map(OneOrMany::all) {
        glob::Pattern::new(pattern).map_err(|e| (".match".into(), e.to_string()))?;
    }
    if let Some(template) = &rule.file {
        names_only(template, known).map_err(|m| (".file".into(), m))?;
    }
    if rule.relative_to.is_some() && rule.file.is_none() {
        return Err((".relative_to".into(), "belongs with `file`".into()));
    }
    for base in rule.relative_to.iter().flat_map(OneOrMany::all) {
        names_only(base, known).map_err(|m| (".relative_to".into(), m))?;
    }
    Ok(())
}

/// Fails when `template` uses a `{name}` that is not in `known`.
fn names_only(template: &str, known: &[&str]) -> Result<(), String> {
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        let Some(close) = rest[open..].find('}').map(|n| open + n) else {
            break;
        };
        let name = &rest[open + 1..close];
        if !known.contains(&name) {
            let allowed: Vec<String> = known.iter().map(|k| format!("{{{k}}}")).collect();
            return Err(format!(
                "`{{{name}}}` is not a value here, which may use: {}",
                if allowed.is_empty() {
                    "none".to_owned()
                } else {
                    allowed.join(", ")
                }
            ));
        }
        rest = &rest[close + 1..];
    }
    Ok(())
}

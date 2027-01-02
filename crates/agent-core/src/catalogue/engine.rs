// Project:   hyperi-agent
// File:      crates/agent-core/src/catalogue/engine.rs
// Purpose:   Runs a service definition's three discovery steps against a host
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Runs a service definition's three discovery steps against a host.

use std::cell::{Cell, OnceCell};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use super::Handler;
use super::conf::{
    Apache, Includes, Item, Lighttpd, MAX_DEFINE, MAX_DEPTH, Passed, Reader, SEGMENT, Setting,
    Unset, closing, dir_of, documented_default, fold, has_extension, json_settings, ldif_settings,
    name_value, natural_key, resolve, substitute, unquote, walk_blocks, words, xml_settings,
    yaml_settings,
};
use super::definition::{
    ConfigFormat, ConfigLookup, Copies, CopyGlob, Definition, EventLog, HostName, InstallCheck, Is,
    Log, Lookup, OneOrMany, Os, Selector, Skip, UnitFlag, Variables,
};
use super::found::{Found, dollar_variable, glob_pattern, percent_variable, whole_segment};
use super::probe::{OwnedBy, Probe};
use super::unit::{Unit, enabled, unit_file};
use crate::config::{
    DateOrderSection, FilterSection, FormatSection, SourceSection, StartSection,
    WindowsEventLogSection,
};
use crate::discover::{Installed, LogSource, Logs, Missing, Service, escape_glob};
use crate::record::Interned;
use crate::service_metrics::{Target, target_of};
use crate::tags::{self, Dataset};

/// A service a [`Definition`] describes.
pub struct DefinedService {
    definition: Arc<Definition>,
    /// The host as `probe` has it, without the definition's `config_owners` trusted.
    host: Arc<dyn Probe>,
    probe: Arc<dyn Probe>,
    handler: Option<Arc<dyn Handler>>,
    /// Whether a unit's variable is taken only with the whole of its environment read.
    is_strict: bool,
}

impl DefinedService {
    /// The service for the checks, which never guess which config it runs with.
    #[must_use]
    pub const fn for_checks(mut self) -> Self {
        self.is_strict = true;
        self
    }

    /// `definition` as `probe` has it, its logs read by `handler` when it names one. A file the
    /// trust check refuses is read when one of the definition's `config_owners` passes it.
    #[must_use]
    pub fn new(
        definition: Arc<Definition>,
        probe: Arc<dyn Probe>,
        handler: Option<Arc<dyn Handler>>,
    ) -> Self {
        let host = Arc::clone(&probe);
        let probe: Arc<dyn Probe> = if definition.config_owners.is_empty() {
            probe
        } else {
            Arc::new(OwnedBy::new(probe, definition.config_owners.clone()))
        };
        Self {
            definition,
            host,
            probe,
            handler,
            is_strict: false,
        }
    }

    /// How a step 1 probe holds, or `None`.
    fn holds(&self, check: &InstallCheck) -> Option<String> {
        let probe = self.probe.as_ref();
        match check {
            InstallCheck::File(path) | InstallCheck::Dir(path) => probe
                .exists(Path::new(path))
                .then(|| format!("{path} exists")),
            InstallCheck::Unit(name) => unit_file(probe, name)
                .map(|path| format!("systemd unit {name} is at {}", path.display())),
            InstallCheck::Service(name) => {
                let key = service_key(name);
                probe
                    .key_exists(&key)
                    .then(|| format!("service {name} is registered in HKLM\\{key}"))
            }
            InstallCheck::RegistryKey(key) => {
                probe.key_exists(key).then(|| format!("HKLM\\{key} exists"))
            }
            InstallCheck::RegistryValue { key, name } => (probe.string(key, name).is_some()
                || probe.dword(key, name).is_some())
            .then(|| format!("HKLM\\{key} has {name}")),
        }
    }

    /// Why it can't be told whether a step 1 probe holds.
    fn unseen(&self, check: &InstallCheck) -> Option<String> {
        let probe = self.probe.as_ref();
        match check {
            InstallCheck::File(path) | InstallCheck::Dir(path) => probe.unseen(Path::new(path)),
            InstallCheck::Unit(name) => probe.unseen_unit(name),
            InstallCheck::Service(name) => probe.unread_key(&service_key(name)),
            InstallCheck::RegistryKey(key) | InstallCheck::RegistryValue { key, .. } => {
                probe.unread_key(key)
            }
        }
    }

    /// Each copy: its name, what `{copy}` is, and how it was found. A name two copies would share
    /// has a number on all but the first.
    fn copies(&self, copies: &Copies) -> Vec<(String, String, String)> {
        let mut found = self.listed(copies);
        let mut names: HashSet<String> = found.iter().map(|(name, ..)| name.clone()).collect();
        let mut last: HashMap<String, usize> = HashMap::new();
        for (name, ..) in &mut found {
            let Some(n) = last.get_mut(name) else {
                last.insert(name.clone(), 1);
                continue;
            };
            let mut numbered = std::iter::repeat_with(|| {
                *n += 1;
                format!("{name}-{n}")
            });
            *name = numbered
                .find(|numbered| names.insert(numbered.clone()))
                .unwrap_or_default();
        }
        found
    }

    /// [`Self::copies`] under the names the definition gives them.
    fn listed(&self, copies: &Copies) -> Vec<(String, String, String)> {
        match copies {
            Copies::Glob(globs) => {
                let mut seen: HashSet<String> = HashSet::new();
                let found = globs.iter().flat_map(|glob| self.globbed(glob));
                found
                    .filter(|(_, path, _)| seen.insert(path.clone()))
                    .collect()
            }
            Copies::RegistryValues(key) => self
                .probe
                .string_values(key)
                .unwrap_or_default()
                .into_iter()
                .filter(|(name, data)| !name.is_empty() && !data.is_empty())
                .map(|(name, data)| {
                    let how = format!("HKLM\\{key} lists {name}");
                    (name, data, how)
                })
                .collect(),
        }
    }

    /// The copies one glob lists: each one's name, its path and how it was found.
    fn globbed(&self, glob: &CopyGlob) -> Vec<(String, String, String)> {
        let wild: Vec<usize> = Path::new(&glob.pattern)
            .components()
            .enumerate()
            .filter(|(_, part)| part.as_os_str().to_string_lossy().contains(['*', '?', '[']))
            .map(|(at, _)| at)
            .collect();
        let except = glob.except.as_deref();
        let except = except.and_then(|pattern| glob::Pattern::new(pattern).ok());
        super::conf::expand(self.probe.as_ref(), Path::new(&glob.pattern))
            .into_iter()
            .filter(|path| {
                let is_out = |out: &glob::Pattern| out.matches_path_with(path, SEGMENT);
                !except.as_ref().is_some_and(is_out)
            })
            .map(|path| {
                let parts: Vec<String> = path
                    .components()
                    .map(|part| part.as_os_str().to_string_lossy().into_owned())
                    .collect();
                let mut name = glob.instance.clone();
                for (n, at) in wild.iter().enumerate() {
                    let got = parts.get(*at).map_or_default(String::as_str);
                    name = name.replace(&format!("{{{}}}", n + 1), got);
                }
                let shown = path.display().to_string();
                (name, shown.clone(), format!("{shown} exists"))
            })
            .collect()
    }

    /// What `{copy}` is for `installed`.
    fn copy_of(&self, installed: &Installed) -> Option<String> {
        let copies = self.definition.copies.as_ref()?;
        let name = installed.instance.as_deref()?;
        self.copies(copies)
            .into_iter()
            .find(|(n, _, _)| n == name)
            .map(|(_, copy, _)| copy)
    }

    /// The filter rules of every log `source` holds under `profile`, else under the definition's
    /// default profile. `None` when it holds no log of the definition.
    fn resolve_filters(
        &self,
        source: &LogSource,
        profile: Option<&str>,
    ) -> Option<Vec<FilterSection>> {
        let logs = &self.definition.logs;
        let held: Vec<&Log> = if source.logs.is_empty() {
            logs.iter()
                .find(|l| l.part == source.part)
                .into_iter()
                .collect()
        } else {
            source.logs.iter().filter_map(|i| logs.get(*i)).collect()
        };
        if held.is_empty() {
            return None;
        }
        let chosen = profile.or(self.definition.default_profile.as_deref());
        let mut rules: Vec<FilterSection> = Vec::new();
        for rule in held.iter().flat_map(|log| log.rules(chosen)) {
            if !rules.contains(rule) {
                rules.push(rule.clone());
            }
        }
        Some(rules)
    }

    /// One step 2 lookup: found, missed so the next is tried, or a stop naming what is wrong.
    fn lookup(&self, lookup: &ConfigLookup, copy: Option<&str>) -> Step {
        let fill = |text: &str| fill_copy(text, copy);
        let probe = self.probe.as_ref();
        let named = |path: PathBuf, by: String| {
            if probe.exists(&path) {
                Step::Found(path)
            } else {
                let none = || format!("{}, which does not exist", path.display());
                let why = probe.unseen(&path).unwrap_or_else(none);
                Step::Stop(format!("{by} names {why}"))
            }
        };
        match lookup {
            ConfigLookup::File(path) | ConfigLookup::OptionalFile(path) => {
                let path = match self.filled(path, copy) {
                    Ok(path) => PathBuf::from(path),
                    Err(why) => return Step::Stop(format!("{path}: {why}")),
                };
                if probe.exists(&path) || matches!(lookup, ConfigLookup::OptionalFile(_)) {
                    Step::Found(path)
                } else {
                    let none = || format!("{} does not exist", path.display());
                    Step::Missed(probe.unseen(&path).unwrap_or_else(none))
                }
            }
            ConfigLookup::OptionalFiles(paths) => {
                let mut filled: Vec<PathBuf> = Vec::new();
                for path in paths {
                    match self.filled(path, copy) {
                        Ok(path) => filled.push(PathBuf::from(path)),
                        Err(why) => return Step::Stop(format!("{path}: {why}")),
                    }
                }
                let at = filled.iter().position(|path| probe.exists(path));
                Step::Found(filled.swap_remove(at.unwrap_or_default()))
            }
            ConfigLookup::UnitArg {
                unit,
                flag,
                file,
                every,
            } => {
                let units = enabled(probe, unit.all().iter().map(|u| fill(u)).collect());
                let flags: Vec<&str> = flag.all().iter().map(String::as_str).collect();
                let mut installed = false;
                let mut refused: Vec<String> = Vec::new();
                for name in &units {
                    let Some(read) = Unit::read(probe, name) else {
                        continue;
                    };
                    installed = true;
                    // A part that wasn't read may name another config.
                    if self.is_strict && !read.refused.is_empty() {
                        return Step::Stop(read.refused.join("; "));
                    }
                    let env_unread = read.all_env_unread();
                    if self.is_strict && !env_unread.is_empty() {
                        return Step::Stop(env_unread.join("; "));
                    }
                    refused.extend(read.all_refused());
                    let path = if every.is_some() {
                        first_absolute(&read.args_after(&flags)).map(Path::to_path_buf)
                    } else {
                        read.path_after(&flags)
                    };
                    if let Some(path) = path {
                        let path = match file {
                            Some(leaf) => path.join(fill(leaf)),
                            None => path,
                        };
                        // A service that runs with no config is read without this one too.
                        if self.defaults(|_| true) {
                            return Step::Found(path);
                        }
                        return named(path, format!("unit {name}"));
                    }
                }
                let shown = units.join(", ");
                Step::Missed(if installed {
                    with_refused(
                        format!("unit {shown} names no {}", flags.join(" or ")),
                        &refused,
                    )
                } else {
                    format!("unit {shown} is not installed")
                })
            }
            ConfigLookup::UnitEnv { unit, var, file } => {
                let units = enabled(probe, unit.all().iter().map(|u| fill(u)).collect());
                let mut refused: Vec<String> = Vec::new();
                for name in &units {
                    let Some(read) = Unit::read_with_env(probe, name) else {
                        continue;
                    };
                    let unread = [read.refused.clone(), read.all_env_unread()].concat();
                    if self.is_strict && !unread.is_empty() {
                        return Step::Stop(unread.join("; "));
                    }
                    let set = var.all().iter().find_map(|var| Some((var, read.var(var)?)));
                    if let Some((var, dir)) = set {
                        let dir = Path::new(dir);
                        let path = file.as_ref().map_or_else(|| dir.into(), |f| dir.join(f));
                        return named(path, format!("{var} in unit {name}"));
                    }
                    refused.extend(read.all_refused());
                }
                Step::Missed(with_refused(
                    format!(
                        "unit {} sets no {}",
                        units.join(", "),
                        var.all().join(" or ")
                    ),
                    &refused,
                ))
            }
            ConfigLookup::Registry {
                key,
                name,
                strip_suffix,
            } => {
                let key = fill(key);
                let Some(raw) = probe.string(&key, name) else {
                    let none = || format!("HKLM\\{key} has no {name}");
                    return Step::Missed(probe.unread_key(&key).unwrap_or_else(none));
                };
                match expand_percent(&raw, &|v| probe.var(v)) {
                    Ok(path) => named(
                        PathBuf::from(trim_path(&path, strip_suffix)),
                        format!("HKLM\\{key} {name}"),
                    ),
                    Err(why) => Step::Stop(format!("HKLM\\{key} {name}: {why}")),
                }
            }
            ConfigLookup::RegistryKey(key) => {
                let key = fill(key);
                if probe.key_exists(&key) {
                    Step::Found(PathBuf::from(format!("HKLM\\{key}")))
                } else {
                    let none = || format!("HKLM\\{key} is absent");
                    Step::Missed(probe.unread_key(&key).unwrap_or_else(none))
                }
            }
        }
    }

    /// `text` with `{copy}` and, on Windows, each `%VAR%` filled in.
    fn filled(&self, text: &str, copy: Option<&str>) -> Result<String, String> {
        let text = fill_copy(text, copy);
        match self.definition.os {
            Os::Windows => expand_percent(&text, &|v| self.probe.var(v)),
            Os::Linux => Ok(text),
        }
    }

    /// Whether the config may be missing at a path that `fits`.
    fn defaults(&self, fits: impl Fn(&str) -> bool) -> bool {
        let mut lookups = self.definition.config.iter();
        lookups.any(|lookup| match lookup {
            ConfigLookup::OptionalFile(path) => fits(path),
            ConfigLookup::OptionalFiles(paths) => paths.iter().any(|path| fits(path)),
            _ => false,
        })
    }

    /// Each unit file or drop-in a lookup reads that fails the file trust check.
    fn unit_refusals(&self, probe: &dyn Probe, copy: Option<&str>) -> Vec<String> {
        let def = &self.definition;
        let mut names: Vec<String> = Vec::new();
        let mut units = Vec::new();
        for lookup in &def.config {
            match lookup {
                ConfigLookup::UnitArg { unit, .. } => names.extend_from_slice(unit.all()),
                ConfigLookup::UnitEnv { unit, .. } => {
                    let all = unit.all().iter().map(|name| fill_copy(name, copy));
                    units.extend(all.filter_map(|name| Unit::read_with_env(probe, &name)));
                }
                _ => {}
            }
        }
        let of_logs = def.logs.iter().flat_map(|log| {
            let tests = log.when.iter().chain(&log.when_any);
            log.each.iter().chain(tests)
        });
        let lookups = def.values.values().chain(of_logs);
        for from in lookups.filter_map(|lookup| lookup.unit_arg.as_ref()) {
            names.extend_from_slice(from.unit.all());
        }
        let args = names.iter();
        units.extend(args.filter_map(|name| Unit::read(probe, &fill_copy(name, copy))));
        let mut refused: Vec<String> = Vec::new();
        for unit in units {
            for why in unit.all_refused() {
                if !refused.contains(&why) {
                    refused.push(why);
                }
            }
        }
        refused
    }

    /// The files to parse for `config`: each one the flag names, when `config` is the first
    /// absolute one of them and the lookup reads `every` use, each of the `optional_files` it is
    /// one of that this host has, else `config` alone.
    fn config_files(
        &self,
        probe: &dyn Probe,
        reader: &mut Reader<'_>,
        config: &Path,
        copy: Option<&str>,
    ) -> Vec<PathBuf> {
        for lookup in &self.definition.config {
            let ConfigLookup::OptionalFiles(paths) = lookup else {
                continue;
            };
            let paths = paths.iter().filter_map(|path| self.filled(path, copy).ok());
            let mut paths: Vec<PathBuf> = paths.map(PathBuf::from).collect();
            if paths.iter().any(|path| path == config) {
                paths.retain(|path| {
                    let is_there = probe.exists(path);
                    if !is_there && let Some(why) = probe.unseen(path) {
                        let note = format!("config {why}: what it sets is not known");
                        reader.passed.notes.push(note);
                    }
                    is_there
                });
                return paths;
            }
        }
        let named = self.definition.config.iter().find_map(|lookup| {
            let ConfigLookup::UnitArg {
                unit,
                flag,
                every: Some(glob),
                ..
            } = lookup
            else {
                return None;
            };
            let flags: Vec<&str> = flag.all().iter().map(String::as_str).collect();
            let units = unit.all().iter().map(|name| fill_copy(name, copy));
            let paths = enabled(probe, units.collect())
                .into_iter()
                .filter_map(|name| Unit::read(probe, &name))
                .map(|unit| unit.args_after(&flags))
                .find(|paths| first_absolute(paths) == Some(config))?;
            Some((paths, glob))
        });
        let Some((paths, glob)) = named else {
            return vec![config.to_path_buf()];
        };
        let mut files = Vec::new();
        for path in paths.iter().map(Path::new) {
            if !path.is_absolute() {
                let note = format!("config {} not read: it is relative", path.display());
                reader.passed.notes.push(note);
            } else if probe.list_dir(path).is_ok() {
                let folder = PathBuf::from(escape_glob(&path.display().to_string()));
                files.extend(reader.expand_all(&[folder.join(glob)]));
            } else {
                files.push(path.to_path_buf());
            }
        }
        files
    }

    /// The systemd units step 1 names that this host has.
    fn units(&self) -> Vec<String> {
        self.definition
            .installed
            .iter()
            .filter_map(|check| match check {
                InstallCheck::Unit(name) if unit_file(self.probe.as_ref(), name).is_some() => {
                    Some(name.clone())
                }
                _ => None,
            })
            .collect()
    }
}

fn first_absolute(paths: &[String]) -> Option<&Path> {
    paths.iter().map(Path::new).find(|path| path.is_absolute())
}

/// How one step 2 lookup ended.
enum Step {
    Found(PathBuf),
    Missed(String),
    Stop(String),
}

impl Service for DefinedService {
    fn id(&self) -> &str {
        &self.definition.id
    }

    fn installed(&self) -> Result<Vec<Installed>, Missing> {
        if let Some(handler) = &self.handler
            && let Some(found) = handler.installed(self.probe.as_ref())
        {
            return found;
        }
        let def = &self.definition;
        let detail = if def.installed.is_empty() {
            None
        } else {
            let Some(detail) = def.installed.iter().find_map(|c| self.holds(c)) else {
                let wanted: Vec<String> = def.installed.iter().map(wanted).collect();
                let wanted = wanted.join(", ");
                let unseen = def.installed.iter().find_map(|check| self.unseen(check));
                return Err(unseen.map_or_else(
                    || Missing::sure(format!("none of {wanted} is present")),
                    |why| format!("none of {wanted} was found: {why}").into(),
                ));
            };
            Some(detail)
        };
        let Some(copies) = &def.copies else {
            return Ok(vec![Installed {
                instance: None,
                detail: detail.unwrap_or_default(),
            }]);
        };
        let found = self.copies(copies);
        if found.is_empty() {
            let (unseen, none) = match copies {
                Copies::Glob(globs) => {
                    let patterns: Vec<&str> = globs.iter().map(|g| g.pattern.as_str()).collect();
                    let none = format!("no file matches {}", patterns.join(" or "));
                    (self.unlisted(), none)
                }
                Copies::RegistryValues(key) => (
                    self.probe.unread_key(key),
                    format!("HKLM\\{key} lists no copy"),
                ),
            };
            return Err(unseen.map_or_else(|| Missing::sure(none), Missing::from));
        }
        Ok(found
            .into_iter()
            .map(|(name, _, how)| Installed {
                instance: Some(name),
                detail: detail
                    .as_ref()
                    .map_or_else(|| how.clone(), |d| format!("{d}; {how}")),
            })
            .collect())
    }

    fn unlisted(&self) -> Option<String> {
        let Some(Copies::Glob(globs)) = &self.definition.copies else {
            return None;
        };
        let probe = self.probe.as_ref();
        globs
            .iter()
            .find_map(|glob| super::conf::unlisted(probe, Path::new(&glob.pattern)))
    }

    fn overridden(
        &self,
        installed: &Installed,
        config: &Path,
        setting: Option<&str>,
    ) -> Option<String> {
        let handler = self.handler.as_ref()?;
        handler.overridden(self.probe.as_ref(), installed, config, setting)
    }

    fn config_of(&self, installed: &Installed) -> Result<PathBuf, String> {
        if let Some(handler) = &self.handler
            && let Some(found) = handler.config_of(self.probe.as_ref(), installed)
        {
            return found;
        }
        let def = &self.definition;
        if def.config.is_empty() {
            return Ok(PathBuf::from(format!("the {} definition", def.id)));
        }
        let copy = self.copy_of(installed);
        let mut missed = Vec::new();
        for lookup in &def.config {
            match self.lookup(lookup, copy.as_deref()) {
                Step::Found(path) => return Ok(path),
                Step::Missed(why) => missed.push(why),
                Step::Stop(why) => return Err(why),
            }
        }
        Err(format!(
            "{}: set discover.overrides.{}.config",
            missed.join("; "),
            def.id
        ))
    }

    fn dataset_of(&self, part: &str) -> Interned<Dataset> {
        let mut logs = self.definition.logs.iter();
        let named = logs.find(|log| log.part == part);
        let named = named.and_then(|log| log.dataset.as_deref());
        named.map_or_else(|| tags::service_or_custom(self.id(), part), Dataset::named)
    }

    fn metrics(
        &self,
        installed: &Installed,
        config: Option<&Path>,
    ) -> Option<Result<Target, Missing>> {
        let from = self.definition.metrics?;
        let config = || config.map_or_else(|| self.config_of(installed), |own| Ok(own.to_owned()));
        let instance = installed.instance.as_deref();
        Some(target_of(from, self.probe.as_ref(), instance, config))
    }

    fn filters_for(&self, log: &LogSource, profile: &str) -> Option<Vec<FilterSection>> {
        self.resolve_filters(log, Some(profile))
    }

    /// A file a config names is held to the accounts any of its configs were read by trusting,
    /// so an account that owns a config cannot point the agent at another account's file.
    fn logs_from(&self, installed: &Installed, config: &Path) -> Result<Logs, Missing> {
        if self.definition.config_owners.is_empty() {
            return self.read_logs(self.probe.as_ref(), installed, config);
        }
        let probe = OwnedBy::new(
            Arc::clone(&self.host),
            self.definition.config_owners.clone(),
        );
        let mut logs = self.read_logs(&probe, installed, config)?;
        let owners = probe.trusted();
        if !owners.is_empty() {
            for log in &mut logs.sources {
                if let SourceSection::File(file) = &mut log.section {
                    file.owners.clone_from(&owners);
                }
            }
        }
        Ok(logs)
    }
}

impl DefinedService {
    /// Step 3 with every file read through `probe`.
    fn read_logs(
        &self,
        probe: &dyn Probe,
        installed: &Installed,
        config: &Path,
    ) -> Result<Logs, Missing> {
        if let Some(handler) = &self.handler {
            let mut logs = handler.logs_from(probe, installed, config)?;
            logs.refused
                .extend(self.unit_refusals(probe, self.copy_of(installed).as_deref()));
            return Ok(logs);
        }
        let mut scope = Scope {
            service: self,
            probe,
            config,
            copy: self.copy_of(installed),
            entries: Vec::new(),
            last_set: OnceCell::new(),
            broken: None,
            partial: false,
            values: BTreeMap::new(),
        };
        let mut passed = scope.parse();
        scope.partial = !passed.refused.is_empty();
        passed
            .refused
            .extend(self.unit_refusals(probe, scope.copy.as_deref()));
        let units = self.units();
        let mut found = Found::default();
        let mut work: Vec<(usize, usize, Option<Read>)> = Vec::new();
        let mut unread: Vec<(usize, &str, String)> = Vec::new();
        let containers: HashSet<&str> = (self.definition.logs.iter())
            .filter(|log| log.fields.as_ref().is_some_and(FormatSection::is_container))
            .map(|log| log.part.as_str())
            .collect();
        for (i, log) in self.definition.logs.iter().enumerate() {
            if let Some(why) = scope
                .unmet(&log.when)
                .or_else(|| scope.none_hold(&log.when_any))
            {
                found.off(format!("{} log not read: {why}", log.part));
                continue;
            }
            match &log.each {
                None => work.push((usize::MAX, i, None)),
                Some(each) => match scope.read(each) {
                    Ok(values) => work.extend(values.into_iter().map(|(at, v)| (at, i, Some(v)))),
                    Err(why) => unread.push((i, log.part.as_str(), why)),
                },
            }
        }
        work.sort_by_key(|(at, i, _)| (*at, *i));
        for (_, i, value) in work {
            let log = &self.definition.logs[i];
            found.reading(i, containers.contains(log.part.as_str()));
            scope.emit(&mut found, log, value, &units);
        }
        for (at, part, why) in unread {
            // The refused config is named already, and this part is read without it.
            if !(scope.partial && found.has(part)) {
                found.reading(at, containers.contains(part));
                found.pass(format!("{part} log not read: {why}"));
            }
        }
        found.is_broken = scope.broken.is_some();
        let mut logs = found.done(probe, passed)?;
        for source in &mut logs.sources {
            if let Some(filters) = self.resolve_filters(source, None)
                && !filters.is_empty()
            {
                source.section.set_filters(filters);
            }
        }
        Ok(logs)
    }
}

/// `path` without its trailing separators, and without the first of `suffixes` it ends with,
/// compared without regard to case. A drive root keeps its separator.
fn trim_path(path: &str, suffixes: &[String]) -> String {
    let trim = |text: &str| -> String {
        let trimmed = text.trim_end_matches(['\\', '/']);
        if trimmed.is_empty() || trimmed.ends_with(':') {
            text.to_owned()
        } else {
            trimmed.to_owned()
        }
    };
    let path = trim(path);
    let lower = path.to_ascii_lowercase();
    suffixes
        .iter()
        .find(|suffix| lower.ends_with(&suffix.to_ascii_lowercase()))
        .map_or_else(
            || path.clone(),
            |suffix| trim(&path[..path.len() - suffix.len()]),
        )
}

/// `text` with `{copy}` filled in.
#[expect(
    clippy::literal_string_with_formatting_args,
    reason = "`{copy}` is the template's placeholder"
)]
fn fill_copy(text: &str, copy: Option<&str>) -> String {
    text.replace("{copy}", copy.unwrap_or_default())
}

/// `why` followed by each file a unit lookup refused.
fn with_refused(why: String, refused: &[String]) -> String {
    if refused.is_empty() {
        why
    } else {
        format!("{why}: {}", refused.join("; "))
    }
}

/// How a step 1 probe is named when none holds.
fn wanted(check: &InstallCheck) -> String {
    match check {
        InstallCheck::File(path) | InstallCheck::Dir(path) => path.clone(),
        InstallCheck::Unit(name) => format!("systemd unit {name}"),
        InstallCheck::Service(name) => format!("service {name}"),
        InstallCheck::RegistryKey(key) => format!("HKLM\\{key}"),
        InstallCheck::RegistryValue { key, name } => format!("HKLM\\{key} value {name}"),
    }
}

/// The registry key of a Windows service, under `HKLM`.
fn service_key(name: &str) -> String {
    format!(r"SYSTEM\CurrentControlSet\Services\{name}")
}

/// A setting of a flat config as an entry: its section is its context.
fn entry_of(setting: Setting) -> Entry {
    Entry {
        name: setting.name,
        args: vec![setting.value],
        context: if setting.section.is_empty() {
            Vec::new()
        } else {
            vec![setting.section]
        },
    }
}

/// `entries` of the YAML config at `config`, with the drop-ins of `<config>.d` read over them in
/// name order as k3s and RKE2 do: a key replaces what an earlier file gave it, and one written
/// `key+` adds to it.
fn drop_ins(
    probe: &dyn Probe,
    reader: &mut Reader<'_>,
    config: &Path,
    mut entries: Vec<Entry>,
) -> Vec<Entry> {
    for entry in &mut entries {
        if entry.name.ends_with('+') {
            entry.name.pop();
        }
    }
    let mut folder = config.as_os_str().to_owned();
    folder.push(".d");
    let folder = PathBuf::from(folder);
    let names = probe.list_dir(&folder).unwrap_or_else(|why| {
        if probe.exists(&folder) {
            reader
                .passed
                .notes
                .push(format!("{}: {why}", folder.display()));
        }
        Vec::new()
    });
    for name in names {
        if !(has_extension(&name, "yaml") || has_extension(&name, "yml")) {
            continue;
        }
        let path = folder.join(&name);
        let Some(text) = reader.read_once(&path) else {
            continue;
        };
        let shown = path.display().to_string();
        match yaml_settings(&text, &shown) {
            Ok(settings) => {
                entries.retain(|e| !settings.iter().any(|s| s.name == e.name));
                entries.extend(settings.into_iter().map(|mut setting| {
                    if setting.name.ends_with('+') {
                        setting.name.pop();
                    }
                    entry_of(setting)
                }));
            }
            Err(why) => reader.passed.notes.push(format!("{shown} {why}")),
        }
    }
    entries
}

/// One statement or setting of a parsed config.
struct Entry {
    name: String,
    args: Vec<String>,
    /// The blocks around a statement, or the section of a setting.
    context: Vec<String>,
}

/// A value read, and the variables it holds.
#[derive(Clone)]
struct Read {
    text: String,
    variables: Option<Variables>,
}

/// What one copy's step 3 has read so far.
struct Scope<'a> {
    service: &'a DefinedService,
    probe: &'a dyn Probe,
    config: &'a Path,
    copy: Option<String>,
    entries: Vec<Entry>,
    /// Where in `entries` each folded name was set last, once a value has asked.
    last_set: OnceCell<HashMap<String, usize>>,
    /// Why the config file is there and cannot be read: its settings are not defaulted.
    broken: Option<String>,
    /// Part of the config was refused, so a setting it may hold is not defaulted either.
    partial: bool,
    /// Named values, `None` while one is being read so a loop stops.
    values: BTreeMap<String, Option<Result<Option<Read>, String>>>,
}

impl Scope<'_> {
    fn os(&self) -> Os {
        self.service.definition.os
    }

    /// Parses the config into entries, and returns what reading it passed over.
    fn parse(&mut self) -> Passed {
        let probe = self.probe;
        if self.config.to_string_lossy().starts_with("HKLM\\") {
            return Passed::default();
        }
        let mut reader = Reader::new(probe);
        let settings = match self.service.definition.format {
            ConfigFormat::None => return Passed::default(),
            ConfigFormat::Nginx => {
                let entries = &mut self.entries;
                let passed = walk_blocks(
                    probe,
                    self.config,
                    false,
                    Includes::Once,
                    &mut |node, around| {
                        entries.push(Entry {
                            name: node.name.clone(),
                            args: node.args.clone(),
                            context: around.to_vec(),
                        });
                    },
                );
                // A main config that doesn't parse names no directive, so no default stands in.
                let own = format!("{}: ", self.config.display());
                self.broken = passed.notes.iter().find(|n| n.starts_with(&own)).cloned();
                return passed;
            }
            ConfigFormat::Apache => {
                let mut apache = Apache::new(probe, self.config);
                let settings =
                    reader.settings(self.config, "#", &mut |_file, line| apache.classify(line));
                reader.passed.refused.extend(apache.refused);
                settings
            }
            ConfigFormat::Lighttpd => {
                let mut lighttpd = Lighttpd::new(self.config);
                reader.settings(self.config, "#", &mut |_file, line| lighttpd.classify(line))
            }
            format @ (ConfigFormat::Xml
            | ConfigFormat::Json
            | ConfigFormat::Ldif
            | ConfigFormat::Yaml) => {
                if !probe.exists(self.config) {
                    let own = self.config.to_string_lossy();
                    let copy = self.copy.as_deref();
                    let is_own = |path: &str| {
                        let path = self.service.filled(path, copy);
                        path.is_ok_and(|path| path == own)
                    };
                    if let Some(why) = probe.unseen(self.config) {
                        let note = format!("config {why}: what it sets is not known");
                        reader.passed.notes.push(note);
                    } else if !self.service.defaults(is_own) {
                        let note = format!("config {own} not read: it does not exist");
                        reader.passed.notes.push(note);
                    }
                    if format == ConfigFormat::Yaml {
                        self.entries = drop_ins(probe, &mut reader, self.config, Vec::new());
                    }
                    return reader.passed;
                }
                let Some(text) = reader.read_once(self.config) else {
                    self.broken = reader
                        .passed
                        .refused
                        .iter()
                        .chain(&reader.passed.notes)
                        .next()
                        .cloned();
                    return reader.passed;
                };
                let parsed = match format {
                    ConfigFormat::Xml => xml_settings(&text),
                    ConfigFormat::Json => json_settings(&text),
                    ConfigFormat::Ldif => Ok(ldif_settings(&text)),
                    _ => yaml_settings(&text, &self.config.display().to_string()),
                };
                match parsed {
                    Ok(found) if format == ConfigFormat::Yaml => {
                        let own = found.into_iter().map(entry_of).collect();
                        self.entries = drop_ins(probe, &mut reader, self.config, own);
                        return reader.passed;
                    }
                    Ok(found) => found,
                    Err(why) => {
                        self.broken = Some(format!("{} {why}", self.config.display()));
                        Vec::new()
                    }
                }
            }
            format @ (ConfigFormat::Keyvalue | ConfigFormat::Ini) => {
                let ini = format == ConfigFormat::Ini;
                let comments = if ini { "#;" } else { "#" };
                let copy = self.copy.as_deref();
                let mut settings = Vec::new();
                let files = self
                    .service
                    .config_files(probe, &mut reader, self.config, copy);
                for file in files {
                    let mut depth = 0;
                    settings.extend(reader.settings(&file, comments, &mut |file, line| {
                        classify(dir_of(file), line, ini, &mut depth)
                    }));
                }
                settings
            }
        };
        self.entries = settings.into_iter().map(entry_of).collect();
        reader.passed
    }

    /// Every value `lookup` selects, with where it sits in the config, each through the
    /// lookup's own steps. A selector of one value sits after every config entry.
    fn read(&mut self, lookup: &Lookup) -> Result<Vec<(usize, Read)>, String> {
        let selector = lookup.selector()?;
        if let (Selector::Directive(..) | Selector::Setting(..), Some(why)) =
            (selector, &self.broken)
        {
            return Err(why.clone());
        }
        let mut raw: Vec<(usize, String)> = match selector {
            Selector::Directive(name, parents) => {
                self.matching(name, false, |c| c.starts_with(parents))
            }
            Selector::Setting(name, sections) => self.matching(name, true, |c| {
                sections.is_empty()
                    || c.first()
                        .is_some_and(|f| sections.iter().any(|s| fold(s) == fold(f)))
            }),
            Selector::UnitArg(from) => self.unit_args(from),
            Selector::Registry(name) => {
                let key = self.key_of(lookup)?;
                one(self.probe.string(&key, name))
            }
            Selector::RegistryMatching(pattern) => {
                let key = self.registry_key()?;
                let options = glob::MatchOptions {
                    case_sensitive: false,
                    require_literal_separator: false,
                    require_literal_leading_dot: false,
                };
                let wanted = glob::Pattern::new(pattern).map_err(|e| e.to_string())?;
                let mut found: Vec<(String, String)> = self
                    .probe
                    .string_values(&key)
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|(name, _)| wanted.matches_with(name, options))
                    .collect();
                found.sort_by_key(|(name, _)| natural_key(name));
                found
                    .into_iter()
                    .enumerate()
                    .map(|(at, (_, data))| (at, data))
                    .collect()
            }
            Selector::RegistryDword(name) => {
                let key = self.key_of(lookup)?;
                one(self.probe.dword(&key, name).map(|n| n.to_string()))
            }
            Selector::Path(template) => one(Some(self.render(template, Insert::Raw, None)?)),
            Selector::Env(name) => one(self.probe.var(name)),
            Selector::Const(text) => one(Some(text.text())),
            Selector::Host(part) => one(self.probe.host_name().map(|name| match part {
                HostName::Name => name,
                HostName::Short => name.split('.').next().unwrap_or_default().to_owned(),
            })),
            Selector::Value(name) => {
                return Ok(self
                    .value(name)?
                    .map_or_default(|read| vec![(usize::MAX, read)]));
            }
        };
        if raw.is_empty()
            && lookup.documented
            && let Selector::Directive(name, _) | Selector::Setting(name, _) = selector
            && let Ok(text) = self.probe.read_text(self.config)
            && let Some(value) = documented_default(&text, name)
        {
            raw.push((usize::MAX, value));
        }
        // An empty value unsets those before it too, in quotes and with a comment after it as well.
        let is_empty = |text: &str| matches!(without_comment(text).trim(), "" | "\"\"" | "''");
        if lookup.empty_is_unset
            && let Some(at) = raw.iter().rposition(|(_, text)| is_empty(text))
        {
            raw.drain(..=at);
        }
        let set = match (&lookup.default_unless_in, selector) {
            (Some(blocks), Selector::Directive(name, _)) => {
                !self.matching(name, false, |c| c == blocks).is_empty()
            }
            _ => !raw.is_empty(),
        };
        let unsure =
            self.partial && matches!(selector, Selector::Directive(..) | Selector::Setting(..));
        if !set
            && !unsure
            && let Some(default) = &lookup.default
        {
            let text = default.text();
            let text = if text.contains('{') {
                self.render(&text, Insert::Raw, None)?
            } else {
                text
            };
            raw.push((usize::MAX, text));
        }
        if let Some(variable) = &lookup.section_as {
            for (at, text) in &mut raw {
                if let Some(section) = self.entries.get(*at).and_then(|e| e.context.first()) {
                    *text = text.replace(variable.as_str(), section);
                }
            }
        }
        if let Some(separator) = lookup.split {
            let items = raw.iter().flat_map(|(at, text)| {
                let items = text.split(separator);
                items.map(|item| (*at, item.trim().to_owned()))
            });
            raw = items.collect();
        }
        raw.into_iter()
            .map(|(at, text)| Ok((at, self.finish(lookup, &text)?)))
            .collect()
    }

    /// Each argument of `from`'s flag in the first of its units that has one.
    fn unit_args(&self, from: &UnitFlag) -> Vec<(usize, String)> {
        let flags: Vec<&str> = from.flag.all().iter().map(String::as_str).collect();
        let copy = self.copy.as_deref();
        let units = from.unit.all().iter().map(|name| fill_copy(name, copy));
        enabled(self.probe, units.collect())
            .into_iter()
            .filter_map(|name| Unit::read(self.probe, &name))
            .map(|unit| unit.args_after(&flags))
            .find(|args| !args.is_empty())
            .unwrap_or_default()
            .into_iter()
            .map(|arg| (usize::MAX, arg))
            .collect()
    }

    /// The first argument of each entry named `name` whose context fits. A setting's name
    /// matches in its folded form.
    fn matching(
        &self,
        name: &str,
        folded: bool,
        fits: impl Fn(&[String]) -> bool,
    ) -> Vec<(usize, String)> {
        let wanted = if folded { fold(name) } else { name.to_owned() };
        self.entries
            .iter()
            .enumerate()
            .filter(|(_, e)| {
                let same = if folded {
                    fold(&e.name) == wanted
                } else {
                    e.name == wanted
                };
                same && fits(&e.context)
            })
            .filter_map(|(at, e)| Some((at, e.args.first()?.clone())))
            .collect()
    }

    /// `text` through `lookup`'s environment expansion and relative folder.
    fn finish(&mut self, lookup: &Lookup, text: &str) -> Result<Read, String> {
        let probe = self.probe;
        let os = self.os();
        let mut text = text.trim().to_owned();
        if let Some(n) = lookup.word {
            text = words(&text)
                .into_iter()
                .nth(n.saturating_sub(1))
                .unwrap_or_default();
        }
        if let Some(prefix) = lookup
            .strip_prefix
            .iter()
            .chain(&lookup.require_prefix)
            .find(|p| text.starts_with(p.as_str()))
        {
            text = text[prefix.len()..].to_owned();
        } else if !lookup.require_prefix.is_empty() {
            text.clear();
        }
        if lookup.expand_env {
            text = match os {
                Os::Windows => expand_percent(&text, &|v| probe.var(v))?,
                Os::Linux => {
                    super::conf::substitute(&text, &|v| probe.var(v), super::conf::Unset::Fail)
                        .ok_or_else(|| {
                            format!(
                                "`{text}` names a variable the agent's environment does not set"
                            )
                        })?
                }
            };
        }
        if lookup.expand_settings {
            text = self.expand_settings(&text)?;
        }
        if let Some(bases) = &lookup.relative_to {
            text = self
                .anchor(&text, bases)
                .map_err(|why| format!("`{text}` {why}"))?;
        }
        Ok(Read {
            text,
            variables: lookup.variables,
        })
    }

    /// `text` with each `$name` and `${name}` filled from the config's own settings, the last
    /// one set winning. The account a service runs as can write some configs, so nothing here grows
    /// past `MAX_DEFINE`.
    fn expand_settings(&self, text: &str) -> Result<String, String> {
        let too_long = || format!("a setting is over {MAX_DEFINE} bytes with its variables filled");
        if text.len() > MAX_DEFINE {
            return Err(too_long());
        }
        let last_set = self.last_set.get_or_init(|| {
            let names = self.entries.iter().map(|e| fold(&e.name));
            names.zip(0..).collect()
        });
        let mut filled = text.to_owned();
        for _ in 0..MAX_DEPTH {
            let room = Cell::new(Some(MAX_DEFINE));
            let setting = |name: &str| {
                let entry = &self.entries[*last_set.get(&fold(name))?];
                let value = entry.args.first()?;
                room.set(room.get().and_then(|left| left.checked_sub(value.len())));
                room.get().map(|_| value.clone())
            };
            let next = substitute(&filled, &setting, Unset::Fail);
            if room.get().is_none() {
                return Err(too_long());
            }
            let next =
                next.ok_or_else(|| format!("`{text}` names a variable the config does not set"))?;
            if next == filled {
                return Ok(filled);
            }
            if next.len() > MAX_DEFINE {
                return Err(too_long());
            }
            filled = next;
        }
        Err(format!("`{text}` names variables that nest too deep"))
    }

    /// `text` made absolute when it is relative: against the one base there is, else against the
    /// first of the bases that has the folder the path sits in. Why it cannot be, as the rest of
    /// a sentence about `text`.
    fn anchor(&mut self, text: &str, bases: &OneOrMany) -> Result<String, String> {
        let os = self.os();
        if text.is_empty() || absolute(os, text) {
            return Ok(text.to_owned());
        }
        let join = |base: &str| match os {
            Os::Linux => resolve(Path::new(base), text).display().to_string(),
            Os::Windows => format!("{}\\{text}", base.trim_end_matches(['\\', '/'])),
        };
        if let [only] = bases.all() {
            let base = self
                .render(only, Insert::Raw, None)
                .map_err(|why| format!("is relative and {why}"))?;
            return Ok(join(&base));
        }
        let mut tried: Vec<String> = Vec::new();
        for template in bases.all() {
            let Ok(base) = self.render(template, Insert::Raw, None) else {
                continue;
            };
            let path = join(&base);
            let folder = path.rsplit_once(['/', '\\']).map(|(dir, _)| dir);
            if folder.is_some_and(|dir| self.probe.exists(Path::new(dir))) {
                return Ok(path);
            }
            tried.push(match os {
                Os::Linux => resolve(Path::new(&base), "").display().to_string(),
                Os::Windows => base,
            });
        }
        Err(if tried.is_empty() {
            "is relative and none of its bases is set".to_owned()
        } else {
            format!(
                "is relative and none of {} has its folder",
                tried.join(", ")
            )
        })
    }

    /// The named value `name`: the last its lookup reads, or `None` when it reads nothing.
    fn value(&mut self, name: &str) -> Result<Option<Read>, String> {
        match name {
            "copy" => return Ok(self.copy.clone().map(plain)),
            "config" => return Ok(Some(plain(self.config.display().to_string()))),
            "config_dir" => return Ok(Some(plain(dir_of(self.config).display().to_string()))),
            _ => {}
        }
        match self.values.get(name) {
            Some(Some(done)) => return done.clone(),
            Some(None) => return Err(format!("{name} is read in terms of itself")),
            None => {}
        }
        let Some(lookup) = self.service.definition.values.get(name).cloned() else {
            return Err(format!("no value is named {name}"));
        };
        self.values.insert(name.to_owned(), None);
        let read = self
            .read(&lookup)
            .map(|all| all.into_iter().last().map(|(_, read)| read))
            .map_err(|why| format!("{name}: {why}"));
        self.values.insert(name.to_owned(), Some(read.clone()));
        read
    }

    /// The registry key `lookup` reads: its own `registry_key`, else the one step 2 found.
    fn key_of(&self, lookup: &Lookup) -> Result<String, String> {
        lookup
            .registry_key
            .as_ref()
            .map_or_else(|| self.registry_key(), |key| Ok(key.clone()))
    }

    /// The registry key step 2 found.
    fn registry_key(&self) -> Result<String, String> {
        self.config
            .to_str()
            .and_then(|text| text.strip_prefix("HKLM\\"))
            .map(str::to_owned)
            .ok_or_else(|| {
                format!(
                    "{} is a file, and this service's config is a registry key: set \
                     discover.overrides.{}.paths to name its logs",
                    self.config.display(),
                    self.service.definition.id
                )
            })
    }

    /// Why a `when` list does not hold, or `None` when every condition does.
    fn unmet(&mut self, when: &[Lookup]) -> Option<String> {
        when.iter().find_map(|cond| self.fails(cond))
    }

    /// Why none of a `when_any` list holds, or `None` when one does or there are none.
    fn none_hold(&mut self, any: &[Lookup]) -> Option<String> {
        let mut reasons: Vec<String> = Vec::new();
        for cond in any {
            reasons.push(self.fails(cond)?);
        }
        (!reasons.is_empty()).then(|| reasons.join(" and "))
    }

    /// Why the `when` condition `cond` does not hold, or `None` when it does.
    fn fails(&mut self, cond: &Lookup) -> Option<String> {
        let label = cond
            .selector()
            .map_or_else(|_| String::new(), |s| s.label());
        let value = match self.read(cond) {
            Ok(all) => all.into_iter().last().map(|(_, read)| read.text),
            Err(why) => return Some(why),
        };
        let text = value.as_deref().unwrap_or_default();
        let on = ["on", "yes", "true", "1"].contains(&lower(text).as_str());
        let holds = match (&cond.is, &cond.equals, &cond.contains, &cond.not) {
            (Some(Is::On), ..) => on,
            (Some(Is::Off), ..) => ["off", "no", "false", "0"].contains(&lower(text).as_str()),
            (Some(Is::Enabled), ..) => value.is_some() && (text.is_empty() || on),
            (Some(Is::Existing), ..) => !text.is_empty() && self.probe.exists(Path::new(text)),
            (Some(Is::Set), ..) => !text.is_empty(),
            (Some(Is::Unset), ..) => text.is_empty(),
            (None, Some(want), ..) => value.as_ref().is_some_and(|v| same(v, &want.text())),
            (None, None, Some(part), _) => lower(text).contains(&lower(part)),
            (None, None, None, Some(other)) => {
                value.as_ref().is_none_or(|v| !same(v, &other.text()))
            }
            (None, None, None, None) => true,
        };
        if holds {
            return None;
        }
        Some(match value {
            Some(v) if cond.is == Some(Is::Existing) && !v.is_empty() => {
                format!("{v} does not exist")
            }
            None => format!("{label} is unset"),
            Some(v) if v.is_empty() => format!("{label} is empty"),
            Some(v) => format!("{label} is {v}"),
        })
    }

    /// Turns one log, or one value its `each` read, into sources.
    fn emit(&mut self, found: &mut Found, log: &Log, value: Option<Read>, units: &[String]) {
        let Some(value) = value else {
            for template in log.file.iter().flat_map(OneOrMany::all) {
                self.file(found, log, template, None);
            }
            if log.journal {
                found.journal_as(
                    &log.part,
                    units,
                    &format!("the {} log is the journal", log.part),
                );
                found.name_journal(log.dataset.as_deref());
            }
            if let Some(channel) = &log.eventlog {
                found.log(&log.part, eventlog(channel));
            }
            return;
        };
        let label = log
            .each
            .as_ref()
            .and_then(|each| each.selector().ok())
            .map_or_else(String::new, |s| s.label());
        let shown = if value.text.is_empty() {
            label
        } else {
            format!("{label} `{}`", value.text)
        };
        if log.rules.is_empty() {
            let templates: Vec<String> = log
                .file
                .as_ref()
                .map_or_else(|| vec!["{value}".to_owned()], |paths| paths.all().to_vec());
            for template in &templates {
                self.file(found, log, template, Some(&value));
            }
            return;
        }
        let Some(rule) = log
            .rules
            .iter()
            .find(|rule| fits(rule.pattern.as_ref(), &value.text))
        else {
            found.pass(format!("{shown} fits no rule"));
            return;
        };
        if let Some(template) = &rule.file {
            let mut read = Read {
                variables: rule.variables.or(value.variables),
                ..value
            };
            if let Some(extension) = &rule.extension
                && !Path::new(&read.text)
                    .file_name()
                    .is_some_and(|name| name.to_string_lossy().contains('.'))
            {
                read.text.push_str(extension);
            }
            if let Some(bases) = &rule.relative_to {
                match self.anchor(&read.text, bases) {
                    Ok(text) => read.text = text,
                    Err(why) => return found.pass(format!("{shown} {why}")),
                }
            }
            self.file(found, log, template, Some(&read));
        } else if rule.journal {
            found.journal(units, &format!("{shown} goes to the journal"));
            found.name_journal(log.dataset.as_deref());
        } else if let Some(Skip::Reason(why)) = &rule.skip {
            found.pass(format!("{shown} {why}"));
        } else if let Some(why) = &rule.quiet_skip {
            found.off(format!("{shown} {why}"));
        }
    }

    /// A file log from `template`, refused unless it renders to an absolute glob.
    fn file(&mut self, found: &mut Found, log: &Log, template: &str, value: Option<&Read>) {
        let pattern = match self.render(template, Insert::Glob, value) {
            Ok(pattern) => pattern,
            Err(why) => return found.pass(format!("{} log not read: {why}", log.part)),
        };
        if !absolute(self.os(), &pattern) {
            return found.pass(format!(
                "{} log `{pattern}` is not an absolute path",
                log.part
            ));
        }
        let order = log.date_order.as_ref().map(|template| {
            let pattern = self.render(template, Insert::Raw, value);
            pattern
                .ok()
                .as_deref()
                .and_then(date_order_of)
                .unwrap_or_else(|| {
                    tracing::warn!(
                        service = %self.service.definition.id,
                        "the date order is unreadable, so dates are read month first"
                    );
                    DateOrderSection::Mdy
                })
        });
        found.tuned(&log.part, pattern, |file| {
            file.include.clone_from(&log.include);
            file.exclude.clone_from(&log.exclude);
            file.multiline.clone_from(&log.multiline);
            if let Some(fields) = &log.fields {
                file.format = fields.clone();
            }
            if let (Some(order), FormatSection::WindowsDnsDebug(dns)) = (order, &mut file.format) {
                dns.date_order = order;
            }
            if let Some(encoding) = log.encoding {
                file.encoding = encoding;
            }
        });
    }

    /// `template` with each `{name}` filled. In a glob, a value is escaped or its variables made
    /// wildcards, and a separator it ends with is dropped before the template's own.
    fn render(
        &mut self,
        template: &str,
        insert: Insert,
        value: Option<&Read>,
    ) -> Result<String, String> {
        let mut out = String::new();
        let mut rest = template;
        while let Some(open) = rest.find('{') {
            let Some(close) = rest[open..].find('}').map(|n| open + n) else {
                break;
            };
            out.push_str(&rest[..open]);
            let name = &rest[open + 1..close];
            let read = match name {
                "value" => value.cloned(),
                _ => self.value(name)?,
            };
            let read = read.ok_or_else(|| format!("{name} is not set"))?;
            let after = &rest[close + 1..];
            let variable: Option<fn(&str) -> usize> = match (insert, read.variables) {
                (Insert::Glob, Some(Variables::Dollar)) => Some(dollar_variable),
                (Insert::Glob, Some(Variables::Percent)) => Some(percent_variable),
                _ => None,
            };
            if let Some(variable) = variable {
                let starts = out.is_empty() || out.ends_with(['/', '\\']);
                let ends = after.is_empty() || after.starts_with(['/', '\\']);
                if whole_segment(&read.text, variable, starts, ends) {
                    return Err(format!(
                        "`{}` has a variable for a whole path segment, which would match any name",
                        read.text
                    ));
                }
            }
            let mut text = match (insert, variable) {
                (Insert::Raw, _) => read.text,
                (Insert::Glob, None) => escape_glob(&read.text),
                (Insert::Glob, Some(variable)) => glob_pattern(&read.text, variable),
            };
            rest = after;
            if rest.starts_with(['\\', '/']) {
                text.truncate(text.trim_end_matches(['\\', '/']).len());
            }
            out.push_str(&text);
        }
        out.push_str(rest);
        Ok(out)
    }
}

/// How a value goes into a template.
#[derive(Clone, Copy)]
enum Insert {
    /// As it is, for a path.
    Raw,
    /// As a literal in a glob.
    Glob,
}

const fn plain(text: String) -> Read {
    Read {
        text,
        variables: None,
    }
}

fn one(value: Option<String>) -> Vec<(usize, String)> {
    value.map(|v| (usize::MAX, v)).into_iter().collect()
}

fn lower(text: &str) -> String {
    text.to_ascii_lowercase()
}

/// Whether two values are the same without regard to case.
const fn same(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

/// Whether `value` fits one of a rule's globs. Every value fits a rule without one.
fn fits(patterns: Option<&OneOrMany>, value: &str) -> bool {
    let options = glob::MatchOptions {
        case_sensitive: true,
        require_literal_separator: false,
        require_literal_leading_dot: false,
    };
    patterns.is_none_or(|all| {
        all.all()
            .iter()
            .any(|p| glob::Pattern::new(p).is_ok_and(|p| p.matches_with(value, options)))
    })
}

/// The order the d, M and y letters of a date pattern come in, as `M/d/yyyy` or `mdy` write it.
fn date_order_of(pattern: &str) -> Option<DateOrderSection> {
    let mut letters = String::new();
    for c in pattern.chars().map(|c| c.to_ascii_lowercase()) {
        if matches!(c, 'd' | 'm' | 'y') && !letters.contains(c) {
            letters.push(c);
        }
    }
    match letters.as_str() {
        "mdy" => Some(DateOrderSection::Mdy),
        "dmy" => Some(DateOrderSection::Dmy),
        "ymd" => Some(DateOrderSection::Ymd),
        _ => None,
    }
}

fn eventlog(channel: &EventLog) -> SourceSection {
    SourceSection::WindowsEventLog(WindowsEventLogSection {
        name: String::new(),
        channel: Some(channel.channel.clone()),
        query: channel.query.clone(),
        query_list: None,
        query_list_text: None,
        query_list_is_shipped: false,
        optional_channels: if channel.optional {
            vec![channel.channel.clone()]
        } else {
            Vec::new()
        },
        start: StartSection::default(),
        filters: Vec::new(),
    })
}

/// Reads one logical line of a `keyvalue` or `ini` config in the folder `dir`. `depth` counts the
/// `{ }` blocks a `keyvalue` line is inside, and what is inside one is not read.
fn classify(dir: &Path, line: &str, ini: bool, depth: &mut usize) -> Item {
    let include = |rest: &str, required: bool| Item::Include {
        patterns: vec![resolve(dir, &unquote(rest.trim()))],
        required,
    };
    if ini {
        if let Some((name, _)) = line.strip_prefix('[').and_then(|l| l.split_once(']')) {
            return Item::Section(name.trim().to_owned());
        }
        if let Some(rest) = line.strip_prefix("!includedir ") {
            return Item::Include {
                patterns: vec![resolve(dir, rest.trim()).join("*.cnf")],
                required: false,
            };
        }
        // Samba's own form, and no option of MySQL's.
        if let Some((name, file)) = name_value(line)
            && name == "include"
            && !file.is_empty()
        {
            return include(&file, true);
        }
    } else {
        let code = without_comment(line);
        if code.ends_with('{') {
            *depth += 1;
            return Item::Skip;
        }
        if code == "}" {
            *depth = depth.saturating_sub(1);
            return Item::Skip;
        }
    }
    let tried = ["!include_try ", ".include_if_exists "];
    if let Some(rest) = tried.iter().find_map(|word| line.strip_prefix(word)) {
        return include(rest, false);
    }
    if let Some(rest) = line
        .strip_prefix("!include ")
        // Exim's own.
        .or_else(|| line.strip_prefix(".include ").filter(|_| !ini))
        .or_else(|| line.strip_prefix("include ").filter(|_| !ini))
    {
        return include(rest, true);
    }
    if *depth > 0 {
        return Item::Skip;
    }
    if ini {
        return ini_setting(line);
    }
    if let Some((name, value)) = name_value(line).filter(|(n, _)| !n.contains(char::is_whitespace))
    {
        return Item::Setting(name, value);
    }
    let (name, rest) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
    match name.trim_end_matches(':') {
        "" => Item::Skip,
        name => Item::Setting(name.to_owned(), rest.trim().to_owned()),
    }
}

/// `line` up to a `#` that follows white space, outside a quoted value.
fn without_comment(line: &str) -> &str {
    let mut last = ' ';
    let mut quoted_to = 0;
    for (at, c) in line.char_indices() {
        if at < quoted_to {
            continue;
        }
        let starts = last.is_whitespace() || last == '=';
        match c {
            '#' if at > 0 && last.is_whitespace() => return line[..at].trim_end(),
            // An apostrophe inside a word, or one that never closes, quotes nothing.
            '"' | '\'' if starts && let Some(end) = closing(&line[at + 1..], c) => {
                quoted_to = at + end + 2;
            }
            _ => {}
        }
        last = c;
    }
    line
}

/// An `ini` setting: a `#` comment after a space dropped, a `loose-` prefix dropped, and a name with
/// no value a flag.
fn ini_setting(line: &str) -> Item {
    let line = without_comment(line);
    let (name, value) = name_value(line).unwrap_or_else(|| (line.trim().to_owned(), String::new()));
    let plain = ["loose-", "loose_"]
        .iter()
        .find_map(|prefix| name.strip_prefix(prefix))
        .unwrap_or(&name);
    Item::Setting(plain.to_owned(), value)
}

/// Whether `text` is an absolute path on `os`.
fn absolute(os: Os, text: &str) -> bool {
    match os {
        Os::Linux => text.starts_with('/'),
        Os::Windows => {
            let bytes = text.as_bytes();
            text.starts_with(r"\\")
                || (bytes.len() > 2
                    && bytes[0].is_ascii_alphabetic()
                    && bytes[1] == b':'
                    && matches!(bytes[2], b'\\' | b'/'))
        }
    }
}

/// `%NAME%` replaced by `env`, and `%%` by `%`.
///
/// # Errors
///
/// Names the first variable `env` does not know.
pub fn expand_percent(raw: &str, env: &dyn Fn(&str) -> Option<String>) -> Result<String, String> {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let Some(end) = after.find('%') else {
            out.push_str(&rest[start..]);
            return Ok(out);
        };
        let name = &after[..end];
        if name.is_empty() {
            out.push('%');
        } else {
            out.push_str(&env(name).ok_or_else(|| format!("%{name}% is not set"))?);
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_date_order_comes_from_the_order_of_the_d_m_and_y_letters() {
        use DateOrderSection::{Dmy, Mdy, Ymd};
        let cases = [
            ("M/d/yyyy", Some(Mdy)),
            ("MM/dd/yy", Some(Mdy)),
            ("d/MM/yyyy", Some(Dmy)),
            ("dd.MM.yyyy", Some(Dmy)),
            ("yyyy-MM-dd", Some(Ymd)),
            ("yy/M/d", Some(Ymd)),
            ("dmy", Some(Dmy)),
            ("yyyy/dd/MM", None),
            ("d/M", None),
            ("", None),
        ];
        for (pattern, want) in cases {
            assert_eq!(date_order_of(pattern), want, "{pattern}");
        }
    }
}

// Project:   hyperi-agent
// File:      crates/agent-linux/src/services/postgresql.rs
// Purpose:   PostgreSQL: each cluster's log files, or its journal, from postgresql.conf
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! PostgreSQL: each cluster's log files, or its journal, from `postgresql.conf`.
//!
//! A Debian host keeps one config per cluster under `/etc/postgresql/<version>/<cluster>`, and
//! each is its own source. A RHEL host has a `postgresql*.service` unit per version, whose
//! `PGDATA` holds the config. With `logging_collector` on, `log_directory` and `log_filename`
//! name the files, one set per `stderr`, `csvlog` and `jsonlog` destination. With it off, a
//! `stderr` or `syslog` destination is the unit's journal, and on Debian `pg_ctlcluster` also
//! sends stderr to `/var/log/postgresql/postgresql-<version>-<cluster>.log`, which no setting
//! names. `postgresql.auto.conf` in the data directory, which `ALTER SYSTEM` writes, is read last.
//! A `log_line_prefix` that does not open with a timestamp is not joined across the lines
//! of one `stderr` record.
//!
//! The checks look in two more places. Alpine has a data folder per version under
//! `/var/lib/postgresql`, with the config in `/etc/postgresql<version>` or `/etc/postgresql`, and
//! openSUSE's start script has its data folder in `/etc/sysconfig/postgresql`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use agent_core::catalogue::Handler;
use agent_core::catalogue::conf::{Item, Reader, Setting, dir_of, resolve, shell_setting};
use agent_core::catalogue::unit::Unit;
use agent_core::config::{FileSection, MultilineSection};
use agent_core::discover::{Installed, Logs, Missing, escape_glob};

use super::{
    Found, Host, UNIT_DIRS, absolute, glob_pattern, percent_variable, present, whole_segment,
};

const CLUSTERS: &str = "/etc/postgresql";
/// Where Alpine keeps `<version>/data`.
const DATA: &str = "/var/lib/postgresql";
/// What openSUSE's start script reads its data folder from.
const SUSE_SETTINGS: &str = "/etc/sysconfig/postgresql";
/// The `postgres` account's home there.
const SUSE_HOME: &str = "/var/lib/pgsql";
/// Where Debian's `pg_ctlcluster` writes a cluster's stderr when `logging_collector` is off.
const DEBIAN_LOGS: &str = "/var/log/postgresql";
const TEMPLATE_UNIT: &str = "postgresql@.service";
/// What `log_filename` is when the config does not set it.
const DEFAULT_FILENAME: &str = "postgresql-%Y-%m-%d_%H%M%S.log";
/// A `csvlog` record opens with its `log_time` column, and a quoted field may span lines.
const CSV_RECORD: &str = r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}";

/// PostgreSQL, by what its copies are looked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PostgreSql {
    ForLogs,
    ForChecks,
}

/// Each Debian cluster: one config per version and cluster name.
fn debian_clusters(host: &dyn Host) -> Vec<Installed> {
    let mut found = Vec::new();
    for version in host.list_dir(Path::new(CLUSTERS)).unwrap_or_default() {
        let versions = Path::new(CLUSTERS).join(&version);
        for cluster in host.list_dir(&versions).unwrap_or_default() {
            let conf = versions.join(&cluster).join("postgresql.conf");
            if host.exists(&conf) {
                found.push(Installed {
                    instance: Some(format!("{version}-{cluster}")),
                    detail: format!("cluster {version}/{cluster} has {}", conf.display()),
                });
            }
        }
    }
    found
}

/// Each version whose folder of clusters can't be listed, as one cluster with no name.
fn unlisted_clusters(host: &dyn Host) -> Vec<Installed> {
    let versions = host.list_dir(Path::new(CLUSTERS)).unwrap_or_default();
    let versions = versions.into_iter().filter_map(|version| {
        let folder = Path::new(CLUSTERS).join(&version);
        // A plain file beside them can't be listed either.
        let why = host.list_dir(&folder).err()?;
        let is_version = version.starts_with(|c: char| c.is_ascii_digit());
        (is_version && host.exists(&folder)).then(|| Installed {
            detail: format!("{}: {why}", folder.display()),
            instance: Some(format!("{version}-")),
        })
    });
    versions.collect()
}

/// Why `folder` can't be listed, when it's there and can't be.
fn unlisted(host: &dyn Host, folder: &Path) -> Option<String> {
    let why = host.list_dir(folder).err()?;
    let there = || format!("{}: {why}", folder.display());
    let is_there = host.exists(folder);
    host.unseen(folder).or_else(|| is_there.then(there))
}

/// Why a cluster can be on the host unseen.
fn unseen_cluster(host: &dyn Host, looked: PostgreSql) -> Option<String> {
    let root = Path::new(CLUSTERS);
    let versions = host.list_dir(root).unwrap_or_default();
    let is_version = |name: &String| name.starts_with(|c: char| c.is_ascii_digit());
    let versions = versions.iter().filter(|name| is_version(name));
    let versions: Vec<PathBuf> = versions.map(|name| root.join(name)).collect();
    let mut configs = versions.iter().flat_map(|version| {
        let clusters = host.list_dir(version).unwrap_or_default().into_iter();
        clusters.map(|cluster| version.join(cluster).join("postgresql.conf"))
    });
    let mut folders = std::iter::once(root.to_owned())
        .chain(versions.iter().cloned())
        .chain(UNIT_DIRS.iter().map(PathBuf::from));
    let data = || {
        let mut versions = (1..100).filter(|_| looked == PostgreSql::ForChecks);
        versions
            .find_map(|version| host.unseen(&data_folder(&version.to_string()).join("PG_VERSION")))
    };
    folders
        .find_map(|folder| unlisted(host, &folder))
        .or_else(|| configs.find_map(|config| host.unseen(&config)))
        .or_else(data)
}

/// Each RHEL unit: one `postgresql*.service` per version.
fn unit_copies(host: &dyn Host) -> Vec<Installed> {
    let mut names: Vec<String> = UNIT_DIRS
        .iter()
        .flat_map(|dir| host.list_dir(Path::new(dir)).unwrap_or_default())
        .filter(|name| {
            name.starts_with("postgresql") && name.ends_with(".service") && !name.contains('@')
        })
        .collect();
    names.sort();
    names.dedup();
    names
        .into_iter()
        .map(|name| {
            let stem = name.trim_end_matches(".service").to_owned();
            Installed {
                detail: format!("systemd unit {name} is present"),
                instance: (stem != "postgresql").then_some(stem),
            }
        })
        .collect()
}

/// Each data folder of a host with no unit, one per version. The `postgres` account can fill
/// that folder, so it is never listed.
fn data_folders(host: &dyn Host) -> Vec<Installed> {
    let copies = (1..100).filter_map(|version| {
        let folder = data_folder(&version.to_string());
        host.exists(&folder.join("PG_VERSION")).then(|| Installed {
            instance: Some(format!("postgresql-{version}")),
            detail: format!("data folder {} is present", folder.display()),
        })
    });
    copies.collect()
}

fn data_folder(version: &str) -> PathBuf {
    Path::new(DATA).join(version).join("data")
}

/// The version of a copy that was found by its data folder.
fn alpine_version<'a>(host: &dyn Host, installed: &'a Installed) -> Option<&'a str> {
    let version = installed.instance.as_deref()?.strip_prefix("postgresql-")?;
    let is_here = host.exists(&data_folder(version).join("PG_VERSION"));
    (is_here && Unit::read(host, &unit_name(installed)).is_none()).then_some(version)
}

/// The config of such a copy. Its data folder has a link to it, which goes last, as an include
/// starts at the config's own folder.
fn alpine_config(host: &dyn Host, version: &str) -> Result<PathBuf, String> {
    let own = data_folder(version);
    // Of several data folders, the folder with no version is for the one its config names, else
    // for the highest version.
    let highest = || {
        let mut folders = (1..100)
            .rev()
            .map(|version| data_folder(&version.to_string()));
        folders.find(|folder| host.exists(&folder.join("PG_VERSION")))
    };
    let is_shared = data_folders(host).len() == 1
        || (shared_data(host)?.or_else(highest)).is_some_and(|at| at == own);
    let mut folders = std::iter::once(PathBuf::from(format!("{CLUSTERS}{version}")))
        .chain(is_shared.then(|| PathBuf::from(CLUSTERS)))
        .chain([own]);
    folders
        .find_map(|folder| Some(folder.join("postgresql.conf")).filter(|conf| host.exists(conf)))
        .ok_or_else(|| format!("no postgresql.conf for version {version}"))
}

/// The data folder that the config in the folder with no version names.
///
/// # Errors
///
/// Why a part of that config wasn't read, as it may name another.
fn shared_data(host: &dyn Host) -> Result<Option<PathBuf>, String> {
    let config = Path::new(CLUSTERS).join("postgresql.conf");
    if !host.exists(&config) {
        return Ok(None);
    }
    named_data(host, &config)
}

/// The data folder `config` names.
///
/// # Errors
///
/// Why a part of it wasn't read, as that may name another.
fn named_data(host: &dyn Host, config: &Path) -> Result<Option<PathBuf>, String> {
    let mut classify = |file: &Path, line: &str| classify(host, file, line);
    let mut reader = Reader::new(host).each_time();
    let settings = reader.settings(config, "#", &mut classify);
    let unread = [reader.passed.refused, reader.passed.notes].concat();
    if !unread.is_empty() {
        return Err(unread.join("; "));
    }
    let is_data = |setting: &&Setting| setting.name.eq_ignore_ascii_case("data_directory");
    let last = settings.iter().rfind(is_data);
    Ok(last.map(|setting| PathBuf::from(&setting.value)))
}

/// The arguments in `postmaster.opts`, where the server writes the command line of its last start:
/// its program, then each argument in `"`. None for a line it hasn't finished.
fn started_with(written: &str) -> Option<Vec<&str>> {
    let line = written.strip_suffix('\n')?;
    let Some((_, args)) = line.split_once(" \"") else {
        return Some(Vec::new());
    };
    Some(args.strip_suffix('"')?.split("\" \"").collect())
}

/// The server's options that take no value, which another can follow in one word.
const FLAGS: &str = "bEeFijlnOPsT";

/// The setting's name since PostgreSQL 18, which takes the old one too.
fn current(name: &str) -> &str {
    if name == "ssl_ecdh_curve" {
        "ssl_groups"
    } else {
        name
    }
}

/// What the server's `-d` sets, by its level.
const DEBUG: [&str; 4] = [
    "log_min_messages",
    "log_connections",
    "log_disconnections",
    "log_statement",
];

/// Each setting the server's arguments give, as `-c name=value`, `--name=value` or an option of
/// its own.
fn given(args: &[&str]) -> Vec<(String, String)> {
    let mut found = Vec::new();
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        let Some(word) = arg.strip_prefix('-') else {
            continue;
        };
        let option = word.trim_start_matches(|c| FLAGS.contains(c));
        for flag in word[..word.len() - option.len()].chars() {
            let (name, value) = match flag {
                'l' => ("ssl", "on"),
                'i' => ("listen_addresses", "*"),
                'F' => ("fsync", "off"),
                'E' => ("log_statement", "all"),
                _ => continue,
            };
            found.push((name.to_owned(), value.to_owned()));
        }
        let mut rest = option.chars();
        let Some(letter) = rest.next() else {
            continue;
        };
        let value = match rest.as_str() {
            "" => args.next().copied().unwrap_or_default(),
            attached => attached,
        };
        if letter == 'd' {
            for name in DEBUG {
                found.push((name.to_owned(), value.to_owned()));
            }
        }
        let named = match letter {
            'c' | '-' => value.split_once('='),
            'p' => Some(("port", value)),
            'h' => Some(("listen_addresses", value)),
            'k' => Some(("unix_socket_directories", value)),
            'B' => Some(("shared_buffers", value)),
            'N' => Some(("max_connections", value)),
            'S' => Some(("work_mem", value)),
            _ => None,
        };
        if let Some((name, value)) = named {
            let name = name.to_ascii_lowercase().replace('-', "_");
            found.push((name, value.to_owned()));
        }
    }
    found
}

/// The units whose journal holds this copy's output.
fn units_of(host: &dyn Host, installed: &Installed) -> Vec<String> {
    if let Some((version, cluster)) = installed.instance.as_deref().and_then(cluster_of) {
        if host.unit_file(TEMPLATE_UNIT).is_some() {
            return vec![format!("postgresql@{version}-{cluster}.service")];
        }
        return Vec::new();
    }
    present(host, &[unit_name(installed).as_str()])
}

/// A Debian cluster instance, `16-main`, as its version and cluster.
fn cluster_of(instance: &str) -> Option<(&str, &str)> {
    if instance.starts_with("postgresql") {
        return None;
    }
    instance.split_once('-')
}

fn unit_name(installed: &Installed) -> String {
    format!(
        "{}.service",
        installed.instance.as_deref().unwrap_or("postgresql")
    )
}

/// The data folder openSUSE's start script uses, or None for another unit.
///
/// # Errors
///
/// Why the script's settings can't be read.
fn suse_data(host: &dyn Host, unit: &Unit) -> Result<Option<PathBuf>, String> {
    let command = unit.exec_start.first();
    if !command.is_some_and(|command| command.ends_with("/postgresql-script")) {
        return Ok(None);
    }
    let settings = Path::new(SUSE_SETTINGS);
    let text = if host.exists(settings) {
        let text = host.read_text(settings);
        text.map_err(|why| format!("{SUSE_SETTINGS}: {why}"))?
    } else {
        String::new()
    };
    let set = shell_setting(&text, "POSTGRES_DATADIR");
    let set = set.map_err(|_| format!("{SUSE_SETTINGS} takes a shell to read"))?;
    let set = set.filter(|set| !set.is_empty());
    let set = set.unwrap_or_else(|| "~postgres/data".to_owned());
    // The unit's own setting is the one the script starts with.
    let own = unit.var("POSTGRES_DATADIR").filter(|own| !own.is_empty());
    let set = own.map_or(set, str::to_owned);
    let home = Path::new(SUSE_HOME);
    let in_home = set.strip_prefix("~postgres/").map(|rest| home.join(rest));
    let folder = in_home.unwrap_or_else(|| PathBuf::from(&set));
    if !folder.is_absolute() || set.contains(['$', '`']) {
        return Err(format!("{SUSE_SETTINGS} takes a shell to read"));
    }
    Ok(Some(folder))
}

/// The unit `name`. Its environment files are read only where its command has a variable or names
/// no data folder.
fn unit_of(host: &dyn Host, name: &str) -> Option<Unit> {
    let unit = Unit::read(host, name)?;
    if data_of(&unit).is_some_and(|data| data.is_absolute()) {
        return Some(unit);
    }
    Unit::read_with_env(host, name)
}

/// The options of the server and of `pg_ctl` that take no value, which another can follow in one
/// word.
const BARE: [char; 12] = ['e', 'E', 'F', 'i', 'j', 'l', 'n', 'O', 'P', 's', 'w', 'W'];

/// The data folder the unit's command names, the last one counting: `-D /data`, `-D/data`,
/// `-iD /data`, or `--pgdata` for `pg_ctl`. It is empty where a variable nothing sets names it.
fn data_of(unit: &Unit) -> Option<PathBuf> {
    let args = unit.args();
    let after = |(i, word): (usize, &Option<String>)| {
        let word = word.as_deref()?;
        let short = || {
            let flags = word.strip_prefix('-')?;
            flags.trim_start_matches(BARE).strip_prefix('D')
        };
        let attached = word.strip_prefix("--pgdata=").or_else(short);
        if word == "--pgdata" || attached == Some("") {
            return args.get(i + 1).map(|next| next.clone().unwrap_or_default());
        }
        attached.map(str::to_owned)
    };
    let named = args.iter().enumerate().filter_map(after).next_back();
    named.map(PathBuf::from)
}

/// Whether the unit gives the server its config file apart from its data folder, as `-c` or as an
/// option of its own, whose name takes a `-` for each `_`.
fn names_config(unit: &Unit) -> bool {
    let args = unit.args();
    let mut words = unit.exec_start.iter().chain(args.iter().flatten());
    words.any(|word| {
        let mut options = word.split(|c: char| c.is_whitespace() || matches!(c, '\'' | '"'));
        options.any(|option| {
            let option = option.to_ascii_lowercase().replace('-', "_");
            let Some((before, _)) = option.split_once("config_file=") else {
                return false;
            };
            // `pg_ctl` and the server's own `-c` and `-o` take it attached to their name.
            let in_flags = || {
                let flags = before.strip_prefix('_').and_then(|f| f.strip_suffix('c'));
                flags.is_some_and(|flags| flags.chars().all(|c| c.is_ascii_alphabetic()))
            };
            before.is_empty() || before.ends_with("__") || before.ends_with("_c") || in_flags()
        })
    })
}

impl Handler for PostgreSql {
    fn installed(&self, host: &dyn Host) -> Option<Result<Vec<Installed>, Missing>> {
        let mut copies = debian_clusters(host);
        if *self == Self::ForChecks {
            copies.append(&mut unlisted_clusters(host));
        }
        if copies.is_empty() {
            copies = unit_copies(host);
        }
        if copies.is_empty() && *self == Self::ForChecks {
            copies = data_folders(host);
        }
        Some(if copies.is_empty() {
            let none = format!("no cluster under {CLUSTERS} and no postgresql*.service unit");
            Err(unseen_cluster(host, *self).map_or_else(|| Missing::sure(none), Missing::from))
        } else {
            Ok(copies)
        })
    }

    fn overridden(
        &self,
        host: &dyn Host,
        installed: &Installed,
        config: &Path,
        setting: Option<&str>,
    ) -> Option<String> {
        if *self == Self::ForLogs {
            return None;
        }
        // The checks of the config tell of a part that wasn't read.
        let named = named_data(host, config).ok().flatten();
        let unit = unit_of(host, &unit_name(installed));
        let args = unit.map_or_else(Vec::new, |unit| unit.args());
        let args: Vec<&str> = args.iter().flatten().map(String::as_str).collect();
        let mut at_start = given(&args).into_iter();
        let at_start = at_start.rfind(|(name, _)| name == "data_directory");
        let folder = at_start
            .map(|(_, folder)| PathBuf::from(folder))
            .or(named)
            .or_else(|| alpine_version(host, installed).map(data_folder))
            .unwrap_or_else(|| dir_of(config).to_owned());
        let file = folder.join("postmaster.opts");
        // A server that never started has none.
        if !host.exists(&file) {
            return None;
        }
        let written = match host.read_text(&file) {
            Ok(written) => written,
            Err(why) => return Some(format!("{}: {why}", file.display())),
        };
        let Some(args) = started_with(&written) else {
            return Some(format!("{} is cut short", file.display()));
        };
        let mut given = given(&args).into_iter();
        let over = given.find(|(name, value)| match name.as_str() {
            "config_file" => Path::new(value) != config,
            name => setting.map_or_else(
                // An extension's own setting has a dot.
                || name == "ssl" || (name.starts_with("ssl_") && !name.contains('.')),
                |setting| current(&setting.to_ascii_lowercase()) == current(name),
            ),
        });
        over.map(|(name, _)| format!("it started with {name}"))
    }

    fn config_of(&self, host: &dyn Host, installed: &Installed) -> Option<Result<PathBuf, String>> {
        if let Some((version, cluster)) = installed.instance.as_deref().and_then(cluster_of) {
            let conf = Path::new(CLUSTERS)
                .join(version)
                .join(cluster)
                .join("postgresql.conf");
            return Some(Ok(conf));
        }
        let unit_name = unit_name(installed);
        let Some(unit) = unit_of(host, &unit_name) else {
            let version = alpine_version(host, installed).filter(|_| *self == Self::ForChecks);
            let gone = || Err(format!("unit {unit_name} is gone"));
            return Some(version.map_or_else(gone, |version| alpine_config(host, version)));
        };
        // The part that wasn't read may name another data folder.
        if *self == Self::ForChecks {
            let unread = [unit.refused.clone(), unit.all_env_unread()].concat();
            if !unread.is_empty() {
                return Some(Err(unread.join("; ")));
            }
        }
        if names_config(&unit) {
            return Some(Err(format!(
                "unit {unit_name} sets config_file, which is not followed"
            )));
        }
        let named = data_of(&unit);
        if named.as_ref().is_some_and(|data| !data.is_absolute()) {
            return Some(Err(format!(
                "unit {unit_name} starts postgres with a data folder that isn't a whole path"
            )));
        }
        let named = named.or_else(|| unit.var("PGDATA").map(PathBuf::from));
        let data = match named {
            None if *self == Self::ForChecks => suse_data(host, &unit),
            named => Ok(named),
        };
        let Ok(Some(data)) = data else {
            let mut why = vec![format!(
                "unit {unit_name} sets no PGDATA and starts postgres with no -D"
            )];
            why.extend(data.err());
            why.extend(unit.all_refused());
            return Some(Err(why.join("; ")));
        };
        let conf = data.join("postgresql.conf");
        Some(if host.exists(&conf) {
            Ok(conf)
        } else {
            Err(format!(
                "unit {unit_name} names {}, which does not exist",
                conf.display()
            ))
        })
    }

    fn logs_from(
        &self,
        host: &dyn Host,
        installed: &Installed,
        config: &Path,
    ) -> Result<Logs, Missing> {
        let mut reader = Reader::new(host).each_time();
        let mut classify = |file: &Path, line: &str| classify(host, file, line);
        let settings = reader.settings(config, "#", &mut classify);
        let mut values: BTreeMap<String, String> = BTreeMap::new();
        for setting in settings {
            values.insert(setting.name.to_ascii_lowercase(), setting.value);
        }
        // `ALTER SYSTEM` writes this one, and the server reads it last.
        let data = values.get("data_directory").map(PathBuf::from);
        let auto = data
            .as_deref()
            .unwrap_or_else(|| dir_of(config))
            .join("postgresql.auto.conf");
        if host.exists(&auto) {
            for setting in reader.settings(&auto, "#", &mut classify) {
                values.insert(setting.name.to_ascii_lowercase(), setting.value);
            }
        }
        let mut found = Found::default();
        let units = units_of(host, installed);
        let debian = installed.instance.as_deref().and_then(cluster_of);
        resolve_logs(&mut found, &values, config, &units, debian);
        let mut passed = reader.passed;
        passed.notes.extend(unlisted(host, Path::new(CLUSTERS)));
        if debian.is_none()
            && let Some(unit) = unit_of(host, &unit_name(installed))
        {
            passed.refused.extend(unit.all_refused());
        }
        found.done(host, passed)
    }
}

fn classify(host: &dyn Host, file: &Path, line: &str) -> Item {
    let Some((key, value)) = setting(line) else {
        return Item::Skip;
    };
    let dir = dir_of(file);
    match key.to_ascii_lowercase().as_str() {
        "include" | "include_if_exists" => Item::Include {
            patterns: vec![resolve(dir, &value)],
            required: key.eq_ignore_ascii_case("include"),
        },
        "include_dir" => {
            let folder = resolve(dir, &value);
            Item::Include {
                patterns: vec![folder.join("*.conf")],
                // Debian's config includes a `conf.d` that starts empty.
                required: !host.exists(&folder),
            }
        }
        _ => Item::Setting(key, value),
    }
}

/// A `postgresql.conf` line as its name and value. The value is quoted with `'`, doubled
/// inside, or runs to white space or a `#`. The `=` is optional.
fn setting(line: &str) -> Option<(String, String)> {
    let name_end = line
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '.'))
        .unwrap_or(line.len());
    if name_end == 0 {
        return None;
    }
    let rest = line[name_end..].trim_start();
    let rest = rest.trim_prefix('=').trim_start();
    let bare = || {
        rest.split(['#', ' ', '\t'])
            .next()
            .unwrap_or_default()
            .to_owned()
    };
    let value = rest.strip_prefix('\'').map_or_else(bare, quoted_value);
    Some((line[..name_end].to_owned(), value))
}

/// The text of a `'` quoted value, up to its closing quote, with `''` and `\'` for a quote.
fn quoted_value(quoted: &str) -> String {
    let mut value = String::new();
    let mut chars = quoted.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\'' if chars.peek() == Some(&'\'') => {
                value.push('\'');
                chars.next();
            }
            '\'' => break,
            '\\' => value.extend(chars.next()),
            c => value.push(c),
        }
    }
    value
}

fn is_on(value: Option<&String>) -> bool {
    value.is_some_and(|v| {
        matches!(
            v.to_ascii_lowercase().as_str(),
            "on" | "true" | "yes" | "1" | "t" | "y"
        )
    })
}

fn resolve_logs(
    found: &mut Found,
    values: &BTreeMap<String, String>,
    config: &Path,
    units: &[String],
    debian: Option<(&str, &str)>,
) {
    let destinations: Vec<String> = values
        .get("log_destination")
        .map_or("stderr", String::as_str)
        .split(',')
        .map(|d| d.trim().to_ascii_lowercase())
        .collect();
    let wants = |name: &str| destinations.iter().any(|d| d == name);
    if !is_on(values.get("logging_collector")) {
        if wants("stderr") || wants("syslog") {
            found.journal(
                units,
                "logging_collector is off and the log goes to stderr or syslog",
            );
        }
        if wants("stderr")
            && let Some((version, cluster)) = debian
        {
            let name = escape_glob(&format!("postgresql-{version}-{cluster}.log"));
            found.file("stderr", format!("{DEBIAN_LOGS}/{name}"));
        }
        for kind in ["csvlog", "jsonlog"].into_iter().filter(|k| wants(k)) {
            found.pass(format!("{kind} is written only with logging_collector on"));
        }
        return;
    }
    let data = values.get("data_directory").map(PathBuf::from);
    let base = data.as_deref().or_else(|| config.parent());
    let dir = match absolute(
        values.get("log_directory").map_or("log", String::as_str),
        base,
        "log_directory",
    ) {
        Ok(dir) => dir,
        Err(why) => {
            found.pass(why);
            return;
        }
    };
    let filename = values
        .get("log_filename")
        .map_or(DEFAULT_FILENAME, String::as_str);
    let dir = escape_glob(&dir.display().to_string());
    if whole_segment(filename, percent_variable, true, true) {
        found.pass(format!(
            "log_filename `{filename}` has a variable for a whole path segment, which would match any name"
        ));
        return;
    }
    if wants("stderr") {
        found.file(
            "stderr",
            format!("{dir}/{}", glob_pattern(filename, percent_variable)),
        );
    }
    let stem = filename.trim_suffix(".log");
    if wants("csvlog") {
        let name = glob_pattern(&format!("{stem}.csv"), percent_variable);
        found.tuned("csvlog", format!("{dir}/{name}"), csv_records);
    }
    if wants("jsonlog") {
        let name = glob_pattern(&format!("{stem}.json"), percent_variable);
        found.file("jsonlog", format!("{dir}/{name}"));
    }
    if wants("syslog") {
        found.journal(units, "log_destination includes syslog");
    }
}

fn csv_records(file: &mut FileSection) {
    file.multiline = serde_json::from_value::<MultilineSection>(serde_json::json!({
        "start": CSV_RECORD,
    }))
    .ok();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_setting_line_is_split_with_or_without_an_equals_and_a_quote() {
        let cases: [(&str, Option<(&str, &str)>); 9] = [
            ("log_directory = 'log'", Some(("log_directory", "log"))),
            (
                "log_destination 'csvlog,stderr' # c",
                Some(("log_destination", "csvlog,stderr")),
            ),
            (
                "logging_collector=on # a b",
                Some(("logging_collector", "on")),
            ),
            ("port = 5432", Some(("port", "5432"))),
            ("a = 'it''s'", Some(("a", "it's"))),
            ("a = 'x\\'y'", Some(("a", "x'y"))),
            ("a = ''", Some(("a", ""))),
            ("= x", None),
            ("", None),
        ];
        for (line, want) in cases {
            let want = want.map(|(k, v)| (k.to_owned(), v.to_owned()));
            assert_eq!(setting(line), want, "{line}");
        }
    }

    #[test]
    fn a_debian_instance_is_a_version_and_a_cluster_and_a_rhel_one_is_a_unit() {
        assert_eq!(cluster_of("16-main"), Some(("16", "main")));
        assert_eq!(cluster_of("16-my-cluster"), Some(("16", "my-cluster")));
        assert_eq!(cluster_of("postgresql-16"), None);
    }
}

// Project:   hyperi-agent
// File:      crates/agent-linux/src/tls.rs
// Purpose:   What the host's OpenSSL and GnuTLS are set to use
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! What the host's OpenSSL and `GnuTLS` are set to use, from their config files and the measured
//! defaults. Neither library is loaded, and nothing is started.

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

use agent_core::catalogue::read_for_check;
use agent_core::checks::Axis;
use agent_core::checks::defaults::{
    Defaults, OS_CHECKS, Row, default_of, os_facts as facts_for, os_target,
};
use agent_core::checks::facts::{Fact, Found, Method, Target, Unreadable};
use agent_core::checks::service::Packages;
use agent_core::platform::{os_id, os_version};

/// OpenSSL's config, the first of these a host has: Red Hat's, then every other's.
const OPENSSL: [&str; 2] = ["/etc/pki/tls/openssl.cnf", "/etc/ssl/openssl.cnf"];
/// The config of an OpenSSL 1.1 beside a newer one, on SUSE.
const OPENSSL_1_1: [&str; 1] = ["/etc/ssl/openssl-1_1.cnf"];
/// `GnuTLS`'s config: the crypto policy's, then every other's.
const GNUTLS: [&str; 2] = [
    "/etc/crypto-policies/back-ends/gnutls.config",
    "/etc/gnutls/config",
];
/// The packages that hold OpenSSL's library.
const OPENSSL_PACKAGES: [&str; 6] = [
    "libssl3t64",
    "libssl3",
    "libopenssl3",
    "openssl-libs",
    "libssl1.1",
    "libopenssl1_1",
];
/// The packages that hold `GnuTLS`'s.
const GNUTLS_PACKAGES: [&str; 3] = ["libgnutls30t64", "libgnutls30", "gnutls"];
/// The release a `GnuTLS` file is, on RHEL 8, whose package database isn't read.
const GNUTLS_FILES: [(&str, &str); 1] = [("30.28.2", "3.6.16")];
/// Most files read for one config, which a loop of includes comes to.
const MAX_FILES: usize = 64;
/// OpenSSL's names for the versions, newest first.
const VERSIONS: [&str; 5] = ["TLSv1.3", "TLSv1.2", "TLSv1.1", "TLSv1", "SSLv3"];

type Reader<'a> = &'a dyn Fn(&Path) -> Result<Vec<u8>, Unreadable>;

/// The version of each library, empty where it is not known.
#[derive(Debug, Default)]
pub struct Versions {
    /// OpenSSL 3 or later.
    pub openssl: String,
    /// OpenSSL 1.1.
    pub openssl_1_1: String,
    /// `GnuTLS`.
    pub gnutls: String,
}

impl Versions {
    /// The versions of this host's libraries.
    pub fn read() -> Self {
        #[cfg(target_os = "linux")]
        let packages =
            crate::packages::installed(&[&OPENSSL_PACKAGES[..], &GNUTLS_PACKAGES].concat())
                .unwrap_or_default();
        #[cfg(not(target_os = "linux"))]
        let packages = Packages::new();
        Self::from_host(&packages, linked)
    }

    /// The versions `packages` has, or the one that goes by the name of the file `linked` gives,
    /// as Red Hat's package database may be one that isn't read.
    fn from_host(packages: &Packages, linked: impl Fn(&str) -> Option<String>) -> Self {
        let held = |names: &[&str], fits: &dyn Fn(&str) -> bool| {
            let mut all = names
                .iter()
                .filter_map(|name| packages.get(*name))
                .flatten();
            all.find(|copy| fits(&copy.version))
                .map(|copy| copy.version.clone())
        };
        let is_older = |version: &str| version.starts_with("1.1.");
        let newer = held(&OPENSSL_PACKAGES, &|version| !version.starts_with("1."));
        let older = held(&OPENSSL_PACKAGES, &is_older);
        Self {
            openssl: (newer.or_else(|| linked("libssl.so.3"))).unwrap_or_default(),
            openssl_1_1: (older.or_else(|| linked("libssl.so.1.1"))).unwrap_or_default(),
            gnutls: held(&GNUTLS_PACKAGES, &|_| true)
                .or_else(|| {
                    let file = linked("libgnutls.so.30")?;
                    let known = GNUTLS_FILES.iter().find(|(number, _)| *number == file)?;
                    Some(known.1.to_owned())
                })
                .unwrap_or_default(),
        }
    }
}

/// The number in the name of the file `library` is a link to, as in `libssl.so.1.1.1k`.
fn linked(library: &str) -> Option<String> {
    let file = library_dirs().find_map(|dir| std::fs::read_link(dir.join(library)).ok())?;
    let (_, number) = file.file_name()?.to_str()?.split_once(".so.")?;
    (number.split('.').count() > 2).then(|| number.to_owned())
}

/// The measured rows, and the distribution to find in them.
struct Rows<'a> {
    defaults: &'a Defaults,
    os: String,
    version: String,
}

impl Rows<'_> {
    /// The row for `target`'s library where `is_same` takes its config.
    fn find(&self, target: &Target, is_same: impl Fn(&[String]) -> bool) -> Option<&Row> {
        let (os, version) = (&self.os, &self.version);
        self.defaults
            .host_row(&target.id, os, version, &target.version, is_same)
    }
}

/// The facts on each of the two libraries that is installed or has a config.
pub fn os_facts(
    os_targets: &BTreeMap<String, String>,
    defaults: &Defaults,
    versions: Versions,
) -> Vec<Fact> {
    let read = |path: &Path| read_for_check(path, &[]);
    let rows = Rows {
        defaults,
        os: os_id(),
        version: os_version().unwrap_or_default(),
    };
    let mut facts = Vec::new();
    if let Some(mut target) = os_target("os-openssl", os_targets) {
        let config = first(&OPENSSL);
        let (newer, older) = (installed("libssl.so.3"), installed("libssl.so.1.1"));
        if newer || (config.is_some() && !older) {
            target.version = versions.openssl;
            facts.extend(openssl(&target, config, &rows, &read));
        }
        if older {
            target.version = versions.openssl_1_1;
            let config = if newer { first(&OPENSSL_1_1) } else { config };
            facts.extend(openssl(&target, config, &rows, &read));
        }
    }
    if let Some(mut target) = os_target("os-gnutls", os_targets)
        && installed("libgnutls.so.30")
    {
        target.version = versions.gnutls;
        facts.extend(gnutls(&target, first(&GNUTLS), &rows, &read));
    }
    facts
}

fn first(paths: &[&'static str]) -> Option<&'static str> {
    // A file that can't be looked at counts as there, and reading it says why.
    let is_there = |path: &&&str| Path::new(path).try_exists().unwrap_or(true);
    paths.iter().find(is_there).copied()
}

fn installed(library: &str) -> bool {
    library_dirs().any(|dir| dir.join(library).exists())
}

fn library_dirs() -> impl Iterator<Item = PathBuf> {
    let multiarch = format!("/usr/lib/{}-linux-gnu", std::env::consts::ARCH);
    let fixed = ["/usr/lib64", "/usr/lib", "/lib"].map(PathBuf::from);
    fixed.into_iter().chain([PathBuf::from(multiarch)])
}

/// The facts on `GnuTLS`, whose config is at `path`. Its priorities are not worked out, so a
/// config that no row was measured with is unknown.
fn gnutls(target: &Target, path: Option<&str>, rows: &Rows<'_>, read: Reader<'_>) -> Vec<Fact> {
    let mut target = target.clone();
    path.unwrap_or_default().clone_into(&mut target.path);
    let set = match path.map(|path| read(Path::new(path))).transpose() {
        Ok(bytes) => priorities(&String::from_utf8_lossy(&bytes.unwrap_or_default())),
        Err(why) => return facts_for(&target, Method::Config, |_| Found::Unreadable(why)),
    };
    let row = rows.find(&target, |config| priorities(&config.join("\n")) == set);
    let (method, unknown) = if set.is_empty() {
        (Method::Default, Unreadable::NotSet)
    } else {
        (Method::Config, Unreadable::Error)
    };
    facts_for(&target, method, |axis| {
        row.map_or(Found::Unreadable(unknown), |row| {
            default_of(Some(row), axis)
        })
    })
}

/// The settings of a `GnuTLS` config, with the spaces round each `=` evened out.
fn priorities(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with(['#', '[']))
        .map(|line| {
            let pair = line.split_once('=');
            pair.map_or_else(
                || line.to_owned(),
                |(name, value)| format!("{} = {}", name.trim(), value.trim()),
            )
        })
        .collect()
}

/// The facts on one OpenSSL, whose config is at `path`. A row measured with the same commands
/// says what they come to. With none, what the config leaves unset is not set.
fn openssl(target: &Target, path: Option<&str>, rows: &Rows<'_>, read: Reader<'_>) -> Vec<Fact> {
    let mut target = target.clone();
    path.unwrap_or_default().clone_into(&mut target.path);
    let settings = path.map_or_else(
        || Ok(Settings::default()),
        |path| Conf::read(Path::new(path), read).and_then(|conf| conf.settings()),
    );
    let settings = match settings {
        Ok(settings) => settings,
        Err(why) => return facts_for(&target, Method::Config, |_| Found::Unreadable(why)),
    };
    let mut facts = Vec::new();
    for (axis, check) in OS_CHECKS {
        let mut add = |method, found| facts.push(Fact::new(target.clone(), check, method, found));
        let set = settings.of(axis);
        let row = rows.find(&target, |config| Settings::written(config).of(axis) == set);
        if row.is_some() {
            let is_stock = set.iter().all(Option::is_none);
            let method = if is_stock {
                Method::Default
            } else {
                Method::Config
            };
            add(method, default_of(row, axis));
            continue;
        }
        match settings.get(axis) {
            Ok(given) => {
                let is_whole = given.is_whole && !given.values.is_empty();
                if !given.values.is_empty() {
                    add(Method::Config, Found::Values(given.values));
                }
                if !is_whole {
                    add(Method::Default, Found::Unreadable(Unreadable::NotSet));
                }
            }
            Err(why) => add(Method::Config, Found::Unreadable(why)),
        }
    }
    facts
}

/// What a config gives for one axis.
#[derive(Debug, Default, PartialEq, Eq)]
struct Given {
    values: Vec<String>,
    /// The library adds nothing of its own.
    is_whole: bool,
}

/// The commands of OpenSSL's `system_default`, by name in lower case. Every program that uses
/// the library starts with them.
#[derive(Debug, Default)]
struct Settings(BTreeMap<String, String>);

impl Settings {
    fn new<'a>(commands: impl Iterator<Item = (&'a str, &'a str)>) -> Self {
        // `TLS.MinProtocol` and `DTLS.MinProtocol` are one command, for two protocols.
        let commands = commands.filter(|(_, value)| !value.starts_with("DTLS"));
        let commands = commands.map(|(name, value)| {
            let name = name.split_once('.').map_or(name, |(_, name)| name);
            let name = name.to_ascii_lowercase();
            let is_old_name = matches!(name.as_str(), "curves" | "ecdhparameters");
            let name = if is_old_name { "groups".into() } else { name };
            (name, value.to_owned())
        });
        Self(commands.collect())
    }

    /// The commands of a measured row, each as `name = value`.
    fn written(config: &[String]) -> Self {
        let pairs = config.iter().filter_map(|line| line.split_once('='));
        Self::new(pairs.map(|(name, value)| (name.trim(), value.trim())))
    }

    /// The commands that change what the library offers on `axis`, as they are written.
    fn of(&self, axis: Axis) -> Vec<Option<&String>> {
        let names: &[&str] = match axis {
            Axis::Versions => &["minprotocol", "maxprotocol"],
            Axis::Ciphers => &["minprotocol", "maxprotocol", "cipherstring", "ciphersuites"],
            Axis::Groups => &["groups", "maxprotocol", "cipherstring"],
            Axis::Signatures => &["signaturealgorithms", "minprotocol", "cipherstring"],
            Axis::Certificates => &[],
        };
        // The older `Protocol` turns versions on and off, so it counts for every axis.
        let names = names.iter().chain(&["protocol"]);
        names.map(|name| self.0.get(*name)).collect()
    }

    fn command(&self, name: &str) -> Result<Option<&str>, Unreadable> {
        self.0.get(name).map(|value| plain(value)).transpose()
    }

    fn get(&self, axis: Axis) -> Result<Given, Unreadable> {
        match axis {
            Axis::Versions => self.versions(),
            Axis::Ciphers => self.ciphers(),
            Axis::Groups => self.list("groups"),
            Axis::Signatures => self.list("signaturealgorithms"),
            Axis::Certificates => Ok(Given::default()),
        }
    }

    fn list(&self, command: &str) -> Result<Given, Unreadable> {
        Ok(self.command(command)?.map_or_default(names))
    }

    /// The versions between the two bounds. With no lower one the library's own holds, and all
    /// that is known is the newest, where that is an older one than the library's.
    fn versions(&self) -> Result<Given, Unreadable> {
        if self.0.contains_key("protocol") {
            return Err(Unreadable::Error);
        }
        let bound = |name| match self.command(name)? {
            None | Some("None") => Ok(None),
            Some(value) => {
                let at = VERSIONS.iter().position(|version| *version == value);
                at.map(Some).ok_or(Unreadable::Error)
            }
        };
        let newest = bound("maxprotocol")?.unwrap_or(0);
        let Some(oldest) = bound("minprotocol")? else {
            let newest = VERSIONS.get(newest).filter(|_| newest > 0);
            return Ok(Given {
                values: newest
                    .iter()
                    .map(|version| (**version).to_owned())
                    .collect(),
                is_whole: false,
            });
        };
        let between = VERSIONS.get(newest..=oldest).ok_or(Unreadable::Error)?;
        Ok(Given {
            values: between.iter().map(|v| (*v).to_owned()).collect(),
            is_whole: true,
        })
    }

    /// The suites of TLS 1.3, then those of the versions before it, each where one is on.
    fn ciphers(&self) -> Result<Given, Unreadable> {
        let versions = self.versions().unwrap_or_default().values;
        let is_1_3 = |version: &String| version == VERSIONS[0];
        let is_known = !versions.is_empty();
        let mut all = Given {
            values: Vec::new(),
            is_whole: true,
        };
        for (command, is_off) in [
            ("ciphersuites", is_known && !versions.iter().any(is_1_3)),
            ("cipherstring", is_known && versions.iter().all(is_1_3)),
        ] {
            if !is_off {
                let given = self.list(command)?;
                all.values.extend(given.values);
                all.is_whole &= given.is_whole;
            }
        }
        Ok(all)
    }
}

/// The names in an OpenSSL list, with `DEFAULT` for the library's own.
fn names(list: &str) -> Given {
    let mut given = Given {
        values: Vec::new(),
        is_whole: true,
    };
    for item in list.split([':', ',', ';', '/', ' ']) {
        // `!`, `-` and `+` take away or reorder, and `@SECLEVEL=2` is no name.
        let item = item.split('@').next().unwrap_or_default();
        if item.is_empty() || item.starts_with(['!', '-', '+']) {
            continue;
        }
        let name = item.trim_start_matches(['*', '?']);
        if name == "DEFAULT" {
            given.is_whole = false;
            continue;
        }
        // An older library passes over a `?` name it lacks, so a new one may not be in use.
        let lower = name.to_ascii_lowercase();
        let is_new = lower.contains("mlkem") || lower.contains("mldsa");
        given.is_whole &= !(is_new && item.contains('?'));
        given.values.push(name.to_owned());
    }
    given
}

/// `value`, where OpenSSL takes it as written.
fn plain(value: &str) -> Result<&str, Unreadable> {
    let is_plain = !value.contains(['$', '\\', '"', '\'', '`']);
    is_plain.then_some(value).ok_or(Unreadable::Error)
}

/// A config in OpenSSL's own format, with the files it includes in their place.
#[derive(Debug)]
struct Conf {
    /// Section, name and value in the order read.
    lines: Vec<[String; 3]>,
    /// The section of the next line, which carries on into an included file and out of it.
    section: String,
    files: usize,
}

impl Conf {
    fn read(path: &Path, read: Reader<'_>) -> Result<Self, Unreadable> {
        let mut conf = Self {
            lines: Vec::new(),
            section: "default".to_owned(),
            files: 0,
        };
        conf.add_file(path, read)?;
        Ok(conf)
    }

    fn add_file(&mut self, path: &Path, read: Reader<'_>) -> Result<(), Unreadable> {
        self.files += 1;
        if self.files > MAX_FILES {
            return Err(Unreadable::Error);
        }
        let bytes = read(path)?;
        let mut whole = String::new();
        for line in String::from_utf8_lossy(&bytes).lines() {
            whole.push_str(line);
            if whole.ends_with('\\') && !whole.ends_with(r"\\") {
                whole.pop();
                continue;
            }
            self.add_line(&std::mem::take(&mut whole), read)?;
        }
        self.add_line(&whole, read)
    }

    fn add_line(&mut self, line: &str, read: Reader<'_>) -> Result<(), Unreadable> {
        let line = line.split('#').next().unwrap_or_default().trim();
        if line.is_empty() || line.starts_with(".pragma") {
            return Ok(());
        }
        if let Some(rest) = line.strip_prefix('[') {
            let (name, _) = rest.split_once(']').ok_or(Unreadable::Error)?;
            name.trim().clone_into(&mut self.section);
            return Ok(());
        }
        if let Some(rest) = line.strip_prefix(".include")
            && rest.starts_with(|c: char| c == '=' || c.is_whitespace())
        {
            let rest = rest.trim_start();
            return self.include(rest.strip_prefix('=').unwrap_or(rest).trim(), read);
        }
        let (name, value) = line.split_once('=').ok_or(Unreadable::Error)?;
        let (section, name) = name.split_once("::").unwrap_or((&self.section, name));
        let (section, name) = (section.trim().to_owned(), name.trim().to_owned());
        // The last of two values is the one in use, at its own place in the order.
        self.lines.retain(|[s, n, _]| (s, n) != (&section, &name));
        self.lines.push([section, name, value.trim().to_owned()]);
        Ok(())
    }

    /// Adds the file at `path`, or each config in the folder there. OpenSSL passes over a path
    /// that is missing.
    fn include(&mut self, path: &str, read: Reader<'_>) -> Result<(), Unreadable> {
        let path = Path::new(plain(path)?);
        if !path.is_absolute() || path.components().any(|c| c == Component::ParentDir) {
            return Err(Unreadable::Error);
        }
        let mut files = vec![path.to_owned()];
        if path.is_dir() {
            let entries = std::fs::read_dir(path).map_err(|_| Unreadable::PermissionDenied)?;
            let is_config = |p: &PathBuf| p.extension().is_some_and(|e| e == "cnf" || e == "conf");
            let paths = entries.filter_map(|entry| Some(entry.ok()?.path()));
            files = paths.filter(is_config).collect();
            files.sort();
        }
        for file in files {
            match self.add_file(&file, read) {
                Err(Unreadable::NotFound) => {}
                added => added?,
            }
        }
        Ok(())
    }

    fn value(&self, section: &str, name: &str) -> Result<Option<&str>, Unreadable> {
        let mut lines = self.lines.iter();
        let line = lines.find(|[s, n, _]| (s.as_str(), n.as_str()) == (section, name));
        line.map(|[.., value]| plain(value)).transpose()
    }

    /// The commands that `openssl_conf`, `ssl_conf` and `system_default` lead to.
    fn settings(&self) -> Result<Settings, Unreadable> {
        let mut section = "default";
        for name in ["openssl_conf", "ssl_conf", "system_default"] {
            let Some(next) = self.value(section, name)? else {
                return Ok(Settings::default());
            };
            section = next;
        }
        let lines = || self.lines.iter().filter(|[s, ..]| s == section);
        // OpenSSL takes a section that is missing or empty as a mistake.
        lines().next().ok_or(Unreadable::Error)?;
        let commands = lines().map(|[_, name, value]| (name.as_str(), value.as_str()));
        Ok(Settings::new(commands))
    }
}

#[cfg(test)]
#[path = "tls_tests.rs"]
mod tests;

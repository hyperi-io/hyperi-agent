// Project:   hyperi-agent
// File:      crates/agent-linux/src/tls.rs
// Purpose:   What the host's OpenSSL and GnuTLS are set to use
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! What the host's OpenSSL and `GnuTLS` are set to use, from their config files and the measured
//! defaults. Neither library is loaded, and nothing is started.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::path::{Component, Path, PathBuf};

use agent_core::catalogue::read_for_check;
use agent_core::checks::defaults::{
    Defaults, OS_CHECKS, Row, default_of, library_version, os_facts as facts_for, os_target,
};
use agent_core::checks::facts::{Fact, Found, Method, Target, Unreadable};
use agent_core::checks::openssl::{Given, MAX_WORDS, OpenSsl};
use agent_core::checks::service::Packages;
use agent_core::checks::{Axis, Files, HostFiles, Shared};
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
/// What Ubuntu's `GnuTLS` reads beside its config.
const GNUTLS_PROFILE: &str = "/var/lib/crypto-config/profiles/current/gnutls.conf";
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
/// Most bytes read for one config, each file counted. A stock one has under 20 KiB.
const MAX_BYTES: usize = 1 << 20;
/// A value that isn't known, which [`plain`] refuses.
const UNSURE: &str = "$";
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
pub fn os_facts(shared: &Shared, versions: Versions) -> Vec<Fact> {
    let os_targets = &shared.os_targets;
    // Naming an owner leaves out a file that not every account can read. The programs of the
    // others run without that config, so it isn't the host's.
    let read = |path: &Path| read_for_check(path, &["root".to_owned()]);
    let rows = Rows {
        defaults: &shared.defaults,
        os: os_id(),
        version: os_version().unwrap_or_default(),
    };
    let mut facts = Vec::new();
    if let Some(mut target) = os_target("os-openssl", os_targets) {
        let config = first(&OPENSSL);
        let (newer, older) = (installed("libssl.so.3"), installed("libssl.so.1.1"));
        if newer || (config.is_some() && !older) {
            target.version = versions.openssl;
            facts.extend(openssl(&target, config, &rows, shared, &read));
        }
        if older {
            target.version = versions.openssl_1_1;
            let config = if newer { first(&OPENSSL_1_1) } else { config };
            facts.extend(openssl(&target, config, &rows, shared, &read));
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
    let lines = |path: &str| {
        let bytes = read(Path::new(path))?;
        Ok(priorities(&String::from_utf8_lossy(&bytes)))
    };
    let set = match path.map(lines).transpose() {
        Ok(set) => set.unwrap_or_default(),
        Err(why) => return facts_for(&target, Method::Config, |_| Found::Unreadable(why)),
    };
    // No row was measured with a setting in Ubuntu's second file.
    let unknown = match lines(GNUTLS_PROFILE) {
        Ok(set) if set.is_empty() => None,
        Err(Unreadable::NotFound) => None,
        added => Some(added.err().unwrap_or(Unreadable::Error)),
    };
    if let Some(why) = unknown {
        GNUTLS_PROFILE.clone_into(&mut target.path);
        return facts_for(&target, Method::Config, |_| Found::Unreadable(why));
    }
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
fn openssl(
    target: &Target,
    path: Option<&str>,
    rows: &Rows<'_>,
    shared: &Shared,
    read: Reader<'_>,
) -> Vec<Fact> {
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
    let version = library_version(&target.version);
    let library = shared.openssl(version.as_ref());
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
        match settings.get(axis, library) {
            Ok(given) => {
                let is_whole = given.is_whole && !given.values.is_empty();
                if !given.values.is_empty() {
                    add(Method::Config, Found::Values(given.values));
                }
                if given.is_unsure {
                    add(Method::Config, Found::Unreadable(Unreadable::Error));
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

/// The commands of OpenSSL's `system_default`, by name in lower case. Every program that uses
/// the library starts with them.
#[derive(Debug, Default)]
struct Settings(BTreeMap<String, String>);

/// The command `name` stands for. `TLS.MinProtocol` and `DTLS.MinProtocol` are one command, for
/// two protocols.
fn command(name: &str) -> String {
    let name = name.split_once('.').map_or(name, |(_, name)| name);
    let name = name.to_ascii_lowercase();
    match name.as_str() {
        "curves" | "ecdhparameters" => "groups".to_owned(),
        _ => name,
    }
}

/// Whether the command `name` with `value` counts for DTLS alone. OpenSSL drops what is before
/// the dot in the name, so `DTLS.MinProtocol = None` counts for TLS too.
fn is_dtls(name: &str, value: &str) -> bool {
    ["minprotocol", "maxprotocol"].contains(&command(name).as_str())
        && ["DTLSv1", "DTLSv1.2"].contains(&value)
}

/// What another value of a setting would take the place of: the one with its name, and the one
/// with any spelling of its command, those for DTLS apart from the rest.
fn places((section, name): &(usize, String), value: &str) -> [(usize, String); 2] {
    let protocol = if is_dtls(name, value) { "dtls." } else { "" };
    [format!("={name}"), format!("{protocol}{}", command(name))].map(|place| (*section, place))
}

impl Settings {
    fn new<'a>(commands: impl Iterator<Item = (&'a str, &'a str)>) -> Self {
        let commands = commands.filter(|(name, value)| !is_dtls(name, value));
        Self(
            commands
                .map(|(name, value)| (command(name), value.to_owned()))
                .collect(),
        )
    }

    /// The commands of a measured row, each as `name = value`.
    fn written(config: &[String]) -> Self {
        let pairs = config.iter().filter_map(|line| line.split_once('='));
        Self::new(pairs.map(|(name, value)| (name.trim(), value.trim())))
    }

    /// The commands that change what the library offers on `axis`, as they are written.
    fn of(&self, axis: Axis) -> Vec<Option<&String>> {
        let names: &[&str] = match axis {
            // The security level in `CipherString` can turn a version off.
            Axis::Versions => &["minprotocol", "maxprotocol", "cipherstring"],
            // A suite goes with the last algorithm that can sign for it.
            Axis::Ciphers => &[
                "minprotocol",
                "maxprotocol",
                "cipherstring",
                "ciphersuites",
                "signaturealgorithms",
            ],
            Axis::Groups => &["groups", "maxprotocol", "cipherstring"],
            Axis::Signatures => &["signaturealgorithms", "minprotocol", "cipherstring"],
            Axis::Certificates => &[],
        };
        // The older `Protocol` turns versions on and off, so it counts for every axis.
        let names = names.iter().chain(&["protocol"]);
        names.map(|name| self.0.get(*name)).collect()
    }

    fn command(&self, name: &str) -> Result<Option<&str>, Unreadable> {
        let value = self.0.get(name).map(|value| plain(value)).transpose()?;
        let words = value.map(|value| value.split([':', ',', ';', ' ']));
        if words.is_some_and(|mut words| words.nth(MAX_WORDS).is_some()) {
            return Err(Unreadable::TooLarge);
        }
        Ok(value)
    }

    /// What `library` has on `axis`.
    fn get(&self, axis: Axis, library: OpenSsl<'_>) -> Result<Given, Unreadable> {
        let list = match axis {
            Axis::Versions => return self.versions(),
            Axis::Ciphers => return self.ciphers(library),
            Axis::Groups => self.command("groups")?,
            Axis::Signatures => self.command("signaturealgorithms")?,
            Axis::Certificates => None,
        };
        let given = list.map(|list| library.offered(axis, list));
        Ok(given.transpose()?.unwrap_or_default())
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
                ..Given::default()
            });
        };
        if newest > oldest {
            return Err(Unreadable::Error);
        }
        let between = VERSIONS.get(newest..=oldest).ok_or(Unreadable::Error)?;
        Ok(Given {
            values: between.iter().map(|v| (*v).to_owned()).collect(),
            is_whole: true,
            is_unsure: false,
        })
    }

    /// The suites of TLS 1.3, then those of the versions before it, each where one is on.
    fn ciphers(&self, library: OpenSsl<'_>) -> Result<Given, Unreadable> {
        let versions = self.versions().unwrap_or_default().values;
        let is_1_3 = |version: &String| version == VERSIONS[0];
        let mut all = if versions.is_empty() || versions.iter().any(is_1_3) {
            let list = self.command("ciphersuites")?;
            list.map_or_default(|list| told(library.cipher_suites(list)))
        } else {
            Given {
                is_whole: true,
                ..Given::default()
            }
        };
        if versions.is_empty() || !versions.iter().all(is_1_3) {
            let list = self.command("cipherstring")?;
            let mut given = list.map_or_default(|list| told(library.cipher_string(list)));
            if let Some(kinds) = self.signers(library)? {
                given.values.retain(|suite| {
                    let suite = suite.replace('_', "-");
                    (kinds.ecdsa || !suite.contains("ECDSA"))
                        && (kinds.rsa || !suite.contains("DHE-RSA"))
                });
            }
            all.values.append(&mut given.values);
            all.is_whole &= given.is_whole;
            all.is_unsure |= given.is_unsure;
        }
        Ok(all)
    }

    /// Which keys can sign, where the library takes the whole of the signature list. One it drops
    /// leaves its own, which has both.
    fn signers(&self, library: OpenSsl<'_>) -> Result<Option<Signers>, Unreadable> {
        let Some(list) = self.command("signaturealgorithms")? else {
            return Ok(None);
        };
        let given = library.offered(Axis::Signatures, list).ok();
        let given = given.filter(|given| given.is_whole && !given.is_unsure);
        Ok(given.and_then(|given| {
            let names = given.values.iter().map(|name| library.signature(name));
            let names = names.collect::<Option<Vec<String>>>()?;
            let has = |kind: &str| names.iter().any(|name| name.starts_with(kind));
            Some(Signers {
                ecdsa: has("ecdsa") || has("ed"),
                rsa: has("rsa"),
            })
        }))
    }
}

/// `given`, unsure where the list names nothing.
const fn told(mut given: Given) -> Given {
    given.is_unsure |= given.is_whole && given.values.is_empty();
    given
}

/// The kinds of key a list of signatures leaves.
struct Signers {
    ecdsa: bool,
    rsa: bool,
}

/// `value`, where OpenSSL takes it as written.
fn plain(value: &str) -> Result<&str, Unreadable> {
    let is_plain = !value.contains(['$', '\\', '"', '\'', '`']);
    is_plain.then_some(value).ok_or(Unreadable::Error)
}

/// A config in OpenSSL's own format, with the files it includes in their place.
#[derive(Debug, Default)]
struct Conf {
    /// The number of each section, by its name.
    sections: BTreeMap<String, usize>,
    /// Each value by its section and name, after its place in the order read.
    lines: BTreeMap<(usize, String), (usize, String)>,
    /// The section of the next line, which carries on into an included file and out of it. None
    /// where that depends on the order of a folder's files.
    section: Option<usize>,
    /// The place of the next value.
    at: usize,
    /// Where the values of the folder being read start, then those of its file being read.
    folder: Option<[usize; 2]>,
    /// Whether the file of a folder being read has named a section yet.
    is_headed: bool,
    /// Whether a value of the folder is in whichever section the file before it ended.
    is_carried: bool,
    /// The last value at each of [`places`], after its own place in the order read.
    last: BTreeMap<(usize, String), (usize, String)>,
    /// What earlier files of the folder gave each of [`places`] the file being read sets too.
    earlier: BTreeMap<(usize, String), String>,
    files: usize,
    bytes: usize,
}

impl Conf {
    fn read(path: &Path, read: Reader<'_>) -> Result<Self, Unreadable> {
        let mut conf = Self::default();
        conf.section = Some(conf.number("default"));
        conf.add_file(path, read)?;
        Ok(conf)
    }

    /// The number of the section `name`.
    fn number(&mut self, name: &str) -> usize {
        if let Some(number) = self.sections.get(name) {
            return *number;
        }
        let number = self.sections.len();
        self.sections.insert(name.to_owned(), number);
        number
    }

    fn add_file(&mut self, path: &Path, read: Reader<'_>) -> Result<(), Unreadable> {
        self.files += 1;
        if self.files > MAX_FILES {
            return Err(Unreadable::Error);
        }
        let bytes = read(path)?;
        self.bytes += bytes.len();
        if self.bytes > MAX_BYTES {
            return Err(Unreadable::TooLarge);
        }
        let mut text = bytes.as_slice();
        // OpenSSL takes a byte order mark off the first file alone.
        if self.files == 1 {
            text = text.strip_prefix(b"\xef\xbb\xbf").unwrap_or(text);
        }
        let mut whole = String::new();
        for line in String::from_utf8_lossy(text).lines() {
            whole.push_str(line);
            if whole.ends_with('\\') && !whole.ends_with(r"\\") {
                whole.pop();
                continue;
            }
            self.add_line(&std::mem::take(&mut whole), read)?;
        }
        // A last line that goes on has nothing to go on in.
        whole.is_empty().then_some(()).ok_or(Unreadable::Error)
    }

    fn add_line(&mut self, line: &str, read: Reader<'_>) -> Result<(), Unreadable> {
        let line = line.split('#').next().unwrap_or_default().trim();
        if line.is_empty() || line.starts_with(".pragma") {
            return Ok(());
        }
        if let Some(rest) = line.strip_prefix('[') {
            let (name, _) = rest.split_once(']').ok_or(Unreadable::Error)?;
            self.section = Some(self.number(name.trim()));
            self.is_headed = true;
            return Ok(());
        }
        if let Some(rest) = line.strip_prefix(".include")
            && rest.starts_with(|c: char| c == '=' || c.is_whitespace())
        {
            let rest = rest.trim_start();
            return self.include(rest.strip_prefix('=').unwrap_or(rest).trim(), read);
        }
        let (name, value) = line.split_once('=').ok_or(Unreadable::Error)?;
        let (section, name) = if let Some((section, name)) = name.split_once("::") {
            (self.number(section.trim()), name)
        } else {
            self.is_carried |= self.folder.is_some() && !self.is_headed;
            (self.section.ok_or(Unreadable::Error)?, name)
        };
        if !name.is_ascii() {
            return Err(Unreadable::Error);
        }
        self.set((section, name.trim().to_owned()), value.trim());
        Ok(())
    }

    /// Sets `key`. The last of two values is the one in use, at its own place in the order.
    fn set(&mut self, key: (usize, String), value: &str) {
        for place in places(&key, value) {
            if let Some([folder, file]) = self.folder
                && let Some((at, held)) = self.last.get(&place)
                && (folder..file).contains(at)
            {
                self.earlier
                    .entry(place.clone())
                    .or_insert_with(|| held.clone());
            }
            self.last.insert(place, (self.at, value.to_owned()));
        }
        let [_, now] = places(&key, value);
        let was = self.lines.get(&key).map(|(_, was)| places(&key, was));
        self.lines.insert(key, (self.at, value.to_owned()));
        self.at += 1;
        // One for the other protocol took its place, so the command is back at the line before.
        if let Some([_, gone]) = was
            && gone != now
        {
            let left = self.lines.iter();
            let left = left.filter(|(key, (_, value))| places(key, value)[1] == gone);
            match left.map(|(_, line)| line).max_by_key(|(at, _)| *at) {
                Some(line) => self.last.insert(gone, line.clone()),
                None => self.last.remove(&gone),
            };
        }
    }

    /// Adds the file at `path`, or each config in the folder there. OpenSSL passes over a path
    /// that is missing, and over a folder that a file of another folder names.
    fn include(&mut self, path: &str, read: Reader<'_>) -> Result<(), Unreadable> {
        let path = Path::new(plain(path)?);
        if !path.is_absolute() || path.components().any(|c| c == Component::ParentDir) {
            return Err(Unreadable::Error);
        }
        if !path.is_dir() {
            return self.add_included(path, read);
        }
        if self.folder.is_some() {
            return Ok(());
        }
        let names = HostFiles.list(path)?.unwrap_or_default();
        let is_kind = |kind: &OsStr| ["cnf", "conf"].iter().any(|k| kind.eq_ignore_ascii_case(k));
        let files = names.iter().map(|name| path.join(name));
        let files: Vec<_> = files
            .filter(|file| file.extension().is_some_and(is_kind))
            .collect();
        self.add_folder(&files, read)
    }

    /// Adds the `files` of one folder. Two that end with different values for a key leave it
    /// unsure, as OpenSSL reads them in the order the disk has them.
    fn add_folder(&mut self, files: &[PathBuf], read: Reader<'_>) -> Result<(), Unreadable> {
        let (start, folder) = (self.section, self.at);
        let mut is_moved = false;
        self.is_carried = false;
        for file in files {
            self.section = start;
            self.is_headed = false;
            self.folder = Some([folder, self.at]);
            self.add_included(file, read)?;
            is_moved |= self.section != start;
            let mut unsure = BTreeSet::new();
            for (place, held) in std::mem::take(&mut self.earlier) {
                let Some((_, last)) = self.last.get_mut(&place) else {
                    continue;
                };
                let name = place.1.trim_start_matches('=');
                if *last != held && !(is_dtls(name, last) && is_dtls(name, &held)) {
                    UNSURE.clone_into(last);
                    unsure.insert(place);
                }
            }
            if unsure.is_empty() {
                continue;
            }
            // Each spelling of the command, as any of them can be the last one read.
            for (key, (_, value)) in &mut self.lines {
                if places(key, value)
                    .iter()
                    .any(|place| unsure.contains(place))
                {
                    UNSURE.clone_into(value);
                }
            }
        }
        self.folder = None;
        if files.len() > 1 && is_moved {
            if self.is_carried {
                return Err(Unreadable::Error);
            }
            self.section = None;
        }
        Ok(())
    }

    fn add_included(&mut self, path: &Path, read: Reader<'_>) -> Result<(), Unreadable> {
        match self.add_file(path, read) {
            Err(Unreadable::NotFound) => Ok(()),
            added => added,
        }
    }

    /// The value of `name` in the section `section`.
    fn value(&self, section: &str, name: &str) -> Result<Option<&str>, Unreadable> {
        let section = self.sections.get(section);
        let line = section.and_then(|section| self.lines.get(&(*section, name.to_owned())));
        line.map(|(_, value)| plain(value)).transpose()
    }

    /// The commands that `openssl_conf`, `ssl_conf` and `system_default` lead to.
    fn settings(&self) -> Result<Settings, Unreadable> {
        // No row was measured with a property that leaves algorithms out, such as `fips=yes`.
        let algorithms = self.value("default", "openssl_conf")?;
        let algorithms = algorithms.map(|init| self.value(init, "alg_section"));
        let algorithms = algorithms.transpose()?.flatten();
        let query = algorithms.map(|section| self.value(section, "default_properties"));
        if query.transpose()?.flatten().is_some() {
            return Err(Unreadable::Error);
        }
        let mut section = self.sections.get("default");
        for name in ["openssl_conf", "ssl_conf", "system_default"] {
            let line = section.and_then(|section| self.lines.get(&(*section, name.to_owned())));
            let Some((_, next)) = line else {
                return Ok(Settings::default());
            };
            section = self.sections.get(plain(next)?);
        }
        // OpenSSL takes a section that is missing or empty as a mistake.
        let section = *section.ok_or(Unreadable::Error)?;
        let lines = (self.lines).range((section, String::new())..(section + 1, String::new()));
        let mut lines: Vec<_> = lines.collect();
        if lines.is_empty() {
            return Err(Unreadable::Error);
        }
        lines.sort_by_key(|(_, (at, _))| *at);
        let commands = lines.into_iter();
        Ok(Settings::new(commands.map(|((_, name), (_, value))| {
            (name.as_str(), value.as_str())
        })))
    }
}

#[cfg(test)]
#[path = "tls_tests.rs"]
mod tests;

// Project:   hyperi-agent
// File:      crates/agent-linux/src/packages.rs
// Purpose:   The versions of installed packages, from the package manager's own files
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The versions of installed packages, from the package manager's own files.
//!
//! No process is started. dpkg and apk keep text, and rpm keeps a header a package in a SQLite
//! file (Red Hat, Fedora, Amazon Linux) or in its own `ndb` file (SUSE). The Berkeley DB file of
//! rpm before 4.16 isn't read.

use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, ErrorKind, Read};
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use agent_core::checks::facts::Unreadable;
use agent_core::checks::service::{Package, Packages};
use agent_core::secret::{check_trusted_path_owned_by, is_file_at};
use rusqlite::{Connection, OpenFlags};

/// The largest text database read. Debian's own archive comes to about 60 MB.
const MAX_TEXT_BYTES: u64 = 256 << 20;
/// The largest rpm header read whole.
const MAX_HEADER: usize = 16 << 20;
/// What is read of a header first, which holds what is wanted of most.
const HEAD: usize = 16 << 10;
/// The most slot pages an `ndb` file has, for over a million packages.
const MAX_SLOT_PAGES: u32 = 4096;

const RPMTAG_NAME: u32 = 1000;
const RPMTAG_VERSION: u32 = 1001;
const RPMTAG_RELEASE: u32 = 1002;
const RPM_STRING: u32 = 6;

/// The databases a host can have. The first file there is of each kind is read.
const DATABASES: &[(Kind, &[&str])] = &[
    (Kind::Dpkg, &["var/lib/dpkg/status"]),
    (
        Kind::Apk,
        &["usr/lib/apk/db/installed", "lib/apk/db/installed"],
    ),
    (
        Kind::Rpm,
        &[
            "usr/lib/sysimage/rpm/rpmdb.sqlite",
            "var/lib/rpm/rpmdb.sqlite",
            "usr/lib/sysimage/rpm/Packages.db",
            "var/lib/rpm/Packages.db",
            "var/lib/rpm/Packages",
        ],
    ),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Dpkg,
    Apk,
    Rpm,
}

/// The installed copies of each of `names` that differ. A package that isn't installed isn't in the map.
///
/// # Errors
///
/// [`Unreadable::NotFound`] with no package database, or why one was not read.
pub fn installed(names: &[&str]) -> Result<Packages, Unreadable> {
    installed_under(Path::new("/"), names, &open_trusted)
}

fn installed_under(
    root: &Path,
    names: &[&str],
    open: &dyn Fn(&Path) -> Result<File, Unreadable>,
) -> Result<Packages, Unreadable> {
    let mut found = Packages::new();
    let mut is_there = false;
    for (kind, places) in DATABASES {
        let mut places = places.iter().map(|place| root.join(place));
        let Some(path) = places.find(|path| path.exists()) else {
            continue;
        };
        is_there = true;
        let file = open(&path)?;
        let mut add = |name: &str, version: &str, release: &str| {
            if names.contains(&name) {
                let held = found.entry(name.to_owned()).or_default();
                let copy = Package {
                    version: version.to_owned(),
                    release: release.to_owned(),
                };
                if !held.contains(&copy) {
                    held.push(copy);
                }
            }
        };
        match kind {
            Kind::Dpkg => dpkg(BufReader::new(file.take(MAX_TEXT_BYTES)), &mut add)?,
            Kind::Apk => apk(BufReader::new(file.take(MAX_TEXT_BYTES)), &mut add)?,
            Kind::Rpm => match path.extension().and_then(|extension| extension.to_str()) {
                Some("sqlite") => rpm_sqlite(&path, names, &mut add)?,
                Some("db") => rpm_ndb(&file, &mut add)?,
                _ => return Err(Unreadable::Error),
            },
        }
    }
    if is_there {
        Ok(found)
    } else {
        Err(Unreadable::NotFound)
    }
}

/// Takes a package's name, version and release.
type Add<'a> = dyn FnMut(&str, &str, &str) + 'a;

/// Opens a regular file that root alone can change.
fn open_trusted(path: &Path) -> Result<File, Unreadable> {
    let mut options = OpenOptions::new();
    let file = options.read(true).custom_flags(libc::O_NONBLOCK).open(path);
    let file = file.map_err(|e| reason(&e))?;
    if !file.metadata().map_err(|e| reason(&e))?.is_file() {
        return Err(Unreadable::Error);
    }
    if let Err(e) = check_trusted_path_owned_by(path, "root") {
        tracing::debug!(path = %path.display(), error = %e, "a package database was not read");
        return Err(Unreadable::Untrusted);
    }
    if !is_file_at(&file, path).map_err(|e| reason(&e))? {
        return Err(Unreadable::Untrusted);
    }
    Ok(file)
}

fn reason(e: &std::io::Error) -> Unreadable {
    match e.kind() {
        ErrorKind::NotFound => Unreadable::NotFound,
        ErrorKind::PermissionDenied => Unreadable::PermissionDenied,
        _ => Unreadable::Error,
    }
}

/// Gives `each` the fields of a stanza that `keys` names, in their order. A blank line ends one.
fn stanzas<const N: usize>(
    mut text: impl BufRead,
    keys: [&str; N],
    mut each: impl FnMut([&str; N]),
) -> Result<(), Unreadable> {
    let mut held: [String; N] = std::array::from_fn(|_| String::new());
    let mut line = Vec::new();
    loop {
        line.clear();
        let is_end = text.read_until(b'\n', &mut line).map_err(|e| reason(&e))? == 0;
        if is_end || line.trim_ascii().is_empty() {
            each(std::array::from_fn(|i| held[i].as_str()));
            held.iter_mut().for_each(String::clear);
        }
        if is_end {
            return Ok(());
        }
        for (key, value) in keys.iter().zip(&mut held) {
            let given = line.strip_prefix(key.as_bytes());
            if let Some(given) = given.and_then(|rest| rest.strip_prefix(b":")) {
                String::from_utf8_lossy(given).trim().clone_into(value);
            }
        }
    }
}

fn dpkg(text: impl BufRead, add: &mut Add<'_>) -> Result<(), Unreadable> {
    stanzas(text, ["Package", "Status", "Version"], |stanza| {
        let [name, status, version] = stanza;
        // Its files are there in each of these states, and in no other.
        let state = status.split(' ').nth(2);
        if matches!(
            state,
            Some("installed" | "triggers-pending" | "triggers-awaited")
        ) {
            let version = version.split_once(':').map_or(version, |(_, rest)| rest);
            let (version, release) = version.rsplit_once('-').unwrap_or((version, ""));
            add(name, version, release);
        }
    })
}

fn apk(text: impl BufRead, add: &mut Add<'_>) -> Result<(), Unreadable> {
    stanzas(text, ["P", "V"], |[name, version]| {
        let (version, release) = version.rsplit_once("-r").unwrap_or((version, ""));
        add(name, version, release);
    })
}

/// Reads rpm's SQLite file. With nothing in its log no lock is taken and no file beside it is
/// made. Else the log is read too, as a program that has the file open can hold changes there.
fn rpm_sqlite(path: &Path, names: &[&str], add: &mut Add<'_>) -> Result<(), Unreadable> {
    let failed = |e: rusqlite::Error| {
        tracing::debug!(path = %path.display(), error = %e, "the rpm database was not read");
        Unreadable::Error
    };
    let log = PathBuf::from(format!("{}-wal", path.display()));
    let is_whole = std::fs::metadata(log).map_or(true, |log| log.len() == 0);
    let mode = if is_whole { "immutable=1" } else { "mode=ro" };
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
        | OpenFlags::SQLITE_OPEN_URI
        | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let uri = format!("file:{}?{mode}", path.display());
    let database = Connection::open_with_flags(uri, flags).map_err(failed)?;
    database
        .busy_timeout(Duration::from_secs(1))
        .map_err(failed)?;
    let mut query = database
        .prepare("SELECT blob FROM Packages WHERE hnum IN (SELECT hnum FROM Name WHERE key = ?1)")
        .map_err(failed)?;
    for name in names {
        let mut rows = query.query([name]).map_err(failed)?;
        while let Some(row) = rows.next().map_err(failed)? {
            let header = row.get_ref(0).map_err(failed)?;
            let header = header.as_blob().map_err(|_| Unreadable::Error)?;
            let [name, version, release] = package_of(header).ok_or(Unreadable::Error)?;
            add(&name, &version, &release);
        }
    }
    Ok(())
}

/// Reads rpm's `ndb` file: pages of 16-byte slots, each naming where a package's header is.
fn rpm_ndb(file: &File, add: &mut Add<'_>) -> Result<(), Unreadable> {
    let read = |at: u64, length: usize| {
        let mut bytes = vec![0; length];
        file.read_exact_at(&mut bytes, at)
            .map(|()| bytes)
            .map_err(|e| reason(&e))
    };
    let word = |bytes: &[u8], at: usize| {
        let word = bytes.get(at..at + 4)?.try_into().ok()?;
        Some(u32::from_le_bytes(word))
    };
    let head = read(0, 32)?;
    let pages = word(&head, 12).filter(|pages| (1..=MAX_SLOT_PAGES).contains(pages));
    let pages = pages
        .filter(|_| head.starts_with(b"RpmP"))
        .ok_or(Unreadable::Error)?;
    let slots = read(32, pages as usize * 4096 - 32)?;
    for slot in slots.as_chunks::<16>().0 {
        let package = word(slot, 4).ok_or(Unreadable::Error)?;
        if package == 0 {
            continue;
        }
        let at = u64::from(word(slot, 8).ok_or(Unreadable::Error)?) * 16;
        let blob = read(at, 16)?;
        // A package being replaced leaves a slot that no longer matches its header.
        if !blob.starts_with(b"BlbS") || word(&blob, 4) != Some(package) {
            return Err(Unreadable::Error);
        }
        let length = word(&blob, 12).ok_or(Unreadable::Error)? as usize;
        if length > MAX_HEADER {
            return Err(Unreadable::TooLarge);
        }
        let mut found = package_of(&read(at + 16, length.min(HEAD))?);
        if found.is_none() && length > HEAD {
            found = package_of(&read(at + 16, length)?);
        }
        let [name, version, release] = found.ok_or(Unreadable::Error)?;
        add(&name, &version, &release);
    }
    Ok(())
}

/// The name, version and release in an rpm header: a count of entries and of bytes, the entries,
/// then what they point into. None when `header` was cut before them.
fn package_of(header: &[u8]) -> Option<[String; 3]> {
    let word = |at: usize| {
        let word = header.get(at..at.checked_add(4)?)?.try_into().ok()?;
        Some(u32::from_be_bytes(word))
    };
    let entries = word(0)? as usize;
    let data = entries.checked_mul(16)?.checked_add(8)?;
    let mut found = [None, None, None];
    for entry in (8..data).step_by(16) {
        let place = match word(entry)? {
            RPMTAG_NAME => 0,
            RPMTAG_VERSION => 1,
            RPMTAG_RELEASE => 2,
            _ => continue,
        };
        if word(entry + 4)? != RPM_STRING {
            return None;
        }
        let from = data.checked_add(word(entry + 8)? as usize)?;
        let text = header.get(from..)?;
        let end = text.iter().position(|b| *b == 0)?;
        found[place] = Some(String::from_utf8_lossy(&text[..end]).into_owned());
        if let [Some(name), Some(version), Some(release)] = &found {
            return Some([name.clone(), version.clone(), release.clone()]);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    /// A header as rpm writes one, with a tag before the three that are read. `version` has the
    /// release after a hyphen.
    fn header(name: &str, version: &str, padding: usize) -> Vec<u8> {
        let (version, release) = version.split_once('-').unwrap();
        let text = format!("C\0{}{name}\0{version}\0{release}\0", "x".repeat(padding));
        let place = 3 + padding + name.len();
        let entries = [
            (100_u32, 8_u32, 0),
            (RPMTAG_NAME, RPM_STRING, 2 + padding),
            (RPMTAG_VERSION, RPM_STRING, place),
            (RPMTAG_RELEASE, RPM_STRING, place + version.len() + 1),
        ];
        let mut out = Vec::new();
        for number in [entries.len(), text.len()] {
            out.extend(u32::try_from(number).unwrap().to_be_bytes());
        }
        for (tag, kind, offset) in entries {
            for number in [tag, kind, u32::try_from(offset).unwrap(), 1] {
                out.extend(number.to_be_bytes());
            }
        }
        out.extend(text.as_bytes());
        out
    }

    /// An `ndb` file with an empty slot before each package's.
    fn ndb(headers: &[Vec<u8>]) -> Vec<u8> {
        let words = |numbers: [u32; 3]| numbers.map(u32::to_le_bytes).concat();
        let mut out = b"RpmP".to_vec();
        out.extend(words([0, 1, 1]));
        out.resize(4096, 0);
        for (i, header) in headers.iter().enumerate() {
            let package = u32::try_from(i + 1).unwrap();
            let at = u32::try_from(out.len() / 16).unwrap();
            let slot = 32 + 32 * i + 16;
            let length = u32::try_from(header.len()).unwrap();
            let entry = [b"Slot".to_vec(), words([package, at, 1])].concat();
            out[slot..slot + 16].copy_from_slice(&entry);
            out.extend([b"BlbS".to_vec(), words([package, 0, length])].concat());
            out.extend(header);
            out.resize(out.len().next_multiple_of(16), 0);
        }
        out
    }

    fn sqlite(path: &Path, headers: &[(&str, Vec<u8>)]) -> Connection {
        let database = Connection::open(path).unwrap();
        database
            .execute_batch(
                "PRAGMA journal_mode = WAL;
                 CREATE TABLE 'Packages' (hnum INTEGER PRIMARY KEY AUTOINCREMENT,blob BLOB NOT NULL);
                 CREATE TABLE 'Name' (key 'TEXT' NOT NULL, hnum INTEGER NOT NULL, idx INTEGER NOT NULL);",
            )
            .unwrap();
        for (i, (name, header)) in headers.iter().enumerate() {
            let number = i64::try_from(i + 1).unwrap();
            let package = "INSERT INTO Packages VALUES (?1, ?2)";
            database.execute(package, (number, header)).unwrap();
            let key = "INSERT INTO Name VALUES (?1, ?2, 0)";
            database.execute(key, (name, number)).unwrap();
        }
        database
    }

    fn place(root: &Path, name: &str, content: impl AsRef<[u8]>) {
        let path = root.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }

    fn read(root: &Path, names: &[&str]) -> Result<Packages, Unreadable> {
        installed_under(root, names, &|path| {
            File::open(path).map_err(|e| reason(&e))
        })
    }

    /// Each package with its copies, as a version, a space and a release.
    fn held(all: &[(&str, &[&str])]) -> Packages {
        let copy = |text: &&str| {
            let (version, release) = text.split_once(' ').unwrap_or((text, ""));
            Package {
                version: version.to_owned(),
                release: release.to_owned(),
            }
        };
        (all.iter())
            .map(|(name, copies)| ((*name).to_owned(), copies.iter().map(copy).collect()))
            .collect()
    }

    #[test]
    fn dpkg_gives_the_versions_of_what_is_installed() {
        let root = tempfile::tempdir().unwrap();
        let status = "Package: nginx\nStatus: install ok installed\nVersion: 1.26.3-3+deb13u1\n\
             Description: a server\n Version: 9.9\n\n\
             Package: openssl\nStatus: hold ok installed\nVersion: 1:3.5.5-1ubuntu3.8\n\n\
             Package: apache2\nStatus: deinstall ok config-files\nVersion: 2.4.62-1\n\n\
             Package: other\nStatus: install ok installed\nVersion: 1\n\n\
             Package: native\nStatus: install ok triggers-pending\nVersion: 12";
        place(root.path(), "var/lib/dpkg/status", status);
        let names = ["nginx", "openssl", "apache2", "native", "gone"];
        let want: &[(&str, &[&str])] = &[
            ("nginx", &["1.26.3 3+deb13u1"]),
            ("openssl", &["3.5.5 1ubuntu3.8"]),
            ("native", &["12"]),
        ];
        assert_eq!(read(root.path(), &names), Ok(held(want)));
    }

    #[test]
    fn apk_gives_the_versions_of_what_is_installed() {
        let root = tempfile::tempdir().unwrap();
        let installed = "C:Q1=\nP:apache2\nV:2.4.66-r0\nD:P:x\n\nP:libssl3\nV:3.5.4-r2\n";
        place(root.path(), "lib/apk/db/installed", installed);
        let want: &[(&str, &[&str])] = &[("apache2", &["2.4.66 0"]), ("libssl3", &["3.5.4 2"])];
        assert_eq!(
            read(root.path(), &["apache2", "libssl3", "nginx"]),
            Ok(held(want))
        );
    }

    #[test]
    fn rpm_gives_the_versions_of_what_is_installed_from_either_file() {
        let packages = [
            ("nginx", header("nginx", "1.26.3-1.el9.ngx", 0)),
            ("kernel", header("kernel", "6.12.0-1", HEAD)),
            ("kernel", header("kernel", "6.12.0-2", 0)),
            ("rpm", header("rpm", "4.20.1-1", 0)),
        ];
        let want: &[(&str, &[&str])] = &[
            ("nginx", &["1.26.3 1.el9.ngx"]),
            ("kernel", &["6.12.0 1", "6.12.0 2"]),
        ];

        let root = tempfile::tempdir().unwrap();
        let headers: Vec<Vec<u8>> = packages.iter().map(|(_, header)| header.clone()).collect();
        place(
            root.path(),
            "usr/lib/sysimage/rpm/Packages.db",
            ndb(&headers),
        );
        let names = ["nginx", "kernel", "httpd"];
        assert_eq!(read(root.path(), &names), Ok(held(want)));

        let root = tempfile::tempdir().unwrap();
        place(root.path(), "var/lib/rpm/.rpm.lock", "");
        let path = root.path().join("var/lib/rpm/rpmdb.sqlite");
        // Open, so that what was written is in the log alone.
        let open = sqlite(&path, &packages);
        assert_eq!(read(root.path(), &names), Ok(held(want)));
        drop(open);
        let before = fs::read_dir(path.parent().unwrap()).unwrap().count();
        assert_eq!(read(root.path(), &names), Ok(held(want)));
        let after = fs::read_dir(path.parent().unwrap()).unwrap().count();
        assert_eq!(before, after, "reading leaves no file");
    }

    #[test]
    fn a_database_that_is_broken_or_not_there_is_told() {
        let root = tempfile::tempdir().unwrap();
        assert_eq!(read(root.path(), &["nginx"]), Err(Unreadable::NotFound));

        let cut = ndb(&[header("nginx", "1.26.3-1", 0)]);
        let mut wild = cut.clone();
        // A slot that points past the end of the file.
        wild[56..60].copy_from_slice(&u32::MAX.to_le_bytes());
        let mut huge = cut.clone();
        huge[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
        for bytes in [&cut[..cut.len() - 40], &wild, &huge, b"RpmP", b""] {
            let root = tempfile::tempdir().unwrap();
            place(root.path(), "var/lib/rpm/Packages.db", bytes);
            assert_eq!(read(root.path(), &["nginx"]), Err(Unreadable::Error));
        }
        for name in ["rpmdb.sqlite", "Packages"] {
            let root = tempfile::tempdir().unwrap();
            place(
                root.path(),
                &format!("var/lib/rpm/{name}"),
                "not a database",
            );
            assert_eq!(read(root.path(), &["nginx"]), Err(Unreadable::Error));
        }
    }

    /// Reads the databases of a real host, whose root is in `PACKAGE_ROOT`.
    #[test]
    #[ignore = "needs a copy of a host's database"]
    fn a_real_database_is_read() {
        let root = std::env::var("PACKAGE_ROOT").unwrap();
        let names = ["openssl-libs", "libopenssl3", "rpm", "nginx"];
        println!("{:?}", read(Path::new(&root), &names).unwrap());
    }

    #[test]
    fn a_header_with_wild_numbers_gives_nothing() {
        let good = header("nginx", "1.26.3-1", 0);
        assert!(package_of(&good).is_some());
        for at in 0..72 {
            let mut bad = good.clone();
            bad[at] = 0xff;
            // It has to end, whatever it gives.
            let _ = package_of(&bad);
        }
        for end in 0..good.len() {
            assert_eq!(package_of(&good[..end]), None);
        }
    }
}

// Project:   hyperi-agent
// File:      crates/agent-macos/src/site.rs
// Purpose:   What a site's own checks read on macOS
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! What a site's own checks read on macOS: launchd's property lists, the installer's receipts
//! and a file's modes.

use std::cell::OnceCell;
use std::collections::BTreeMap;
use std::ffi::{CStr, CString, c_char, c_void};
use std::path::Path;
use std::ptr;

use agent_core::catalogue::{read_for_check, read_public};
use agent_core::checks::facts::{Fact, Unreadable};
use agent_core::checks::site::{self, Installed, SiteHost, config_file, file_property, is_listed};
use agent_core::checks::{Check, FileProperty, ServiceAspect, ServiceProperty};
use agent_core::secret::{Distrust, Untrusted};

use crate::acl::{check_admin_only, check_entries, is_hidden};

/// The folders launchd starts daemons from.
const DAEMONS: [&str; 2] = ["/Library/LaunchDaemons", "/System/Library/LaunchDaemons"];
/// The daemons turned on or off since, by label, which win over their own files.
const SWITCHED: &str = "/private/var/db/com.apple.xpc.launchd/disabled.plist";
/// Most files looked at in one of those folders. A Mac comes with about 400.
const MAX_DAEMONS: usize = 10_000;
/// A receipt for each package, by its identifier.
const RECEIPTS: &str = "/private/var/db/receipts";

/// The facts on each of a site's `checks`.
pub fn site_facts(checks: &[Check]) -> Vec<Fact> {
    let host = MacHost::default();
    // One at a time, so a package that can't be told leaves the other checks their answers.
    let each = checks.iter().map(std::slice::from_ref);
    each.flat_map(|check| site::site_facts(check, &host))
        .collect()
}

/// What one scan reads.
#[derive(Default)]
struct MacHost {
    daemons: OnceCell<Result<Daemons, Unreadable>>,
}

impl SiteHost for MacHost {
    fn config(&self, path: &Path) -> Result<Vec<u8>, Unreadable> {
        let bytes = config_file(path)?;
        unshared(path)?;
        let is_ours = path.canonicalize().is_ok_and(|real| is_listed(&real));
        if !is_ours && is_hidden(path).map_err(|_| Unreadable::Error)? {
            return Err(Unreadable::PermissionDenied);
        }
        Ok(bytes)
    }

    fn file(&self, file: &FileProperty) -> Result<String, Unreadable> {
        file_property(file)
    }

    /// Whether launchd starts the daemon with a label. It has no call that says one runs.
    fn service(&self, service: &ServiceProperty) -> Result<bool, Unreadable> {
        if service.property == ServiceAspect::Running {
            return Err(Unreadable::Error);
        }
        let daemons = self.daemons.get_or_init(Daemons::read);
        let daemons = daemons.as_ref().map_err(|why| *why)?;
        let switched = match list(Path::new(SWITCHED)) {
            Err(Unreadable::NotFound) => None,
            switched => switched?.flag(&service.name)?,
        };
        let is_off = daemons.is_off_with(&service.name, switched)?;
        Ok(!is_off)
    }

    fn package_versions(&self, names: &[&str]) -> Result<BTreeMap<String, Installed>, Unreadable> {
        let mut found = BTreeMap::new();
        for name in names {
            let version = version_of(Path::new(RECEIPTS), name);
            if let Some(installed) = installed(version) {
                found.insert((*name).to_owned(), installed);
            }
        }
        Ok(found)
    }
}

/// The one copy of a package with the version `told`, so one not read leaves the others theirs.
fn installed(told: Result<Option<String>, Unreadable>) -> Option<Installed> {
    let unread = told.as_ref().err().copied();
    let versions: Vec<String> = told.ok().flatten().into_iter().collect();
    let is_there = unread.is_some() || !versions.is_empty();
    is_there.then_some(Installed { versions, unread })
}

/// The version of the package `name`, by the identifier its installer gave it, or None where the
/// folder `receipts` is there and has none for it.
fn version_of(receipts: &Path, name: &str) -> Result<Option<String>, Unreadable> {
    match list(&receipts.join(format!("{name}.plist"))) {
        Ok(receipt) => Ok(Some(receipt.version())),
        // Whoever can change the folder can take a receipt out of it.
        Err(Unreadable::NotFound) if receipts.is_dir() => {
            trusted(check_admin_only(receipts)).map(|()| None)
        }
        Err(why) => Err(why),
    }
}

/// The daemons launchd can start.
#[derive(Default)]
struct Daemons {
    /// Whether each one's own list turns it off, by its label.
    found: BTreeMap<String, Result<bool, Unreadable>>,
    /// Why one that could have any label was not read.
    unread: Option<Unreadable>,
}

impl Daemons {
    fn read() -> Result<Self, Unreadable> {
        let mut daemons = Self::default();
        for folder in DAEMONS {
            let entries = Path::new(folder).read_dir();
            for (count, entry) in entries?.enumerate() {
                if count == MAX_DAEMONS {
                    return Err(Unreadable::TooLarge);
                }
                let path = entry?.path();
                if path.extension().is_some_and(|kind| kind == "plist") {
                    let name = path.file_stem().unwrap_or_default().to_string_lossy();
                    daemons.add(&name, list(&path), || label_of(&path));
                }
            }
        }
        Ok(daemons)
    }

    /// Adds what is in the file `name`, which is often the label and not always, as in
    /// `ssh.plist`. Of several files with one label, one that is on counts, then one that can't be
    /// told, as launchd starts a daemon whatever another file says of it. `label_of` gives the
    /// label of a file that isn't trusted.
    fn add(
        &mut self,
        name: &str,
        list: Result<List, Unreadable>,
        label_of: impl Fn() -> Option<String>,
    ) {
        let (label, is_off) = match list {
            Ok(list) => {
                let Some(label) = list.text("Label") else {
                    return;
                };
                let is_off = list.flag("Disabled");
                (label, is_off.map(|is_off| is_off.unwrap_or(false)))
            }
            Err(why) => {
                let label = label_of().unwrap_or_else(|| {
                    self.unread = Some(why);
                    name.to_owned()
                });
                (label, Err(why))
            }
        };
        let held = self.found.entry(label).or_insert(is_off);
        if *held == Ok(true) || is_off == Ok(false) {
            *held = is_off;
        }
    }

    /// Whether the daemon `label` is off, given what the list of those turned on or off since
    /// says of it. That says nothing of a daemon whose own file wasn't read, as launchd may not
    /// take it either.
    fn is_off_with(&self, label: &str, switched: Option<bool>) -> Result<bool, Unreadable> {
        match (switched, self.found.get(label)) {
            (Some(is_off), Some(Ok(_))) => Ok(is_off),
            _ => self.is_off(label),
        }
    }

    /// Whether the list of the daemon `label` turns it off.
    fn is_off(&self, label: &str) -> Result<bool, Unreadable> {
        match (self.found.get(label), self.unread) {
            (None, why) => Err(why.unwrap_or(Unreadable::NotFound)),
            // The list that wasn't read may turn on a daemon of the same label.
            (Some(Ok(true)), Some(why)) => Err(why),
            (Some(told), _) => *told,
        }
    }
}

fn list(path: &Path) -> Result<List, Unreadable> {
    let bytes = read_for_check(path, &[])?;
    unshared(path)?;
    List::parse(&bytes).ok_or(Unreadable::Error)
}

/// The label in the daemon's list at `path`, whoever can change it.
fn label_of(path: &Path) -> Option<String> {
    List::parse(&read_public(path).ok()?)?.text("Label")
}

/// Whether no ACL lets another account change the file at `path`.
fn unshared(path: &Path) -> Result<(), Unreadable> {
    trusted(check_entries(path))
}

fn trusted(checked: Result<(), Untrusted>) -> Result<(), Unreadable> {
    checked.map_err(|Untrusted { why, detail }| {
        tracing::debug!("a check did not use this file: {detail}");
        match why {
            Distrust::Unread => Unreadable::Error,
            _ => Unreadable::Untrusted,
        }
    })
}

type Object = *const c_void;

#[link(name = "CoreFoundation", kind = "framework")]
#[allow(unsafe_code, reason = "declares Apple framework functions")]
unsafe extern "C" {
    fn CFDataCreate(allocator: Object, bytes: *const u8, length: isize) -> Object;
    fn CFPropertyListCreateWithData(
        allocator: Object,
        data: Object,
        options: usize,
        format: *mut isize,
        error: *mut Object,
    ) -> Object;
    fn CFGetTypeID(object: Object) -> usize;
    fn CFDictionaryGetTypeID() -> usize;
    fn CFStringGetTypeID() -> usize;
    fn CFBooleanGetTypeID() -> usize;
    fn CFStringCreateWithCString(allocator: Object, text: *const c_char, encoding: u32) -> Object;
    fn CFDictionaryGetValue(dictionary: Object, key: Object) -> Object;
    fn CFBooleanGetValue(flag: Object) -> u8;
    fn CFStringGetLength(text: Object) -> isize;
    fn CFStringGetCString(text: Object, buffer: *mut c_char, size: isize, encoding: u32) -> u8;
    fn CFRelease(object: Object);
}

/// `kCFStringEncodingUTF8`.
const UTF8: u32 = 0x0800_0100;

/// A property list whose top is a dictionary, in XML or Apple's binary format.
struct List(Object);

impl Drop for List {
    fn drop(&mut self) {
        #[allow(unsafe_code, reason = "calls Core Foundation")]
        // SAFETY: the list was created in `parse`, which no one else has, and is released once.
        unsafe {
            CFRelease(self.0);
        }
    }
}

impl List {
    fn parse(bytes: &[u8]) -> Option<Self> {
        let length = isize::try_from(bytes.len()).ok()?;
        #[allow(unsafe_code, reason = "calls Core Foundation")]
        // SAFETY: the bytes are copied by the first call. Each object made is checked for null
        // and released once, the list by its own drop.
        unsafe {
            let data = CFDataCreate(ptr::null(), bytes.as_ptr(), length);
            if data.is_null() {
                return None;
            }
            let (format, error) = (ptr::null_mut(), ptr::null_mut());
            let list = CFPropertyListCreateWithData(ptr::null(), data, 0, format, error);
            CFRelease(data);
            if list.is_null() {
                return None;
            }
            let list = Self(list);
            (CFGetTypeID(list.0) == CFDictionaryGetTypeID()).then_some(list)
        }
    }

    /// The value of `key`, which the list owns.
    fn get(&self, key: &str) -> Option<Object> {
        let key = CString::new(key).ok()?;
        #[allow(unsafe_code, reason = "calls Core Foundation")]
        // SAFETY: the list is a live dictionary, and the key made here is released once.
        unsafe {
            let key = CFStringCreateWithCString(ptr::null(), key.as_ptr(), UTF8);
            if key.is_null() {
                return None;
            }
            let value = CFDictionaryGetValue(self.0, key);
            CFRelease(key);
            (!value.is_null()).then_some(value)
        }
    }

    /// The boolean `key`, or None where it is not there.
    fn flag(&self, key: &str) -> Result<Option<bool>, Unreadable> {
        let Some(flag) = self.get(key) else {
            return Ok(None);
        };
        #[allow(unsafe_code, reason = "calls Core Foundation")]
        // SAFETY: the list keeps the value alive, and it is read as a boolean only where it is one.
        let flag = unsafe {
            (CFGetTypeID(flag) == CFBooleanGetTypeID()).then(|| CFBooleanGetValue(flag) != 0)
        };
        flag.map(Some).ok_or(Unreadable::Error)
    }

    /// `PackageVersion`, or `unknown` where it has none.
    fn version(&self) -> String {
        let version = self.text("PackageVersion");
        version
            .filter(|version| !version.is_empty())
            .unwrap_or_else(|| "unknown".to_owned())
    }

    fn text(&self, key: &str) -> Option<String> {
        let mut buffer = [0_u8; 512];
        #[allow(unsafe_code, reason = "calls Core Foundation")]
        // SAFETY: the list keeps the value alive.
        let is_text = |value: &Object| unsafe { CFGetTypeID(*value) == CFStringGetTypeID() };
        let text = self.get(key).filter(is_text)?;
        #[allow(unsafe_code, reason = "calls Core Foundation")]
        // SAFETY: the value is a string the list keeps alive, and the buffer is written to its
        // own length at most.
        let (copied, length) = unsafe {
            let copied = CFStringGetCString(text, buffer.as_mut_ptr().cast(), 512, UTF8);
            (copied, CFStringGetLength(text))
        };
        let text = CStr::from_bytes_until_nul(&buffer).ok()?.to_str().ok()?;
        // A text with a NUL in it would be cut there.
        let is_whole = isize::try_from(text.encode_utf16().count()) == Ok(length);
        (copied != 0 && is_whole).then(|| text.to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_property_list_gives_its_texts_and_flags() {
        let text = br#"<?xml version="1.0"?><plist version="1.0"><dict><key>Label</key>
            <string>a.b</string><key>Disabled</key><true/><key>n</key><integer>1</integer>
            </dict></plist>"#;
        let list = List::parse(text).unwrap();
        assert_eq!(list.text("Label").as_deref(), Some("a.b"));
        assert_eq!(list.flag("Disabled"), Ok(Some(true)));
        assert_eq!(list.flag("none"), Ok(None));
        for wrong in ["Label", "n"] {
            assert_eq!(list.flag(wrong), Err(Unreadable::Error), "{wrong}");
        }
        assert_eq!(list.text("n"), None);
        for bad in [&b"<plist><array/></plist>"[..], b"x", b""] {
            assert!(List::parse(bad).is_none());
        }
        // Any account may have written the list, and a scan runs on a stack of 2 MiB.
        let deep = 1 << 18;
        for (head, open, close, tail) in [
            ("{a=", "(", ")", ";}"),
            (
                "<plist><dict><key>a</key>",
                "<array>",
                "</array>",
                "</dict></plist>",
            ),
        ] {
            let text = [head, &open.repeat(deep), &close.repeat(deep), tail].concat();
            assert!(List::parse(text.as_bytes()).is_none(), "{open}");
        }
    }

    #[test]
    fn a_daemon_is_found_by_its_label() {
        let tell = |name: &str, property| {
            let name = name.to_owned();
            MacHost::default().service(&ServiceProperty { name, property })
        };
        // The label of ssh.plist, on or off as the Mac has it.
        tell("com.openssh.sshd", ServiceAspect::Enabled).unwrap();
        // Another reason than not found where some daemon's list on this Mac can't be read.
        tell("io.hyperi.none", ServiceAspect::Enabled).unwrap_err();
        let running = tell("com.openssh.sshd", ServiceAspect::Running);
        assert_eq!(running, Err(Unreadable::Error));
    }

    fn with(entries: &str) -> List {
        let text = format!("<plist version=\"1.0\"><dict>{entries}</dict></plist>");
        List::parse(text.as_bytes()).unwrap()
    }

    #[test]
    fn a_daemon_that_cannot_be_told_is_unknown_and_the_others_are_not() {
        let labelled = |label: &str, rest: &str| {
            Ok(with(&format!(
                "<key>Label</key><string>{label}</string>{rest}"
            )))
        };
        let mut daemons = Daemons::default();
        for (name, list) in [
            ("ssh", labelled("a.sshd", "<key>Disabled</key><true/>")),
            ("a.on", labelled("a.on", "")),
            (
                "a.odd",
                labelled("a.odd", "<key>Disabled</key><string>true</string>"),
            ),
            ("nameless", Ok(with(""))),
            // One label in two files, in either order.
            ("one", labelled("a.first", "<key>Disabled</key><true/>")),
            ("two", labelled("a.first", "")),
            ("three", labelled("a.last", "")),
            ("four", labelled("a.last", "<key>Disabled</key><true/>")),
            ("five", labelled("a.mixed", "<key>Disabled</key><true/>")),
        ] {
            daemons.add(name, list, || None);
        }
        for (label, expected) in [
            ("a.sshd", Ok(true)),
            ("a.on", Ok(false)),
            ("a.odd", Err(Unreadable::Error)),
            ("nameless", Err(Unreadable::NotFound)),
            ("a.first", Ok(false)),
            ("a.last", Ok(false)),
        ] {
            assert_eq!(daemons.is_off(label), expected, "{label}");
        }
        // One that isn't trusted costs its own label alone.
        for label in ["a.loose", "a.mixed"] {
            daemons.add("loose", Err(Unreadable::Untrusted), || {
                Some(label.to_owned())
            });
        }
        for (label, expected) in [
            ("a.loose", Err(Unreadable::Untrusted)),
            ("a.mixed", Err(Unreadable::Untrusted)),
            ("a.sshd", Ok(true)),
            ("a.none", Err(Unreadable::NotFound)),
        ] {
            assert_eq!(daemons.is_off(label), expected, "{label}");
        }
        // A list that wasn't read has the label its file is named by, and could have any other.
        daemons.add("a.shut", Err(Unreadable::Untrusted), || None);
        daemons.add("a.shut", labelled("a.shut", ""), || None);
        for (label, expected) in [
            ("a.shut", Ok(false)),
            ("a.none", Err(Unreadable::Untrusted)),
            ("a.sshd", Err(Unreadable::Untrusted)),
            ("a.on", Ok(false)),
        ] {
            assert_eq!(daemons.is_off(label), expected, "{label}");
        }
        // One turned on or off since is that, whatever other lists weren't read, where its own was.
        for (label, switched, expected) in [
            ("a.loose", Some(false), Err(Unreadable::Untrusted)),
            ("a.loose", Some(true), Err(Unreadable::Untrusted)),
            ("a.sshd", Some(false), Ok(false)),
            ("a.on", Some(true), Ok(true)),
            ("a.on", None, Ok(false)),
            ("a.none", Some(false), Err(Unreadable::Untrusted)),
        ] {
            assert_eq!(daemons.is_off_with(label, switched), expected, "{label}");
        }
    }

    #[test]
    fn a_package_has_a_version_or_unknown_and_an_absent_one_has_none() {
        for (version, expected) in [
            (
                "<string>26.2.0.1.1770628492</string>",
                "26.2.0.1.1770628492",
            ),
            ("<string>0.5-218</string>", "0.5-218"),
            ("<string></string>", "unknown"),
            ("<integer>1</integer>", "unknown"),
        ] {
            let receipt = with(&format!("<key>PackageVersion</key>{version}"));
            assert_eq!(receipt.version(), expected, "{version}");
        }
        assert_eq!(with("").version(), "unknown");

        let dir = tempfile::tempdir().unwrap();
        // The test's own account can take a receipt out of it.
        assert_eq!(version_of(dir.path(), "a.none"), Err(Unreadable::Untrusted));
        // One that isn't told is an answer of its own, so the others have theirs.
        let untold = installed(Err(Unreadable::Untrusted)).unwrap();
        assert_eq!(untold.unread, Some(Unreadable::Untrusted));
        assert_eq!(installed(Ok(None)), None);
        assert_eq!(version_of(Path::new(RECEIPTS), "a.none"), Ok(None));
        let missing = dir.path().join("missing");
        assert_eq!(version_of(&missing, "a"), Err(Unreadable::NotFound));
        // The test's own account can change it.
        std::fs::write(dir.path().join("a.plist"), "").unwrap();
        assert_eq!(version_of(dir.path(), "a"), Err(Unreadable::Untrusted));

        // Apple's own receipts are trusted.
        let names = Path::new(RECEIPTS).read_dir().unwrap();
        let names = names.filter_map(|entry| {
            let name = entry.unwrap().file_name().into_string().ok()?;
            name.strip_suffix(".plist").map(str::to_owned)
        });
        let told: Vec<_> = names
            .map(|name| version_of(Path::new(RECEIPTS), &name))
            .collect();
        assert!(
            told.is_empty() || told.iter().any(Result::is_ok),
            "{told:?}"
        );
    }
}

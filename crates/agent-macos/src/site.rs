// Project:   hyperi-agent
// File:      crates/agent-macos/src/site.rs
// Purpose:   What a site's own checks read on macOS
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! What a site's own checks read on macOS: launchd's property lists, the installer's receipts
//! and a file's modes.

use std::collections::BTreeMap;
use std::ffi::{CStr, CString, c_char, c_void};
use std::path::{Path, PathBuf};
use std::ptr;

use agent_core::catalogue::read_for_check;
use agent_core::checks::facts::{Fact, Unreadable};
use agent_core::checks::site::{self, SiteHost, config_file, file_property};
use agent_core::checks::{Check, FileProperty, ServiceAspect, ServiceProperty};

/// The folders launchd starts daemons from.
const DAEMONS: [&str; 2] = ["/Library/LaunchDaemons", "/System/Library/LaunchDaemons"];
/// The daemons turned on or off since, by label, which win over their own files.
const SWITCHED: &str = "/private/var/db/com.apple.xpc.launchd/disabled.plist";
/// A receipt for each package, by its identifier.
const RECEIPTS: &str = "/private/var/db/receipts";

/// The facts on each of a site's `checks`.
pub fn site_facts(checks: &[Check]) -> Vec<Fact> {
    site::site_facts(checks, &MacHost)
}

struct MacHost;

impl SiteHost for MacHost {
    fn config(&self, path: &Path) -> Result<Vec<u8>, Unreadable> {
        config_file(path)
    }

    fn file(&self, file: &FileProperty) -> Result<String, Unreadable> {
        file_property(file)
    }

    /// Whether launchd starts the daemon with a label. It has no call that says one runs.
    fn service(&self, service: &ServiceProperty) -> Result<bool, Unreadable> {
        if service.property == ServiceAspect::Running {
            return Err(Unreadable::Error);
        }
        let daemon = daemon(&service.name)?.ok_or(Unreadable::NotFound)?;
        let switched = match list(Path::new(SWITCHED)) {
            Err(Unreadable::NotFound) => None,
            switched => switched?.flag(&service.name),
        };
        let is_off = switched.or_else(|| daemon.flag("Disabled"));
        Ok(!is_off.unwrap_or(false))
    }

    fn package_versions(
        &self,
        names: &[&str],
    ) -> Result<BTreeMap<String, Vec<String>>, Unreadable> {
        package_versions(names)
    }
}

/// The version of each package in `names`, by the identifier its installer gave it.
///
/// # Errors
///
/// Why a receipt was not read.
pub fn package_versions(names: &[&str]) -> Result<BTreeMap<String, Vec<String>>, Unreadable> {
    let mut found = BTreeMap::new();
    for name in names {
        match list(&Path::new(RECEIPTS).join(format!("{name}.plist"))) {
            Ok(receipt) => {
                let version = receipt.text("PackageVersion").unwrap_or_default();
                found.insert((*name).to_owned(), vec![version]);
            }
            Err(Unreadable::NotFound) => {}
            Err(why) => return Err(why),
        }
    }
    Ok(found)
}

/// The property list of the daemon `label`. Its file is often named something else, as
/// `ssh.plist` is.
fn daemon(label: &str) -> Result<Option<List>, Unreadable> {
    for folder in DAEMONS {
        let entries = Path::new(folder).read_dir();
        let entries = entries.map_err(|_| Unreadable::PermissionDenied)?;
        let paths = entries.filter_map(|entry| Some(entry.ok()?.path()));
        let is_list = |path: &PathBuf| path.extension().is_some_and(|kind| kind == "plist");
        for path in paths.filter(is_list) {
            // One list that is broken says nothing of the others.
            let Ok(daemon) = list(&path) else { continue };
            if daemon.text("Label").as_deref() == Some(label) {
                return Ok(Some(daemon));
            }
        }
    }
    Ok(None)
}

fn list(path: &Path) -> Result<List, Unreadable> {
    List::parse(&read_for_check(path, &[])?).ok_or(Unreadable::Error)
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
    fn CFStringGetCString(text: Object, buffer: *mut c_char, size: isize, encoding: u32) -> u8;
    fn CFRelease(object: Object);
}

/// `kCFStringEncodingUTF8`.
const UTF8: u32 = 0x0800_0100;

/// A property list whose top is a dictionary, in XML or Apple's binary format.
struct List(Object);

impl Drop for List {
    fn drop(&mut self) {
        #[allow(unsafe_code)]
        // SAFETY: the list was created in `parse`, which no one else has, and is released once.
        unsafe {
            CFRelease(self.0);
        }
    }
}

impl List {
    fn parse(bytes: &[u8]) -> Option<Self> {
        let length = isize::try_from(bytes.len()).ok()?;
        #[allow(unsafe_code)]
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

    /// The value of `key` where it is of the type `kind`. The list owns it.
    fn get(&self, key: &str, kind: usize) -> Option<Object> {
        let key = CString::new(key).ok()?;
        #[allow(unsafe_code)]
        // SAFETY: the list is a live dictionary, and the key made here is released once.
        unsafe {
            let key = CFStringCreateWithCString(ptr::null(), key.as_ptr(), UTF8);
            if key.is_null() {
                return None;
            }
            let value = CFDictionaryGetValue(self.0, key);
            CFRelease(key);
            (!value.is_null() && CFGetTypeID(value) == kind).then_some(value)
        }
    }

    fn flag(&self, key: &str) -> Option<bool> {
        #[allow(unsafe_code)]
        // SAFETY: the call takes nothing.
        let flag = self.get(key, unsafe { CFBooleanGetTypeID() })?;
        #[allow(unsafe_code)]
        // SAFETY: the value is a boolean the list keeps alive.
        let flag = unsafe { CFBooleanGetValue(flag) };
        Some(flag != 0)
    }

    fn text(&self, key: &str) -> Option<String> {
        let mut buffer = [0_u8; 512];
        #[allow(unsafe_code)]
        // SAFETY: the call takes nothing.
        let text = self.get(key, unsafe { CFStringGetTypeID() })?;
        #[allow(unsafe_code)]
        // SAFETY: the value is a string the list keeps alive, and the buffer is written to its
        // own length at most.
        let copied = unsafe { CFStringGetCString(text, buffer.as_mut_ptr().cast(), 512, UTF8) };
        let text = CStr::from_bytes_until_nul(&buffer).ok()?.to_str().ok()?;
        (copied != 0).then(|| text.to_owned())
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
        assert_eq!(list.flag("Disabled"), Some(true));
        assert_eq!((list.text("n"), list.flag("Label")), (None, None));
        for bad in [&b"<plist><array/></plist>"[..], b"x", b""] {
            assert!(List::parse(bad).is_none());
        }
    }

    #[test]
    fn a_daemon_is_found_by_its_label() {
        let tell = |name: &str, property| {
            let name = name.to_owned();
            MacHost.service(&ServiceProperty { name, property })
        };
        // The label of ssh.plist, on or off as the Mac has it.
        tell("com.openssh.sshd", ServiceAspect::Enabled).unwrap();
        let missing = tell("io.hyperi.none", ServiceAspect::Enabled);
        assert_eq!(missing, Err(Unreadable::NotFound));
        let running = tell("com.openssh.sshd", ServiceAspect::Running);
        assert_eq!(running, Err(Unreadable::Error));
        assert_eq!(package_versions(&["io.hyperi.none"]), Ok(BTreeMap::new()));
    }
}

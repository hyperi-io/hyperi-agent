// Project:   hyperi-agent
// File:      crates/agent-windows/src/trusted_key.rs
// Purpose:   Registry values of keys that administrators alone can change
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Registry values under `HKEY_LOCAL_MACHINE`, of keys that administrators alone can change.

use std::ptr;

use agent_core::checks::facts::Unreadable;
use windows_registry::{Key, LOCAL_MACHINE, Type};
use windows_sys::Win32::System::Registry::{KEY_READ, REG_OPTION_OPEN_LINK, RegOpenKeyExW};

use crate::acl::check_key;

/// `ERROR_FILE_NOT_FOUND` and `ERROR_ACCESS_DENIED`, as an `HRESULT`.
const MISSING: i32 = 0x8007_0002_u32.cast_signed();
const DENIED: i32 = 0x8007_0005_u32.cast_signed();

/// Where installers list what they put on the host, 64-bit then 32-bit.
pub const UNINSTALL: [&str; 2] = [
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
    r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
];
/// The value that makes a key a link.
const LINK_TARGET: &str = "SymbolicLinkValue";
const TERMINAL_SERVER: &str = r"SYSTEM\CurrentControlSet\Control\Terminal Server";
const VERSION: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
const LOCAL_SSL: &str = r"SYSTEM\CurrentControlSet\Control\Cryptography\Configuration\Local\SSL";

/// `NT SERVICE\sppsvc`.
const LICENSING: &str = "S-1-5-80-123231216-2592883651-3715271367-3753151631-4175906628";
const CRYPTO_OPERATORS: &str = "S-1-5-32-569";
const TERMINAL_USERS: &str = "S-1-5-13";
/// The group Windows Server lets change the settings of Remote Desktop.
/// A member can set `TSUserEnabled` to 0 and have what a Remote Desktop user wrote believed.
const TERMINAL_MANAGERS: &str = "S-1-5-32-577";

/// The account stock Windows lets write the key at `path` beside its administrators.
/// Remote Desktop users are one only while `user_enabled` gives 0, which turns their group off.
fn also_trusted(path: &str, user_enabled: impl FnOnce() -> Option<u64>) -> Option<&'static str> {
    let path = path.to_ascii_lowercase();
    let is_in = |key: &str| {
        let below = path.strip_prefix(&key.to_ascii_lowercase());
        below.is_some_and(|below| below.is_empty() || below.starts_with('\\'))
    };
    if path == VERSION.to_ascii_lowercase() {
        Some(LICENSING)
    } else if is_in(LOCAL_SSL) {
        Some(CRYPTO_OPERATORS)
    } else if UNINSTALL.into_iter().any(is_in) && user_enabled() == Some(0) {
        Some(TERMINAL_USERS)
    } else {
        None
    }
}

/// Whether `path` is a program's own key, directly below one of [`UNINSTALL`]. Windows Installer
/// lets everyone make a link in those, which changes no value of theirs.
fn is_program(path: &str) -> bool {
    let parent = path.rsplit_once('\\').map_or("", |(parent, _)| parent);
    (UNINSTALL.iter()).any(|root| root.eq_ignore_ascii_case(parent))
}

/// `TSUserEnabled`, from a key that administrators and [`TERMINAL_MANAGERS`] alone can change. No
/// other read accepts that group.
fn terminal_users_enabled() -> Option<u64> {
    let also = |at: &str| (at == TERMINAL_SERVER).then_some(TERMINAL_MANAGERS);
    match value_of(open_with(TERMINAL_SERVER, also), "TSUserEnabled") {
        Ok(Some(Data::Number(number))) => Some(number),
        _ => None,
    }
}

/// What a registry value holds.
pub enum Data {
    /// A `DWORD` or a `QWORD`.
    Number(u64),
    /// A text, or each of a list of them. None is expanded.
    Texts(Vec<String>),
}

/// The value `name` of the key at `path`, or None where either is not there.
pub fn value(path: &str, name: &str) -> Result<Option<Data>, Unreadable> {
    value_of(open(path), name)
}

fn value_of(key: Opened, name: &str) -> Result<Option<Data>, Unreadable> {
    let Some(key) = key? else {
        return Ok(None);
    };
    let value = match key.get_value(name) {
        Err(e) if e.code().0 == MISSING => return Ok(None),
        value => value.map_err(|e| reason(e.code().0))?,
    };
    let failed = |_| Unreadable::Error;
    Ok(Some(match value.ty() {
        Type::U32 | Type::U64 => Data::Number(key.get_u64(name).map_err(failed)?),
        Type::String | Type::ExpandString => {
            Data::Texts(vec![key.get_string(name).map_err(failed)?])
        }
        Type::MultiString => Data::Texts(key.get_multi_string(name).map_err(failed)?),
        _ => return Err(Unreadable::Error),
    }))
}

type Opened = Result<Option<Key>, Unreadable>;

/// The key at `path`. Where it is missing the check is on the nearest key above it, as whoever
/// can write that one could add it.
pub fn open(path: &str) -> Opened {
    open_with(path, |at| also_trusted(at, terminal_users_enabled))
}

/// The key at `path`, which the account `also` gives for a key may write beside administrators.
fn open_with(path: &str, also: impl Fn(&str) -> Option<&'static str>) -> Opened {
    let mut found: Option<(&str, Key)> = None;
    let ends = path.match_indices('\\').map(|(end, _)| end);
    for end in ends.chain([path.len()]) {
        let at = &path[..end];
        let next = match &found {
            None => below(LOCAL_MACHINE, "", at),
            Some((parent, key)) => below(key, parent, at),
        };
        match next? {
            Some(key) => found = Some((at, key)),
            None => break,
        }
    }
    let (at, key) = found.ok_or(Unreadable::NotFound)?;
    let values_alone = is_program(at) && at == path;
    check_key(key.as_raw(), at, also(at), values_alone).map_err(|e| untrusted(&e))?;
    Ok((at == path).then_some(key))
}

/// The key at `path`, directly below `parent` at `parent_path`. A link is followed only where
/// administrators alone can change it and `parent`, as whoever does picks the key it leads to.
fn below(parent: &Key, parent_path: &str, path: &str) -> Opened {
    let name = path.rsplit_once('\\').map_or(path, |(_, name)| name);
    let key = match open_itself(parent, name) {
        Err(MISSING) => return Ok(None),
        key => key.map_err(reason)?,
    };
    if !is_link(&key) {
        return Ok(Some(key));
    }
    if is_program(path) {
        return Err(Unreadable::Untrusted);
    }
    for (key, at) in [(parent, parent_path), (&key, path)] {
        check_key(key.as_raw(), at, None, false).map_err(|e| untrusted(&e))?;
    }
    match parent.open(name) {
        Err(e) if e.code().0 == MISSING => Ok(None),
        key => key.map(Some).map_err(|e| reason(e.code().0)),
    }
}

fn untrusted(why: &str) -> Unreadable {
    tracing::debug!("a check could not trust this registry key: {why}");
    Unreadable::Untrusted
}

/// The key `name` in `parent`, where that is a link too, and not the key it leads to.
fn open_itself(parent: &Key, name: &str) -> Result<Key, i32> {
    let name: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
    let mut key = ptr::null_mut();
    #[allow(unsafe_code)]
    // SAFETY: parent is open, name is NUL-terminated, and key is a local the call fills.
    let status = unsafe {
        RegOpenKeyExW(
            parent.as_raw(),
            name.as_ptr(),
            REG_OPTION_OPEN_LINK,
            KEY_READ,
            &raw mut key,
        )
    };
    if status != 0 {
        return Err((0x8007_0000 | status).cast_signed());
    }
    #[allow(unsafe_code)]
    // SAFETY: the call opened key, and nothing else closes it.
    Ok(unsafe { Key::from_raw(key) })
}

/// Whether `key`, from [`open_itself`], leads to another.
fn is_link(key: &Key) -> bool {
    !matches!(key.get_type(LINK_TARGET), Err(e) if e.code().0 == MISSING)
}

const fn reason(code: i32) -> Unreadable {
    match code {
        MISSING => Unreadable::NotFound,
        DENIED => Unreadable::PermissionDenied,
        _ => Unreadable::Error,
    }
}

#[cfg(test)]
mod tests {
    use windows_registry::CURRENT_USER;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{
        DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    };
    use windows_sys::Win32::System::Registry::{
        KEY_ALL_ACCESS, KEY_CREATE_LINK, KEY_CREATE_SUB_KEY, KEY_SET_VALUE, RegDeleteKeyW,
        RegSetKeySecurity,
    };

    use super::*;
    use crate::acl::process_user;

    /// An empty key of this account's, gone at the end of its test.
    struct TestKey {
        path: String,
        key: Key,
    }

    impl TestKey {
        fn new(name: &str) -> Self {
            let path = format!(r"Software\hyperi-agent-{name}-{}", std::process::id());
            let mut options = CURRENT_USER.options();
            let key = options.create().access(KEY_ALL_ACCESS).open(&path);
            Self {
                path,
                key: key.unwrap(),
            }
        }

        /// Gives the key to Administrators, with `entries` in SDDL as its DACL.
        fn allow(&self, entries: &str) {
            let sddl = format!("O:BAD:P{entries}");
            let sddl: Vec<u16> = sddl.encode_utf16().chain(Some(0)).collect();
            let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
            #[allow(unsafe_code)]
            // SAFETY: sddl is NUL-terminated, the first call fills descriptor, the key is open,
            // and descriptor is freed once.
            let status = unsafe {
                let ok = ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl.as_ptr(),
                    SDDL_REVISION_1,
                    &raw mut descriptor,
                    ptr::null_mut(),
                );
                assert_ne!(ok, 0, "{entries}");
                let parts = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
                let status = RegSetKeySecurity(self.key.as_raw(), parts, descriptor);
                LocalFree(descriptor);
                status
            };
            assert_eq!(status, 0, "{entries}");
        }
    }

    impl Drop for TestKey {
        fn drop(&mut self) {
            self.allow("(A;;KA;;;WD)");
            let path: Vec<u16> = self.path.encode_utf16().chain(Some(0)).collect();
            #[allow(unsafe_code)]
            // SAFETY: path is NUL-terminated.
            let status = unsafe { RegDeleteKeyW(CURRENT_USER.as_raw(), path.as_ptr()) };
            assert_eq!(status, 0, "{} is left", self.path);
        }
    }

    #[test]
    fn the_right_to_make_a_link_in_a_key_changes_no_value_of_it() {
        let test = TestKey::new("link");
        test.key.set_string("DisplayVersion", "1").unwrap();
        let own = process_user().unwrap();
        test.allow(&format!("(A;;{:#x};;;{own})", KEY_READ | KEY_CREATE_LINK));
        let open = |access| CURRENT_USER.options().access(access).open(&test.path);
        assert_eq!(open(KEY_SET_VALUE).unwrap_err().code().0, DENIED);
        let link = open(KEY_CREATE_LINK).unwrap();
        let set = link.set_string("DisplayVersion", "2");
        assert_eq!(set.unwrap_err().code().0, DENIED);
        let read = CURRENT_USER.open(&test.path).unwrap();
        assert_eq!(read.get_string("DisplayVersion").unwrap(), "1");
    }

    #[test]
    fn an_entry_for_whoever_makes_a_key_gives_an_account_no_right() {
        let test = TestKey::new("creator");
        let own = process_user().unwrap();
        test.allow(&format!("(A;;KR;;;{own})(A;;KA;;;CO)"));
        let open = |access| CURRENT_USER.options().access(access).open(&test.path);
        open(KEY_READ).unwrap();
        for access in [KEY_SET_VALUE, KEY_CREATE_SUB_KEY] {
            assert_eq!(open(access).unwrap_err().code().0, DENIED, "{access:#x}");
        }
        for (entries, trusted) in [
            ("(A;;KA;;;BA)(A;;KA;;;CO)", true),
            ("(A;;KA;;;BA)(A;;KA;;;CO)(A;;DCLC;;;WD)", false),
        ] {
            test.allow(entries);
            let told = check_key(test.key.as_raw(), "test", None, false);
            assert_eq!(told.is_ok(), trusted, "{entries} {told:?}");
        }
    }

    #[test]
    fn everyone_may_make_a_link_in_a_programs_own_key_alone() {
        for (path, expected) in [
            (format!(r"{}\{{1}}", UNINSTALL[0]), true),
            (format!(r"{}\{{1}}", UNINSTALL[1].to_lowercase()), true),
            (UNINSTALL[0].to_owned(), false),
            (format!(r"{}\{{1}}\x", UNINSTALL[0]), false),
            (format!(r"{}Other\{{1}}", UNINSTALL[0]), false),
            (r"SOFTWARE\Microsoft\OLE".to_owned(), false),
            ("SOFTWARE".to_owned(), false),
        ] {
            assert_eq!(is_program(&path), expected, "{path}");
        }
        let test = TestKey::new("rights");
        // (what everyone may do, whether the key's values alone count, trusted).
        for (rights, values_alone, trusted) in [
            (KEY_READ | KEY_CREATE_LINK, true, true),
            (KEY_READ | KEY_CREATE_LINK | KEY_SET_VALUE, true, false),
            (KEY_READ | KEY_CREATE_LINK, false, false),
            (KEY_READ, false, true),
        ] {
            test.allow(&format!("(A;;KA;;;BA)(A;;{rights:#x};;;WD)"));
            let told = check_key(test.key.as_raw(), "test", None, values_alone);
            assert_eq!(told.is_ok(), trusted, "{rights:#x} {told:?}");
        }
    }

    #[test]
    fn one_more_account_is_trusted_on_the_keys_stock_windows_lets_it_write() {
        let below = format!(r"{}\{{1}}", UNINSTALL[0]);
        let beside = format!("{}Other", UNINSTALL[0]);
        // (key, `TSUserEnabled`, the account).
        for (path, enabled, account) in [
            (UNINSTALL[0], Some(0), Some(TERMINAL_USERS)),
            (UNINSTALL[1], Some(0), Some(TERMINAL_USERS)),
            (&below, Some(0), Some(TERMINAL_USERS)),
            (UNINSTALL[0], Some(1), None),
            (UNINSTALL[0], None, None),
            (&beside, Some(0), None),
            (r"SOFTWARE\Microsoft\Windows\CurrentVersion", Some(0), None),
            ("SOFTWARE", Some(0), None),
            (TERMINAL_SERVER, Some(0), None),
            (&VERSION.to_ascii_uppercase(), None, Some(LICENSING)),
            (
                r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
                Some(0),
                None,
            ),
            (
                r"SYSTEM\CurrentControlSet\Control\Cryptography\Configuration\Local\SSL\00010002",
                None,
                Some(CRYPTO_OPERATORS),
            ),
        ] {
            assert_eq!(
                also_trusted(path, || enabled),
                account,
                "{path} {enabled:?}"
            );
        }
    }

    #[test]
    fn a_key_a_user_can_write_is_not_trusted_and_a_stock_one_is() {
        let own = CURRENT_USER.open("Software").unwrap();
        check_key(own.as_raw(), "Software", None, false).unwrap_err();
        // Windows Server lets a group beside administrators write it.
        assert!(terminal_users_enabled().is_some());
        assert_eq!(open(TERMINAL_SERVER).err(), Some(Unreadable::Untrusted));
        for missing in [
            r"SYSTEM\CurrentControlSet\Services\HyperI-none\x",
            r"SOFTWARE\HyperI-none",
            r"SYSTEM\HyperI-none",
        ] {
            assert!(open(missing).unwrap().is_none(), "{missing}");
        }
    }

    #[test]
    fn a_link_is_followed_only_from_a_key_administrators_alone_can_change() {
        // Windows makes both links: this one at each boot, and the user's when the profile loads.
        let system = LOCAL_MACHINE.open("SYSTEM").unwrap();
        assert!(is_link(&open_itself(&system, "CurrentControlSet").unwrap()));
        assert!(!is_link(&open_itself(LOCAL_MACHINE, "SYSTEM").unwrap()));
        let set = below(&system, "SYSTEM", r"SYSTEM\CurrentControlSet");
        assert!(!is_link(&set.unwrap().unwrap()));

        let own = CURRENT_USER.open("Software").unwrap();
        assert!(is_link(&open_itself(&own, "Classes").unwrap()));
        let classes = below(&own, "Software", r"Software\Classes");
        assert_eq!(classes.err(), Some(Unreadable::Untrusted));

        // A program's key is never a link, whoever made it.
        let program = format!(r"{}\CurrentControlSet", UNINSTALL[0]);
        let linked = below(&system, "SYSTEM", &program);
        assert_eq!(linked.err(), Some(Unreadable::Untrusted));
    }
}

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
use windows_registry::{Key, LOCAL_MACHINE, Type, Value};
use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA};
use windows_sys::Win32::System::Registry::{
    KEY_READ, REG_OPTION_OPEN_LINK, RegOpenKeyExW, RegQueryValueExW,
};

use crate::acl::check_key;

/// `ERROR_FILE_NOT_FOUND` and `ERROR_ACCESS_DENIED`, as an `HRESULT`.
const MISSING: i32 = 0x8007_0002_u32.cast_signed();
const DENIED: i32 = 0x8007_0005_u32.cast_signed();
/// Most bytes read of one value.
const MAX_VALUE: u32 = 256 << 10;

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
fn also_trusted(path: &str, user_enabled: impl FnOnce() -> Option<u32>) -> Option<&'static str> {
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
fn terminal_users_enabled() -> Option<u32> {
    let also = |at: &str| (at == TERMINAL_SERVER).then_some(TERMINAL_MANAGERS);
    let key = open_with(TERMINAL_SERVER, also).ok()??;
    match value_in(&key, "TSUserEnabled") {
        Ok(Some(Data::Number(number))) => Some(number),
        _ => None,
    }
}

/// What a registry value holds.
#[derive(Debug, PartialEq, Eq)]
pub enum Data {
    /// A `DWORD`.
    Number(u32),
    /// A `QWORD`.
    Long(u64),
    /// A text, with no variable in it expanded.
    Text(String),
    /// A list of texts, which can be set to none.
    Texts(Vec<String>),
}

/// The value `name` of the key at `path`, or None where either is not there.
pub fn value(path: &str, name: &str) -> Result<Option<Data>, Unreadable> {
    open(path)?.map_or(Ok(None), |key| value_in(&key, name))
}

/// The value `name` of `key`, from [`open`], or None where it is not there. Its type and content
/// come from one read.
pub fn value_in(key: &Key, name: &str) -> Result<Option<Data>, Unreadable> {
    let name: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
    let mut bytes = vec![0; MAX_VALUE as usize];
    let (mut kind, mut length) = (0, MAX_VALUE);
    #[allow(unsafe_code)]
    // SAFETY: the key is open, name is NUL-terminated, and bytes holds `length` bytes.
    let status = unsafe {
        RegQueryValueExW(
            key.as_raw(),
            name.as_ptr(),
            ptr::null(),
            &raw mut kind,
            bytes.as_mut_ptr(),
            &raw mut length,
        )
    };
    match status {
        0 => {}
        ERROR_FILE_NOT_FOUND => return Ok(None),
        ERROR_MORE_DATA => return Err(Unreadable::TooLarge),
        status => return Err(reason(result(status))),
    }
    bytes.truncate(length as usize);
    let is_text = !matches!(Type::from(kind), Type::U32 | Type::U64);
    if is_text && bytes.len() % 2 != 0 {
        return Err(Unreadable::Error);
    }
    let mut value = Value::from(&*bytes);
    let kind = Type::from(kind);
    value.set_ty(kind);
    let data = match kind {
        Type::U32 => u32::try_from(value).map(Data::Number),
        Type::U64 => u64::try_from(value).map(Data::Long),
        Type::String | Type::ExpandString => String::try_from(value).map(Data::Text),
        Type::MultiString => Vec::try_from(value).map(Data::Texts),
        Type::Bytes | Type::Other(_) => return Err(Unreadable::Error),
    };
    match data {
        // A program that takes the text to its first NUL sees less of it.
        Ok(Data::Text(text)) if text.contains('\0') => Err(Unreadable::Error),
        data => data.map(Some).map_err(|_| Unreadable::Error),
    }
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
        return Err(result(status));
    }
    #[allow(unsafe_code)]
    // SAFETY: the call opened key, and nothing else closes it.
    Ok(unsafe { Key::from_raw(key) })
}

/// A Win32 error as an `HRESULT`.
const fn result(status: u32) -> i32 {
    (0x8007_0000 | status).cast_signed()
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
        RegSetKeySecurity, RegSetValueExW,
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
            assert_eq!(self.set_dacl(entries), 0, "{entries}");
        }

        /// The error of the call that sets it, or `u32::MAX` where `entries` is no SDDL.
        fn set_dacl(&self, entries: &str) -> u32 {
            let sddl = format!("O:BAD:P{entries}");
            let sddl: Vec<u16> = sddl.encode_utf16().chain(Some(0)).collect();
            let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
            #[allow(unsafe_code)]
            // SAFETY: sddl is NUL-terminated, the first call fills descriptor, the key is open,
            // and descriptor is freed once.
            unsafe {
                let ok = ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl.as_ptr(),
                    SDDL_REVISION_1,
                    &raw mut descriptor,
                    ptr::null_mut(),
                );
                if ok == 0 {
                    return u32::MAX;
                }
                let parts = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
                let status = RegSetKeySecurity(self.key.as_raw(), parts, descriptor);
                LocalFree(descriptor);
                status
            }
        }
    }

    impl Drop for TestKey {
        fn drop(&mut self) {
            // A key whose DACL this account can't set is still tried below.
            let _ = self.set_dacl("(A;;KA;;;WD)");
            let path: Vec<u16> = self.path.encode_utf16().chain(Some(0)).collect();
            #[allow(unsafe_code)]
            // SAFETY: path is NUL-terminated.
            let status = unsafe { RegDeleteKeyW(CURRENT_USER.as_raw(), path.as_ptr()) };
            let is_fine = status == 0 || std::thread::panicking();
            assert!(is_fine, "{} is left: {status}", self.path);
        }
    }

    #[test]
    fn a_value_is_read_by_its_type_and_never_past_the_limit() {
        let test = TestKey::new("types");
        let wide =
            |text: &str| -> Vec<u8> { text.encode_utf16().flat_map(u16::to_le_bytes).collect() };
        let told = |text: &str| Ok(Data::Text(text.to_owned()));
        let most = "a".repeat(MAX_VALUE as usize / 2 - 1);
        for (kind, bytes, expected) in [
            (Type::U32, vec![1, 0, 0, 0], Ok(Data::Number(1))),
            (Type::U32, vec![1], Err(Unreadable::Error)),
            (Type::U64, vec![0; 8], Ok(Data::Long(0))),
            (Type::String, wide("a,b\0"), told("a,b")),
            (Type::ExpandString, wide("%a%\0"), told("%a%")),
            (Type::String, wide(&format!("{most}\0")), told(&most)),
            (
                Type::String,
                wide(&format!("{most}a\0")),
                Err(Unreadable::TooLarge),
            ),
            (
                Type::MultiString,
                wide("a\0b\0\0"),
                Ok(Data::Texts(vec!["a".to_owned(), "b".to_owned()])),
            ),
            (Type::MultiString, wide("\0"), Ok(Data::Texts(Vec::new()))),
            (Type::MultiString, wide("a"), Err(Unreadable::Error)),
            (Type::Bytes, vec![1], Err(Unreadable::Error)),
        ] {
            let length = u32::try_from(bytes.len()).unwrap();
            #[allow(unsafe_code)]
            // SAFETY: the key is open, the name is NUL-terminated, and bytes holds `length` bytes.
            let status = unsafe {
                let name = [u16::from(b'x'), 0];
                let key = test.key.as_raw();
                RegSetValueExW(key, name.as_ptr(), 0, kind.into(), bytes.as_ptr(), length)
            };
            assert_eq!(status, 0, "{kind:?}");
            let read = value_in(&test.key, "x");
            assert_eq!(read, expected.map(Some), "{kind:?} {length}");
        }
        assert_eq!(value_in(&test.key, "none"), Ok(None));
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

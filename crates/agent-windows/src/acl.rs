// Project:   hyperi-agent
// File:      crates/agent-windows/src/acl.rs
// Purpose:   Refuses a file the config names when others can change it, or read a secret
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Refuses a file the config names when anyone but SYSTEM, Administrators, `TrustedInstaller`
//! and the agent's own account can change it, or a folder above it.
//!
//! The Windows half of `agent_core::secret`'s trust check. A file nobody else can change, in
//! folders nobody else can empty, cannot be swapped between the check and the read. A link on
//! the way is held to the same rule as the folders, and so are the folders above its target.

use std::fs::OpenOptions;
use std::io::ErrorKind;
use std::mem::MaybeUninit;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Component, Path, PathBuf, Prefix};
use std::ptr;

use agent_core::secret::{Distrust, Readers, Untrusted, follow};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, GetNamedSecurityInfoW, GetSecurityInfo, SE_FILE_OBJECT,
    SE_KERNEL_OBJECT, SE_OBJECT_TYPE, SE_REGISTRY_KEY,
};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_SIZE_INFORMATION, AclSizeInformation,
    DACL_SECURITY_INFORMATION, GetAce, GetAclInformation, GetTokenInformation, LookupAccountNameW,
    OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SID_NAME_USE, TOKEN_QUERY, TOKEN_USER,
    TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{FILE_GENERIC_READ, GetDriveTypeW};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows_sys::Win32::System::WindowsProgramming::DRIVE_REMOTE;

use crate::links::wide_path;
use crate::service::SERVICE_NAME;

const FILE_READ_DATA: u32 = 0x1;
const FILE_WRITE_DATA: u32 = 0x2;
const FILE_APPEND_DATA: u32 = 0x4;
const FILE_DELETE_CHILD: u32 = 0x40;
const FILE_WRITE_ATTRIBUTES: u32 = 0x100;
const DELETE: u32 = 0x1_0000;
const READ_CONTROL: u32 = 0x2_0000;
const WRITE_DAC: u32 = 0x4_0000;
const WRITE_OWNER: u32 = 0x8_0000;
const GENERIC_ALL: u32 = 0x1000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const GENERIC_READ: u32 = 0x8000_0000;

/// Rights that change a file or its ACL.
const CHANGES_FILE: u32 = FILE_WRITE_DATA
    | FILE_APPEND_DATA
    | DELETE
    | WRITE_DAC
    | WRITE_OWNER
    | GENERIC_ALL
    | GENERIC_WRITE;
/// Rights that change a registry key: its values, the keys in it, or its ACL. The first two are
/// the bits of [`FILE_WRITE_DATA`] and [`FILE_APPEND_DATA`].
const CHANGES_KEY: u32 = CHANGES_FILE | KEY_CREATE_LINK;
/// Makes a link in a key, and changes none of its values.
const KEY_CREATE_LINK: u32 = 0x20;
/// Stands for whoever makes a key in this one, whose own SID that key then has. No account has it.
const CREATOR_OWNER: &str = "S-1-3-0";
/// Rights on a folder that let what is in it be deleted or renamed away.
const EMPTIES_FOLDER: u32 = FILE_DELETE_CHILD | DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_ALL;
const READS: u32 = FILE_READ_DATA | GENERIC_READ | GENERIC_ALL;
/// Rights on a link that let it be pointed elsewhere, or removed and made again.
const CHANGES_LINK: u32 = EMPTIES_FOLDER | FILE_WRITE_DATA | FILE_WRITE_ATTRIBUTES | GENERIC_WRITE;

/// Opens a link itself rather than its target.
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
/// Lets a folder be opened as a handle.
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;

const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
const ACCESS_ALLOWED_CALLBACK_ACE_TYPE: u8 = 9;
/// The compound, object and callback-object allow entries, whose layout this check does not
/// read, so a DACL holding one is refused.
const UNREADABLE_ALLOW_ACE_TYPES: [u8; 3] = [4, 5, 11];
const INHERIT_ONLY_ACE: u8 = 0x8;

/// Stands for whoever owns the object, which [`Descriptor::refuse`] checks on its own.
const OWNER_RIGHTS: &str = "S-1-3-4";
const SYSTEM: &str = "S-1-5-18";
const ADMINISTRATORS: &str = "S-1-5-32-544";
const TRUSTED_INSTALLER: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

/// Checks `path` and every folder above it.
///
/// A key or credential (`OwnerOnly`) must also be unreadable by others. A symbolic link or
/// junction as the file is refused, as the call that reads the ACL would follow it to another
/// file's. A link as a folder must be one nobody else can repoint, and the folders above where
/// the path leads are checked as well.
///
/// # Errors
///
/// Names the account and the right that fail the check, or the call that could not be made.
pub fn check(path: &Path, readers: Readers) -> Result<(), String> {
    let own = process_user()?;
    let service = service_account();
    check_trusting(path, readers, &|sid| {
        is_trusted(sid, &own, service.as_deref())
    })
    .map_err(|failed| failed.detail)
}

/// [`check`] with the agent's own account and the service's left out, so an administrator alone
/// can change `path` or a folder above it.
///
/// # Errors
///
/// As [`check`].
pub fn check_admin_only(path: &Path) -> Result<(), Untrusted> {
    check_trusting(path, Readers::Anyone, &|sid| is_trusted(sid, SYSTEM, None))
}

/// Whether an administrator alone can repoint each folder link above `path`, which is on no
/// share, and each link those lead to. Nothing is asked of `path` itself.
///
/// # Errors
///
/// As [`check`].
pub(crate) fn check_way_to(path: &Path) -> Result<(), Untrusted> {
    path.parent().map_or(Ok(()), check_way_through)
}

/// [`check_way_to`] with `path` itself followed too, where it is a link.
///
/// # Errors
///
/// As [`check`].
pub(crate) fn check_way_through(path: &Path) -> Result<(), Untrusted> {
    let trusted = |sid: &str| is_trusted(sid, SYSTEM, None);
    let local = |path: &Path| {
        let is_shared = is_on_share(path, drive_type);
        let shared = || writable(format!("{}: is on a share", path.display()));
        (!is_shared).then_some(()).ok_or_else(shared)
    };
    check_links(path, &trusted, local).map(|_| ())
}

/// Whether `path` is on a share, by its name or by a letter whose drive type `drive_type` gives.
fn is_on_share(path: &Path, drive_type: impl Fn(u8) -> u32) -> bool {
    let Some(Component::Prefix(prefix)) = path.components().next() else {
        return false;
    };
    match prefix.kind() {
        Prefix::UNC(..) | Prefix::VerbatimUNC(..) => true,
        Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) => drive_type(letter) == DRIVE_REMOTE,
        Prefix::Verbatim(_) | Prefix::DeviceNS(_) => false,
    }
}

/// What Windows has at the drive `letter`, which it tells without asking a server.
fn drive_type(letter: u8) -> u32 {
    let root = [letter, b':', b'\\', 0].map(u16::from);
    #[allow(unsafe_code, reason = "calls Windows")]
    // SAFETY: root is NUL-terminated.
    unsafe {
        GetDriveTypeW(root.as_ptr())
    }
}

/// Whether every local user can read the file at `path`, by the groups they are all in.
///
/// # Errors
///
/// The call that could not be made.
pub(crate) fn every_user_reads(path: &Path) -> Result<bool, String> {
    Descriptor::of(path).map(|descriptor| descriptor.every_user_reads())
}

/// The SID of the account that owns the file at `path`.
///
/// # Errors
///
/// The call that could not be made.
pub(crate) fn owner(path: &Path) -> Result<String, String> {
    Descriptor::of(path).map(|descriptor| descriptor.owner)
}

/// Whether an administrator alone can change the open registry key `key`, at `path`, or the
/// account `also` as well. With `values_alone` anyone may make a link in it.
///
/// # Errors
///
/// Names the account and the right that fail the check, or the call that could not be made.
pub(crate) fn check_key(
    key: HANDLE,
    path: &str,
    also: Option<&str>,
    values_alone: bool,
) -> Result<(), String> {
    let rights = if values_alone {
        CHANGES_KEY & !KEY_CREATE_LINK
    } else {
        CHANGES_KEY
    };
    Descriptor::of_handle(key, SE_REGISTRY_KEY, Path::new(path))?
        .refuse(
            rights,
            &|sid| sid == CREATOR_OWNER || is_trusted(sid, SYSTEM, also),
            "change",
        )
        .map_err(|e| format!("{path}: {e}"))
}

fn check_trusting(
    path: &Path,
    readers: Readers,
    trusted: &dyn Fn(&str) -> bool,
) -> Result<(), Untrusted> {
    // A relative path names none of the folders above where it starts.
    let path = &std::path::absolute(path)
        .map_err(|e| format!("{}: has no full path: {e}", path.display()))?;
    let mut folders = folders_above(path);
    let folder = path.parent();
    let linked = folder.map_or(Ok(false), |folder| check_links(folder, trusted, |_| Ok(())))?;
    let named = std::fs::symlink_metadata(path)
        .map_err(|e| format!("{}: cannot be examined: {e}", path.display()))?;
    if named.file_type().is_symlink() {
        return Err(Untrusted {
            why: Distrust::Link,
            detail: format!("{}: is a link", path.display()),
        });
    }
    let file = Descriptor::of(path)?;
    file.refuse(CHANGES_FILE, trusted, "change")
        .map_err(writable)?;
    if readers == Readers::OwnerOnly {
        file.refuse(READS, trusted, "read").map_err(writable)?;
    }
    if linked {
        let resolved = std::fs::canonicalize(path)
            .map_err(|e| format!("{}: cannot be resolved: {e}", path.display()))?;
        folders.extend(folders_above(&resolved));
    }
    for folder in &folders {
        Descriptor::of(folder)?
            .refuse(EMPTIES_FOLDER, trusted, "delete or rename what is in")
            .map_err(|e| writable(format!("{}: {e}", folder.display())))?;
    }
    Ok(())
}

const fn writable(detail: String) -> Untrusted {
    Untrusted {
        why: Distrust::Writable,
        detail,
    }
}

/// Why the way along a path's links ended early.
enum Ended {
    /// The next part isn't there.
    Missing,
    Refused(Untrusted),
}

impl From<std::io::Error> for Ended {
    fn from(error: std::io::Error) -> Self {
        match error.kind() {
            ErrorKind::NotFound => Self::Missing,
            _ => Self::Refused(error.into()),
        }
    }
}

/// Whether there is a link on the way to `path`, each of which `trusted` accounts alone can
/// repoint, up to the first part that isn't there. `place` is asked of each path on the way.
///
/// A link is checked before anything looks through it, because looking through one to a share
/// signs in to that share.
fn check_links(
    path: &Path,
    trusted: &dyn Fn(&str) -> bool,
    place: impl Fn(&Path) -> Result<(), Untrusted>,
) -> Result<bool, Untrusted> {
    let mut linked = false;
    let check = |at: &Path| {
        place(at)
            .and_then(|()| check_link(at, trusted))
            .map(|found| linked |= found)
            .map_err(Ended::Refused)
    };
    match follow(path, check) {
        Err(Ended::Refused(why)) => Err(why),
        Ok(_) | Err(Ended::Missing) => Ok(linked),
    }
}

/// Whether `path` or a folder above it is a link, the one nearest the root checked.
fn check_link(path: &Path, trusted: &dyn Fn(&str) -> bool) -> Result<bool, Untrusted> {
    let mut parts = folders_above(path);
    parts.insert(0, path.to_path_buf());
    for part in parts.iter().rev() {
        let about = match std::fs::symlink_metadata(part) {
            Err(e) if e.kind() == ErrorKind::NotFound => break,
            about => about.map_err(|e| format!("{}: cannot be examined: {e}", part.display()))?,
        };
        if about.file_type().is_symlink() {
            Descriptor::of_link(part)?
                .refuse(CHANGES_LINK, trusted, "repoint")
                .map_err(|e| writable(format!("{}: a link, and {e}", part.display())))?;
            return Ok(true);
        }
    }
    Ok(false)
}

fn folders_above(path: &Path) -> Vec<PathBuf> {
    path.ancestors()
        .skip(1)
        .filter(|f| !f.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .collect()
}

/// Refuses a kernel object, such as the tap's pipe, that an untrusted account owns.
///
/// SYSTEM, Administrators, `TrustedInstaller`, this process's account and the service's are
/// trusted, so a pipe another user made first while the agent was stopped is not read from.
///
/// # Errors
///
/// Names the owner, or the call that could not be made.
pub fn check_owner(object: &impl AsRawHandle) -> Result<(), String> {
    let mut owner: PSID = ptr::null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
    #[allow(unsafe_code)]
    // SAFETY: the handle is live for the borrow, and every out pointer is a local the call fills.
    let status = unsafe {
        GetSecurityInfo(
            object.as_raw_handle(),
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &raw mut owner,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &raw mut descriptor,
        )
    };
    if status != 0 {
        return Err(format!("reading its owner failed with error {status}"));
    }
    let owner = sid_string(owner);
    #[allow(unsafe_code)]
    // SAFETY: the descriptor came from GetSecurityInfo, which says to free it so.
    unsafe {
        LocalFree(descriptor);
    }
    let owner = owner?;
    is_trusted(&owner, &process_user()?, service_account().as_deref()).ok_or_else(|| {
        format!("its owner {owner} is neither the agent's account nor an administrator")
    })
}

/// Whether `sid` is one of the accounts [`check`] trusts.
pub(crate) fn trusted_account(sid: &str) -> Result<bool, String> {
    Ok(is_trusted(
        sid,
        &process_user()?,
        service_account().as_deref(),
    ))
}

/// SYSTEM, Administrators, `TrustedInstaller`, the account this process runs as and the
/// service's own account, which an administrator running `validate` is not.
fn is_trusted(sid: &str, own: &str, service: Option<&str>) -> bool {
    [SYSTEM, ADMINISTRATORS, TRUSTED_INSTALLER, own].contains(&sid) || service == Some(sid)
}

/// An object's owner and the entries of its DACL.
struct Descriptor {
    owner: String,
    /// `None` for a null DACL, which allows everyone everything.
    entries: Option<Vec<Entry>>,
}

/// An entry of a DACL that applies to the object itself.
pub(crate) struct Entry {
    kind: u8,
    mask: u32,
    /// Empty but for an allow entry.
    pub(crate) sid: String,
}

impl Entry {
    /// Whether it allows its account anything, on a condition or not.
    const fn allows(&self) -> bool {
        matches!(
            self.kind,
            ACCESS_ALLOWED_ACE_TYPE | ACCESS_ALLOWED_CALLBACK_ACE_TYPE
        )
    }
}

impl Descriptor {
    /// What `path` leads to, a link on the way followed.
    fn of(path: &Path) -> Result<Self, String> {
        let wide = wide_path(path);
        let mut owner: PSID = ptr::null_mut();
        let mut dacl: *mut ACL = ptr::null_mut();
        let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
        #[allow(unsafe_code)]
        // SAFETY: wide is NUL-terminated, and every out pointer is a local the call fills.
        let status = unsafe {
            GetNamedSecurityInfoW(
                wide.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &raw mut owner,
                ptr::null_mut(),
                &raw mut dacl,
                ptr::null_mut(),
                &raw mut descriptor,
            )
        };
        Self::read(path, status, owner, dacl, descriptor)
    }

    /// The link at `path` itself, not what it points to.
    fn of_link(path: &Path) -> Result<Self, String> {
        let link = OpenOptions::new()
            .access_mode(READ_CONTROL)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)
            .map_err(|e| format!("{}: the link cannot be opened: {e}", path.display()))?;
        Self::of_handle(link.as_raw_handle(), SE_FILE_OBJECT, path)
    }

    /// The object `handle` has open for `READ_CONTROL`, which `path` names in an error.
    fn of_handle(handle: HANDLE, kind: SE_OBJECT_TYPE, path: &Path) -> Result<Self, String> {
        let mut owner: PSID = ptr::null_mut();
        let mut dacl: *mut ACL = ptr::null_mut();
        let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
        #[allow(unsafe_code)]
        // SAFETY: the caller has the handle open, and every out pointer is a local the call
        // fills.
        let status = unsafe {
            GetSecurityInfo(
                handle,
                kind,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &raw mut owner,
                ptr::null_mut(),
                &raw mut dacl,
                ptr::null_mut(),
                &raw mut descriptor,
            )
        };
        Self::read(path, status, owner, dacl, descriptor)
    }

    /// The owner and DACL a security call returned, its descriptor freed.
    fn read(
        path: &Path,
        status: u32,
        owner: PSID,
        dacl: *mut ACL,
        descriptor: PSECURITY_DESCRIPTOR,
    ) -> Result<Self, String> {
        if status != 0 {
            return Err(format!(
                "{}: reading its ACL failed with error {status}",
                path.display()
            ));
        }
        // Owner and DACL point into the descriptor, so both are read before it is freed.
        let read = sid_string(owner).and_then(|owner| {
            let entries = if dacl.is_null() {
                None
            } else {
                Some(entries(dacl)?)
            };
            Ok(Self { owner, entries })
        });
        #[allow(unsafe_code)]
        // SAFETY: the descriptor came from GetNamedSecurityInfoW or GetSecurityInfo, which say
        // to free it so.
        unsafe {
            LocalFree(descriptor);
        }
        read
    }

    /// Whether the entries for the groups every user is in give the whole right to read with no
    /// condition, and none takes a part of it from anyone.
    fn every_user_reads(&self) -> bool {
        /// Everyone, Authenticated Users and Users.
        const ALL: [&str; 3] = ["S-1-1-0", "S-1-5-11", "S-1-5-32-545"];
        let is_for_all = |entry: &&Entry| {
            entry.kind == ACCESS_ALLOWED_ACE_TYPE && ALL.contains(&entry.sid.as_str())
        };
        let takes =
            |entry: &Entry| !entry.allows() && entry.mask & (FILE_GENERIC_READ | READS) != 0;
        self.entries.as_ref().is_none_or(|entries| {
            let given = entries.iter().filter(is_for_all);
            let given = given.fold(0, |all, entry| all | entry.mask);
            given & FILE_GENERIC_READ == FILE_GENERIC_READ && !entries.iter().any(takes)
        })
    }

    fn refuse(
        &self,
        rights: u32,
        trusted: &dyn Fn(&str) -> bool,
        what: &str,
    ) -> Result<(), String> {
        if !trusted(&self.owner) {
            return Err(format!(
                "its owner {} can change its ACL",
                account(&self.owner)
            ));
        }
        let Some(entries) = &self.entries else {
            return Err("it has no ACL, so everyone may change it".into());
        };
        entries
            .iter()
            .filter(|entry| entry.allows() && entry.mask & rights != 0)
            .find(|entry| entry.sid != OWNER_RIGHTS && !trusted(&entry.sid))
            .map_or(Ok(()), |Entry { sid, mask, .. }| {
                Err(format!(
                    "{} may {what} it ({})",
                    account(sid),
                    rights_named(mask & rights)
                ))
            })
    }
}

/// A SID as a reader knows it: a well-known group by its English name with the SID beside it,
/// as the names `LookupAccountSidW` returns are localised. Any other SID as it is.
fn account(sid: &str) -> String {
    let name = match sid {
        "S-1-1-0" => "Everyone",
        "S-1-3-0" => "CREATOR OWNER",
        "S-1-5-4" => "INTERACTIVE",
        "S-1-5-7" => "ANONYMOUS LOGON",
        "S-1-5-11" => "Authenticated Users",
        "S-1-5-32-545" => "Users",
        "S-1-5-32-546" => "Guests",
        "S-1-5-32-547" => "Power Users",
        _ => return sid.to_owned(),
    };
    format!("{name} ({sid})")
}

/// An access mask as the rights in it that the check cares about, in words.
fn rights_named(mask: u32) -> String {
    const NAMED: [(u32, &str); 11] = [
        (GENERIC_ALL, "full control"),
        (GENERIC_WRITE, "write"),
        (GENERIC_READ, "read"),
        (FILE_READ_DATA, "read data"),
        (FILE_WRITE_DATA, "write data"),
        (FILE_APPEND_DATA, "append data"),
        (FILE_DELETE_CHILD, "delete what is in it"),
        (FILE_WRITE_ATTRIBUTES, "write attributes"),
        (DELETE, "delete"),
        (WRITE_DAC, "change permissions"),
        (WRITE_OWNER, "take ownership"),
    ];
    let words: Vec<&str> = NAMED
        .iter()
        .filter(|(bit, _)| mask & bit != 0)
        .map(|(_, word)| *word)
        .collect();
    if words.is_empty() {
        format!("rights {mask:#x}")
    } else {
        words.join(", ")
    }
}

/// Every entry that applies to the object itself, conditional ones included.
pub(crate) fn entries(dacl: *mut ACL) -> Result<Vec<Entry>, String> {
    let mut size = ACL_SIZE_INFORMATION {
        AceCount: 0,
        AclBytesInUse: 0,
        AclBytesFree: 0,
    };
    #[allow(unsafe_code)]
    // SAFETY: dacl is a valid ACL inside a live descriptor and size is the struct it asks for.
    let ok = unsafe {
        GetAclInformation(
            dacl,
            (&raw mut size).cast(),
            u32::try_from(size_of::<ACL_SIZE_INFORMATION>()).unwrap_or(u32::MAX),
            AclSizeInformation,
        )
    };
    if ok == 0 {
        return Err("reading the ACL's size failed".into());
    }
    let mut entries = Vec::new();
    for index in 0..size.AceCount {
        let mut ace = MaybeUninit::<*mut core::ffi::c_void>::uninit();
        #[allow(unsafe_code)]
        // SAFETY: index is below the ACL's own count.
        let ok = unsafe { GetAce(dacl, index, ace.as_mut_ptr()) };
        if ok == 0 {
            return Err(format!("reading ACL entry {index} failed"));
        }
        #[allow(unsafe_code)]
        // SAFETY: GetAce wrote the pointer, as it returned non-zero.
        let ace = unsafe { ace.assume_init() };
        #[allow(unsafe_code)]
        // SAFETY: every ACE starts with an ACE_HEADER.
        let header = unsafe { *ace.cast::<ACE_HEADER>() };
        if header.AceFlags & INHERIT_ONLY_ACE != 0 {
            continue;
        }
        if UNREADABLE_ALLOW_ACE_TYPES.contains(&header.AceType) {
            return Err(format!(
                "ACL entry {index} is an allow entry of type {}, which this check cannot read",
                header.AceType
            ));
        }
        let ace = ace.cast::<ACCESS_ALLOWED_ACE>();
        let mut entry = Entry {
            kind: header.AceType,
            #[allow(unsafe_code)]
            // SAFETY: every ACE has its mask straight after its header.
            mask: unsafe { (*ace).Mask },
            sid: String::new(),
        };
        if entry.allows() {
            // Both allow types share ACCESS_ALLOWED_ACE's layout up to the SID.
            #[allow(unsafe_code)]
            // SAFETY: the type was checked above, and the SID starts at SidStart.
            let sid = unsafe { (&raw mut (*ace).SidStart).cast() };
            entry.sid = sid_string(sid)?;
        }
        entries.push(entry);
    }
    Ok(entries)
}

pub(crate) fn sid_string(sid: PSID) -> Result<String, String> {
    let mut text: *mut u16 = ptr::null_mut();
    #[allow(unsafe_code)]
    // SAFETY: sid points at a valid SID, and text is a local the call fills.
    let ok = unsafe { ConvertSidToStringSidW(sid, &raw mut text) };
    if ok == 0 {
        return Err("a SID could not be read".into());
    }
    #[allow(unsafe_code)]
    // SAFETY: text is NUL-terminated and freed once, here, as the call's documentation says.
    let string = unsafe {
        let mut len = 0;
        while *text.add(len) != 0 {
            len += 1;
        }
        let string = String::from_utf16_lossy(std::slice::from_raw_parts(text, len));
        LocalFree(text.cast());
        string
    };
    Ok(string)
}

/// The SID of the account this process runs as: the service's own account under the service,
/// or the user who ran a command such as `validate`.
pub(crate) fn process_user() -> Result<String, String> {
    let mut token: HANDLE = ptr::null_mut();
    #[allow(unsafe_code)]
    // SAFETY: GetCurrentProcess is a pseudo handle, and token is a local the call fills.
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) };
    if ok == 0 {
        return Err("opening the agent's own token failed".into());
    }
    let mut needed = 0u32;
    #[allow(unsafe_code)]
    // SAFETY: a null buffer of length 0 asks for the size.
    unsafe {
        GetTokenInformation(token, TokenUser, ptr::null_mut(), 0, &raw mut needed);
    }
    // u64 elements keep the buffer aligned for TOKEN_USER.
    let mut buffer = vec![0u64; usize::try_from(needed).unwrap_or(0).div_ceil(8)];
    #[allow(unsafe_code)]
    // SAFETY: buffer holds at least `needed` bytes.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buffer.as_mut_ptr().cast(),
            needed,
            &raw mut needed,
        )
    };
    let user = if ok == 0 {
        Err("reading the agent's own account failed".into())
    } else {
        #[allow(unsafe_code)]
        // SAFETY: the call filled buffer with a TOKEN_USER, whose SID points inside it.
        let sid = unsafe { (*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid };
        sid_string(sid)
    };
    #[allow(unsafe_code)]
    // SAFETY: token came from OpenProcessToken and is closed once.
    unsafe {
        CloseHandle(token);
    }
    user
}

/// The SID of the service's virtual account, `NT SERVICE\HyperIAgent`, which Windows derives from
/// the service name. `None` where it cannot be resolved, so only the other readers are trusted.
fn service_account() -> Option<String> {
    let name: Vec<u16> = format!("NT SERVICE\\{SERVICE_NAME}")
        .encode_utf16()
        .chain(Some(0))
        .collect();
    let mut sid_len = 0u32;
    let mut domain_len = 0u32;
    let mut kind: SID_NAME_USE = 0;
    #[allow(unsafe_code)]
    // SAFETY: null buffers of length 0 ask for the sizes.
    unsafe {
        LookupAccountNameW(
            ptr::null(),
            name.as_ptr(),
            ptr::null_mut(),
            &raw mut sid_len,
            ptr::null_mut(),
            &raw mut domain_len,
            &raw mut kind,
        );
    }
    if sid_len == 0 {
        return None;
    }
    // u64 elements keep the buffer aligned for a SID.
    let mut sid = vec![0u64; usize::try_from(sid_len).ok()?.div_ceil(8)];
    let mut domain = vec![0u16; usize::try_from(domain_len).ok()?];
    #[allow(unsafe_code)]
    // SAFETY: both buffers hold at least the sizes the first call asked for.
    let ok = unsafe {
        LookupAccountNameW(
            ptr::null(),
            name.as_ptr(),
            sid.as_mut_ptr().cast(),
            &raw mut sid_len,
            domain.as_mut_ptr(),
            &raw mut domain_len,
            &raw mut kind,
        )
    };
    if ok == 0 {
        return None;
    }
    sid_string(sid.as_mut_ptr().cast()).ok()
}

#[cfg(test)]
mod tests {
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{GetSecurityDescriptorDacl, GetSecurityDescriptorOwner};

    use super::*;

    /// The descriptor `sddl` spells.
    fn described(sddl: &str) -> Descriptor {
        let text: Vec<u16> = sddl.encode_utf16().chain(Some(0)).collect();
        let (mut descriptor, mut owner) = (ptr::null_mut(), ptr::null_mut());
        let (mut dacl, mut is_there, mut is_default) = (ptr::null_mut(), 0, 0);
        #[allow(unsafe_code, reason = "calls Windows")]
        // SAFETY: text is NUL-terminated, and every out pointer is a local a call fills.
        unsafe {
            let made = ConvertStringSecurityDescriptorToSecurityDescriptorW(
                text.as_ptr(),
                SDDL_REVISION_1,
                &raw mut descriptor,
                ptr::null_mut(),
            );
            assert_ne!(made, 0, "{sddl}");
            GetSecurityDescriptorOwner(descriptor, &raw mut owner, &raw mut is_default);
            GetSecurityDescriptorDacl(
                descriptor,
                &raw mut is_there,
                &raw mut dacl,
                &raw mut is_default,
            );
        }
        Descriptor::read(Path::new(sddl), 0, owner, dacl, descriptor).unwrap()
    }

    #[test]
    fn a_file_every_user_reads_has_the_whole_right_and_nobody_is_denied_it() {
        for (entries, expected) in [
            ("(A;;FA;;;BA)(A;;FR;;;BU)", true),
            ("(A;;FR;;;WD)", true),
            ("(A;;0x1200a9;;;AU)", true),
            ("(A;;FA;;;BA)", false),
            // The right to read the content alone, not its attributes.
            ("(A;;0x1;;;WD)", false),
            ("(A;IO;FR;;;WD)", false),
            (r#"(XA;;FR;;;WD;(@User.team == "x"))"#, false),
            (r#"(XA;;FR;;;WD;(@User.team == "x"))(A;;FR;;;BU)"#, true),
            ("(D;;FR;;;S-1-5-21-1-2-3-1001)(A;;FR;;;WD)", false),
            ("(D;;0x1;;;BG)(A;;FR;;;WD)", false),
            (r#"(XD;;FR;;;WD;(@User.team == "x"))(A;;FR;;;WD)"#, false),
            ("(D;IO;FR;;;WD)(A;;FR;;;WD)", true),
            ("(D;;0x2;;;WD)(A;;FR;;;WD)", true),
        ] {
            let file = described(&format!("O:BAD:P{entries}"));
            assert_eq!(file.every_user_reads(), expected, "{entries}");
        }
    }

    #[test]
    fn a_drive_letter_can_be_a_share() {
        let is_z_remote = |letter| if letter == b'Z' { DRIVE_REMOTE } else { 3 };
        for (path, expected) in [
            (r"Z:\app.ini", true),
            (r"\\?\Z:\app.ini", true),
            (r"C:\app.ini", false),
            (r"\\server\share\app.ini", true),
            (r"\\?\UNC\server\share\app.ini", true),
            ("app.ini", false),
        ] {
            assert_eq!(
                is_on_share(Path::new(path), is_z_remote),
                expected,
                "{path}"
            );
        }
        assert!(!is_on_share(Path::new(r"C:\"), drive_type));
    }

    #[test]
    fn stock_windows_lets_users_add_to_a_folder_above_the_config() {
        let folder = std::env::var("ProgramData").unwrap();
        let admin = |sid: &str| is_trusted(sid, SYSTEM, None);
        let refuse = |rights| {
            let folder = Descriptor::of(Path::new(&folder)).unwrap();
            folder.refuse(rights, &admin, "add to")
        };
        refuse(FILE_WRITE_DATA | FILE_APPEND_DATA).unwrap_err();
        refuse(EMPTIES_FOLDER).unwrap();
    }

    const SERVICE: &str = "S-1-5-80-3245711374-147322624-2467462954-752962561-3779156915";

    #[test]
    fn a_refusal_names_the_group_and_the_rights_in_words() {
        let cases = [
            (
                "S-1-5-11",
                0x0013_01bf,
                "Authenticated Users (S-1-5-11)",
                "read data, write data, append data, write attributes, delete",
            ),
            ("S-1-1-0", GENERIC_ALL, "Everyone (S-1-1-0)", "full control"),
            (
                "S-1-5-32-545",
                WRITE_DAC | WRITE_OWNER,
                "Users (S-1-5-32-545)",
                "change permissions, take ownership",
            ),
            (
                "S-1-5-21-1-2-3-1002",
                FILE_DELETE_CHILD,
                "S-1-5-21-1-2-3-1002",
                "delete what is in it",
            ),
            (
                "S-1-5-11",
                READ_CONTROL,
                "Authenticated Users (S-1-5-11)",
                "rights 0x20000",
            ),
        ];
        for (sid, mask, name, words) in cases {
            assert_eq!(account(sid), name, "{sid}");
            assert_eq!(rights_named(mask), words, "{mask:#x}");
        }
    }

    #[test]
    fn trusts_the_fixed_readers_and_the_two_accounts_only() {
        let own = "S-1-5-21-1-2-3-1001";
        // (sid, service SID resolved, trusted).
        let cases = [
            (SYSTEM, None, true),
            (ADMINISTRATORS, None, true),
            (TRUSTED_INSTALLER, None, true),
            (own, None, true),
            (SERVICE, Some(SERVICE), true),
            (SERVICE, None, false),
            ("S-1-5-32-545", Some(SERVICE), false),
            ("S-1-5-11", Some(SERVICE), false),
            ("S-1-1-0", Some(SERVICE), false),
            ("S-1-5-21-1-2-3-1002", Some(SERVICE), false),
        ];
        for (sid, service, expected) in cases {
            assert_eq!(is_trusted(sid, own, service), expected, "{sid} {service:?}");
        }
    }
}

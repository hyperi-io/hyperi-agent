// Project:   hyperi-agent
// File:      crates/agent-core/src/secret.rs
// Purpose:   Reads the files a config names only when nobody else can change them
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Reads the files a config names only when nobody else can change them.
//!
//! The config says where a host's logs go and which certificates to trust, so a file another
//! user can write is a way to redirect them.

use std::fs::File;
use std::path::{Component, Path, PathBuf};

/// A file that failed the trust check or could not be read.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct SecretFileError(String);

/// Who besides the owner may read a file the config names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Readers {
    /// A config, a CA bundle or a query list: anyone may read it.
    Anyone,
    /// A key or a credential: nobody else may read it.
    OwnerOnly,
}

/// A credential's contents, trailing line ending removed.
///
/// On Unix the file and every folder above it must be owned by root or the agent's own
/// user and writable by nobody else, and the file readable by nobody else. A group named
/// like the agent's user, with the agent a member, counts as the agent. A link as the
/// file is refused, and the file opened must be the one the path named when the check began.
/// Elsewhere the check [`set_file_check`] installed is applied, with nobody else able to read
/// the file, and with [`set_file_identity`] the file read must be the one checked. A build with
/// no check refuses.
///
/// # Errors
///
/// Returns [`SecretFileError`] saying which check failed, or why the read did.
pub fn read_secret_file(path: &Path) -> Result<String, SecretFileError> {
    #[cfg(not(unix))]
    if FILE_CHECK.get().is_none() {
        return Err(SecretFileError(format!(
            "{}: this build has no file check, so it reads no secret from a file. Put the credential in the config",
            path.display()
        )));
    }
    let bytes = read_trusted_file(path, Readers::OwnerOnly)?;
    let text = file_text(bytes).ok_or_else(|| {
        SecretFileError(format!(
            "{}: not UTF-8, or UTF-16 with a byte order mark",
            path.display()
        ))
    })?;
    if text.contains('\0') {
        tracing::warn!(
            file = %path.display(),
            "the credential holds a NUL, as a UTF-16 file with no byte order mark does: save it as UTF-8"
        );
    }
    Ok(text.trim_end_matches(['\r', '\n']).to_owned())
}

/// A config or credential file's text: UTF-8 with or without a byte order mark, or UTF-16 with
/// one, as Windows editors and Windows PowerShell write. `None` for anything else.
#[must_use]
pub fn file_text(bytes: Vec<u8>) -> Option<String> {
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE][..]) {
        return String::from_utf16le(rest).ok();
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF][..]) {
        return String::from_utf16be(rest).ok();
    }
    let mut text = String::from_utf8(bytes).ok()?;
    if text.starts_with('\u{FEFF}') {
        text.drain(..'\u{FEFF}'.len_utf8());
    }
    Some(text)
}

/// A file the config names, through the same check as [`read_secret_file`].
///
/// `readers` decides whether others may read it. Other systems apply the check
/// [`set_file_check`] set, and read the file as it is without one.
///
/// # Errors
///
/// Returns [`SecretFileError`] saying which check failed, or why the read did.
pub fn read_trusted_file(path: &Path, readers: Readers) -> Result<Vec<u8>, SecretFileError> {
    read_checked(path, readers)
}

/// Whether nobody besides root and the agent's own user can change `path`, a folder above it,
/// or a link on the way to it.
///
/// Unlike [`read_trusted_file`], a link is followed, and its owner and folder are held to the
/// same rule as what it points to. Other systems apply the check [`set_file_check`] set, and
/// pass without one.
///
/// # Errors
///
/// Returns [`SecretFileError`] naming the part of the path that failed.
pub fn check_trusted_path(path: &Path) -> Result<(), SecretFileError> {
    #[cfg(unix)]
    {
        let mistrust = mistrust().map_err(|e| SecretFileError(e.to_string()))?;
        mistrust
            .verifier()
            .permit_readable()
            .check(path)
            .map_err(|e| SecretFileError(e.to_string()))
    }
    #[cfg(not(unix))]
    {
        FILE_CHECK.get().map_or(Ok(()), |check| {
            check(path, Readers::Anyone).map_err(SecretFileError)
        })
    }
}

/// [`check_trusted_path`] with root and the account `owner` trusted, in place of the agent's own
/// user, as for a service's config that its own account owns.
///
/// The account's main group is trusted too when it has the account's name, as Debian's
/// `/etc/redis` lets it write.
///
/// # Errors
///
/// Returns [`SecretFileError`] naming the part of the path that failed, or an `owner` the host
/// does not have.
pub fn check_trusted_path_owned_by(path: &Path, owner: &str) -> Result<(), SecretFileError> {
    #[cfg(unix)]
    {
        trusting(owner)
            .map_err(|e| SecretFileError(format!("account `{owner}`: {e}")))?
            .verifier()
            .permit_readable()
            .check(path)
            .map_err(|e| SecretFileError(e.to_string()))
    }
    #[cfg(not(unix))]
    {
        let _ = owner;
        check_trusted_path(path)
    }
}

/// Root and the account `owner` trusted, with the account's own group where it has one.
#[cfg(unix)]
fn trusting(owner: &str) -> Result<fs_mistrust::Mistrust, fs_mistrust::Error> {
    let mut trust = fs_mistrust::Mistrust::builder();
    trust.ignore_environment().trust_user(owner);
    match own_group(owner) {
        Some(gid) => trust.trust_group(gid),
        None => trust.trust_no_group_id(),
    };
    trust.build()
}

/// The main group of the account `owner`, when it has the account's name. Any other group may
/// have members who aren't meant to act for the account.
#[cfg(unix)]
fn own_group(owner: &str) -> Option<u32> {
    if owner == "root" {
        return None;
    }
    let account = pwd_grp::getpwnam(owner).ok().flatten()?;
    let group = pwd_grp::getgrgid(account.gid).ok().flatten()?;
    (group.gid != 0 && group.name == account.name).then_some(group.gid)
}

/// Why a file an administrator alone should control can't be relied on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Distrust {
    /// Another account can change it or a folder above it.
    Writable,
    /// It is a link.
    Link,
    /// Who can change it could not be told.
    Unread,
    /// It is not the one this version came with.
    Mismatch,
}

/// A file that more than an administrator may control.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Untrusted {
    /// The reason.
    pub why: Distrust,
    /// What failed, for the log.
    pub detail: String,
}

/// A look that failed.
impl From<String> for Untrusted {
    fn from(detail: String) -> Self {
        Self {
            why: Distrust::Unread,
            detail,
        }
    }
}

/// Most links followed on the way to one file, as Linux has it.
const MAX_LINKS: usize = 40;

/// Where `path` leads, one link at a time. `check` is given each path on the way before anything
/// is asked of it, as looking through a link to a share signs in there.
///
/// # Errors
///
/// What `check` returns, or why a link could not be followed.
pub fn follow<E: From<std::io::Error>>(
    path: &Path,
    mut check: impl FnMut(&Path) -> Result<(), E>,
) -> Result<PathBuf, E> {
    let mut at = std::path::absolute(path)?;
    'link: for _ in 0..MAX_LINKS {
        check(&at)?;
        // No link is in here, so a `..` after it is the folder's own parent.
        let mut there = PathBuf::new();
        let mut rest = at.components();
        while let Some(part) = rest.next() {
            match part {
                Component::ParentDir => {
                    there.pop();
                    continue;
                }
                Component::CurDir => continue,
                part => there.push(part),
            }
            // `C:` on its own is the folder a program is in on that drive.
            if matches!(part, Component::Prefix(_)) {
                continue;
            }
            if std::fs::symlink_metadata(&there)?.file_type().is_symlink() {
                let target = std::fs::read_link(&there)?;
                there.pop();
                there.push(target);
                there.extend(rest);
                at = there;
                continue 'link;
            }
        }
        return Ok(there);
    }
    Err(std::io::Error::other("more links than are followed").into())
}

/// A link that could not be followed.
impl From<std::io::Error> for Untrusted {
    fn from(error: std::io::Error) -> Self {
        error.to_string().into()
    }
}

/// Whether root alone can change `path`, a folder above it or a link on the way to it. Other
/// systems apply the check [`set_file_check`] set.
///
/// # Errors
///
/// Returns why not, and the part of the path that failed.
pub fn check_admin_only(path: &Path) -> Result<(), Untrusted> {
    #[cfg(unix)]
    {
        use fs_mistrust::Error::{BadOwner, BadPermission};
        trusting("root")
            .and_then(|root| root.verifier().permit_readable().check(path))
            .map_err(|e| Untrusted {
                why: match e {
                    BadOwner(..) | BadPermission(..) => Distrust::Writable,
                    _ => Distrust::Unread,
                },
                detail: e.to_string(),
            })
    }
    #[cfg(not(unix))]
    {
        check_trusted_path(path).map_err(|e| e.to_string().into())
    }
}

/// Whether `path` names the open `file`, so a check of the path is a check of the file. Without
/// Unix inodes it takes the identity [`set_file_identity`] set, and holds with none.
///
/// # Errors
///
/// Returns the error that stopped either being looked at.
pub fn is_file_at(file: &File, path: &Path) -> std::io::Result<bool> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let (opened, named) = (file.metadata()?, std::fs::metadata(path)?);
        Ok((opened.dev(), opened.ino()) == (named.dev(), named.ino()))
    }
    #[cfg(not(unix))]
    {
        let Some(identity) = FILE_IDENTITY.get() else {
            return Ok(true);
        };
        Ok(identity(file)? == identity(&File::open(path)?)?)
    }
}

/// Trusts root and the agent's own user, whatever the environment says.
#[cfg(unix)]
fn mistrust() -> Result<fs_mistrust::Mistrust, fs_mistrust::Error> {
    fs_mistrust::Mistrust::builder()
        .ignore_environment()
        .build()
}

/// The check holds every parent folder to not-writable by others, which is what stops a swap
/// between the check and the open. The device and inode compare closes the remaining gap.
#[cfg(unix)]
fn read_checked(path: &Path, readers: Readers) -> Result<Vec<u8>, SecretFileError> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let failed = |e: &dyn std::fmt::Display| SecretFileError(format!("{}: {e}", path.display()));
    let named = std::fs::symlink_metadata(path).map_err(|e| failed(&e))?;
    let mistrust = mistrust().map_err(|e| failed(&e))?;
    let verifier = mistrust.verifier().require_file();
    let verifier = match readers {
        Readers::Anyone => verifier.permit_readable(),
        Readers::OwnerOnly => verifier,
    };
    verifier.check(path).map_err(|e| failed(&e))?;
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|e| failed(&e))?;
    let opened = file.metadata().map_err(|e| failed(&e))?;
    if (opened.dev(), opened.ino()) != (named.dev(), named.ino()) {
        return Err(failed(&"the file was replaced while it was checked"));
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(|e| failed(&e))?;
    Ok(bytes)
}

/// Checks who besides the agent may change, or read, a file the config names.
pub type FileCheck = fn(&Path, Readers) -> Result<(), String>;

static FILE_CHECK: std::sync::OnceLock<FileCheck> = std::sync::OnceLock::new();

/// Sets the check a system without Unix modes applies before reading, once, at start. The
/// Windows binary sets its ACL check here, and a library left without one reads files as
/// they are.
pub fn set_file_check(check: FileCheck) {
    let _ = FILE_CHECK.set(check);
}

/// Names the file an open handle reads: its volume and its id on that volume.
pub type FileIdentity = fn(&std::fs::File) -> std::io::Result<(u64, u128)>;

static FILE_IDENTITY: std::sync::OnceLock<FileIdentity> = std::sync::OnceLock::new();

/// Sets, once, at start, how a system without Unix inodes tells two handles to one file, so a
/// checked read refuses a file replaced while it was checked.
pub fn set_file_identity(identity: FileIdentity) {
    let _ = FILE_IDENTITY.set(identity);
}

/// The file the path named before the check must be the one opened after it, as on Unix.
#[cfg(not(unix))]
fn read_checked(path: &Path, readers: Readers) -> Result<Vec<u8>, SecretFileError> {
    use std::io::Read;

    let failed = |e: &dyn std::fmt::Display| SecretFileError(format!("{}: {e}", path.display()));
    let Some(check) = FILE_CHECK.get() else {
        return std::fs::read(path).map_err(|e| failed(&e));
    };
    let identity = FILE_IDENTITY.get();
    let named = identity
        .map(|id| open_named(path).and_then(|file| id(&file)))
        .transpose()
        .map_err(|e| failed(&e))?;
    check(path, readers).map_err(|e| failed(&e))?;
    let mut file = open_named(path).map_err(|e| failed(&e))?;
    let opened = identity
        .map(|id| id(&file))
        .transpose()
        .map_err(|e| failed(&e))?;
    if opened != named {
        return Err(failed(&"the file was replaced while it was checked"));
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(|e| failed(&e))?;
    Ok(bytes)
}

/// `path` opened to read, a link as the file opened as itself rather than followed.
#[cfg(not(unix))]
fn open_named(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt;

    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
}

#[cfg(all(test, unix))]
mod tests {
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};

    use super::*;

    #[test]
    fn file_text_reads_utf8_and_utf16_with_their_byte_order_marks() {
        let le: Vec<u8> = "\u{feff}t\u{f6}k\n"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let be: Vec<u8> = "\u{feff}t\u{f6}k\n"
            .encode_utf16()
            .flat_map(u16::to_be_bytes)
            .collect();
        let cases: &[(&[u8], Option<&str>)] = &[
            (b"tok\n", Some("tok\n")),
            (b"\xEF\xBB\xBFtok", Some("tok")),
            (&le, Some("t\u{f6}k\n")),
            (&be, Some("t\u{f6}k\n")),
            (b"\xFF\xFEa", None),
            (b"\xFF\xFE\x00\xD8", None),
            (b"t\xF6k", None),
            (b"t\0o\0k\0", Some("t\0o\0k\0")),
        ];
        for (bytes, wanted) in cases {
            assert_eq!(file_text(bytes.to_vec()).as_deref(), *wanted, "{bytes:?}");
        }
    }

    fn private_dir() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    #[test]
    fn a_parent_after_a_link_is_that_of_the_folder_it_leads_to() {
        let dir = private_dir();
        let root = dir.path().canonicalize().unwrap();
        fs::create_dir_all(root.join("releases/5")).unwrap();
        fs::write(root.join("releases/policy"), "x").unwrap();
        fs::write(root.join("policy"), "x").unwrap();
        symlink("releases/5", root.join("current")).unwrap();
        symlink("./current/../policy", root.join("live")).unwrap();
        symlink(root.join("live"), root.join("far")).unwrap();
        symlink("loop", root.join("loop")).unwrap();
        for name in ["live", "far", "current/../policy", "policy"] {
            let path = root.join(name);
            let mut seen = Vec::new();
            let led = follow(&path, |at| {
                seen.push(at.to_string_lossy().ends_with('/'));
                std::io::Result::Ok(())
            });
            assert_eq!(led.unwrap(), path.canonicalize().unwrap(), "{name}");
            assert!(!seen.is_empty() && !seen.contains(&true), "{name}");
        }
        for name in ["loop", "none"] {
            follow(&root.join(name), |_| std::io::Result::Ok(())).unwrap_err();
        }
    }

    #[test]
    fn a_file_is_read_only_when_nobody_else_can_change_it_or_read_a_secret() {
        // (folder mode, file mode, read as a secret, read as a config).
        let cases = [
            (0o700, 0o600, true, true),
            (0o755, 0o600, true, true),
            (0o700, 0o400, true, true),
            (0o700, 0o644, false, true),
            (0o755, 0o444, false, true),
            (0o700, 0o606, false, false),
            (0o700, 0o602, false, false),
            (0o777, 0o600, false, false),
        ];
        for (dir_mode, mode, as_secret, as_config) in cases {
            let dir = private_dir();
            let path = dir.path().join("file");
            fs::write(&path, "s3cret\n").unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(dir_mode)).unwrap();
            let secret = read_secret_file(&path).ok();
            assert_eq!(
                secret.as_deref(),
                as_secret.then_some("s3cret"),
                "secret: folder {dir_mode:o} file {mode:o}"
            );
            let config = read_trusted_file(&path, Readers::Anyone).ok();
            assert_eq!(
                config.as_deref(),
                as_config.then_some(b"s3cret\n".as_slice()),
                "config: folder {dir_mode:o} file {mode:o}"
            );
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        }
    }

    #[test]
    fn a_link_or_an_open_folder_is_refused() {
        let dir = private_dir();
        let real = dir.path().join("real");
        fs::write(&real, "s3cret").unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o600)).unwrap();
        let link = dir.path().join("link");
        symlink(&real, &link).unwrap();
        assert!(read_secret_file(&link).is_err(), "read through a link");
        assert!(
            read_trusted_file(&link, Readers::Anyone).is_err(),
            "config read through a link"
        );

        let open = dir.path().join("open");
        fs::create_dir(&open).unwrap();
        fs::set_permissions(&open, fs::Permissions::from_mode(0o777)).unwrap();
        let inside = open.join("token");
        fs::write(&inside, "s3cret").unwrap();
        fs::set_permissions(&inside, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(
            read_secret_file(&inside).is_err(),
            "read below a world-writable folder"
        );
        assert!(
            read_trusted_file(&inside, Readers::Anyone).is_err(),
            "config read below a world-writable folder"
        );
    }

    #[test]
    fn a_checked_path_follows_a_link_only_through_folders_nobody_else_can_change() {
        let dir = private_dir();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
        let real = dir.path().join("real");
        fs::write(&real, "x").unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o644)).unwrap();
        let link = dir.path().join("link");
        symlink(&real, &link).unwrap();
        let open = dir.path().join("open");
        fs::create_dir(&open).unwrap();
        fs::set_permissions(&open, fs::Permissions::from_mode(0o777)).unwrap();
        let link_in_open = open.join("link");
        symlink(&real, &link_in_open).unwrap();
        let writable = dir.path().join("writable");
        fs::write(&writable, "x").unwrap();
        fs::set_permissions(&writable, fs::Permissions::from_mode(0o646)).unwrap();
        let to_writable = dir.path().join("to-writable");
        symlink(&writable, &to_writable).unwrap();

        let cases = [
            (dir.path().to_path_buf(), true),
            (real, true),
            (link, true),
            (open.clone(), false),
            (link_in_open, false),
            (writable, false),
            (to_writable, false),
            (dir.path().join("missing"), false),
        ];
        for (path, trusted) in cases {
            let got = check_trusted_path(&path);
            assert_eq!(got.is_ok(), trusted, "{}: {got:?}", path.display());
        }
        let why = check_trusted_path(&open).unwrap_err().to_string();
        assert!(
            why.contains("/open\" is"),
            "names the folder that failed: {why}"
        );
    }

    #[test]
    fn a_named_owner_is_trusted_in_place_of_the_agents_own_account() {
        let dir = private_dir();
        let file = dir.path().join("a.conf");
        fs::write(&file, "x").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(check_trusted_path(&file).is_ok());
        // Trusting root alone refuses a file this account owns, unless this account is root.
        let as_root = check_trusted_path_owned_by(&file, "root");
        let is_root = std::os::unix::fs::MetadataExt::uid(&fs::metadata(&file).unwrap()) == 0;
        assert_eq!(as_root.is_ok(), is_root, "{as_root:?}");
        let missing = check_trusted_path_owned_by(&file, "no-such-account-hyperi")
            .unwrap_err()
            .to_string();
        assert!(missing.contains("no-such-account-hyperi"), "{missing}");

        let account = pwd_grp::getpwuid(rustix::process::getuid().as_raw())
            .unwrap()
            .unwrap();
        let group = pwd_grp::getgrgid(account.gid).unwrap().unwrap();
        let has_own_group = !is_root && group.name == account.name;
        std::os::unix::fs::chown(&file, None, Some(account.gid)).unwrap();
        // (mode, trusted): the account's own group may write, and nobody else.
        for (mode, trusted) in [(0o664, has_own_group), (0o646, false)] {
            fs::set_permissions(&file, fs::Permissions::from_mode(mode)).unwrap();
            let got = check_trusted_path_owned_by(&file, &account.name);
            assert_eq!(got.is_ok(), trusted, "{mode:o}: {got:?}");
            assert!(check_trusted_path_owned_by(&file, "root").is_err());
        }
    }
}

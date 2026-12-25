// Project:   hyperi-agent
// File:      crates/agent-core/src/catalogue/read.rs
// Purpose:   Reads a service's config after the file trust check
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Reads a service's config after the file trust check.

use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read};
use std::path::Path;

use super::Unread;
use crate::checks::facts::Unreadable;
use crate::secret::{check_trusted_path, check_trusted_path_owned_by, is_file_at};

/// Largest config file read.
const MAX_CONFIG_BYTES: u64 = 4 << 20;

/// A config file of at most 4 MiB that passes the file trust check, with the account `owner`
/// trusted in place of the agent's own when given.
///
/// # Errors
///
/// Why the file was not read.
pub fn read_config(path: &Path, owner: Option<&str>) -> Result<Vec<u8>, Unread> {
    let trust = |path: &Path| {
        owner
            .map_or_else(
                || check_trusted_path(path),
                |owner| check_trusted_path_owned_by(path, owner),
            )
            .map_err(|e| e.to_string())
    };
    read(path, trust).map_err(|(why, text)| match why {
        Unreadable::Untrusted => Unread::Untrusted(text),
        _ => Unread::Failed(text),
    })
}

/// A file of at most 4 MiB for a check of the host, which root alone can change, or root and one
/// of the accounts `owners`.
///
/// # Errors
///
/// Why the file was not read, as a record has it.
pub fn read_for_check(path: &Path, owners: &[String]) -> Result<Vec<u8>, Unreadable> {
    read_where(path, |path| {
        let as_root = check_trusted_path_owned_by(path, "root");
        let by_one = |owner: &String| check_trusted_path_owned_by(path, owner).is_ok();
        as_root.or_else(|e| {
            let is_trusted = owners.iter().any(by_one);
            is_trusted.then_some(()).ok_or_else(|| e.to_string())
        })
    })
}

/// A file of at most 4 MiB that any account may have written, such as a certificate.
///
/// # Errors
///
/// Why the file was not read, as a record has it.
pub fn read_public(path: &Path) -> Result<Vec<u8>, Unreadable> {
    read_where(path, |_| Ok(()))
}

/// A file of at most 4 MiB that passes `trust`, which says why where it doesn't.
///
/// # Errors
///
/// Why the file was not read, as a record has it. The log has the rest.
pub fn read_where(
    path: &Path,
    trust: impl Fn(&Path) -> Result<(), String>,
) -> Result<Vec<u8>, Unreadable> {
    read(path, trust).map_err(|(why, text)| {
        tracing::debug!(path = %path.display(), "a check could not read this file: it {text}");
        why
    })
}

/// Whether the accounts that can change a file are ones to trust.
type Trust = Result<(), String>;

fn read(path: &Path, trust: impl Fn(&Path) -> Trust) -> Result<Vec<u8>, (Unreadable, String)> {
    let failed = |e: std::io::Error| (reason(&e), format!("cannot be opened: {e}"));
    let not_a_file = || (Unreadable::Error, "is not a regular file".to_owned());
    if !std::fs::metadata(path).map_err(failed)?.is_file() {
        return Err(not_a_file());
    }
    let mut options = OpenOptions::new();
    options.read(true);
    // A pipe put there since is opened without waiting for its other end.
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::custom_flags(&mut options, libc::O_NONBLOCK);
    let file = options.open(path).map_err(failed)?;
    if !file.metadata().map_err(failed)?.is_file() {
        return Err(not_a_file());
    }
    read_checked(file, path, trust)
}

pub fn reason(e: &std::io::Error) -> Unreadable {
    match e.kind() {
        ErrorKind::NotFound => Unreadable::NotFound,
        ErrorKind::PermissionDenied => Unreadable::PermissionDenied,
        _ => Unreadable::Error,
    }
}

/// What is in `file`, which was opened at `path`, once the path passes the trust check and still
/// names the file that was opened.
fn read_checked(
    file: File,
    path: &Path,
    trust: impl Fn(&Path) -> Trust,
) -> Result<Vec<u8>, (Unreadable, String)> {
    let failed = |e: std::io::Error| (reason(&e), format!("cannot be read: {e}"));
    trust(path).map_err(|e| (Unreadable::Untrusted, e))?;
    if !is_file_at(&file, path).map_err(failed)? {
        let why = "was replaced while it was checked".to_owned();
        return Err((Unreadable::Untrusted, why));
    }
    let mut bytes = Vec::new();
    file.take(MAX_CONFIG_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(failed)?;
    if bytes.len() as u64 > MAX_CONFIG_BYTES {
        let why = format!("is larger than {MAX_CONFIG_BYTES} bytes");
        return Err((Unreadable::TooLarge, why));
    }
    Ok(bytes)
}

#[cfg(all(test, unix))]
mod tests {
    use std::fs;
    use std::os::unix::fs::symlink;

    use super::*;

    #[test]
    fn a_config_swapped_while_it_is_checked_is_not_read() {
        let dir = tempfile::tempdir().unwrap();
        let link = dir.path().join("app.conf");
        for name in ["first", "second"] {
            fs::write(dir.path().join(name), name).unwrap();
        }
        symlink(dir.path().join("first"), &link).unwrap();
        assert_eq!(read_config(&link, None).unwrap(), b"first");

        let opened = File::open(&link).unwrap();
        fs::remove_file(&link).unwrap();
        symlink(dir.path().join("second"), &link).unwrap();
        assert_eq!(
            read_checked(opened, &link, |path| {
                check_trusted_path(path).map_err(|e| e.to_string())
            }),
            Err((
                Unreadable::Untrusted,
                "was replaced while it was checked".to_owned()
            ))
        );
        assert_eq!(read_config(&link, None).unwrap(), b"second");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_check_reads_what_its_owners_alone_can_change() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("server.crt");
        fs::write(&file, "text").unwrap();
        let uid = file.metadata().unwrap().uid().to_string();
        let accounts = fs::read_to_string("/etc/passwd").unwrap();
        let mine = accounts.lines().find_map(|line| {
            let mut fields = line.split(':');
            let name = fields.next()?;
            (fields.nth(1)? == uid).then(|| name.to_owned())
        });
        let owners = ["no-such-account-hyperi".to_owned(), mine.unwrap()];
        let set_mode = |mode| fs::set_permissions(&file, fs::Permissions::from_mode(mode)).unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();

        set_mode(0o644);
        assert_eq!(read_for_check(&file, &owners).unwrap(), b"text");
        set_mode(0o666);
        assert_eq!(read_for_check(&file, &owners), Err(Unreadable::Untrusted));
        assert_eq!(read_public(&file).unwrap(), b"text");

        let missing = dir.path().join("missing");
        assert_eq!(read_public(&missing), Err(Unreadable::NotFound));
        assert_eq!(read_public(dir.path()), Err(Unreadable::Error));
        fs::write(&file, vec![0; (4 << 20) + 1]).unwrap();
        assert_eq!(read_public(&file), Err(Unreadable::TooLarge));
    }
}

// Project:   hyperi-agent
// File:      crates/agent-core/src/catalogue/read.rs
// Purpose:   Reads a service's config after the file trust check
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Reads a service's config after the file trust check.

use std::fs::{File, OpenOptions};
use std::io::Read;
use std::path::Path;

use super::Unread;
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
    let failed = |e: std::io::Error| Unread::Failed(format!("cannot be opened: {e}"));
    let not_a_file = || Unread::Failed("is not a regular file".to_owned());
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
    read_checked(file, path, owner)
}

/// What is in `file`, which was opened at `path`, once the path passes the trust check and still
/// names the file that was opened.
fn read_checked(file: File, path: &Path, owner: Option<&str>) -> Result<Vec<u8>, Unread> {
    let failed = |e: std::io::Error| Unread::Failed(format!("cannot be read: {e}"));
    owner
        .map_or_else(
            || check_trusted_path(path),
            |owner| check_trusted_path_owned_by(path, owner),
        )
        .map_err(|e| Unread::Untrusted(e.to_string()))?;
    if !is_file_at(&file, path).map_err(failed)? {
        return Err(Unread::Untrusted(
            "was replaced while it was checked".to_owned(),
        ));
    }
    let mut bytes = Vec::new();
    file.take(MAX_CONFIG_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(failed)?;
    if bytes.len() as u64 > MAX_CONFIG_BYTES {
        return Err(Unread::Failed(format!(
            "is larger than {MAX_CONFIG_BYTES} bytes"
        )));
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
            read_checked(opened, &link, None),
            Err(Unread::Untrusted(
                "was replaced while it was checked".to_owned()
            ))
        );
        assert_eq!(read_config(&link, None).unwrap(), b"second");
    }
}

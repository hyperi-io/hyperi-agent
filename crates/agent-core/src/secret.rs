// Project:   hyperi-agent
// File:      crates/agent-core/src/secret.rs
// Purpose:   Reads a credential from a file only the agent and its admins can reach
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Reads a credential from a file only the agent and its admins can reach.

use std::path::Path;

/// A secret file that failed the trust check or could not be read.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct SecretFileError(String);

/// The file's contents, trailing line ending removed.
///
/// On Unix the file and every folder above it must be owned by root or the agent's own
/// user and writable by nobody else, and the file readable by nobody else. A link as the
/// file is refused, so it cannot be swapped between the check and the read.
///
/// # Errors
///
/// Returns [`SecretFileError`] saying which check failed, or why the read did.
pub fn read_secret_file(path: &Path) -> Result<String, SecretFileError> {
    let text = read_trusted(path)?;
    Ok(text.trim_end_matches(['\r', '\n']).to_owned())
}

/// The path check holds every parent folder to not-writable by others, so nobody else can
/// swap the file between it and the open.
#[cfg(unix)]
fn read_trusted(path: &Path) -> Result<String, SecretFileError> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;

    let failed = |e: &dyn std::fmt::Display| SecretFileError(format!("{}: {e}", path.display()));
    let mistrust = fs_mistrust::Mistrust::builder()
        .ignore_environment()
        .build()
        .map_err(|e| failed(&e))?;
    mistrust
        .verifier()
        .require_file()
        .check(path)
        .map_err(|e| failed(&e))?;
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|e| failed(&e))?;
    let mut text = String::new();
    file.read_to_string(&mut text).map_err(|e| failed(&e))?;
    Ok(text)
}

#[cfg(not(unix))]
fn read_trusted(path: &Path) -> Result<String, SecretFileError> {
    Err(SecretFileError(format!(
        "{}: this build cannot check a file's ACL yet, so it reads no secret from a file. Put the credential in the config",
        path.display()
    )))
}

#[cfg(all(test, unix))]
mod tests {
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};

    use super::*;

    fn private_dir() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    #[test]
    fn a_private_file_is_read_and_one_others_can_reach_is_refused() {
        // (folder mode, file mode, read): a folder others can list is fine, as for /etc.
        let cases = [
            (0o700, 0o600, Some("s3cret")),
            (0o755, 0o600, Some("s3cret")),
            (0o700, 0o400, Some("s3cret")),
            (0o700, 0o644, None),
            (0o700, 0o606, None),
            (0o700, 0o602, None),
        ];
        for (dir_mode, mode, expected) in cases {
            let dir = private_dir();
            let path = dir.path().join("token");
            fs::write(&path, "s3cret\n").unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(dir_mode)).unwrap();
            let read = read_secret_file(&path).ok();
            assert_eq!(
                read.as_deref(),
                expected,
                "folder {dir_mode:o} file {mode:o}"
            );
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
    }
}

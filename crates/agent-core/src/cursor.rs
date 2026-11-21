// Project:   hyperi-agent
// File:      crates/agent-core/src/cursor.rs
// Purpose:   Stream positions and their crash-safe store
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Stream positions and their crash-safe store.

use std::collections::HashMap;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use bytes::Bytes;
use serde::{Deserialize, Serialize};

use crate::record::derive_id;

/// One thing with its own position: an Event Log channel, a tailed file.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct StreamId(pub String);

impl fmt::Display for StreamId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A position in a stream, written and read by its source alone. An empty cursor
/// drops the stream's stored position once everything sent before it is resolved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cursor(pub Bytes);

impl Cursor {
    /// The cursor that drops a stream's stored position.
    #[must_use]
    pub const fn forget() -> Self {
        Self(Bytes::new())
    }

    /// Whether this cursor drops the stream's stored position.
    #[must_use]
    pub const fn is_forget(&self) -> bool {
        self.0.is_empty()
    }
}

/// The last acknowledged cursor of each stream.
pub type Cursors = HashMap<StreamId, Cursor>;

/// Errors from the cursor store.
#[derive(Debug, thiserror::Error)]
#[error("cursor store {path}: {source}")]
pub struct CursorError {
    /// The file or directory involved.
    pub path: PathBuf,
    /// The underlying error.
    #[source]
    pub source: io::Error,
}

#[derive(Serialize, Deserialize)]
struct StoredCursor {
    stream: StreamId,
    cursor_hex: String,
}

/// One file per stream under a directory, each replaced atomically.
#[derive(Debug, Clone)]
pub struct CursorStore {
    dir: PathBuf,
}

impl CursorStore {
    /// Opens the store, creating its directory.
    ///
    /// # Errors
    ///
    /// Returns [`CursorError`] when the directory cannot be created.
    pub fn open(dir: impl Into<PathBuf>) -> Result<Self, CursorError> {
        let dir = dir.into();
        create_private_dir(&dir).map_err(|source| CursorError {
            path: dir.clone(),
            source,
        })?;
        Ok(Self { dir })
    }

    /// Reads every stored cursor. A file that does not parse is skipped with a warning.
    ///
    /// # Errors
    ///
    /// Returns [`CursorError`] when the directory cannot be listed.
    pub fn load(&self) -> Result<Cursors, CursorError> {
        let io_err = |source| CursorError {
            path: self.dir.clone(),
            source,
        };
        let mut cursors = Cursors::new();
        for entry in fs::read_dir(&self.dir).map_err(io_err)? {
            let path = entry.map_err(io_err)?.path();
            if path.extension().is_none_or(|ext| ext != "json") {
                continue;
            }
            if let Some((stream, cursor)) = read_stored(&path) {
                cursors.insert(stream, cursor);
            } else {
                tracing::warn!(path = %path.display(), "skipping unreadable cursor file");
            }
        }
        Ok(cursors)
    }

    /// Stores a stream's cursor: temp file, sync, rename, sync the directory.
    ///
    /// # Errors
    ///
    /// Returns [`CursorError`] when any step fails. The previous cursor is then still in place.
    pub fn save(&self, stream: &StreamId, cursor: &Cursor) -> Result<(), CursorError> {
        let name = derive_id(&[stream.0.as_bytes()]);
        let path = self.dir.join(format!("{name}.json"));
        let temp = self.dir.join(format!("{name}.tmp"));
        let stored = StoredCursor {
            stream: stream.clone(),
            cursor_hex: to_hex(&cursor.0),
        };
        let body = serde_json::to_vec(&stored).map_err(|e| CursorError {
            path: path.clone(),
            source: io::Error::other(e),
        })?;
        write_synced(&temp, &body).map_err(|source| CursorError {
            path: temp.clone(),
            source,
        })?;
        fs::rename(&temp, &path).map_err(|source| CursorError {
            path: path.clone(),
            source,
        })?;
        sync_dir(&self.dir).map_err(|source| CursorError {
            path: self.dir.clone(),
            source,
        })
    }

    /// Deletes a stream's cursor. A stream with none is not an error.
    ///
    /// # Errors
    ///
    /// Returns [`CursorError`] when the file exists and cannot be deleted.
    pub fn remove(&self, stream: &StreamId) -> Result<(), CursorError> {
        let name = derive_id(&[stream.0.as_bytes()]);
        let path = self.dir.join(format!("{name}.json"));
        match fs::remove_file(&path) {
            Ok(()) => sync_dir(&self.dir).map_err(|source| CursorError {
                path: self.dir.clone(),
                source,
            }),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(source) => Err(CursorError { path, source }),
        }
    }
}

fn read_stored(path: &Path) -> Option<(StreamId, Cursor)> {
    let stored: StoredCursor = serde_json::from_slice(&fs::read(path).ok()?).ok()?;
    let raw = from_hex(&stored.cursor_hex)?;
    Some((stored.stream, Cursor(Bytes::from(raw))))
}

fn write_synced(path: &Path, body: &[u8]) -> io::Result<()> {
    let mut file = private_file_options()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)?;
    file.write_all(body)?;
    file.sync_all()
}

/// Creates `dir` and any missing parents, readable by its owner alone on Unix.
pub(crate) fn create_private_dir(dir: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)
}

/// Options for a file that only its owner can read, on Unix.
#[cfg(unix)]
pub(crate) fn private_file_options() -> OpenOptions {
    use std::os::unix::fs::OpenOptionsExt;
    let mut options = OpenOptions::new();
    options.mode(0o600);
    options
}

/// Windows files take their folder's ACL.
#[cfg(not(unix))]
pub(crate) fn private_file_options() -> OpenOptions {
    OpenOptions::new()
}

#[cfg(unix)]
pub(crate) fn sync_dir(dir: &Path) -> io::Result<()> {
    fs::File::open(dir)?.sync_all()
}

/// Windows has no directory handle to sync. NTFS journals the rename itself.
#[cfg(not(unix))]
#[allow(clippy::unnecessary_wraps)]
pub(crate) const fn sync_dir(_dir: &Path) -> io::Result<()> {
    Ok(())
}

fn to_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn from_hex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stream(name: &str) -> StreamId {
        StreamId(name.into())
    }

    #[test]
    fn saved_cursors_survive_a_reopen_and_the_latest_wins() {
        let dir = tempfile::tempdir().unwrap();
        let store = CursorStore::open(dir.path()).unwrap();
        store
            .save(&stream("file:a"), &Cursor(Bytes::from_static(b"\x00\x01")))
            .unwrap();
        store
            .save(
                &stream("evt:Security"),
                &Cursor(Bytes::from_static(b"<Bookmark/>")),
            )
            .unwrap();
        store
            .save(&stream("file:a"), &Cursor(Bytes::from_static(b"\x00\x02")))
            .unwrap();

        let loaded = CursorStore::open(dir.path()).unwrap().load().unwrap();
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded[&stream("file:a")].0, Bytes::from_static(b"\x00\x02"));
        assert_eq!(
            loaded[&stream("evt:Security")].0,
            Bytes::from_static(b"<Bookmark/>")
        );
    }

    #[test]
    fn a_damaged_file_or_a_leftover_temp_is_skipped() {
        let dir = tempfile::tempdir().unwrap();
        let store = CursorStore::open(dir.path()).unwrap();
        store
            .save(&stream("good"), &Cursor(Bytes::from_static(b"1")))
            .unwrap();
        fs::write(dir.path().join("bad.json"), b"{not json").unwrap();
        fs::write(
            dir.path().join("odd.json"),
            br#"{"stream":"x","cursor_hex":"abc"}"#,
        )
        .unwrap();
        fs::write(dir.path().join("half.tmp"), b"{").unwrap();

        let loaded = store.load().unwrap();
        assert_eq!(loaded.keys().collect::<Vec<_>>(), vec![&stream("good")]);
    }

    #[test]
    fn a_removed_cursor_stays_gone_and_removing_twice_is_fine() {
        let dir = tempfile::tempdir().unwrap();
        let store = CursorStore::open(dir.path()).unwrap();
        store
            .save(&stream("file:a"), &Cursor(Bytes::from_static(b"1")))
            .unwrap();
        store
            .save(&stream("file:b"), &Cursor(Bytes::from_static(b"2")))
            .unwrap();
        store.remove(&stream("file:a")).unwrap();
        store.remove(&stream("file:a")).unwrap();

        let loaded = CursorStore::open(dir.path()).unwrap().load().unwrap();
        assert_eq!(loaded.keys().collect::<Vec<_>>(), vec![&stream("file:b")]);
    }

    #[cfg(unix)]
    #[test]
    fn the_store_and_its_files_are_private_to_the_owner() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let cursors = dir.path().join("state").join("cursors");
        let store = CursorStore::open(&cursors).unwrap();
        store
            .save(&stream("file:a"), &Cursor(Bytes::from_static(b"1")))
            .unwrap();

        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dir.path().join("state")), 0o700, "state folder");
        assert_eq!(mode(&cursors), 0o700, "cursor folder");
        let file = fs::read_dir(&cursors)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        assert_eq!(mode(&file), 0o600, "cursor file");
    }

    #[test]
    fn hex_round_trips_and_rejects_bad_input() {
        assert_eq!(from_hex(&to_hex(&[0, 15, 255])), Some(vec![0, 15, 255]));
        assert_eq!(from_hex("0g"), None);
        assert_eq!(from_hex("abc"), None);
    }
}

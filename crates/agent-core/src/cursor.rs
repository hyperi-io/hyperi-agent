// Project:   hyperi-agent
// File:      crates/agent-core/src/cursor.rs
// Purpose:   Stream positions and their crash-safe store
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Stream positions and their crash-safe store.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use bytes::Bytes;
use serde::{Deserialize, Serialize};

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
    /// Absent before formats were written, which is format 1.
    #[serde(default = "first_format")]
    format: u8,
}

/// The one file that holds every stream's cursor.
const FILE: &str = "cursors.json";

/// The cursor layout this build writes. A layout change raises it, and a build refuses a
/// file with a higher one rather than overwrite positions it can't read.
const FORMAT: u8 = 1;

const fn first_format() -> u8 {
    1
}

/// Every stream's cursor in one file, replaced atomically at most once a commit, so the disk
/// work per flush is one write and two syncs however many streams moved.
#[derive(Debug, Clone)]
pub struct CursorStore {
    dir: PathBuf,
    state: Arc<Mutex<State>>,
}

#[derive(Debug, Default)]
struct State {
    cursors: BTreeMap<StreamId, Cursor>,
    loaded: bool,
    /// One-file-per-stream cursors an older layout left, deleted once the file holds them.
    legacy: Vec<PathBuf>,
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
        Ok(Self {
            dir,
            state: Arc::default(),
        })
    }

    /// Reads every stored cursor. A file that does not parse is skipped with a warning.
    ///
    /// # Errors
    ///
    /// Returns [`CursorError`] when the directory cannot be listed.
    pub fn load(&self) -> Result<Cursors, CursorError> {
        let mut state = self.lock();
        self.read_into(&mut state)?;
        Ok(state
            .cursors
            .iter()
            .map(|(s, c)| (s.clone(), c.clone()))
            .collect())
    }

    /// Applies `changes`, a forget cursor removing its stream, and writes the file once: temp
    /// file, sync, rename, sync the directory. Nothing is written when nothing changed.
    ///
    /// # Errors
    ///
    /// Returns [`CursorError`] when any step fails. Every previous cursor is then still in
    /// place.
    pub fn commit(&self, changes: &HashMap<StreamId, Cursor>) -> Result<(), CursorError> {
        let mut state = self.lock();
        if !state.loaded {
            self.read_into(&mut state)?;
        }
        let mut next = state.cursors.clone();
        for (stream, cursor) in changes {
            if cursor.is_forget() {
                next.remove(stream);
            } else {
                next.insert(stream.clone(), cursor.clone());
            }
        }
        if next == state.cursors && state.legacy.is_empty() {
            return Ok(());
        }
        self.write(&next)?;
        state.cursors = next;
        let legacy = std::mem::take(&mut state.legacy);
        drop(state);
        for path in legacy {
            if let Err(e) = fs::remove_file(&path) {
                tracing::warn!(path = %path.display(), error = %e, "old cursor file not removed");
            }
        }
        Ok(())
    }

    /// Stores one stream's cursor.
    ///
    /// # Errors
    ///
    /// As [`CursorStore::commit`].
    pub fn save(&self, stream: &StreamId, cursor: &Cursor) -> Result<(), CursorError> {
        self.commit(&HashMap::from([(stream.clone(), cursor.clone())]))
    }

    /// Drops one stream's cursor. A stream with none is not an error.
    ///
    /// # Errors
    ///
    /// As [`CursorStore::commit`].
    pub fn remove(&self, stream: &StreamId) -> Result<(), CursorError> {
        self.commit(&HashMap::from([(stream.clone(), Cursor::forget())]))
    }

    /// The folder the cursor file lives in.
    pub(crate) fn dir(&self) -> &Path {
        &self.dir
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The file's cursors win over an older layout's, which fill only the streams it lacks.
    fn read_into(&self, state: &mut State) -> Result<(), CursorError> {
        let io_err = |source| CursorError {
            path: self.dir.clone(),
            source,
        };
        state.cursors.clear();
        state.legacy.clear();
        let mut older = Vec::new();
        for entry in fs::read_dir(&self.dir).map_err(io_err)? {
            let path = entry.map_err(io_err)?.path();
            if path.extension().is_none_or(|ext| ext != "json") {
                continue;
            }
            if path.file_name().is_some_and(|name| name == FILE) {
                match read_file(&path) {
                    Some(Err(newer)) => {
                        return Err(CursorError {
                            path,
                            source: io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!(
                                    "written by a newer agent (cursor format {newer}). This build \
                                     reads format {FORMAT} and leaves the file as it is"
                                ),
                            ),
                        });
                    }
                    Some(Ok(all)) => state.cursors.extend(all),
                    None => {
                        tracing::warn!(path = %path.display(), "skipping unreadable cursor file");
                    }
                }
            } else {
                older.push(path);
            }
        }
        for path in older {
            let Some((stream, cursor)) = read_stored(&path) else {
                tracing::warn!(path = %path.display(), "skipping unreadable cursor file");
                continue;
            };
            state.cursors.entry(stream).or_insert(cursor);
            state.legacy.push(path);
        }
        state.loaded = true;
        Ok(())
    }

    fn write(&self, all: &BTreeMap<StreamId, Cursor>) -> Result<(), CursorError> {
        let path = self.dir.join(FILE);
        let temp = self.dir.join("cursors.tmp");
        let stored: Vec<StoredCursor> = all
            .iter()
            .map(|(stream, cursor)| StoredCursor {
                stream: stream.clone(),
                cursor_hex: to_hex(&cursor.0),
                format: FORMAT,
            })
            .collect();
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
}

/// The file's cursors, or the newest format in it when that is newer than [`FORMAT`].
/// `None` for a file that doesn't parse.
fn read_file(path: &Path) -> Option<Result<Vec<(StreamId, Cursor)>, u8>> {
    parse_file(&fs::read(path).ok()?)
}

/// [`read_file`] on the file's bytes.
pub(crate) fn parse_file(bytes: &[u8]) -> Option<Result<Vec<(StreamId, Cursor)>, u8>> {
    let stored: Vec<StoredCursor> = serde_json::from_slice(bytes).ok()?;
    if let Some(newer) = stored
        .iter()
        .map(|s| s.format)
        .filter(|f| *f > FORMAT)
        .max()
    {
        return Some(Err(newer));
    }
    stored
        .into_iter()
        .map(|s| Some((s.stream, Cursor(Bytes::from(from_hex(&s.cursor_hex)?)))))
        .collect::<Option<_>>()
        .map(Ok)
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

/// Replaces `name` in `dir` with `body`: written private to a temp file, synced, then
/// renamed, with `dir` created private first.
///
/// # Errors
///
/// Returns the error of the step that failed. The old file is then still in place.
pub fn replace_private_file(dir: &Path, name: &str, body: &[u8]) -> io::Result<()> {
    create_private_dir(dir)?;
    let temp = dir.join(format!("{name}.tmp"));
    write_synced(&temp, body)?;
    fs::rename(&temp, dir.join(name))?;
    sync_dir(dir)
}

/// Creates `dir` and any missing parents, readable by its owner alone on Unix. On Windows a
/// junction or other reparse point at `dir` or above it is refused, so a folder planted before
/// the install cannot send the agent's writes elsewhere.
pub(crate) fn create_private_dir(dir: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    // Before, so nothing is made through a link, and after, for one made in between.
    refuse_links(dir)?;
    builder.create(dir)?;
    refuse_links(dir)
}

fn refuse_links(dir: &Path) -> io::Result<()> {
    first_link(dir, is_reparse_point).map_or(Ok(()), |link| {
        Err(io::Error::other(format!(
            "{} is a junction, link or other reparse point, so nothing is written below it",
            link.display()
        )))
    })
}

/// The first of `dir` and the folders above it that `is_link` names.
fn first_link(dir: &Path, is_link: impl Fn(&Path) -> bool) -> Option<&Path> {
    dir.ancestors()
        .find(|a| !a.as_os_str().is_empty() && is_link(a))
}

#[cfg(windows)]
fn is_reparse_point(path: &Path) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    fs::symlink_metadata(path)
        .is_ok_and(|m| m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
}

/// Unix folders above the state folder are root's, and some, such as macOS's `/var`, are links.
#[cfg(not(windows))]
const fn is_reparse_point(_path: &Path) -> bool {
    false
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

pub(crate) fn to_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

pub(crate) fn from_hex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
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
    fn the_store_reads_formats_up_to_its_own_and_refuses_a_newer_one_untouched() {
        let cases = [
            (
                "before formats",
                r#"[{"stream":"s","cursor_hex":"07"}]"#,
                true,
            ),
            (
                "format 1",
                r#"[{"stream":"s","cursor_hex":"07","format":1}]"#,
                true,
            ),
            (
                "format 2",
                r#"[{"stream":"s","cursor_hex":"07","format":2}]"#,
                false,
            ),
        ];
        for (name, body, readable) in cases {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join(FILE);
            fs::write(&path, body).unwrap();
            let store = CursorStore::open(dir.path()).unwrap();
            if readable {
                assert_eq!(
                    store.load().unwrap()[&stream("s")].0,
                    Bytes::from_static(b"\x07"),
                    "{name}"
                );
                store
                    .save(&stream("s"), &Cursor(Bytes::from_static(b"\x08")))
                    .unwrap();
                assert!(
                    fs::read_to_string(&path).unwrap().contains(r#""format":1"#),
                    "{name}: written with its format"
                );
            } else {
                let error = store.load().unwrap_err().to_string();
                assert!(
                    error.contains("newer agent (cursor format 2)"),
                    "{name}: {error}"
                );
                assert!(
                    store
                        .save(&stream("s"), &Cursor(Bytes::from_static(b"\x08")))
                        .is_err(),
                    "{name}: no commit over it"
                );
                assert_eq!(
                    fs::read_to_string(&path).unwrap(),
                    body,
                    "{name}: left as it was"
                );
            }
        }
    }

    #[test]
    fn many_streams_are_one_file_written_once_and_an_older_layout_is_folded_in() {
        let dir = tempfile::tempdir().unwrap();
        let older = StoredCursor {
            stream: stream("old"),
            cursor_hex: "01".into(),
            format: FORMAT,
        };
        fs::write(
            dir.path().join("abc.json"),
            serde_json::to_vec(&older).unwrap(),
        )
        .unwrap();
        let store = CursorStore::open(dir.path()).unwrap();
        assert_eq!(
            store.load().unwrap()[&stream("old")].0,
            Bytes::from_static(b"\x01")
        );

        let changes: HashMap<StreamId, Cursor> = (0..500)
            .map(|i| {
                (
                    stream(&format!("file:{i}")),
                    Cursor(Bytes::from_static(b"\x02")),
                )
            })
            .collect();
        store.commit(&changes).unwrap();
        let names: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(
            names,
            vec![std::ffi::OsString::from(FILE)],
            "one file for every stream"
        );

        let written = fs::metadata(dir.path().join(FILE))
            .unwrap()
            .modified()
            .unwrap();
        store.commit(&changes).unwrap();
        let again = fs::metadata(dir.path().join(FILE))
            .unwrap()
            .modified()
            .unwrap();
        assert_eq!(
            again, written,
            "a commit that changes nothing writes nothing"
        );

        let loaded = CursorStore::open(dir.path()).unwrap().load().unwrap();
        assert_eq!(loaded.len(), 501);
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

    #[cfg(unix)]
    #[test]
    fn the_first_link_at_or_above_a_folder_is_found() {
        let dir = tempfile::tempdir().unwrap();
        // macOS keeps temp folders under /var, itself a link.
        let root = dir.path().canonicalize().unwrap();
        let real = root.join("real");
        fs::create_dir_all(real.join("state")).unwrap();
        let link = root.join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let is_link = |p: &Path| fs::symlink_metadata(p).is_ok_and(|m| m.is_symlink());

        assert_eq!(
            first_link(&link.join("state"), is_link),
            Some(link.as_path())
        );
        assert_eq!(first_link(&link, is_link), Some(link.as_path()));
        assert_eq!(first_link(&real.join("state"), is_link), None);
    }

    /// A junction planted where the state folder goes, as a non-admin can.
    #[cfg(windows)]
    #[test]
    fn a_state_folder_under_a_junction_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("elsewhere");
        fs::create_dir_all(&target).unwrap();
        let junction = dir.path().join("Agent");
        let made = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&junction)
            .arg(&target)
            .status()
            .unwrap();
        assert!(made.success(), "mklink /J: {made}");

        let error = CursorStore::open(junction.join("state"))
            .unwrap_err()
            .to_string();
        assert!(error.contains("reparse point"), "{error}");
        assert!(
            fs::read_dir(&target).unwrap().next().is_none(),
            "a folder was made through the junction"
        );
        CursorStore::open(dir.path().join("plain").join("state")).unwrap();
    }

    #[test]
    fn hex_round_trips_and_rejects_bad_input() {
        assert_eq!(from_hex(&to_hex(&[0, 15, 255])), Some(vec![0, 15, 255]));
        assert_eq!(from_hex("0g"), None);
        assert_eq!(from_hex("abc"), None);
        assert_eq!(from_hex("+1"), None, "from_str_radix takes a sign");
        assert_eq!(from_hex("-1"), None);
    }
}

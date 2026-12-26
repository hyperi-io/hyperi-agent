// Project:   hyperi-agent
// File:      crates/agent-core/src/file_sink.rs
// Purpose:   NDJSON file sink, also used for the reject file
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! NDJSON file sink, also used for the reject file.

use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use file_id::{FileId, get_file_id};
use serde::Serialize;
use tokio::time::Instant;

use crate::cursor::{create_private_dir, private_file_options, sync_dir};
use crate::record::Record;
use crate::sink::{Delivery, DeliveryFuture, Sink};

/// How a file is rotated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rotation {
    /// Rotate before a write once the file has reached this size.
    pub max_bytes: u64,
    /// Rotated files kept beside the live one, as `<name>.1` to `<name>.<keep>`.
    pub keep: u32,
}

/// Appends lines to a file rotated by size, and syncs before it answers.
#[derive(Debug, Clone)]
pub struct NdjsonFile {
    inner: Arc<Inner>,
}

#[derive(Debug)]
struct Inner {
    path: PathBuf,
    rotation: Rotation,
    /// The open file and the id it had, to notice one deleted or replaced.
    file: Mutex<Option<(File, Option<FileId>)>>,
}

/// The most bytes [`NdjsonFile::copy_lines`] holds of one line.
const COPIED_LINE_MAX: u64 = 1 << 20;

impl NdjsonFile {
    /// A writer for `path`. Nothing is opened until the first write.
    #[must_use]
    pub fn new(path: impl Into<PathBuf>, rotation: Rotation) -> Self {
        Self {
            inner: Arc::new(Inner {
                path: path.into(),
                rotation,
                file: Mutex::new(None),
            }),
        }
    }

    /// The live file's path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.inner.path
    }

    /// Appends one line per value and syncs the data to disk.
    ///
    /// # Errors
    ///
    /// Returns the I/O error from serialising, rotating, writing or syncing.
    pub async fn append<T: Serialize + Sync>(&self, values: &[T]) -> io::Result<()> {
        let mut body = Vec::new();
        for value in values {
            serde_json::to_writer(&mut body, value).map_err(io::Error::other)?;
            body.push(b'\n');
        }
        let inner = Arc::clone(&self.inner);
        tokio::task::spawn_blocking(move || inner.write(&body))
            .await
            .map_err(io::Error::other)?
    }

    /// Appends `body` as it is and syncs it, blocking the calling thread.
    ///
    /// # Errors
    ///
    /// Returns the I/O error from rotating, writing or syncing.
    pub fn append_raw_blocking(&self, body: &[u8]) -> io::Result<()> {
        self.inner.write(body)
    }

    /// Appends each line `from` gives until it ends, blocking the calling thread. Lines that come
    /// together share one sync. A line the file can't take goes to `refused` with why, and one over
    /// `COPIED_LINE_MAX` is cut into lines of that length.
    pub fn copy_lines(&self, from: impl Read, mut refused: impl FnMut(&io::Error, &[u8])) {
        let mut reader = BufReader::new(from);
        let mut lines = Vec::new();
        let mut cut = false;
        loop {
            match (&mut reader)
                .take(COPIED_LINE_MAX)
                .read_until(b'\n', &mut lines)
            {
                Ok(0) => return,
                Ok(_) => {}
                Err(e) => return refused(&e, &lines),
            }
            // The newline of a line that was cut at its last byte.
            if cut && lines == b"\n" {
                cut = false;
                lines.clear();
                continue;
            }
            cut = !lines.ends_with(b"\n");
            if cut {
                lines.push(b'\n');
            } else if let Some(last) = memchr::memrchr(b'\n', reader.buffer()) {
                lines.extend_from_slice(&reader.buffer()[..=last]);
                reader.consume(last + 1);
            }
            if self.append_raw_blocking(&lines).is_err() {
                // None of them were kept, and the file can have room for some.
                for line in lines.split_inclusive(|byte| *byte == b'\n') {
                    if let Err(e) = self.append_raw_blocking(line) {
                        refused(&e, line);
                    }
                }
            }
            lines.clear();
        }
    }
}

impl Inner {
    fn write(&self, body: &[u8]) -> io::Result<()> {
        let mut slot = self.file.lock().unwrap_or_else(PoisonError::into_inner);
        let same = |id: &Option<FileId>| id.is_some() && get_file_id(&self.path).ok() == *id;
        let mut live = match slot.take().filter(|(_, id)| same(id)) {
            Some(live) => live,
            None => self.open()?,
        };
        // Its end, not where the last write stopped: someone may have emptied it since.
        let mut len = live.0.seek(SeekFrom::End(0))?;
        if len >= self.rotation.max_bytes {
            drop(live);
            self.rotate()?;
            live = self.open()?;
            len = 0;
        }
        append_whole(&mut live.0, body, len)?;
        *slot = Some(live);
        drop(slot);
        Ok(())
    }

    /// Opens the live file at its last whole line, and syncs its folder so a new file survives a
    /// crash. Half a line is what a crash part-way through a write leaves, and its batch is sent
    /// again.
    /// It is opened for writing, not appending, because Windows refuses `set_len` on an
    /// append-only handle, and this sink is the file's only writer.
    fn open(&self) -> io::Result<(File, Option<FileId>)> {
        let parent = self.path.parent().filter(|p| !p.as_os_str().is_empty());
        if let Some(parent) = parent {
            create_private_dir(parent)?;
        }
        let mut file = private_file_options()
            .create(true)
            .read(true)
            .write(true)
            .open(&self.path)?;
        let len = file.metadata()?.len();
        let whole = whole_lines_end(&mut file, len)?;
        if whole < len {
            tracing::info!(path = %self.path.display(), bytes = len - whole, "cut a partial line from the end of the file");
            file.set_len(whole)?;
        }
        file.seek(SeekFrom::End(0))?;
        sync_dir(parent.unwrap_or_else(|| Path::new(".")))?;
        Ok((file, get_file_id(&self.path).ok()))
    }

    fn rotate(&self) -> io::Result<()> {
        let numbered = |n: u32| {
            let mut name = self.path.clone().into_os_string();
            name.push(format!(".{n}"));
            PathBuf::from(name)
        };
        if self.rotation.keep == 0 {
            return fs::remove_file(&self.path);
        }
        let oldest = numbered(self.rotation.keep);
        if oldest.exists() {
            fs::remove_file(&oldest)?;
        }
        for n in (1..self.rotation.keep).rev() {
            let from = numbered(n);
            if from.exists() {
                fs::rename(&from, numbered(n + 1))?;
            }
        }
        fs::rename(&self.path, numbered(1))
    }
}

/// Where the last newline in the first `len` bytes of `file` ends, 0 without one.
fn whole_lines_end(file: &mut (impl Read + Seek), len: u64) -> io::Result<u64> {
    let mut buf = [0_u8; 8192];
    let mut end = len;
    while end > 0 {
        let start = end.saturating_sub(buf.len() as u64);
        let part = &mut buf[..usize::try_from(end - start).map_err(io::Error::other)?];
        file.seek(SeekFrom::Start(start))?;
        file.read_exact(part)?;
        if let Some(at) = memchr::memrchr(b'\n', part) {
            return Ok(start + at as u64 + 1);
        }
        end = start;
    }
    Ok(0)
}

/// A file a batch is appended to and synced, and cut back to its length before the batch.
trait Appendable: Write {
    fn sync(&mut self) -> io::Result<()>;
    fn cut_to(&mut self, len: u64) -> io::Result<()>;
}

impl Appendable for File {
    fn sync(&mut self) -> io::Result<()> {
        self.sync_data()
    }

    fn cut_to(&mut self, len: u64) -> io::Result<()> {
        self.set_len(len)?;
        self.seek(SeekFrom::Start(len)).map(drop)
    }
}

/// Writes `body` and syncs. On any error the file goes back to `len` bytes, so a retry never
/// follows half a line.
fn append_whole(target: &mut impl Appendable, body: &[u8], len: u64) -> io::Result<()> {
    let written = target.write_all(body).and_then(|()| target.sync());
    if let Err(e) = &written
        && let Err(cut) = target.cut_to(len)
    {
        tracing::warn!(error = %e, %cut, "could not cut a partial write from the file");
    }
    written
}

/// A sink that writes records to an [`NdjsonFile`].
#[derive(Debug, Clone)]
pub struct FileSink {
    file: NdjsonFile,
}

impl FileSink {
    /// A sink writing to `file`.
    #[must_use]
    pub const fn new(file: NdjsonFile) -> Self {
        Self { file }
    }
}

impl Sink for FileSink {
    fn deliver<'a>(&'a self, batch: &'a [Record], _deadline: Instant) -> DeliveryFuture<'a> {
        Box::pin(async move {
            match self.file.append(batch).await {
                Ok(()) => Delivery::Delivered,
                Err(e) => Delivery::Retry {
                    after: None,
                    reason: format!("writing {}: {e}", self.file.path().display()),
                },
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use super::*;

    fn lines(path: &Path) -> Vec<String> {
        fs::read_to_string(path)
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    #[test]
    fn copied_lines_all_land_and_those_the_file_refuses_are_handed_back() {
        let dir = tempfile::tempdir().unwrap();
        // Longer than one read of the source, with an end that has no newline and gets one, as the
        // next open cuts a line without.
        let text = "a line of the log\n".repeat(1000) + "cut";
        let want = format!("{text}\n");
        let roomy = Rotation {
            max_bytes: u64::MAX,
            keep: 0,
        };
        for (name, taken) in [("agent.log", true), ("folder", false)] {
            let path = dir.path().join(name);
            fs::create_dir_all(dir.path().join("folder")).unwrap();
            let mut refused = Vec::new();
            NdjsonFile::new(&path, roomy)
                .copy_lines(text.as_bytes(), |_, lines| refused.extend_from_slice(lines));
            let written = fs::read(&path).unwrap_or_default();
            let (all, none) = if taken {
                (written, refused)
            } else {
                (refused, written)
            };
            assert!(none.is_empty(), "{name}");
            assert_eq!(all, want.as_bytes(), "{name}");
        }
    }

    #[tokio::test]
    async fn appends_one_line_per_value_and_rotates_past_the_limit() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("out").join("events.ndjson");
        let file = NdjsonFile::new(
            &path,
            Rotation {
                max_bytes: 20,
                keep: 2,
            },
        );

        file.append(&["aaaaaaaaaa", "bbbbbbbbbb"]).await.unwrap();
        assert_eq!(lines(&path), vec![r#""aaaaaaaaaa""#, r#""bbbbbbbbbb""#]);

        file.append(&["c"]).await.unwrap();
        file.append(&["dddddddddddddddddddd"]).await.unwrap();
        file.append(&["e"]).await.unwrap();

        // Rotation happens before a write once the file has reached 20 bytes, so "c" (4 bytes)
        // and the 23-byte "d" line share a file.
        assert_eq!(lines(&path), vec![r#""e""#]);
        assert_eq!(
            lines(&dir.path().join("out/events.ndjson.1")),
            vec![r#""c""#, r#""dddddddddddddddddddd""#]
        );
        assert_eq!(
            lines(&dir.path().join("out/events.ndjson.2")),
            vec![r#""aaaaaaaaaa""#, r#""bbbbbbbbbb""#]
        );

        file.append(&["ffffffffffffffffffff"]).await.unwrap();
        file.append(&["g"]).await.unwrap();
        assert_eq!(
            lines(&dir.path().join("out/events.ndjson.2")),
            vec![r#""c""#, r#""dddddddddddddddddddd""#]
        );
        assert!(
            !dir.path().join("out/events.ndjson.3").exists(),
            "kept more than 2 rotated files"
        );
    }

    #[tokio::test]
    async fn a_live_file_deleted_moved_or_emptied_by_someone_else_is_written_from_its_start() {
        type Meddle = fn(&Path) -> io::Result<()>;
        let meddles: [(&str, Meddle); 3] = [
            ("deleted", |path| fs::remove_file(path)),
            ("moved", |path| fs::rename(path, path.with_extension("old"))),
            ("emptied", |path| File::create(path).map(drop)),
        ];
        for (name, meddle) in meddles {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("events.ndjson");
            let rotation = Rotation {
                max_bytes: u64::MAX,
                keep: 1,
            };
            let file = NdjsonFile::new(&path, rotation);
            file.append(&["before"]).await.unwrap();
            meddle(&path).unwrap();
            for line in ["one", "two"] {
                file.append(&[line]).await.unwrap();
            }
            assert_eq!(
                fs::read_to_string(&path).unwrap(),
                "\"one\"\n\"two\"\n",
                "{name}"
            );
        }
    }

    #[tokio::test]
    async fn a_write_failure_is_a_retry_and_the_next_write_recovers() {
        let dir = tempfile::tempdir().unwrap();
        let blocker = dir.path().join("blocker");
        fs::write(&blocker, b"a file where the sink wants a directory").unwrap();
        let sink = FileSink::new(NdjsonFile::new(
            blocker.join("events.ndjson"),
            Rotation {
                max_bytes: 1 << 20,
                keep: 1,
            },
        ));
        let record = crate::record::tests_support::record("x");

        let answer = sink
            .deliver(std::slice::from_ref(&record), Instant::now())
            .await;
        assert_matches!(answer, Delivery::Retry { .. });

        fs::remove_file(&blocker).unwrap();
        let answer = sink
            .deliver(std::slice::from_ref(&record), Instant::now())
            .await;
        assert_eq!(answer, Delivery::Delivered);
        assert_eq!(lines(&blocker.join("events.ndjson")).len(), 1);
    }

    /// A file that takes `room` more bytes and then fails, as a full disk does mid-write.
    struct Filling {
        data: Vec<u8>,
        room: usize,
        syncs: bool,
    }

    impl Write for Filling {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if self.room == 0 {
                return Err(io::Error::other("no space left on device"));
            }
            let taken = buf.len().min(self.room);
            self.data.extend_from_slice(&buf[..taken]);
            self.room -= taken;
            Ok(taken)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Appendable for Filling {
        fn sync(&mut self) -> io::Result<()> {
            if self.syncs {
                Ok(())
            } else {
                Err(io::Error::other("input/output error"))
            }
        }

        fn cut_to(&mut self, len: u64) -> io::Result<()> {
            self.data.truncate(usize::try_from(len).unwrap());
            Ok(())
        }
    }

    #[test]
    fn a_failed_write_leaves_no_partial_line_for_the_retry_to_follow() {
        let mut file = Filling {
            data: b"one\n".to_vec(),
            room: 5,
            syncs: true,
        };
        assert!(append_whole(&mut file, b"two two two\n", 4).is_err());
        assert_eq!(file.data, b"one\n", "the partial line stayed");

        file.room = 100;
        file.syncs = false;
        assert!(append_whole(&mut file, b"two two two\n", 4).is_err());
        assert_eq!(file.data, b"one\n", "a line that may not be on disk stayed");

        file.syncs = true;
        append_whole(&mut file, b"two two two\n", 4).unwrap();
        assert_eq!(file.data, b"one\ntwo two two\n");
    }

    #[test]
    fn the_live_file_can_be_cut_back_and_written_after_the_cut() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("events.ndjson");
        let rotation = Rotation {
            max_bytes: u64::MAX,
            keep: 1,
        };
        let (mut file, _) = NdjsonFile::new(&path, rotation).inner.open().unwrap();
        file.write_all(b"kept\npartial").unwrap();
        file.cut_to(5).unwrap();
        file.write_all(b"next\n").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "kept\nnext\n");
    }

    #[tokio::test]
    async fn a_line_cut_short_by_a_crash_is_not_joined_to_the_next() {
        let long = "x".repeat(20_000);
        // (what the last run left, the whole lines of it)
        let cases = [
            ("\"a\"\n\"b\"\n".to_owned(), vec!["\"a\"", "\"b\""]),
            ("\"a\"\n{\"id\":\"b".to_owned(), vec!["\"a\""]),
            (format!("\"a\"\n{long}"), vec!["\"a\""]),
            ("{\"id\"".to_owned(), vec![]),
            (String::new(), vec![]),
        ];
        for (left, whole) in cases {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("events.ndjson");
            fs::write(&path, &left).unwrap();
            let rotation = Rotation {
                max_bytes: u64::MAX,
                keep: 1,
            };
            let file = NdjsonFile::new(&path, rotation);
            file.append(&["next"]).await.unwrap();
            let want = [whole, vec!["\"next\""]].concat();
            assert_eq!(lines(&path), want, "after {} bytes", left.len());
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn the_folder_and_file_are_private_to_the_owner() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("out").join("events.ndjson");
        let file = NdjsonFile::new(
            &path,
            Rotation {
                max_bytes: 1 << 20,
                keep: 1,
            },
        );
        file.append(&["x"]).await.unwrap();

        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(path.parent().unwrap()), 0o700, "folder");
        assert_eq!(mode(&path), 0o600, "file");
    }

    #[test]
    fn copied_lines_are_cut_at_a_length_and_refused_one_by_one() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.log");
        let rotation = Rotation {
            max_bytes: 10 << 20,
            keep: 1,
        };
        let most = usize::try_from(COPIED_LINE_MAX).unwrap();
        for (length, cut) in [
            (most - 1, &[most - 1][..]),
            (most, &[most]),
            (most + 5, &[most, 5]),
        ] {
            let mut text = vec![b'x'; length];
            text.extend_from_slice(b"\nshort\n\nno newline");
            let _ = fs::remove_file(&path);
            NdjsonFile::new(&path, rotation).copy_lines(text.as_slice(), |e, _| panic!("{e}"));
            let lengths: Vec<usize> = lines(&path).iter().map(String::len).collect();
            assert_eq!(lengths, [cut, &[5, 0, 10]].concat(), "{length}");
        }

        // A folder in the file's place takes no line.
        let file = NdjsonFile::new(dir.path(), rotation);
        let mut refused = Vec::new();
        file.copy_lines(b"one\ntwo\n".as_slice(), |_, line| {
            refused.push(line.to_vec());
        });
        assert_eq!(refused, [b"one\n", b"two\n"]);
    }
}

// Project:   hyperi-agent
// File:      crates/agent-core/src/file_tail/held.rs
// Purpose:   A tracked file's handle, given up when another program needs the file to itself
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A tracked file's handle, given up when another program needs the file to itself.
//!
//! Windows PowerShell's `Add-Content` opens a file without sharing reads, so it fails while
//! anyone reads that file. The Windows binary installs a [`Lender`], whose files are closed when
//! such an open comes, before it can fail.

use std::cell::Cell;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::OnceLock;

use super::Links;

/// An open file another program can take. Only [`Lease::is_lent`] and [`Lease::follow`] work
/// once it has.
pub trait Lease: Send {
    /// Reads at `offset` into `buffer`, and returns 0 at the end of the file.
    ///
    /// # Errors
    ///
    /// Returns the error from the read, or that the file is lent.
    fn read_at(&self, buffer: &mut [u8], offset: u64) -> io::Result<usize>;

    /// Runs `run` on the open file. It may not read or seek, as the file can be open for
    /// overlapped calls alone.
    ///
    /// # Errors
    ///
    /// Returns the error from `run`, or that the file is lent.
    fn with(&self, run: &mut dyn FnMut(&File) -> io::Result<()>) -> io::Result<()>;

    /// Whether another program has the file.
    fn is_lent(&self) -> bool;

    /// Opens a lent file that has left its path, wherever it is now.
    ///
    /// # Errors
    ///
    /// Returns the error from the open, as for a file deleted since.
    fn follow(&self) -> io::Result<File>;

    /// Makes sure another program can still take the file, as a write ends that.
    fn renew(&self);
}

/// Opens a file that another program can take, or `None` where none can be opened so.
pub type Lender = fn(&Path, Links) -> io::Result<Option<Box<dyn Lease>>>;

static LENDER: OnceLock<Lender> = OnceLock::new();

/// Sets how files are lent to other programs, once, at start.
///
/// The Windows binary sets it. Without one, a file stays open until the tail closes it.
pub fn set_lender(lender: Lender) {
    let _ = LENDER.set(lender);
}

enum Handle {
    Own(File),
    Leased {
        lease: Box<dyn Lease>,
        /// The offset of the next read through the lease.
        at: Cell<u64>,
        /// The lent file, open where it is now, once it has left its path.
        followed: Option<File>,
    },
}

/// How a held file is reached: by itself, or through its lease from the next read's offset.
enum Reach<'a> {
    File(&'a File),
    Lease(&'a dyn Lease, &'a Cell<u64>),
}

/// An open file, lent to another program where that is possible.
pub(super) struct Held(Handle);

impl Held {
    pub(super) const fn new(file: File) -> Self {
        Self(Handle::Own(file))
    }

    /// Opens the file at `path` through the [`Lender`], or with `open` where there is none.
    pub(super) fn open(
        path: &Path,
        links: Links,
        open: impl FnOnce() -> io::Result<File>,
    ) -> io::Result<Self> {
        let leased = match LENDER.get() {
            Some(lender) => lender(path, links)?,
            None => None,
        };
        leased.map_or_else(
            || open().map(Self::new),
            |lease| {
                Ok(Self(Handle::Leased {
                    lease,
                    at: Cell::new(0),
                    followed: None,
                }))
            },
        )
    }

    fn reach(&self) -> Reach<'_> {
        match &self.0 {
            Handle::Own(file)
            | Handle::Leased {
                followed: Some(file),
                ..
            } => Reach::File(file),
            Handle::Leased { lease, at, .. } => Reach::Lease(&**lease, at),
        }
    }

    pub(super) fn is_lent(&self) -> bool {
        matches!(self.reach(), Reach::Lease(lease, _) if lease.is_lent())
    }

    pub(super) fn renew(&self) {
        if let Reach::Lease(lease, _) = self.reach() {
            lease.renew();
        }
    }

    /// Opens a lent file that has left its path, wherever it is now.
    pub(super) fn follow(&mut self) -> io::Result<()> {
        if let Handle::Leased {
            lease, followed, ..
        } = &mut self.0
        {
            *followed = Some(lease.follow()?);
        }
        Ok(())
    }

    /// Closes a followed file that the patterns list, so the tail opens it there as a lease.
    pub(super) fn found(&mut self) {
        if let Handle::Leased { followed, .. } = &mut self.0 {
            *followed = None;
        }
    }

    /// Runs `run` on the open file, which it may not read or seek.
    pub(super) fn with<T>(&self, mut run: impl FnMut(&File) -> io::Result<T>) -> io::Result<T> {
        match self.reach() {
            Reach::File(file) => run(file),
            Reach::Lease(lease, _) => {
                let mut got = None;
                lease.with(&mut |file| {
                    got = Some(run(file)?);
                    Ok(())
                })?;
                got.ok_or_else(|| io::Error::other("the lease ran nothing"))
            }
        }
    }

    pub(super) fn metadata(&self) -> io::Result<fs::Metadata> {
        self.with(File::metadata)
    }
}

impl Read for &Held {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self.reach() {
            Reach::File(mut file) => file.read(buffer),
            Reach::Lease(lease, at) => {
                let read = lease.read_at(buffer, at.get())?;
                at.set(at.get() + read as u64);
                Ok(read)
            }
        }
    }
}

impl Seek for &Held {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        let at = match self.reach() {
            Reach::File(mut file) => return file.seek(to),
            Reach::Lease(_, at) => at,
        };
        let (base, by) = match to {
            SeekFrom::Start(offset) => (offset, 0),
            SeekFrom::Current(by) => (at.get(), by),
            SeekFrom::End(by) => (self.metadata()?.len(), by),
        };
        let offset = base
            .checked_add_signed(by)
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
        at.set(offset);
        Ok(offset)
    }
}

impl Read for Held {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        (&*self).read(buffer)
    }
}

impl Seek for Held {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        (&*self).seek(to)
    }
}

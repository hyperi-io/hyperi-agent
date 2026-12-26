// Project:   hyperi-agent
// File:      crates/agent-windows/src/lease.rs
// Purpose:   Files the agent reads and lets go of when another program needs one to itself
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The Windows half of lending a tailed file, installed with
//! `agent_core::file_tail::set_lender`.
//!
//! An opportunistic lock makes Windows hold another program's open and say so here. That open
//! waits with no time limit, so one thread that does nothing else closes the file, and the
//! tail's own work never delays it.
//! <https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/breaking-oplocks>
//!
//! While nobody else has the file, the lock covers every open. Once another program has it, the
//! most Windows gives is a lock on the opens the agent's handle would refuse, and a write ends
//! that one without waiting.
//!
//! The file is opened and locked in one step. Windows counts a file as open for the whole of the
//! open call, and a program that came in the middle of one would be refused.

use std::cell::UnsafeCell;
use std::fs::File;
use std::io;
use std::mem;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, Weak};
use std::time::{Duration, Instant};

use agent_core::file_tail::{Lease, Links};
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_HANDLE_EOF, ERROR_IO_PENDING,
    ERROR_PATH_NOT_FOUND, ERROR_SHARING_VIOLATION, GENERIC_READ, HANDLE, INVALID_HANDLE_VALUE,
    WAIT_TIMEOUT,
};
use windows_sys::Win32::Storage::FileSystem::{
    CREATEFILE2_EXTENDED_PARAMETERS, CreateFile2, ExtendedFileIdType, FILE_ATTRIBUTE_NORMAL,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAG_OVERLAPPED, FILE_ID_128,
    FILE_ID_DESCRIPTOR, FILE_ID_DESCRIPTOR_0, FILE_ID_INFO, FILE_READ_ATTRIBUTES,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FileIdInfo, GetFileInformationByHandleEx,
    OPEN_EXISTING, OpenFileById, ReadFile,
};
use windows_sys::Win32::System::IO::{
    CreateIoCompletionPort, DeviceIoControl, GetOverlappedResult, GetQueuedCompletionStatus,
    OVERLAPPED, OVERLAPPED_0, OVERLAPPED_0_0,
};
use windows_sys::Win32::System::Ioctl::{
    FSCTL_REQUEST_OPLOCK, OPLOCK_LEVEL_CACHE_HANDLE, OPLOCK_LEVEL_CACHE_READ,
    OPLOCK_LEVEL_CACHE_WRITE, REQUEST_OPLOCK_INPUT_BUFFER, REQUEST_OPLOCK_INPUT_FLAG_ACK,
    REQUEST_OPLOCK_INPUT_FLAG_REQUEST, REQUEST_OPLOCK_OUTPUT_BUFFER,
    REQUEST_OPLOCK_OUTPUT_FLAG_ACK_REQUIRED, REQUEST_OPLOCK_OUTPUT_FLAG_MODES_PROVIDED,
};
use windows_sys::Win32::System::Threading::{CreateEventW, INFINITE};
use windows_sys::Win32::System::WindowsProgramming::FILE_FLAG_OPEN_REQUIRING_OPLOCK;

use crate::links::wide_path;

/// How often between two polls a lock that a write ended is asked for again at once. A script's
/// few writes stay covered, and a busy log doesn't cost a request a line.
const REARMS: u32 = 10;
/// Milliseconds before a lock past [`REARMS`], or refused, is asked for again with no poll, as a
/// tail held up by a full queue makes none.
const UNLOCKED_MS: u32 = 500;

/// The lock on opens that the agent's handle would refuse.
const SHARED: u32 = OPLOCK_LEVEL_CACHE_READ | OPLOCK_LEVEL_CACHE_HANDLE;
/// The lock on every open, given while nobody else has the file.
const ALONE: u32 = SHARED | OPLOCK_LEVEL_CACHE_WRITE;

/// An open file and the lock on it. Windows writes to the two cells while a request is pending.
#[repr(C)]
struct Leased {
    /// First, because the port hands back its address as the request's.
    overlapped: UnsafeCell<OVERLAPPED>,
    output: UnsafeCell<REQUEST_OPLOCK_OUTPUT_BUFFER>,
    state: Mutex<State>,
    /// Signalled when a read ends. Used under the state's lock.
    read: OwnedHandle,
}

struct State {
    /// `None` once another program has the file.
    file: Option<File>,
    /// The lock whose request is pending.
    asked: Option<u32>,
    /// How often the lock was asked for again since the last poll.
    rearmed: u32,
}

#[allow(
    unsafe_code,
    clippy::non_send_fields_in_send_ty,
    reason = "the OVERLAPPED's raw pointers are Windows' own, and nothing here follows them"
)]
// SAFETY: Windows alone writes the two cells while a request is pending, and the rest of the
// time they are used under the state's lock.
unsafe impl Send for Leased {}
#[allow(unsafe_code)]
// SAFETY: as for Send.
unsafe impl Sync for Leased {}

impl Leased {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Asks Windows to say when another program needs the file.
    fn ask(self: &Arc<Self>, state: &mut State) -> io::Result<()> {
        self.ask_for(ALONE, state)
            .or_else(|_| self.ask_for(SHARED, state))
    }

    fn ask_for(self: &Arc<Self>, lock: u32, state: &mut State) -> io::Result<()> {
        let Some(file) = &state.file else {
            return Ok(());
        };
        let input = request(lock, REQUEST_OPLOCK_INPUT_FLAG_REQUEST);
        // Windows holds this count until the request completes, and the port's thread drops it.
        let held = Arc::into_raw(Arc::clone(self));
        #[allow(unsafe_code)]
        // SAFETY: no request is pending, so the cells are ours under the state's lock. `held`
        // keeps them alive and in place until this request completes, and the call copies
        // `input`.
        let done = unsafe {
            *self.overlapped.get() = OVERLAPPED::default();
            control(file, &input, self.output.get(), self.overlapped.get())
        };
        if let Err(e) = done
            && !is(&e, ERROR_IO_PENDING)
        {
            #[allow(unsafe_code)]
            // SAFETY: a refused request never completes, so this count is still ours to drop.
            drop(unsafe { Arc::from_raw(held) });
            return Err(e);
        }
        // A request that ends at once goes to the port too, as one that waits does.
        state.asked = Some(lock);
        Ok(())
    }

    /// Asks for the lock again where no request is pending.
    fn renew(self: &Arc<Self>, state: &mut State) -> io::Result<()> {
        state.rearmed = 0;
        if state.asked.is_some() {
            return Ok(());
        }
        self.ask(state)
    }

    /// Whether the file still has no lock after asking again. One being read waits for the next
    /// time, as a read that stalls would hold up every other file here.
    fn is_unlocked(self: &Arc<Self>) -> bool {
        self.state
            .try_lock()
            .map_or(true, |mut state| self.renew(&mut state).is_err())
    }

    /// Acts on what ended the request. `true` leaves the file open with no lock on it.
    // The lock is kept to the end, as the tail must not use or close the file meanwhile.
    fn answer(self: &Arc<Self>, ended_well: bool) -> bool {
        let mut state = self.lock();
        #[allow(unsafe_code)]
        // SAFETY: the request has completed, so Windows is done with the output.
        let output = unsafe { *self.output.get() };
        let lock = state.asked.take();
        let Some(file) = &state.file else {
            return false;
        };
        if !ended_well {
            return true;
        }
        if lock == Some(ALONE) || output.Flags & REQUEST_OPLOCK_OUTPUT_FLAG_MODES_PROVIDED != 0 {
            // Another program's open waits, and closing the file lets it go ahead.
            state.file = None;
            return false;
        }
        if output.Flags & REQUEST_OPLOCK_OUTPUT_FLAG_ACK_REQUIRED != 0 {
            // A rename or delete waits to be told it may go ahead, with the file still open.
            self.acknowledge(file);
        }
        if state.rearmed < REARMS {
            state.rearmed += 1;
            // Refused, it is asked for again by `serve` or the tail's next poll.
            let _ = self.ask(&mut state);
        }
        state.asked.is_none()
    }

    /// Gives up the lock and keeps the file.
    fn acknowledge(&self, file: &File) {
        let input = request(0, REQUEST_OPLOCK_INPUT_FLAG_ACK);
        let mut output = REQUEST_OPLOCK_OUTPUT_BUFFER::default();
        let mut overlapped = self.unqueued(0);
        #[allow(unsafe_code)]
        // SAFETY: the locals outlive the call, and `finish` waits for a pending one.
        let done = unsafe { control(file, &input, &raw mut output, &raw mut overlapped) };
        if let Err(e) = done.or_else(|e| finish(file, &overlapped, e).map(drop)) {
            tracing::debug!(error = %e, "a rename waits until the file is closed");
        }
    }

    /// An OVERLAPPED at `offset` that signals the read event. The event's low bit keeps its
    /// completion off the port.
    fn unqueued(&self, offset: u64) -> OVERLAPPED {
        let [low, high] = [offset & u64::from(u32::MAX), offset >> 32]
            .map(|half| u32::try_from(half).unwrap_or(u32::MAX));
        OVERLAPPED {
            Anonymous: OVERLAPPED_0 {
                Anonymous: OVERLAPPED_0_0 {
                    Offset: low,
                    OffsetHigh: high,
                },
            },
            hEvent: self.read.as_raw_handle().map_addr(|address| address | 1),
            ..OVERLAPPED::default()
        }
    }
}

/// The tail's end of a leased file. Dropping it closes the file, which completes the pending
/// request, and the port's thread then frees it.
struct Reader {
    leased: Arc<Leased>,
    /// Where the file was, and its id on that volume.
    was: Option<(PathBuf, FILE_ID_128)>,
}

impl Drop for Reader {
    fn drop(&mut self) {
        self.leased.lock().file = None;
    }
}

impl Lease for Reader {
    #[expect(
        clippy::significant_drop_tightening,
        reason = "the file must not close during the read"
    )]
    fn read_at(&self, buffer: &mut [u8], offset: u64) -> io::Result<usize> {
        let state = self.leased.lock();
        let file = state.file.as_ref().ok_or_else(lent)?;
        let mut overlapped = self.leased.unqueued(offset);
        let len = u32::try_from(buffer.len()).unwrap_or(u32::MAX);
        #[allow(unsafe_code)]
        // SAFETY: the buffer holds `len` bytes, and `finish` waits for a pending read, so both
        // locals outlive it.
        let done = unsafe {
            ReadFile(
                file.as_raw_handle(),
                buffer.as_mut_ptr(),
                len,
                ptr::null_mut(),
                &raw mut overlapped,
            )
        };
        let started = if done == 0 {
            io::Error::last_os_error()
        } else {
            io::Error::from_raw_os_error(ERROR_IO_PENDING.cast_signed())
        };
        match finish(file, &overlapped, started) {
            Err(e) if is(&e, ERROR_HANDLE_EOF) => Ok(0),
            read => read,
        }
    }

    fn with(&self, run: &mut dyn FnMut(&File) -> io::Result<()>) -> io::Result<()> {
        run(self.leased.lock().file.as_ref().ok_or_else(lent)?)
    }

    fn is_lent(&self) -> bool {
        self.leased.lock().file.is_none()
    }

    fn follow(&self) -> io::Result<File> {
        let (path, id) = self.was.as_ref().ok_or_else(lent)?;
        open_by_id(path.parent().unwrap_or(path), *id)
    }

    fn renew(&self) {
        let renewed = self.leased.renew(&mut self.leased.lock());
        if let Err(e) = renewed {
            tracing::debug!(error = %e, "cannot lock the file for other programs yet; will retry");
        }
    }
}

/// Opens `path` to read, locked so that a program needing the file to itself can have it. `None`
/// where Windows gives no such lock, as on a network share.
///
/// # Errors
///
/// Returns the error from opening the file, a program that has it to itself included.
pub fn open(path: &Path, links: Links) -> io::Result<Option<Box<dyn Lease>>> {
    let (Ok(port), Ok(read)) = (port(), event()) else {
        return Ok(None);
    };
    let file = match open_locked(path, links) {
        Ok(file) => file,
        Err(e)
            if [
                ERROR_SHARING_VIOLATION,
                ERROR_FILE_NOT_FOUND,
                ERROR_PATH_NOT_FOUND,
                ERROR_ACCESS_DENIED,
            ]
            .iter()
            .any(|code| is(&e, *code)) =>
        {
            return Err(e);
        }
        Err(e) => {
            tracing::debug!(path = %path.display(), error = %e, "no lock for other programs on this file");
            return Ok(None);
        }
    };
    #[allow(unsafe_code)]
    // SAFETY: both handles are open. A null result adds nothing to the port.
    if unsafe { CreateIoCompletionPort(file.as_raw_handle(), port, 0, 0) }.is_null() {
        return Ok(None);
    }
    let was = id_of(&file).ok().map(|id| (path.to_path_buf(), id));
    let leased = Arc::new(Leased {
        overlapped: UnsafeCell::new(OVERLAPPED::default()),
        output: UnsafeCell::new(REQUEST_OPLOCK_OUTPUT_BUFFER::default()),
        state: Mutex::new(State {
            file: Some(file),
            asked: None,
            rearmed: 0,
        }),
        read,
    });
    // Every other open of the file waits until this is asked, so nothing comes before it.
    let asked = leased.ask(&mut leased.lock());
    let reader = Reader { leased, was };
    Ok(asked.is_ok().then(|| Box::new(reader) as Box<dyn Lease>))
}

/// Opens `path` so that every later open waits until a lock is asked for. `CreateFileW` takes
/// the flag that does this and ignores it.
fn open_locked(path: &Path, links: Links) -> io::Result<File> {
    let name = wide_path(path);
    let link = if links == Links::Skip {
        FILE_FLAG_OPEN_REPARSE_POINT
    } else {
        0
    };
    let parameters = CREATEFILE2_EXTENDED_PARAMETERS {
        dwSize: size_of_u32::<CREATEFILE2_EXTENDED_PARAMETERS>(),
        dwFileAttributes: FILE_ATTRIBUTE_NORMAL,
        dwFileFlags: FILE_FLAG_OVERLAPPED | FILE_FLAG_OPEN_REQUIRING_OPLOCK | link,
        ..CREATEFILE2_EXTENDED_PARAMETERS::default()
    };
    #[allow(unsafe_code)]
    // SAFETY: the name ends in a NUL, and it and the parameters outlive the call.
    let handle = unsafe {
        CreateFile2(
            name.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            OPEN_EXISTING,
            &raw const parameters,
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    #[allow(unsafe_code)]
    // SAFETY: CreateFile2 returned a new handle that nothing else owns.
    Ok(unsafe { File::from_raw_handle(handle) })
}

fn id_of(file: &File) -> io::Result<FILE_ID_128> {
    let mut info = FILE_ID_INFO::default();
    #[allow(unsafe_code)]
    // SAFETY: the file is open, and the out pointer is a local of the size given.
    let done = unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileIdInfo,
            (&raw mut info).cast(),
            size_of_u32::<FILE_ID_INFO>(),
        )
    };
    if done == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(info.FileId)
}

/// Opens the file with `id` on the volume that holds `folder`, wherever it is now.
fn open_by_id(folder: &Path, id: FILE_ID_128) -> io::Result<File> {
    let volume = File::options()
        .access_mode(FILE_READ_ATTRIBUTES)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(folder)?;
    let descriptor = FILE_ID_DESCRIPTOR {
        dwSize: size_of_u32::<FILE_ID_DESCRIPTOR>(),
        Type: ExtendedFileIdType,
        Anonymous: FILE_ID_DESCRIPTOR_0 { ExtendedFileId: id },
    };
    #[allow(unsafe_code)]
    // SAFETY: the folder is open, and the descriptor outlives the call.
    let handle = unsafe {
        OpenFileById(
            volume.as_raw_handle(),
            &raw const descriptor,
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null(),
            0,
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    #[allow(unsafe_code)]
    // SAFETY: OpenFileById returned a new handle that nothing else owns.
    Ok(unsafe { File::from_raw_handle(handle) })
}

fn event() -> io::Result<OwnedHandle> {
    #[allow(unsafe_code)]
    // SAFETY: an unnamed event with default security takes no pointers.
    let event = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
    if event.is_null() {
        return Err(io::Error::last_os_error());
    }
    #[allow(unsafe_code)]
    // SAFETY: CreateEventW returned a new handle that nothing else owns.
    Ok(unsafe { OwnedHandle::from_raw_handle(event) })
}

const fn request(level: u32, flags: u32) -> REQUEST_OPLOCK_INPUT_BUFFER {
    REQUEST_OPLOCK_INPUT_BUFFER {
        StructureVersion: 1,
        StructureLength: 12,
        RequestedOplockLevel: level,
        Flags: flags,
    }
}

/// Sends a lock request. A pending one is an `ERROR_IO_PENDING` error.
///
/// # Safety
///
/// `output` and `overlapped` stay valid and in place until the request completes.
#[allow(unsafe_code)]
unsafe fn control(
    file: &File,
    input: &REQUEST_OPLOCK_INPUT_BUFFER,
    output: *mut REQUEST_OPLOCK_OUTPUT_BUFFER,
    overlapped: *mut OVERLAPPED,
) -> io::Result<()> {
    // SAFETY: the file is open, `input` outlives the call, and the caller upholds the rest.
    let done = unsafe {
        DeviceIoControl(
            file.as_raw_handle(),
            FSCTL_REQUEST_OPLOCK,
            ptr::from_ref(input).cast(),
            size_of_u32::<REQUEST_OPLOCK_INPUT_BUFFER>(),
            output.cast(),
            size_of_u32::<REQUEST_OPLOCK_OUTPUT_BUFFER>(),
            ptr::null_mut(),
            overlapped,
        )
    };
    if done == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Waits for a call that `started` says is pending, and returns the bytes it moved.
fn finish(file: &File, overlapped: &OVERLAPPED, started: io::Error) -> io::Result<usize> {
    if !is(&started, ERROR_IO_PENDING) {
        return Err(started);
    }
    let mut moved = 0;
    #[allow(unsafe_code)]
    // SAFETY: the file is open, and the out pointer is a local.
    let done = unsafe { GetOverlappedResult(file.as_raw_handle(), overlapped, &raw mut moved, 1) };
    if done == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(usize::try_from(moved).unwrap_or(usize::MAX))
}

fn is(error: &io::Error, code: u32) -> bool {
    error.raw_os_error() == Some(code.cast_signed())
}

fn lent() -> io::Error {
    io::Error::other("the file is lent to another program")
}

fn size_of_u32<T>() -> u32 {
    u32::try_from(mem::size_of::<T>()).unwrap_or(u32::MAX)
}

/// The port every lock request completes on, with the thread that serves it, made at first use.
fn port() -> io::Result<HANDLE> {
    static PORT: OnceLock<Option<usize>> = OnceLock::new();
    PORT.get_or_init(|| {
        #[allow(unsafe_code)]
        // SAFETY: no file and no port ask for a new port.
        let port =
            unsafe { CreateIoCompletionPort(INVALID_HANDLE_VALUE, ptr::null_mut(), 0, 1) };
        if port.is_null() {
            tracing::warn!(error = %io::Error::last_os_error(), "cannot lend files to other programs");
            return None;
        }
        let address = port.expose_provenance();
        std::thread::Builder::new()
            .name("file-lease".into())
            .spawn(move || serve(ptr::with_exposed_provenance_mut(address)))
            .inspect_err(|e| tracing::warn!(error = %e, "cannot lend files to other programs"))
            .ok()
            .map(|_| address)
    })
    .map(ptr::with_exposed_provenance_mut)
    .ok_or_else(|| io::Error::other("no thread to lend files"))
}

/// Answers each lock request as Windows ends it, for as long as the agent runs.
fn serve(port: RawHandle) {
    let mut unlocked: Vec<Weak<Leased>> = Vec::new();
    let mut renewed = Instant::now();
    loop {
        if renewed.elapsed() >= Duration::from_millis(UNLOCKED_MS.into()) {
            unlocked.retain(|file| file.upgrade().is_some_and(|file| file.is_unlocked()));
            renewed = Instant::now();
        }
        let wait = if unlocked.is_empty() {
            INFINITE
        } else {
            let waited = u32::try_from(renewed.elapsed().as_millis()).unwrap_or(UNLOCKED_MS);
            UNLOCKED_MS.saturating_sub(waited)
        };
        let mut bytes = 0;
        let mut key = 0;
        let mut overlapped: *mut OVERLAPPED = ptr::null_mut();
        #[allow(unsafe_code)]
        // SAFETY: the port stays open for the life of the process, and the out pointers are
        // locals.
        let ended_well = unsafe {
            GetQueuedCompletionStatus(
                port,
                &raw mut bytes,
                &raw mut key,
                &raw mut overlapped,
                wait,
            )
        };
        if overlapped.is_null() {
            let error = io::Error::last_os_error();
            if is(&error, WAIT_TIMEOUT) {
                continue;
            }
            tracing::error!(%error, "stopped lending files to other programs");
            return;
        }
        #[allow(unsafe_code)]
        // SAFETY: only `ask` puts requests on the port, as every other call's event has its low
        // bit set. Each completes once, with the address of the OVERLAPPED that starts a Leased
        // whose count `ask` left for this.
        let leased = unsafe { Arc::from_raw(overlapped.cast_const().cast::<Leased>()) };
        if leased.answer(ended_well != 0) {
            let file = Arc::downgrade(&leased);
            if unlocked.is_empty() {
                renewed = Instant::now();
            }
            if !unlocked.iter().any(|held| held.ptr_eq(&file)) {
                unlocked.push(file);
            }
        }
    }
}

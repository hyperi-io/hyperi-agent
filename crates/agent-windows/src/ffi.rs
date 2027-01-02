// Project:   hyperi-agent
// File:      crates/agent-windows/src/ffi.rs
// Purpose:   Owned Event Log handles and the wevtapi calls the source makes
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Owned Event Log handles and the wevtapi calls the source makes.
//!
//! Every handle closes on drop. All of them are made and used on the reader's own thread.

use std::fmt;
use std::io;
use std::ptr;
use std::time::Duration;

use windows_registry::LOCAL_MACHINE;
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_EVT_CHANNEL_NOT_FOUND, ERROR_EVT_INVALID_CHANNEL_PATH,
    ERROR_EVT_INVALID_QUERY, ERROR_EVT_QUERY_RESULT_INVALID_POSITION, ERROR_EVT_QUERY_RESULT_STALE,
    ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_OPERATION, ERROR_NO_MORE_ITEMS, ERROR_NOT_FOUND,
    ERROR_TIMEOUT, FILETIME, GetLastError, HANDLE, WAIT_FAILED, WAIT_TIMEOUT,
};
use windows_sys::Win32::System::EventLog::{
    EVT_CHANNEL_CONFIG_PROPERTY_ID, EVT_HANDLE, EVT_VARIANT, EvtChannelConfigEnabled,
    EvtChannelConfigType, EvtChannelLoggingConfigMaxSize, EvtChannelTypeAnalytic,
    EvtChannelTypeDebug, EvtClose, EvtCreateBookmark, EvtFormatMessage, EvtFormatMessageXml,
    EvtGetChannelConfigProperty, EvtGetLogInfo, EvtLogFileSize, EvtLogOldestRecordNumber, EvtNext,
    EvtOpenChannelConfig, EvtOpenChannelPath, EvtOpenLog, EvtOpenPublisherMetadata, EvtQuery,
    EvtQueryChannelPath, EvtQueryReverseDirection, EvtRender, EvtRenderBookmark, EvtRenderEventXml,
    EvtSubscribe, EvtSubscribeStartAfterBookmark, EvtSubscribeStartAtOldestRecord,
    EvtSubscribeStrict, EvtUpdateBookmark,
};
use windows_sys::Win32::System::Registry::RegQueryInfoKeyW;
use windows_sys::Win32::System::Threading::{CreateEventW, ResetEvent, WaitForMultipleObjects};

/// Opens an `unsafe` block, with the reason it is sound and a test of that where one is cheap.
macro_rules! trust_me {
    ($why:literal, $code:expr $(,)?) => {
        trust_me!($why, true, $code)
    };
    ($why:literal, $check:expr, $code:expr $(,)?) => {{
        const { assert!(!$why.is_empty(), "trust_me! needs a reason") };
        debug_assert!($check, "you said to trust you: {}", $why);
        #[allow(
            unsafe_code,
            reason = "the one place this module opens an `unsafe` block"
        )]
        // SAFETY: the caller's reason.
        let trusted = unsafe { $code };
        trusted
    }};
    ($($code:tt)*) => {
        compile_error!("says who? trust_me!(\"the reason\", a test of it, the code)")
    };
}

/// The key with one key a channel.
const CHANNELS: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Channels";

/// The most handles one wait call takes.
pub const MAX_WAIT: usize = 64;

/// A Win32 error code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Code(pub u32);

impl Code {
    fn last() -> Self {
        #[allow(unsafe_code)]
        // SAFETY: reads the calling thread's last-error value and has no preconditions.
        let code = unsafe { GetLastError() };
        Self(code)
    }

    /// The bookmarked event is gone, or the log was cleared or wrapped under the reader.
    /// A read after a bookmark the API took but cannot place fails with an invalid operation.
    #[must_use]
    pub const fn is_gap(self) -> bool {
        matches!(
            self.0,
            ERROR_NOT_FOUND
                | ERROR_EVT_QUERY_RESULT_STALE
                | ERROR_EVT_QUERY_RESULT_INVALID_POSITION
                | ERROR_INVALID_OPERATION
        )
    }

    /// What a subscription that has answered no more items says to each read until its next
    /// event arrives.
    #[must_use]
    pub const fn is_caught_up(self) -> bool {
        self.0 == ERROR_INVALID_OPERATION
    }

    /// The host has no such channel.
    #[must_use]
    pub const fn is_missing_channel(self) -> bool {
        matches!(
            self.0,
            ERROR_EVT_CHANNEL_NOT_FOUND | ERROR_EVT_INVALID_CHANNEL_PATH
        )
    }

    /// The events asked for don't fit in one read (`RPC_S_INVALID_BOUND`), so ask for fewer.
    #[must_use]
    pub const fn is_too_many(self) -> bool {
        self.0 == 1734
    }

    /// The service account may not read the channel.
    #[must_use]
    pub const fn is_denied(self) -> bool {
        self.0 == ERROR_ACCESS_DENIED
    }

    /// The query itself may be why, and not the channel, the account or the place to start.
    #[must_use]
    pub const fn may_be_the_query(self) -> bool {
        !self.is_missing_channel() && !self.is_denied() && !self.is_gap()
    }

    /// The `XPath` is not one the Event Log accepts.
    #[must_use]
    pub const fn is_bad_query(self) -> bool {
        self.0 == ERROR_EVT_INVALID_QUERY
    }
}

impl fmt::Display for Code {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let os = io::Error::from_raw_os_error(i32::from_ne_bytes(self.0.to_ne_bytes()));
        write!(f, "{os}")
    }
}

/// An Event Log handle: a subscription, a query, an event or a bookmark.
#[derive(Debug)]
pub struct EvtHandle(EVT_HANDLE);

/// Handles closed so far, for a test of one that goes as its owner waits.
#[cfg(test)]
pub static CLOSED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

impl Drop for EvtHandle {
    fn drop(&mut self) {
        #[allow(unsafe_code)]
        // SAFETY: the handle came non-zero from an Evt call and is closed only here.
        let _ = unsafe { EvtClose(self.0) };
        #[cfg(test)]
        CLOSED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
}

fn owned(handle: EVT_HANDLE) -> Result<EvtHandle, Code> {
    if handle == 0 {
        Err(Code::last())
    } else {
        Ok(EvtHandle(handle))
    }
}

/// A manual-reset event the Event Log sets when a subscription has events to read.
#[derive(Debug)]
pub struct Signal(HANDLE);

impl Signal {
    /// A new event, set, so the first wait reads what is already queued.
    ///
    /// # Errors
    ///
    /// Returns the Win32 error when the event cannot be made.
    pub fn new() -> Result<Self, Code> {
        #[allow(unsafe_code)]
        // SAFETY: null security attributes and a null name are both allowed.
        let handle = unsafe { CreateEventW(ptr::null(), 1, 1, ptr::null()) };
        if handle.is_null() {
            Err(Code::last())
        } else {
            Ok(Self(handle))
        }
    }

    /// Clears the event once its subscription has nothing left to read.
    pub fn reset(&self) {
        #[allow(unsafe_code)]
        // SAFETY: self.0 is a live event handle owned by self.
        let _ = unsafe { ResetEvent(self.0) };
    }
}

impl Drop for Signal {
    fn drop(&mut self) {
        #[allow(unsafe_code)]
        // SAFETY: self.0 came from CreateEventW and is closed only here.
        let _ = unsafe { CloseHandle(self.0) };
    }
}

/// Waits up to `timeout` for any of the first [`MAX_WAIT`] signals. `Ok(true)` when one is set.
///
/// # Errors
///
/// Returns the Win32 error when the wait itself fails.
pub fn wait_any(signals: &[&Signal], timeout: Duration) -> Result<bool, Code> {
    let millis = u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX);
    if signals.is_empty() {
        std::thread::sleep(timeout);
        return Ok(false);
    }
    let handles: Vec<HANDLE> = signals.iter().take(MAX_WAIT).map(|s| s.0).collect();
    let count = u32::try_from(handles.len()).unwrap_or(0);
    #[allow(unsafe_code)]
    // SAFETY: handles holds count live event handles, borrowed from signals for the call.
    let result = unsafe { WaitForMultipleObjects(count, handles.as_ptr(), 0, millis) };
    match result {
        WAIT_TIMEOUT => Ok(false),
        WAIT_FAILED => Err(Code::last()),
        _ => Ok(true),
    }
}

/// Where a subscription starts.
#[derive(Debug, Clone, Copy)]
pub enum StartAt<'a> {
    /// Just after the bookmarked event. Fails if that event is gone.
    After(&'a EvtHandle),
    /// At the oldest event the channel holds.
    Oldest,
}

/// Subscribes to a structured `QueryList` in pull mode, setting `signal` as events arrive.
/// The service sets `signal` for as long as the subscription is open, so the caller closes
/// the subscription before the signal.
///
/// # Errors
///
/// Returns the Win32 error: [`Code::is_gap`] for a bookmark whose event is gone, and the
/// other `is_` checks for a missing channel, a refusal or a bad `XPath`.
pub fn subscribe(signal: &Signal, query: &str, start: StartAt<'_>) -> Result<EvtHandle, Code> {
    let query = wide(query);
    let (bookmark, flags) = match start {
        StartAt::After(bookmark) => (
            bookmark.0,
            EvtSubscribeStartAfterBookmark | EvtSubscribeStrict,
        ),
        StartAt::Oldest => (0, EvtSubscribeStartAtOldestRecord),
    };
    #[allow(unsafe_code)]
    // SAFETY: query is NUL-terminated and outlives the call. A structured query takes a null
    // channel path. With no callback the subscription is pull mode, signalling `signal`.
    let handle = unsafe {
        EvtSubscribe(
            0,
            signal.0,
            ptr::null(),
            query.as_ptr(),
            bookmark,
            ptr::null(),
            None,
            flags,
        )
    };
    owned(handle)
}

/// Checks a structured query against this host without reading from it.
///
/// # Errors
///
/// Returns the Win32 error for a missing channel or a bad `XPath`.
pub fn probe(query: &str) -> Result<(), Code> {
    let query = wide(query);
    #[allow(unsafe_code)]
    // SAFETY: query is NUL-terminated and outlives the call. A structured query takes a null path.
    let handle = unsafe { EvtQuery(0, ptr::null(), query.as_ptr(), EvtQueryChannelPath) };
    owned(handle).map(drop)
}

/// One property of `channel`'s configuration, for a property that is a plain number.
fn channel_config(
    channel: &str,
    property: EVT_CHANNEL_CONFIG_PROPERTY_ID,
) -> Result<EVT_VARIANT, Code> {
    let path = wide(channel);
    #[allow(unsafe_code)]
    // SAFETY: path is NUL-terminated and outlives the call. Session 0 is the local host.
    let config = owned(unsafe { EvtOpenChannelConfig(0, path.as_ptr(), 0) })?;
    #[allow(unsafe_code)]
    // SAFETY: EVT_VARIANT is plain data, for which all zeroes is a valid value.
    let mut value: EVT_VARIANT = unsafe { std::mem::zeroed() };
    let size = u32::try_from(std::mem::size_of::<EVT_VARIANT>()).unwrap_or(u32::MAX);
    let mut used = 0u32;
    #[allow(unsafe_code)]
    // SAFETY: value is a writable EVT_VARIANT of `size` bytes and config is an open handle.
    let ok = unsafe {
        EvtGetChannelConfigProperty(config.0, property, 0, size, &raw mut value, &raw mut used)
    };
    if ok == 0 {
        return Err(Code::last());
    }
    Ok(value)
}

/// Whether `channel` is switched off, so it takes no events.
///
/// # Errors
///
/// Returns the Win32 error for a channel the host lacks or the agent may not look at.
pub fn is_off(channel: &str) -> Result<bool, Code> {
    let value = channel_config(channel, EvtChannelConfigEnabled)?;
    #[allow(unsafe_code)]
    // SAFETY: the enabled property is returned as an EvtVarTypeBoolean.
    let on = unsafe { value.Anonymous.BooleanVal };
    Ok(on == 0)
}

/// The most bytes `channel` takes before Windows writes over its oldest events.
///
/// # Errors
///
/// Returns the Win32 error for a channel the host lacks or the agent may not look at.
pub fn max_size(channel: &str) -> Result<u64, Code> {
    let value = channel_config(channel, EvtChannelLoggingConfigMaxSize)?;
    Ok(trust_me!(
        "the maximum size property is returned as an EvtVarTypeUInt64",
        value.Anonymous.UInt64Val
    ))
}

/// What `channel`'s log file holds.
#[derive(Debug, Clone, Copy)]
pub struct LogFile {
    /// The number of its oldest event, from 1 since the log was last cleared. An event's own record
    /// number goes on counting through a clear.
    pub oldest: u64,
    /// The size of the file in bytes.
    pub bytes: u64,
}

/// Looks at the log file of `channel`.
///
/// # Errors
///
/// Returns the Win32 error for a channel the host lacks or the agent may not read.
pub fn log_file(channel: &str) -> Result<LogFile, Code> {
    let path = wide(channel);
    let log = owned(trust_me!(
        "path is NUL-terminated and outlives the call, and session 0 is the local host",
        path.last() == Some(&0),
        EvtOpenLog(0, path.as_ptr(), EvtOpenChannelPath)
    ))?;
    let number = |property| {
        let mut value: EVT_VARIANT = trust_me!(
            "EVT_VARIANT is plain data, for which all zeroes is a valid value",
            std::mem::zeroed()
        );
        let size = u32::try_from(std::mem::size_of::<EVT_VARIANT>()).unwrap_or(u32::MAX);
        let mut used = 0u32;
        let ok = trust_me!(
            "value is a writable EVT_VARIANT of `size` bytes and log is an open handle",
            EvtGetLogInfo(log.0, property, size, &raw mut value, &raw mut used)
        );
        if ok == 0 {
            return Err(Code::last());
        }
        Ok(trust_me!(
            "both properties asked for are returned as an EvtVarTypeUInt64",
            value.Anonymous.UInt64Val
        ))
    };
    Ok(LogFile {
        oldest: number(EvtLogOldestRecordNumber)?,
        bytes: number(EvtLogFileSize)?,
    })
}

/// When `channel` was last registered or its settings changed, as the time its registry key was
/// written. `None` for one the host lacks and for the classic logs, which have no such key.
#[must_use]
pub fn registered(channel: &str) -> Option<u64> {
    key_written(&format!(r"{CHANNELS}\{channel}"))
}

/// When the key `path` under `HKLM` was last written, in 100 ns since 1601.
#[must_use]
pub fn key_written(path: &str) -> Option<u64> {
    let key = LOCAL_MACHINE.open(path).ok()?;
    let mut written = FILETIME::default();
    #[allow(
        unsafe_code,
        reason = "windows-registry has no call for a key's write time"
    )]
    // SAFETY: key is open, written is a writable FILETIME, and each null is an answer not wanted.
    let failed = unsafe {
        RegQueryInfoKeyW(
            key.as_raw(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &raw mut written,
        )
    };
    let time = u64::from(written.dwHighDateTime) << 32 | u64::from(written.dwLowDateTime);
    (failed == 0).then_some(time)
}

/// `Analytic` or `Debug` for a channel of a type no subscriber can read, which `EvtQuery`
/// still accepts. `None` for an Admin or Operational channel.
///
/// # Errors
///
/// Returns the Win32 error for a channel the host lacks or the agent may not look at.
pub fn unsubscribable(channel: &str) -> Result<Option<&'static str>, Code> {
    let value = channel_config(channel, EvtChannelConfigType)?;
    #[allow(unsafe_code)]
    // SAFETY: the channel type property is returned as an EvtVarTypeUInt32.
    let kind = unsafe { value.Anonymous.UInt32Val };
    Ok(match i32::try_from(kind) {
        Ok(k) if k == EvtChannelTypeAnalytic => Some("Analytic"),
        Ok(k) if k == EvtChannelTypeDebug => Some("Debug"),
        _ => None,
    })
}

/// Up to `max` of the oldest events a structured query returns from this host's logs, as XML.
///
/// # Errors
///
/// Returns the Win32 error from the query or a read.
pub fn oldest(query: &str, max: usize) -> Result<Vec<String>, Code> {
    from_end(query, max, 0, NEWEST_WAIT_MS)
}

/// The newest event a structured query returns from this host's logs, as XML. It waits for
/// little, as the thread that reads every channel calls it.
///
/// # Errors
///
/// Returns the Win32 error from the query or the read.
pub fn newest(query: &str) -> Result<Option<String>, Code> {
    let events = from_end(query, 1, EvtQueryReverseDirection, 500)?;
    Ok(events.into_iter().next())
}

fn from_end(query: &str, max: usize, direction: u32, wait_ms: u32) -> Result<Vec<String>, Code> {
    let query = wide(query);
    let handle = trust_me!(
        "query is NUL-terminated and outlives the call, and a structured query takes a null path",
        query.last() == Some(&0),
        EvtQuery(
            0,
            ptr::null(),
            query.as_ptr(),
            EvtQueryChannelPath | direction
        )
    );
    // Closing the query closes its events, so it stays open until each one is read.
    let results = owned(handle)?;
    match take(&results, max, wait_ms) {
        Err(code) if code.0 == ERROR_NO_MORE_ITEMS => Ok(Vec::new()),
        events => (events?.iter())
            .map(|event| render_event(event, &mut Vec::new()))
            .collect(),
    }
}

/// A bookmark on the newest event of `channel`, whatever the query, so a new stream can start
/// after it. `None` when the channel is empty. The bookmark is taken while the query is open.
///
/// # Errors
///
/// Returns the Win32 error from the query or the bookmark.
pub fn newest_bookmark(channel: &str) -> Result<Option<EvtHandle>, Code> {
    let path = wide(channel);
    let all = wide("*");
    #[allow(unsafe_code)]
    // SAFETY: both strings are NUL-terminated and outlive the call.
    let handle = unsafe {
        EvtQuery(
            0,
            path.as_ptr(),
            all.as_ptr(),
            EvtQueryChannelPath | EvtQueryReverseDirection,
        )
    };
    let results = owned(handle)?;
    // A channel slow to answer is an error, as one taken for empty is read from its oldest event.
    let newest = match take(&results, 1, NEWEST_WAIT_MS) {
        Err(code) if code.0 == ERROR_NO_MORE_ITEMS => return Ok(None),
        events => events?.into_iter().next(),
    };
    let Some(event) = newest else {
        return Ok(None);
    };
    let marker = bookmark(None)?;
    update_bookmark(&marker, &event)?;
    Ok(Some(marker))
}

/// Up to `max` (at most [`MAX_WAIT`]) events from a subscription or query, without waiting.
/// Empty when there are none.
///
/// # Errors
///
/// Returns the Win32 error: [`Code::is_gap`] when the log was cleared or wrapped under it.
pub fn next(results: &EvtHandle, max: usize) -> Result<Vec<EvtHandle>, Code> {
    match take(results, max, 0) {
        Err(code) if code.0 == ERROR_NO_MORE_ITEMS || code.0 == ERROR_TIMEOUT => Ok(Vec::new()),
        events => events,
    }
}

/// Milliseconds a channel's newest event is waited for.
const NEWEST_WAIT_MS: u32 = 10_000;

/// Up to `max` events, waiting `wait_ms` for the first.
fn take(results: &EvtHandle, max: usize, wait_ms: u32) -> Result<Vec<EvtHandle>, Code> {
    let mut raw: [EVT_HANDLE; MAX_WAIT] = [0; MAX_WAIT];
    let max = u32::try_from(max.min(MAX_WAIT)).unwrap_or(1);
    let mut returned: u32 = 0;
    #[allow(unsafe_code)]
    // SAFETY: raw has room for max handles and returned is a live u32 for the call.
    let ok = unsafe {
        EvtNext(
            results.0,
            max,
            raw.as_mut_ptr(),
            wait_ms,
            0,
            &raw mut returned,
        )
    };
    if ok == 0 {
        return Err(Code::last());
    }
    let count = usize::try_from(returned).unwrap_or(0).min(MAX_WAIT);
    Ok(raw[..count].iter().map(|&h| EvtHandle(h)).collect())
}

/// A bookmark, empty or from the XML a previous [`render_bookmark`] gave.
///
/// # Errors
///
/// Returns the Win32 error for XML that is not a bookmark.
pub fn bookmark(xml: Option<&str>) -> Result<EvtHandle, Code> {
    let xml = xml.map(wide);
    let text = xml.as_ref().map_or(ptr::null(), Vec::as_ptr);
    #[allow(unsafe_code)]
    // SAFETY: text is null or a NUL-terminated string that outlives the call.
    let handle = unsafe { EvtCreateBookmark(text) };
    owned(handle)
}

/// Moves `bookmark` to `event`.
///
/// # Errors
///
/// Returns the Win32 error.
pub fn update_bookmark(bookmark: &EvtHandle, event: &EvtHandle) -> Result<(), Code> {
    #[allow(unsafe_code)]
    // SAFETY: both are live handles: a bookmark and an event.
    let ok = unsafe { EvtUpdateBookmark(bookmark.0, event.0) };
    if ok == 0 { Err(Code::last()) } else { Ok(()) }
}

/// An event as XML. `buffer` is reused across calls.
///
/// # Errors
///
/// Returns the Win32 error.
pub fn render_event(event: &EvtHandle, buffer: &mut Vec<u16>) -> Result<String, Code> {
    render(event, EvtRenderEventXml, buffer)
}

/// The locale id of en-US, the language message text is read in where the provider has it.
pub const EN_US: u32 = 0x0409;
/// Locale 0, the host's own language.
pub const HOST_LOCALE: u32 = 0;

/// A provider's message tables in `locale`, which give its events their text.
///
/// # Errors
///
/// Returns the Win32 error, such as for a provider with no tables installed here.
pub fn open_publisher(name: &str, locale: u32) -> Result<EvtHandle, Code> {
    let name = wide(name);
    #[allow(unsafe_code)]
    // SAFETY: name is NUL-terminated and outlives the call, and a null log file path reads the
    // installed provider.
    let handle = unsafe { EvtOpenPublisherMetadata(0, name.as_ptr(), ptr::null(), locale, 0) };
    owned(handle)
}

/// An event as XML with a `RenderingInfo` element holding its message, level, task and
/// opcode text, from `publisher`'s message tables.
///
/// # Errors
///
/// Returns the Win32 error, such as for a message the tables lack.
pub fn render_event_text(
    publisher: &EvtHandle,
    event: &EvtHandle,
    buffer: &mut Vec<u16>,
) -> Result<String, Code> {
    if buffer.is_empty() {
        buffer.resize(4096, 0);
    }
    loop {
        let size = u32::try_from(buffer.len()).unwrap_or(u32::MAX);
        let mut used: u32 = 0;
        #[allow(unsafe_code)]
        // SAFETY: both handles are live, buffer holds size UTF-16 units, and used is live.
        let ok = unsafe {
            EvtFormatMessage(
                publisher.0,
                event.0,
                0,
                0,
                ptr::null(),
                EvtFormatMessageXml,
                size,
                buffer.as_mut_ptr(),
                &raw mut used,
            )
        };
        let units = usize::try_from(used).unwrap_or(0);
        if ok != 0 {
            let text = buffer.get(..units).unwrap_or_default();
            let text = text.trim_suffix(&[0]);
            return Ok(String::from_utf16_lossy(text));
        }
        let code = Code::last();
        if code.0 != ERROR_INSUFFICIENT_BUFFER || units <= buffer.len() {
            return Err(code);
        }
        buffer.resize(units, 0);
    }
}

/// A bookmark as XML, the stream's cursor.
///
/// # Errors
///
/// Returns the Win32 error.
pub fn render_bookmark(bookmark: &EvtHandle, buffer: &mut Vec<u16>) -> Result<String, Code> {
    render(bookmark, EvtRenderBookmark, buffer)
}

fn render(fragment: &EvtHandle, flags: u32, buffer: &mut Vec<u16>) -> Result<String, Code> {
    if buffer.is_empty() {
        buffer.resize(4096, 0);
    }
    loop {
        let size = u32::try_from(buffer.len() * 2).unwrap_or(u32::MAX);
        let mut used: u32 = 0;
        let mut properties: u32 = 0;
        #[allow(unsafe_code)]
        // SAFETY: buffer is valid for size bytes of writes, and used and properties are live.
        let ok = unsafe {
            EvtRender(
                0,
                fragment.0,
                flags,
                size,
                buffer.as_mut_ptr().cast(),
                &raw mut used,
                &raw mut properties,
            )
        };
        let units = usize::try_from(used).unwrap_or(0).div_ceil(2);
        if ok != 0 {
            let text = buffer.get(..units).unwrap_or_default();
            let text = text.trim_suffix(&[0]);
            return Ok(String::from_utf16_lossy(text));
        }
        let code = Code::last();
        if code.0 != ERROR_INSUFFICIENT_BUFFER || units <= buffer.len() {
            return Err(code);
        }
        buffer.resize(units, 0);
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

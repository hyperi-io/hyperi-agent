// Project:   hyperi-agent
// File:      crates/agent-windows/src/service.rs
// Purpose:   Runs the agent under the Windows service control manager
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Runs the agent under the Windows service control manager.
//!
//! `define_windows_service!` expands to an unsafe parse of the arguments the service control
//! manager passes, which is why this module allows `unsafe_code`.

#![allow(unsafe_code)]

use std::ffi::OsString;
use std::fmt::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use agent_core::cursor::replace_private_file;
use agent_core::file_sink::{NdjsonFile, Rotation};
use agent_core::own_events::{Kind, LocalWriter, Severity};
use agent_core::reload::ReloadRequest;
use tokio_util::sync::CancellationToken;
use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{
    self, ServiceControlHandlerResult, ServiceStatusHandle,
};
use windows_service::{define_windows_service, service_dispatcher};

/// The name the MSI registers the service under.
pub const SERVICE_NAME: &str = "HyperIAgent";

/// How long a stop may take: the pipeline gives the batch in hand and then its sources a
/// `STOP_GRACE` each, and the runtime then gives blocking threads `EXIT_GRACE`.
const STOP_WAIT: Duration = agent_core::pipeline::STOP_LIMIT;

/// The agent, run until the token is cancelled.
///
/// It re-reads its config each time the reload request is made, as `sc control <name>
/// paramchange` makes it. An error stops the service with exit code 1, which the MSI sets the
/// service control manager to treat as a failure, so its recovery actions restart the service.
pub type Run = Box<dyn FnOnce(CancellationToken, ReloadRequest) -> Result<(), String> + Send>;

/// The service log: 30 MB at most, the oldest rotated file dropped first.
const LOG_ROTATION: Rotation = Rotation {
    max_bytes: 10 << 20,
    keep: 2,
};

static RUN: OnceLock<Mutex<Option<(CancellationToken, Run)>>> = OnceLock::new();
static LOG: OnceLock<PathBuf> = OnceLock::new();

define_windows_service!(ffi_service_main, service_main);

/// Hands this process to the service control manager and runs `run` as the service, its log
/// written to `log`. A stop from the control manager cancels `stop`. Blocks until the service
/// stops.
///
/// # Errors
///
/// Returns the dispatcher's error, such as when the process was started from a console and
/// not by the service control manager.
pub fn run_as_service(log: PathBuf, stop: CancellationToken, run: Run) -> Result<(), String> {
    *RUN.get_or_init(|| Mutex::new(None))
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = Some((stop, run));
    let _ = LOG.set(log);
    service_dispatcher::start(SERVICE_NAME, ffi_service_main).map_err(|e| e.to_string())
}

/// The pipe stderr is copied through, and the thread writing it to the log file. Dropping it
/// detaches stderr and waits for the thread to write every line it was given, so the last
/// lines before the process exits reach the file.
struct ServiceLog {
    writer: Option<std::io::PipeWriter>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for ServiceLog {
    fn drop(&mut self) {
        use windows_sys::Win32::System::Console::{STD_ERROR_HANDLE, SetStdHandle};
        // SAFETY: a null stderr makes later writes fail quietly instead of reaching the closed pipe.
        unsafe { SetStdHandle(STD_ERROR_HANDLE, std::ptr::null_mut()) };
        drop(self.writer.take());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Writes the events the agent tags with a [`Kind`] to the Application log, under the kind's id.
/// Set on the outbox the log layer fills.
pub fn event_log_writer() -> LocalWriter {
    Box::new(report)
}

/// Sends what the log writer itself traces straight to the Application log, because stderr is
/// the pipe the writer drains and a line traced there would be written back through the file
/// that just failed. Reports once, apart from the writer's own report of why a write failed.
struct ToEventLog {
    reported: AtomicBool,
}

struct Fields<'a>(&'a mut String);

impl tracing::field::Visit for Fields<'_> {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn fmt::Debug) {
        let separator = if self.0.is_empty() { "" } else { " " };
        if field.name() == "message" {
            let _ = write!(self.0, "{separator}{value:?}");
        } else {
            let _ = write!(self.0, "{separator}{}={value:?}", field.name());
        }
    }
}

impl tracing::Subscriber for ToEventLog {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        *metadata.level() <= tracing::Level::WARN
    }

    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        if !self.reported.swap(true, Ordering::SeqCst) {
            let mut text = String::new();
            event.record(&mut Fields(&mut text));
            report(Kind::LogUnwritable, Severity::Warning, &text);
        }
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}

/// Copies what is written to stderr from now on, which is where the logger writes, into
/// `path`. A service's stderr goes nowhere otherwise.
fn stderr_to_file(path: &Path) -> std::io::Result<ServiceLog> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::Console::{STD_ERROR_HANDLE, SetStdHandle};

    let (reader, writer) = std::io::pipe()?;
    let handle = writer.as_raw_handle();
    let file = NdjsonFile::new(path, LOG_ROTATION);
    let thread = std::thread::Builder::new()
        .name("service-log".into())
        .spawn(move || {
            let to_event_log = tracing::Dispatch::new(ToEventLog {
                reported: AtomicBool::new(false),
            });
            tracing::dispatcher::with_default(&to_event_log, || {
                let mut reported = false;
                file.copy_lines(reader, |e, _| {
                    if !std::mem::replace(&mut reported, true) {
                        report(
                            Kind::LogUnwritable,
                            Severity::Warning,
                            &format!("cannot write {}: {e}", file.path().display()),
                        );
                    }
                });
            });
        })?;
    let log = ServiceLog {
        writer: Some(writer),
        thread: Some(thread),
    };
    // SAFETY: the handle stays open while `log` holds the writer, and dropping it detaches it first.
    if unsafe { SetStdHandle(STD_ERROR_HANDLE, handle) } == 0 {
        let error = std::io::Error::last_os_error();
        return Err(error);
    }
    Ok(log)
}

/// Reports what stopped the service before it could run, to the Application log as stderr
/// may already be detached.
fn service_main(_arguments: Vec<OsString>) {
    if let Err(e) = serve() {
        report(
            Kind::ServiceFailed,
            Severity::Error,
            &format!("the service could not run: {e}"),
        );
    }
}

/// Writes `message` to the Application log as the agent's own event `kind`, as a service's
/// stderr goes nowhere.
fn report(kind: Kind, severity: Severity, message: &str) {
    write_event(SERVICE_NAME, kind, severity, message);
    if let Some(state) = LOG.get().and_then(|log| log.parent()) {
        note_health(state, kind, std::time::SystemTime::now());
    }
}

/// The kinds the update task judges a new release by.
const HEALTH_KINDS: [Kind; 4] = [
    Kind::ServiceFailed,
    Kind::SinkFailing,
    Kind::SinkRecovered,
    Kind::ConfigRefused,
];

/// How often a refused write is tried again, and the wait between two tries.
const WRITE_TRIES: u32 = 50;
const WRITE_RETRY: Duration = Duration::from_millis(40);

/// Runs `write`, and again for 2 s while it fails. The caller can be in the middle of a delivery,
/// so the later tries have a thread of their own, but for a `kind` the process ends after.
fn keep_trying(
    kind: Kind,
    what: &'static str,
    write: impl Fn() -> Result<(), String> + Send + 'static,
) {
    if write().is_ok() {
        return;
    }
    let retry = move || {
        for tries_left in (0..WRITE_TRIES).rev() {
            std::thread::sleep(WRITE_RETRY);
            match write() {
                Ok(()) => return,
                Err(e) if tries_left == 0 => tracing::warn!(error = %e, "{what} was not written"),
                Err(_) => {}
            }
        }
    };
    if matches!(kind, Kind::ServiceFailed | Kind::ServiceStopped) {
        retry();
    } else {
        let _ = std::thread::Builder::new()
            .name("event-retry".into())
            .spawn(retry);
    }
}

/// Writes when `kind` last happened to `<state>\events\<id>.last`, for the update task.
///
/// The time is in seconds since 1970. The task reads it here, as any local user can write the
/// Application log under the agent's source, and only the service and administrators can write
/// its state folder.
pub fn note_health(state: &Path, kind: Kind, at: std::time::SystemTime) {
    if !HEALTH_KINDS.contains(&kind) {
        return;
    }
    let Ok(since) = at.duration_since(std::time::UNIX_EPOCH) else {
        return;
    };
    let (folder, name) = (state.join("events"), format!("{}.last", kind.id()));
    let seconds = since.as_secs().to_string();
    // The task's read holds the file for a moment, and Windows refuses to replace it meanwhile.
    keep_trying(kind, "the event time for the update task", move || {
        replace_private_file(&folder, &name, seconds.as_bytes()).map_err(|e| e.to_string())
    });
}

/// Writes `message` to the Application log under `source` and `kind`'s id.
///
/// The MSI registers the source with a message file that shows the string as the event's text.
/// An unregistered source still logs the string, under a note that the description can't be found.
/// Windows refuses any write with "Access is denied" for up to a second at times, so a refused
/// event is tried again.
pub fn write_event(source: &str, kind: Kind, severity: Severity, message: &str) {
    let wide = |text: &str| -> Vec<u16> { text.encode_utf16().chain(Some(0)).collect() };
    let (source, text) = (wide(source), wide(message));
    keep_trying(kind, "an event for the Application log", move || {
        report_event(&source, kind, severity, &text)
    });
}

/// Writes one event, its source and text NUL-terminated.
fn report_event(
    source: &[u16],
    kind: Kind,
    severity: Severity,
    text: &[u16],
) -> Result<(), String> {
    use windows_sys::Win32::System::EventLog::{
        DeregisterEventSource, EVENTLOG_ERROR_TYPE, EVENTLOG_INFORMATION_TYPE,
        EVENTLOG_WARNING_TYPE, RegisterEventSourceW, ReportEventW,
    };
    let event_type = match severity {
        Severity::Information => EVENTLOG_INFORMATION_TYPE,
        Severity::Warning => EVENTLOG_WARNING_TYPE,
        Severity::Error => EVENTLOG_ERROR_TYPE,
    };
    let failed = || Err(std::io::Error::last_os_error().to_string());
    // SAFETY: source is NUL-terminated and a null server is the local host.
    let log = unsafe { RegisterEventSourceW(std::ptr::null(), source.as_ptr()) };
    if log.is_null() {
        return failed();
    }
    let strings = [text.as_ptr()];
    // SAFETY: log is an open event source, and strings holds one NUL-terminated string that
    // outlives the call.
    let written = unsafe {
        ReportEventW(
            log,
            event_type,
            0,
            kind.id(),
            std::ptr::null_mut(),
            1,
            0,
            strings.as_ptr(),
            std::ptr::null(),
        )
    };
    let result = if written == 0 { failed() } else { Ok(()) };
    // SAFETY: log is open, and nothing uses it after this.
    unsafe { DeregisterEventSource(log) };
    result
}

/// Runs the agent under the control manager. An error from the agent itself is reported here
/// and in the exit code, and an `Err` is a failure to start or to report the state.
fn serve() -> Result<(), String> {
    let (token, run) = RUN
        .get()
        .and_then(|slot| slot.lock().unwrap_or_else(PoisonError::into_inner).take())
        .ok_or("the service started with no agent to run")?;
    let log = LOG.get().and_then(|path| {
        stderr_to_file(path)
            .inspect_err(|e| {
                report(
                    Kind::LogUnwritable,
                    Severity::Warning,
                    &format!("cannot write {}: {e}", path.display()),
                );
            })
            .ok()
    });
    let reload = ReloadRequest::default();
    let registered: Arc<OnceLock<ServiceStatusHandle>> = Arc::default();
    let handler = {
        let (registered, stop, reload) = (Arc::clone(&registered), token.clone(), reload.clone());
        move |control| handle_control(control, &registered, &stop, &reload)
    };
    let handle =
        service_control_handler::register(SERVICE_NAME, handler).map_err(|e| e.to_string())?;
    let _ = registered.set(handle);
    handle
        .set_service_status(status(ServiceState::Running, 0))
        .map_err(|e| e.to_string())?;
    report(
        Kind::ServiceStarted,
        Severity::Information,
        &format!("the service started, version {}", agent_core::VERSION),
    );
    let result = run(token, reload);
    match &result {
        Ok(()) => report(
            Kind::ServiceStopped,
            Severity::Information,
            "the service stopped",
        ),
        Err(e) => {
            tracing::error!(error = %e, "the service stopped with an error");
            report(
                Kind::ServiceFailed,
                Severity::Error,
                &format!("the service stopped with an error: {e}"),
            );
        }
    }
    // Before STOPPED, as the process may end as soon as it is reported. The log writer goes
    // first, or its last lines reach a stderr already taken away.
    agent_core::flush_log();
    drop(log);
    handle
        .set_service_status(status(ServiceState::Stopped, u32::from(result.is_err())))
        .map_err(|e| e.to_string())
}

/// Answers one control from the service control manager: a stop, or the notice before the host
/// shuts down, cancels `stop`, a parameter change asks for a config reload, and the rest are not
/// taken.
fn handle_control(
    control: ServiceControl,
    registered: &OnceLock<ServiceStatusHandle>,
    stop: &CancellationToken,
    reload: &ReloadRequest,
) -> ServiceControlHandlerResult {
    match control {
        ServiceControl::Stop | ServiceControl::Preshutdown => {
            if let Some(handle) = registered.get() {
                let _ = handle.set_service_status(status(ServiceState::StopPending, 0));
            }
            stop.cancel();
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::ParamChange => {
            reload.request();
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    }
}

fn status(state: ServiceState, exit: u32) -> ServiceStatus {
    let (controls_accepted, checkpoint, wait_hint) = match state {
        // Windows ends a service about 5 s into a plain shutdown, whatever its wait hint.
        ServiceState::Running => (
            ServiceControlAccept::STOP
                | ServiceControlAccept::PRESHUTDOWN
                | ServiceControlAccept::PARAM_CHANGE,
            0,
            Duration::ZERO,
        ),
        ServiceState::StopPending => (ServiceControlAccept::empty(), 1, STOP_WAIT),
        _ => (ServiceControlAccept::empty(), 0, Duration::ZERO),
    };
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted,
        exit_code: ServiceExitCode::Win32(exit),
        checkpoint,
        wait_hint,
        process_id: None,
    }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;
    use std::sync::atomic::AtomicU32;

    use super::*;

    #[test]
    fn the_update_task_finds_when_each_health_event_last_happened() {
        let state = tempfile::tempdir().unwrap();
        let at = std::time::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        for kind in Kind::ALL {
            note_health(state.path(), kind, at);
        }
        let mut written: Vec<String> = std::fs::read_dir(state.path().join("events"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        written.sort();
        assert_eq!(written, ["10.last", "11.last", "3.last", "30.last"]);
        let text = std::fs::read_to_string(state.path().join("events").join("3.last")).unwrap();
        assert_eq!(text, "1700000000");
    }

    #[test]
    fn a_refused_event_is_tried_again_and_the_last_one_before_the_process_ends() {
        for kind in Kind::ALL {
            let (done, written) = std::sync::mpsc::channel();
            let tries = AtomicU32::new(0);
            keep_trying(kind, "an event", move || {
                if tries.fetch_add(1, Ordering::Relaxed) < 3 {
                    return Err("Access is denied. (os error 5)".to_owned());
                }
                done.send(()).map_err(|e| e.to_string())
            });
            if matches!(kind, Kind::ServiceFailed | Kind::ServiceStopped) {
                assert_eq!(written.try_recv(), Ok(()), "{kind:?} was left to a thread");
            } else {
                written
                    .recv_timeout(Duration::from_secs(10))
                    .unwrap_or_else(|e| panic!("{kind:?}: {e}"));
            }
        }
    }

    #[test]
    fn a_health_time_is_written_once_the_update_task_lets_go_of_the_last_one() {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_READ: u32 = 1;

        let state = tempfile::tempdir().unwrap();
        let at = |seconds| std::time::UNIX_EPOCH + Duration::from_secs(seconds);
        note_health(state.path(), Kind::ServiceFailed, at(1));
        let name = format!("{}.last", Kind::ServiceFailed.id());
        let path = state.path().join("events").join(name);
        // As `[IO.File]::ReadAllText` opens it.
        let mut options = std::fs::OpenOptions::new();
        let reader = options.read(true).share_mode(FILE_SHARE_READ).open(&path);
        let held = std::thread::spawn(move || {
            std::thread::sleep(WRITE_RETRY * 2);
            drop(reader.unwrap());
        });
        note_health(state.path(), Kind::ServiceFailed, at(2));
        held.join().unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "2");
    }

    #[tokio::test]
    async fn a_parameter_change_asks_for_a_reload_and_a_stop_cancels() {
        let registered = OnceLock::new();
        let (stop, reload) = (CancellationToken::new(), ReloadRequest::default());
        let handle = |control| handle_control(control, &registered, &stop, &reload);

        assert_matches!(
            handle(ServiceControl::ParamChange),
            ServiceControlHandlerResult::NoError
        );
        tokio::time::timeout(Duration::from_secs(5), reload.requested())
            .await
            .expect("the parameter change asked for a reload");
        assert!(!stop.is_cancelled(), "a reload is not a stop");

        assert_matches!(
            handle(ServiceControl::Interrogate),
            ServiceControlHandlerResult::NoError
        );
        assert_matches!(
            handle(ServiceControl::Pause),
            ServiceControlHandlerResult::NotImplemented
        );
        assert!(!stop.is_cancelled());

        for control in [ServiceControl::Stop, ServiceControl::Preshutdown] {
            let stop = CancellationToken::new();
            assert_matches!(
                handle_control(control, &registered, &stop, &reload),
                ServiceControlHandlerResult::NoError
            );
            assert!(stop.is_cancelled(), "{control:?} cancels the token");
        }
    }

    #[test]
    fn a_running_service_is_told_before_a_shutdown_and_a_stopping_one_takes_nothing() {
        let running = status(ServiceState::Running, 0);
        assert_eq!(
            running.controls_accepted,
            ServiceControlAccept::STOP
                | ServiceControlAccept::PRESHUTDOWN
                | ServiceControlAccept::PARAM_CHANGE
        );
        let stopping = status(ServiceState::StopPending, 0);
        assert!(stopping.controls_accepted.is_empty());
    }
}

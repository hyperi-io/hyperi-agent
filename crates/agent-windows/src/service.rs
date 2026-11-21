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
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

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
/// `stop_grace` (5 s) each.
const STOP_WAIT: Duration = Duration::from_secs(20);

/// The agent, run until the token is cancelled. An error is reported to the service control
/// manager as a failure, so its recovery actions restart the service.
pub type Run = Box<dyn FnOnce(CancellationToken) -> Result<(), String> + Send>;

static RUN: OnceLock<Mutex<Option<Run>>> = OnceLock::new();

define_windows_service!(ffi_service_main, service_main);

/// Hands this process to the service control manager and runs `run` as the service. Blocks
/// until the service stops.
///
/// # Errors
///
/// Returns the dispatcher's error, such as when the process was started from a console and
/// not by the service control manager.
pub fn run_as_service(run: Run) -> Result<(), String> {
    *RUN.get_or_init(|| Mutex::new(None))
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = Some(run);
    service_dispatcher::start(SERVICE_NAME, ffi_service_main).map_err(|e| e.to_string())
}

fn service_main(_arguments: Vec<OsString>) {
    if let Err(e) = serve() {
        tracing::error!(error = %e, "the service stopped with an error");
    }
}

/// Writes `message` to the Application log, as a service's stderr goes nowhere.
fn report_to_event_log(message: &str) {
    use windows_sys::Win32::System::EventLog::{
        DeregisterEventSource, EVENTLOG_ERROR_TYPE, RegisterEventSourceW, ReportEventW,
    };
    let wide = |text: &str| -> Vec<u16> { text.encode_utf16().chain(Some(0)).collect() };
    let source = wide(SERVICE_NAME);
    let text = wide(message);
    // SAFETY: source is NUL-terminated and a null server is the local host.
    let log = unsafe { RegisterEventSourceW(std::ptr::null(), source.as_ptr()) };
    if log.is_null() {
        return;
    }
    let strings = [text.as_ptr()];
    // SAFETY: log is an open event source, and strings holds one NUL-terminated string that
    // outlives the call.
    unsafe {
        ReportEventW(
            log,
            EVENTLOG_ERROR_TYPE,
            0,
            1,
            std::ptr::null_mut(),
            1,
            0,
            strings.as_ptr(),
            std::ptr::null(),
        );
        DeregisterEventSource(log);
    }
}

fn serve() -> Result<(), String> {
    let run = RUN
        .get()
        .and_then(|slot| slot.lock().unwrap_or_else(PoisonError::into_inner).take())
        .ok_or("the service started with no agent to run")?;
    let token = CancellationToken::new();
    let stop = token.clone();
    let registered: Arc<OnceLock<ServiceStatusHandle>> = Arc::default();
    let handler = {
        let registered = Arc::clone(&registered);
        move |control| match control {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                if let Some(handle) = registered.get() {
                    let _ = handle.set_service_status(status(ServiceState::StopPending, 0));
                }
                stop.cancel();
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        }
    };
    let handle =
        service_control_handler::register(SERVICE_NAME, handler).map_err(|e| e.to_string())?;
    let _ = registered.set(handle);
    handle
        .set_service_status(status(ServiceState::Running, 0))
        .map_err(|e| e.to_string())?;
    let result = run(token);
    // Before STOPPED, as the process may end as soon as it is reported.
    if let Err(e) = &result {
        report_to_event_log(&format!("the service stopped with an error: {e}"));
    }
    handle
        .set_service_status(status(ServiceState::Stopped, u32::from(result.is_err())))
        .map_err(|e| e.to_string())?;
    result
}

fn status(state: ServiceState, exit: u32) -> ServiceStatus {
    let (controls_accepted, checkpoint, wait_hint) = match state {
        ServiceState::Running => (
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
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

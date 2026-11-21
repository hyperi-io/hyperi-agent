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
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::Duration;

use tokio_util::sync::CancellationToken;
use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::{define_windows_service, service_dispatcher};

/// The name the MSI registers the service under.
pub const SERVICE_NAME: &str = "HyperIAgent";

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

fn serve() -> Result<(), String> {
    let run = RUN
        .get()
        .and_then(|slot| slot.lock().unwrap_or_else(PoisonError::into_inner).take())
        .ok_or("the service started with no agent to run")?;
    let token = CancellationToken::new();
    let stop = token.clone();
    let handler = move |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            stop.cancel();
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    let status =
        service_control_handler::register(SERVICE_NAME, handler).map_err(|e| e.to_string())?;
    let report = |state, accepted, exit: u32| {
        status.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: accepted,
            exit_code: ServiceExitCode::Win32(exit),
            checkpoint: 0,
            wait_hint: Duration::ZERO,
            process_id: None,
        })
    };
    report(
        ServiceState::Running,
        ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
        0,
    )
    .map_err(|e| e.to_string())?;
    let result = run(token);
    let exit = u32::from(result.is_err());
    report(ServiceState::Stopped, ServiceControlAccept::empty(), exit)
        .map_err(|e| e.to_string())?;
    result
}

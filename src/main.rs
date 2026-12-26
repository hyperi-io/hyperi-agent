// Project:   hyperi-agent
// File:      src/main.rs
// Purpose:   Binary entry point
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! hyperi-agent: collects a host's logs and delivers them at least once to one receiver.

#![forbid(unsafe_code)]

use std::process::ExitCode;

use clap::Parser;

// jemalloc on Linux (musl's allocator is slow), mimalloc on Windows, the system allocator on macOS.
#[cfg(all(feature = "jemalloc", target_os = "linux"))]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[cfg(all(feature = "mimalloc", windows))]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn main() -> ExitCode {
    let runtime = match hyperi_agent::new_runtime() {
        Ok(runtime) => runtime,
        Err(e) => {
            eprintln!("hyperi-agent: the runtime didn't start: {e}");
            return ExitCode::FAILURE;
        }
    };
    hyperi_agent::run_to_exit(runtime, agent_core::pipeline::EXIT_GRACE, async {
        let args = hyperi_agent::Args::parse();
        if args.command.reloads_on_sighup()
            && let Err(e) = hyperi_agent::hold_sighup()
        {
            eprintln!(
                "hyperi-agent: SIGHUP still ends the process until the reload watch starts: {e}"
            );
        }
        if let Err(e) = hyperi_agent::logging::init(args.command.default_log_level()) {
            eprintln!("logger: {e:#}");
        }
        let outcome = Box::pin(hyperi_agent::dispatch(args)).await;
        // Off Unix the logger doesn't write its queued lines at exit.
        agent_core::flush_log();
        match outcome {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("hyperi-agent: {e:#}");
                ExitCode::FAILURE
            }
        }
    })
}

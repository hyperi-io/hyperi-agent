// Project:   hyperi-agent
// File:      benches/instr/main.rs
// Purpose:   The instr target: the agent's hot paths counted under Gungraun
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `docs/performance.md` has the workloads, how to run them and the tables.
//!
//! W1 a file read into records, W2 the scrub, W3 the filter rules, W4 a sink's encoding.

#![cfg_attr(
    target_os = "linux",
    allow(missing_docs, reason = "the bench macros generate the items")
)]
#![cfg_attr(
    target_os = "linux",
    allow(
        clippy::significant_drop_tightening,
        reason = "Gungraun's library_benchmark macro holds a lock to its end"
    )
)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::missing_panics_doc,
    reason = "a case that fails to build is a bench bug"
)]

#[cfg(target_os = "linux")]
mod arms;
#[cfg(target_os = "linux")]
mod digests;
#[cfg(target_os = "linux")]
mod records;
#[cfg(target_os = "linux")]
mod w1;
#[cfg(target_os = "linux")]
mod w2;
#[cfg(target_os = "linux")]
mod w3;
#[cfg(target_os = "linux")]
mod w4;

#[cfg(target_os = "linux")]
use std::hint::black_box;
#[cfg(target_os = "linux")]
use std::path::Path;

#[cfg(target_os = "linux")]
use bench_harness::{Allocator, Case, Done, case, gungraun, run, teardown};
#[cfg(target_os = "linux")]
use gungraun::{LibraryBenchmarkConfig, library_benchmark, library_benchmark_group, main};

/// The allocator the Linux agent ships.
#[cfg(target_os = "linux")]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// The target and group names as Gungraun prints them, the front of each arm's `bench_key`.
#[cfg(target_os = "linux")]
const MODULE: &str = "instr::agent";

#[cfg(target_os = "linux")]
fn setup_w1(name: &str) -> Case {
    case("W1", &arms::arms(&w1::rows()), name)
}
#[cfg(target_os = "linux")]
fn setup_w2(name: &str) -> Case {
    case("W2", &arms::arms(&w2::rows()), name)
}
#[cfg(target_os = "linux")]
fn setup_w3(name: &str) -> Case {
    case("W3", &arms::arms(&w3::rows()), name)
}
#[cfg(target_os = "linux")]
fn setup_w4(name: &str) -> Case {
    case("W4", &arms::arms(&w4::rows()), name)
}

/// The harness's config, with this checkout's fixtures as the cargo fallback.
#[cfg(target_os = "linux")]
fn config() -> LibraryBenchmarkConfig {
    let checkout = Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/benches/instr/fixtures"
    ));
    let workloads = arms::workloads();
    arms::check(&workloads);
    bench_harness::config(Allocator::Named("jemalloc"), MODULE, &workloads, checkout)
}

#[cfg(target_os = "linux")]
#[library_benchmark(setup = setup_w1, teardown = teardown)]
#[bench::copy_b64("copy_b64")]
#[bench::split_b64("split_b64")]
#[bench::read_b64("read_b64")]
fn tail(arm: Case) -> Done {
    black_box(run(arm))
}

#[cfg(target_os = "linux")]
#[library_benchmark(setup = setup_w2, teardown = teardown)]
#[bench::copy_b64("copy_b64")]
#[bench::secrets_b64("secrets_b64")]
#[bench::default_b64("default_b64")]
fn scrub(arm: Case) -> Done {
    black_box(run(arm))
}

#[cfg(target_os = "linux")]
#[library_benchmark(setup = setup_w3, teardown = teardown)]
#[bench::copy_b64("copy_b64")]
#[bench::drop_b64("drop_b64")]
#[bench::mask_b64("mask_b64")]
#[bench::label_b64("label_b64")]
#[bench::label_sudo_b64("label_sudo_b64")]
#[bench::label_site_b64("label_site_b64")]
fn filter(arm: Case) -> Done {
    black_box(run(arm))
}

#[cfg(target_os = "linux")]
#[library_benchmark(setup = setup_w4, teardown = teardown)]
#[bench::copy_b64("copy_b64")]
#[bench::json_b64("json_b64")]
#[bench::http_b64("http_b64")]
#[bench::otlp_b64("otlp_b64")]
fn encode(arm: Case) -> Done {
    black_box(run(arm))
}

#[cfg(target_os = "linux")]
library_benchmark_group!(name = agent, benchmarks = [tail, scrub, filter, encode]);

#[cfg(target_os = "linux")]
main!(config = config(), library_benchmark_groups = agent);

#[cfg(not(target_os = "linux"))]
fn main() {}

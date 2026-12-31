// Project:   hyperi-agent
// File:      crates/agent-core/tests/integration.rs
// Purpose:   Integration tests, one binary
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Integration tests, compiled as one binary.

#[path = "integration/agent_metrics.rs"]
mod agent_metrics;
#[path = "integration/checks.rs"]
mod checks;
#[path = "integration/checks_service.rs"]
mod checks_service;
#[path = "integration/checks_source.rs"]
mod checks_source;
#[path = "common/mod.rs"]
mod common;
#[path = "integration/discover.rs"]
mod discover;
#[path = "integration/file_tail.rs"]
mod file_tail;
#[path = "integration/file_tail_model.rs"]
mod file_tail_model;
#[path = "integration/fuzz_seeds.rs"]
mod fuzz_seeds;
#[path = "integration/grpc_sink.rs"]
mod grpc_sink;
#[path = "integration/http_sink.rs"]
mod http_sink;
#[path = "common/json_schema.rs"]
mod json_schema;
#[path = "integration/level.rs"]
mod level;
#[path = "integration/otlp_metrics.rs"]
mod otlp_metrics;
#[path = "integration/otlp_sink.rs"]
mod otlp_sink;
#[path = "integration/pipeline.rs"]
mod pipeline;
#[path = "common/receiver.rs"]
mod receiver;
#[path = "integration/route.rs"]
mod route;
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[path = "integration/secret_files.rs"]
mod secret_files;
#[path = "integration/source_stats.rs"]
mod source_stats;
#[path = "integration/syslog_sink.rs"]
mod syslog_sink;
#[path = "integration/tap.rs"]
mod tap;
#[path = "integration/udp_sink.rs"]
mod udp_sink;

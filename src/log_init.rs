// Project:   hyperi-agent
// File:      src/log_init.rs
// Purpose:   Starts the log and the layer that queues the agent's own warnings
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Starts the log and the layer that queues the agent's own warnings.
//!
//! scalo's logger takes no extra layers, so this builds the same output from scalo's formats and
//! credential masking, and adds [`OwnEventsLayer`] behind its own filter: the log level the
//! operator sets decides what is printed, and never what reaches the Application log.

use std::collections::HashSet;
use std::io::{IsTerminal, stderr};
use std::sync::Arc;

use agent_core::own_events::{self, OwnEventsLayer};
use anyhow::{Context, Result};
use scalo::logger::format::ColouredFormatter;
use scalo::logger::{LogFormat, MaskingWriter, default_sensitive_fields};
use tracing_subscriber::filter::LevelFilter;
use tracing_subscriber::fmt::time::UtcTime;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{Layer, Registry};

/// Starts the log: JSON or text by `LOG_FORMAT`, else by where stderr goes, at the level
/// `LOG_LEVEL` or `RUST_LOG` names, else info.
///
/// # Errors
///
/// Returns an error when a log is already started.
pub fn init() -> Result<()> {
    let level = ["LOG_LEVEL", "RUST_LOG"]
        .iter()
        .find_map(|name| std::env::var(name).ok())
        .and_then(|text| parse_level(&text))
        .unwrap_or(LevelFilter::INFO);
    let format = std::env::var("LOG_FORMAT")
        .ok()
        .and_then(|text| text.parse::<LogFormat>().ok())
        .unwrap_or_default()
        .resolve();
    let ansi = std::env::var("LOG_COLOR").map_or_else(
        |_| std::env::var_os("NO_COLOR").is_none() && stderr().is_terminal(),
        |on| matches!(on.to_lowercase().as_str(), "true" | "1" | "yes"),
    );
    let fields: Arc<HashSet<String>> = Arc::new(
        default_sensitive_fields()
            .iter()
            .map(|field| field.to_lowercase())
            .collect(),
    );
    let json = format == LogFormat::Json;
    let writer = move || MaskingWriter::new(stderr(), Arc::clone(&fields), json);
    let printed: Box<dyn Layer<Registry> + Send + Sync> = if json {
        Box::new(
            tracing_subscriber::fmt::layer()
                .json()
                .with_timer(UtcTime::rfc_3339())
                .with_file(true)
                .with_line_number(true)
                .with_writer(writer),
        )
    } else {
        Box::new(
            tracing_subscriber::fmt::layer()
                .with_ansi(ansi)
                .event_format(ColouredFormatter::new(ansi))
                .with_writer(writer),
        )
    };
    tracing_subscriber::registry()
        .with(printed.with_filter(level))
        .with(OwnEventsLayer::new(own_events::global()).with_filter(LevelFilter::INFO))
        .try_init()
        .context("the log is already started")
}

/// A level as an operator writes it: the `tracing` names or `1` to `5`, and the `warning`,
/// `critical` and `fatal` that scalo-py accepts.
fn parse_level(text: &str) -> Option<LevelFilter> {
    let text = text.trim();
    match text.to_lowercase().as_str() {
        "" => None,
        "warning" => Some(LevelFilter::WARN),
        "critical" | "fatal" => Some(LevelFilter::ERROR),
        _ => text.parse().ok(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn levels_parse_as_an_operator_writes_them() {
        for (text, want) in [
            ("debug", Some(LevelFilter::DEBUG)),
            (" INFO ", Some(LevelFilter::INFO)),
            ("warning", Some(LevelFilter::WARN)),
            ("Fatal", Some(LevelFilter::ERROR)),
            ("5", Some(LevelFilter::TRACE)),
            ("loud", None),
            ("", None),
        ] {
            assert_eq!(parse_level(text), want, "{text:?}");
        }
    }
}

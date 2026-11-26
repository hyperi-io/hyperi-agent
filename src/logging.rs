// Project:   hyperi-agent
// File:      src/logging.rs
// Purpose:   The agent's log, with a level a reload can change
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The agent's log, with a level a reload can change.
//!
//! scalo's logger prints and masks. The agent adds the layer that queues its own warnings
//! behind a filter of its own, so the level an operator sets decides what is printed and never
//! what reaches the Application log or the sink.

use agent_core::config::LogLevel;
use agent_core::own_events::{self, OwnEventsLayer};
use anyhow::{Context, Result};
use scalo::logger::{LogFormat, LoggerOptions, level_handle, setup_with_layers};
use tracing::Level;
use tracing_subscriber::Layer;
use tracing_subscriber::filter::LevelFilter;

/// The level `LOG_LEVEL` or `RUST_LOG` names, which the config then leaves alone.
fn env_level() -> Option<Level> {
    ["LOG_LEVEL", "RUST_LOG"]
        .iter()
        .find_map(|name| std::env::var(name).ok())
        .and_then(|text| parse_level(&text))
}

/// Starts the log: JSON or text by `LOG_FORMAT`, else by where stderr goes, with the level
/// `LOG_LEVEL` or `RUST_LOG` names, else with `default`.
///
/// # Errors
///
/// Returns an error when a log is already started.
pub fn init(default: Level) -> Result<()> {
    let format = std::env::var("LOG_FORMAT")
        .ok()
        .and_then(|text| text.parse::<LogFormat>().ok())
        .unwrap_or_default()
        .resolve();
    let options = LoggerOptions {
        level: env_level().unwrap_or(default),
        format,
        // File and line help in JSON, and clutter a terminal.
        add_source: format == LogFormat::Json,
        ..LoggerOptions::default()
    };
    let own_events = OwnEventsLayer::new(own_events::global())
        .with_filter(LevelFilter::INFO)
        .boxed();
    setup_with_layers(options, vec![own_events]).context("the log is already started")
}

/// Applies the config's level to the running log. Nothing changes when the environment chose
/// the level, when the level is already the one asked for, or when no log was started.
pub fn apply(level: LogLevel) {
    if env_level().is_some() {
        return;
    }
    let Some(handle) = level_handle() else {
        return;
    };
    let wanted = level.filter();
    if LevelFilter::from_level(handle.current()) == wanted {
        return;
    }
    if let Err(e) = handle.set(&wanted.to_string()) {
        tracing::warn!(error = %e, "the log level was not changed");
    }
}

/// A level as an operator writes it: the `tracing` names or `1` to `5`, and the `warning`,
/// `critical` and `fatal` that scalo-py accepts.
fn parse_level(text: &str) -> Option<Level> {
    let text = text.trim();
    match text.to_lowercase().as_str() {
        "warning" => Some(Level::WARN),
        "critical" | "fatal" => Some(Level::ERROR),
        _ => text.parse().ok(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn levels_parse_as_an_operator_writes_them() {
        for (text, want) in [
            ("debug", Some(Level::DEBUG)),
            (" INFO ", Some(Level::INFO)),
            ("warning", Some(Level::WARN)),
            ("Fatal", Some(Level::ERROR)),
            ("critical", Some(Level::ERROR)),
            ("5", Some(Level::TRACE)),
            ("loud", None),
            ("", None),
        ] {
            assert_eq!(parse_level(text), want, "{text:?}");
        }
    }
}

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

/// What `LOG_LEVEL`, else `RUST_LOG`, asks for: a level the config then leaves alone, or why it
/// names none.
fn env_level() -> Option<Result<Level, String>> {
    named_level(["LOG_LEVEL", "RUST_LOG"].map(|name| (name, std::env::var(name).ok())))
}

/// The level the first variable that isn't empty names, or an error naming the variable.
fn named_level<const N: usize>(vars: [(&str, Option<String>); N]) -> Option<Result<Level, String>> {
    vars.into_iter()
        .filter_map(|(name, text)| Some((name, text?)))
        .find(|(_, text)| !text.trim().is_empty())
        .map(|(name, text)| {
            parse_level(&text).ok_or_else(|| format!("{name}={text:?} is not a log level"))
        })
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
    let named = env_level();
    let options = LoggerOptions {
        level: named.clone().and_then(Result::ok).unwrap_or(default),
        format,
        // File and line help in JSON, and clutter a terminal.
        add_source: format == LogFormat::Json,
        ..LoggerOptions::default()
    };
    let own_events = OwnEventsLayer::new(own_events::global())
        .with_filter(LevelFilter::INFO)
        .boxed();
    setup_with_layers(options, vec![own_events]).context("the log is already started")?;
    if let Some(Err(e)) = named {
        tracing::warn!(error = %e, "the environment's log level is ignored");
    }
    Ok(())
}

/// Applies the config's level to the running log. Nothing changes when the environment chose
/// the level, when the level is already the one asked for, or when no log was started.
pub fn apply(level: LogLevel) {
    if matches!(env_level(), Some(Ok(_))) {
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

    #[test]
    fn the_first_variable_set_names_the_level_and_an_unknown_one_is_an_error() {
        for (log_level, rust_log, want) in [
            (None, None, None),
            (Some("debug"), Some("warn"), Some(Ok(Level::DEBUG))),
            (Some(""), Some("warn"), Some(Ok(Level::WARN))),
            (Some(" "), None, None),
            (
                Some("loud"),
                Some("warn"),
                Some(Err(r#"LOG_LEVEL="loud" is not a log level"#.to_owned())),
            ),
            (
                None,
                Some("h2=debug"),
                Some(Err(r#"RUST_LOG="h2=debug" is not a log level"#.to_owned())),
            ),
        ] {
            let vars = [("LOG_LEVEL", log_level), ("RUST_LOG", rust_log)];
            assert_eq!(
                named_level(vars.map(|(name, text)| (name, text.map(str::to_owned)))),
                want,
                "{log_level:?} {rust_log:?}"
            );
        }
    }
}

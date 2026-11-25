// Project:   hyperi-agent
// File:      src/logging.rs
// Purpose:   The agent's log, with a level a reload can change
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The agent's log, with a level a reload can change.
//!
//! scalo's logger fixes its level when it starts, so this builds the same output from scalo's
//! formats and credential masking behind a filter that can be swapped while the agent runs.
//! The filter sits on the printing layer alone: the layer that queues the agent's own warnings
//! has its own, so the level an operator sets decides what is printed and never what reaches
//! the Application log or the sink.

use std::collections::HashSet;
use std::io::{IsTerminal, stderr};
use std::sync::{Arc, OnceLock};

use agent_core::config::LogLevel;
use agent_core::own_events::{self, OwnEventsLayer};
use anyhow::{Context, Result};
use scalo::logger::format::ColouredFormatter;
use scalo::logger::{LogFormat, MaskingWriter, default_sensitive_fields};
use tracing::Subscriber;
use tracing_subscriber::Layer;
use tracing_subscriber::filter::{FilterExt, LevelFilter, filter_fn};
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::fmt::time::UtcTime;
use tracing_subscriber::layer::{Filter, SubscriberExt};
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{Registry, reload};

/// What a level change acts on.
struct Level {
    handle: reload::Handle<LevelFilter, Registry>,
    /// Set when `LOG_LEVEL` or `RUST_LOG` chose the level, which the config then leaves alone.
    from_env: bool,
}

static LEVEL: OnceLock<Level> = OnceLock::new();

/// Starts the log: JSON or text by `LOG_FORMAT`, else by where stderr goes, at the level
/// `LOG_LEVEL` or `RUST_LOG` names, else info.
///
/// # Errors
///
/// Returns an error when a log is already started.
pub fn init() -> Result<()> {
    let env_level = ["LOG_LEVEL", "RUST_LOG"]
        .iter()
        .find_map(|name| std::env::var(name).ok())
        .and_then(|text| parse_level(&text));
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
    let (subscriber, handle) =
        compose(env_level.unwrap_or(LevelFilter::INFO), format, ansi, writer);
    subscriber
        .try_init()
        .context("the log is already started")?;
    LEVEL
        .set(Level {
            handle,
            from_env: env_level.is_some(),
        })
        .map_err(|_| anyhow::anyhow!("the log is already started"))
}

/// Applies the config's level to the running log. Nothing changes when the environment chose
/// the level, or when no log was started.
pub fn apply(level: LogLevel) {
    if let Some(current) = LEVEL.get() {
        current.apply(level);
    }
}

impl Level {
    fn apply(&self, level: LogLevel) {
        if self.from_env {
            return;
        }
        let wanted = level.filter();
        if let Err(e) = self.handle.modify(|filter| *filter = wanted) {
            tracing::warn!(error = %e, "the log level was not changed");
        }
    }
}

/// Passes every event but scalo's notice that no app environment is set.
///
/// scalo logs it once, at the first metrics push, and says production-only checks are off. The
/// agent builds none of the constructors those checks gate, and the notice would ship as a
/// record from every host.
fn not_the_app_environment_notice<S>() -> impl Filter<S> {
    filter_fn(|metadata| metadata.target() != "scalo::env")
}

/// A subscriber writing `format` to `writer`, and the handle that changes its level.
fn compose<W>(
    level: LevelFilter,
    format: LogFormat,
    ansi: bool,
    writer: W,
) -> (
    Box<dyn Subscriber + Send + Sync>,
    reload::Handle<LevelFilter, Registry>,
)
where
    W: for<'w> MakeWriter<'w> + Send + Sync + 'static,
{
    let (filter, handle) = reload::Layer::new(level);
    let printed: Box<dyn Layer<Registry> + Send + Sync> = if format == LogFormat::Json {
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
    let subscriber: Box<dyn Subscriber + Send + Sync> = Box::new(
        tracing_subscriber::registry()
            .with(printed.with_filter(filter.and(not_the_app_environment_notice())))
            .with(
                OwnEventsLayer::new(own_events::global())
                    .with_filter(LevelFilter::INFO.and(not_the_app_environment_notice())),
            ),
    );
    (subscriber, handle)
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
    use std::io;
    use std::sync::Mutex;

    use super::*;

    #[derive(Clone, Default)]
    struct Captured(Arc<Mutex<Vec<u8>>>);

    impl io::Write for Captured {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Captured {
        fn text(&self) -> String {
            String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
        }
    }

    /// Logs one message at each of info and debug, after each level in `levels` is applied,
    /// and returns what was written.
    fn written(from_env: bool, format: LogFormat, levels: &[LogLevel]) -> String {
        let captured = Captured::default();
        let sink = captured.clone();
        let (subscriber, handle) = compose(LevelFilter::INFO, format, false, move || sink.clone());
        let level = Level { handle, from_env };
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!("info before");
            tracing::debug!("debug before");
            for wanted in levels {
                level.apply(*wanted);
                tracing::info!("info at {wanted:?}");
                tracing::debug!("debug at {wanted:?}");
            }
        });
        captured.text()
    }

    #[test]
    fn a_level_change_applies_to_the_next_message_in_either_format() {
        for format in [LogFormat::Json, LogFormat::Text] {
            let text = written(false, format, &[LogLevel::Debug, LogLevel::Error]);
            for (message, shown) in [
                ("info before", true),
                ("debug before", false),
                ("info at Debug", true),
                ("debug at Debug", true),
                ("info at Error", false),
                ("debug at Error", false),
            ] {
                assert_eq!(
                    text.contains(message),
                    shown,
                    "{message} in {format:?}: {text}"
                );
            }
        }
    }

    #[test]
    fn scalos_app_environment_notice_is_not_printed_and_other_warnings_are() {
        for format in [LogFormat::Json, LogFormat::Text] {
            let captured = Captured::default();
            let sink = captured.clone();
            let (subscriber, _) = compose(LevelFilter::INFO, format, false, move || sink.clone());
            tracing::subscriber::with_default(subscriber, || {
                tracing::warn!(target: "scalo::env", "none of APP_ENV, ENVIRONMENT or ENV is set");
                tracing::warn!(target: "scalo::config", "a warning from scalo's config");
                tracing::warn!("a warning from the agent");
            });
            let text = captured.text();
            assert!(!text.contains("none of APP_ENV"), "{format:?}: {text}");
            assert!(
                text.contains("a warning from scalo's config"),
                "{format:?}: {text}"
            );
            assert!(
                text.contains("a warning from the agent"),
                "{format:?}: {text}"
            );
        }
    }

    #[test]
    fn a_level_the_environment_chose_is_left_alone() {
        let text = written(true, LogFormat::Json, &[LogLevel::Debug]);
        assert!(text.contains("info at Debug"), "{text}");
        assert!(!text.contains("debug at Debug"), "{text}");
    }

    #[test]
    fn a_credential_in_a_log_line_is_masked() {
        let captured = Captured::default();
        let sink = captured.clone();
        let fields: Arc<HashSet<String>> = Arc::new(
            default_sensitive_fields()
                .iter()
                .map(|field| field.to_lowercase())
                .collect(),
        );
        let writer = move || MaskingWriter::new(sink.clone(), Arc::clone(&fields), true);
        let (subscriber, _) = compose(LevelFilter::INFO, LogFormat::Json, false, writer);
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(password = "hunter2-the-secret", "signing in");
        });
        let text = captured.text();
        assert!(text.contains("signing in"), "{text}");
        assert!(!text.contains("hunter2-the-secret"), "{text}");
    }

    #[test]
    fn levels_parse_as_an_operator_writes_them() {
        for (text, want) in [
            ("debug", Some(LevelFilter::DEBUG)),
            (" INFO ", Some(LevelFilter::INFO)),
            ("warning", Some(LevelFilter::WARN)),
            ("Fatal", Some(LevelFilter::ERROR)),
            ("critical", Some(LevelFilter::ERROR)),
            ("5", Some(LevelFilter::TRACE)),
            ("loud", None),
            ("", None),
        ] {
            assert_eq!(parse_level(text), want, "{text:?}");
        }
    }
}

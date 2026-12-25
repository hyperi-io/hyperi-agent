// Project:   hyperi-agent
// File:      crates/agent-core/src/parse_guard.rs
// Purpose:   A panic while parsing one record fails that record, not its source
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A record that panics a parser is sent unparsed with a `parse_error`, so its cursor moves
//! past it and a restart can't replay it into the same panic.

use std::any::Any;
use std::panic::{AssertUnwindSafe, catch_unwind};

/// Runs one record's parse, turning a panic into an error that names the parser.
///
/// # Errors
///
/// Returns the panic's message when `parse` panics.
pub fn catch_parse<T>(parser: &str, parse: impl FnOnce() -> T) -> Result<T, String> {
    catch_unwind(AssertUnwindSafe(parse)).map_err(|payload| {
        let message = panic_message(payload.as_ref());
        // A field named `message` would replace the event's own text.
        tracing::error!(parser, panic = %message, "parser panicked; the record is sent unparsed");
        format!("{parser} parser panicked: {message}")
    })
}

fn panic_message(payload: &(dyn Any + Send)) -> String {
    payload
        .downcast_ref::<&str>()
        .map(|s| (*s).to_owned())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "no message".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    type Case = (&'static str, fn() -> u8, Result<u8, String>);

    #[test]
    fn a_panic_becomes_the_records_error_and_a_clean_parse_passes_through() {
        let cases: [Case; 3] = [
            ("returns", || 7, Ok(7)),
            (
                "str panic",
                || panic!("bad length"),
                Err("dns parser panicked: bad length".to_owned()),
            ),
            (
                "String panic",
                || panic!("{} at {}", "overflow", 3),
                Err("dns parser panicked: overflow at 3".to_owned()),
            ),
        ];
        for (name, parse, want) in cases {
            assert_eq!(catch_parse("dns", parse), want, "{name}");
        }
    }
}

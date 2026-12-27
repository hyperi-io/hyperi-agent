// Project:   hyperi-agent
// File:      crates/agent-core/src/checks/version.rs
// Purpose:   A version of plain numbers and dots
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A version of plain numbers and dots, compared number by number.

use serde::Deserialize;

/// Up to eight numbers of up to nine digits. `1.0` and `1.0.0` are equal.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(try_from = "String")]
pub struct Version(Vec<u32>);

impl Version {
    /// `text` as a version, or None when it isn't plain numbers and dots.
    #[must_use]
    pub fn new(text: &str) -> Option<Self> {
        let is_number =
            |part: &str| matches!(part.len(), 1..=9) && part.bytes().all(|b| b.is_ascii_digit());
        let mut numbers: Vec<u32> = (text.split('.'))
            .map(|part| is_number(part).then(|| part.parse().ok()).flatten())
            .collect::<Option<_>>()?;
        if numbers.len() > 8 {
            return None;
        }
        while numbers.last() == Some(&0) {
            numbers.pop();
        }
        Some(Self(numbers))
    }
}

impl TryFrom<String> for Version {
    type Error = &'static str;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        Self::new(&text).ok_or("not a version of plain numbers and dots")
    }
}

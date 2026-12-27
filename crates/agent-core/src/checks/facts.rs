// Project:   hyperi-agent
// File:      crates/agent-core/src/checks/facts.rs
// Purpose:   What a reader is asked for, and what it found
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! What a reader is asked for, and what it found.
//!
//! These types are all that passes between an OS's readers and the judge. The rules a reader
//! keeps are in `compliance/fact-rules.md` and `compliance/reader-rules.md`.

use std::io::ErrorKind;

use serde::{Deserialize, Serialize};

use super::Shared;
use super::names::fits;
use super::spec::Check;

/// What one scan asks the host for.
#[derive(Debug, Clone, Copy)]
pub enum FactRequest<'a> {
    /// The TLS settings of the OS, as checks `tls.versions`, `tls.ciphers`,
    /// `tls.groups`, `tls.signatures` and `tls.certificate`.
    Tls {
        /// The shared data, which names the OS targets and has what a stock OS uses.
        shared: &'a Shared,
    },
    /// What each of a site's own checks reads. [`Check::site_target`] gives the fact's target. One
    /// left without a fact is told as [`Unreadable::Error`].
    Site(&'a [Check]),
}

/// What a reader found for one check on one target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fact {
    /// What it looked at.
    pub target: Target,
    /// The check's id.
    pub check: String,
    /// Where the value came from.
    pub method: Method,
    /// The values, or why there are none.
    pub found: Found,
    /// The installed version has no setting for it.
    pub fixed: bool,
    /// Every name the installed version could be set to, where that is known.
    pub available: Option<Vec<String>>,
}

impl Fact {
    /// A fact on a setting that can be changed, with nothing known of what it could be.
    #[must_use]
    pub fn new(target: Target, check: impl Into<String>, method: Method, found: Found) -> Self {
        Self {
            target,
            check: check.into(),
            method,
            found,
            fixed: false,
            available: None,
        }
    }
}

/// The values of a setting, or why there are none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Found {
    /// As the TLS stack or the file spells them, in its order.
    Values(Vec<String>),
    /// The service is set to use no TLS.
    Off,
    /// It could not be read.
    Unreadable(Unreadable),
}

/// Why a value could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Unreadable {
    /// The agent's account may not read it.
    PermissionDenied,
    /// A path or a package database is missing.
    NotFound,
    /// It took too long.
    Timeout,
    /// It is over the size limit.
    TooLarge,
    /// It is set nowhere, and this version's default is not known.
    NotSet,
    /// An account that is not an administrator can change it.
    Untrusted,
    /// Any other failure.
    Error,
}

impl From<std::io::Error> for Unreadable {
    fn from(e: std::io::Error) -> Self {
        Self::from(&e)
    }
}

impl From<&std::io::Error> for Unreadable {
    fn from(e: &std::io::Error) -> Self {
        match e.kind() {
            ErrorKind::NotFound => Self::NotFound,
            ErrorKind::PermissionDenied => Self::PermissionDenied,
            ErrorKind::FileTooLarge => Self::TooLarge,
            _ => Self::Error,
        }
    }
}

impl Unreadable {
    /// The code a record has.
    pub(super) const fn code(self) -> &'static str {
        match self {
            Self::PermissionDenied => "permission_denied",
            Self::NotFound => "not_found",
            Self::Timeout => "timeout",
            Self::TooLarge => "too_large",
            Self::NotSet => "not_set",
            Self::Untrusted => "untrusted",
            Self::Error => "error",
        }
    }

    /// The code in words.
    pub(super) const fn says(self) -> &'static str {
        match self {
            Self::PermissionDenied => "the reader has no permission",
            Self::NotFound => "its settings were not found",
            Self::Timeout => "reading it took too long",
            Self::TooLarge => "its settings are over the size limit",
            Self::NotSet => "it is not set, and this version's default is not known",
            Self::Untrusted => "an account that is not an administrator can change its settings",
            Self::Error => "its settings could not be read",
        }
    }
}

/// Where a value came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Method {
    /// A config file.
    Config,
    /// The Windows registry.
    Registry,
    /// A call to the OS or a library.
    Api,
    /// The documented default of the installed version.
    Default,
    /// A test of the running service, beside the fact of the same target and check.
    Live,
}

impl Method {
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Config => "config",
            Self::Registry => "registry",
            Self::Api => "api",
            Self::Default => "default",
            Self::Live => "live",
        }
    }
}

/// What a check looked at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// The same in every scan.
    pub id: TargetId,
    /// Its name, for people.
    pub name: String,
    /// What it is.
    pub kind: Kind,
    /// Its installed version, empty when not known.
    pub version: String,
    /// The file its settings are in, empty when there is none.
    pub path: String,
    /// Which end of a connection it is, where that matters.
    pub role: Option<End>,
}

impl Target {
    /// A target with no version, path or role.
    #[must_use]
    pub const fn new(id: TargetId, name: String, kind: Kind) -> Self {
        Self {
            id,
            name,
            kind,
            version: String::new(),
            path: String::new(),
            role: None,
        }
    }
}

/// A target's id: a lower-case letter or digit, then up to 127 of those, `.`, `_`, `:` and `-`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TargetId(String);

impl TargetId {
    /// `id`, or None when it isn't one.
    #[must_use]
    pub fn new(id: &str) -> Option<Self> {
        let first = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
        fits(id, 128, first, |b| first(b) || b"._:-".contains(&b)).then(|| Self(id.to_owned()))
    }

    /// The id.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// What a target is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// A TLS library or the OS itself.
    Os,
    /// A detected service.
    Service,
    /// The subject of a site's own check.
    Site,
}

/// Which end of a connection a target is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum End {
    /// It connects.
    Client,
    /// It accepts connections.
    Server,
}

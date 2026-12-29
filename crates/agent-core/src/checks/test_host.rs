// Project:   hyperi-agent
// File:      crates/agent-core/src/checks/test_host.rs
// Purpose:   A host with one nginx, for the tests of the checks
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use std::path::{Path, PathBuf};

use super::Files;
use super::facts::Unreadable;
use crate::discover;

/// An nginx whose config is at `/etc/nginx/nginx.conf`, and whether it started with others.
pub(super) struct Nginx(pub bool);

impl discover::Service for Nginx {
    fn id(&self) -> &'static str {
        "nginx"
    }

    fn installed(&self) -> Result<Vec<discover::Installed>, discover::Missing> {
        Ok(vec![discover::Installed {
            instance: None,
            detail: String::new(),
        }])
    }

    fn config_of(&self, _: &discover::Installed) -> Result<PathBuf, String> {
        Ok(PathBuf::from("/etc/nginx/nginx.conf"))
    }

    /// Of its TLS settings alone.
    fn overridden(
        &self,
        _: &discover::Installed,
        _: &Path,
        setting: Option<&str>,
    ) -> Option<String> {
        (self.0 && setting.is_none_or(|name| name.starts_with("ssl_"))).then(String::new)
    }

    fn logs_from(
        &self,
        _: &discover::Installed,
        _: &Path,
    ) -> Result<discover::Logs, discover::Missing> {
        unimplemented!("a check reads no log")
    }
}

/// The text of every file there is.
pub(super) struct OneText(pub &'static str);

impl Files for OneText {
    fn text(&self, _: &Path, _: &[String]) -> Result<String, Unreadable> {
        Ok(self.0.to_owned())
    }

    fn certificate(&self, _: &Path) -> Result<Vec<u8>, Unreadable> {
        unimplemented!("a setting is no certificate")
    }

    fn list(&self, _: &Path) -> Result<Option<Vec<String>>, Unreadable> {
        Ok(None)
    }
}

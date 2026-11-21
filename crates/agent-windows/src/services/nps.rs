// Project:   hyperi-agent
// File:      crates/agent-windows/src/services/nps.rs
// Purpose:   Network Policy Server: the accounting log folder, from ias.xml
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Network Policy Server: the accounting log folder, from `ias.xml`.
//!
//! NPS keeps its configuration in `%SystemRoot%\System32\ias\ias.xml`, which a fresh install
//! does not have until something is changed: it then logs to `%SystemRoot%\System32\LogFiles`.
//! The three log formats (IAS, ODBC, DTS) are all one record to a line, so each line is sent as
//! it is.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use agent_core::discover::{Installed, Logs, Service, escape_glob};
use roxmltree::{Document, Node};

use super::{Machine, absolute_dir, expand, file_log, is_absolute, join, registered_service};

const SERVICE: &str = "IAS";
const CONFIG: &str = r"%SystemRoot%\System32\ias\ias.xml";
/// A directory with no drive is under here.
const SYSTEM32: &str = r"%SystemRoot%\System32";
/// Where NPS logs while `ias.xml` is absent.
const DEFAULT_DIR: &str = r"%SystemRoot%\System32\LogFiles";

/// Network Policy Server.
pub struct Nps {
    machine: Arc<dyn Machine>,
}

impl Nps {
    /// NPS as `machine` has it.
    #[must_use]
    pub fn new(machine: Arc<dyn Machine>) -> Self {
        Self { machine }
    }
}

impl Service for Nps {
    fn id(&self) -> &'static str {
        "nps"
    }

    fn installed(&self) -> Result<Vec<Installed>, String> {
        registered_service(self.machine.as_ref(), SERVICE)
    }

    fn config_of(&self, _installed: &Installed) -> Result<PathBuf, String> {
        let env = |name: &str| self.machine.var(name);
        Ok(PathBuf::from(absolute_dir(CONFIG, &env)?))
    }

    fn logs_from(&self, _installed: &Installed, config: &Path) -> Result<Logs, String> {
        let env = |name: &str| self.machine.var(name);
        let dir = if self.machine.exists(config) {
            let xml = self.machine.read_text(config)?;
            let raw = log_directory(&xml).ok_or(
                "it names no accounting log directory: for file logging set discover.overrides.nps.paths",
            )?;
            let dir = expand(&raw, &env)?;
            if is_absolute(&dir) {
                dir
            } else {
                join(&expand(SYSTEM32, &env)?, &dir)
            }
        } else {
            expand(DEFAULT_DIR, &env)?
        };
        Ok(vec![file_log(
            "accounting",
            vec![join(&escape_glob(&dir), "IN*.log")],
        )]
        .into())
    }
}

/// The accounting log directory `ias.xml` names, as written.
///
/// The element is found by the name NPS gives the property, `Log File Directory`, in any of
/// `Log_File_Directory`, a `name` attribute or the like. Its value is the `value` attribute, the
/// text, or the text of a `Value` child.
#[must_use]
pub fn log_directory(xml: &str) -> Option<String> {
    let doc = Document::parse(xml.trim_start_matches('\u{feff}')).ok()?;
    doc.descendants()
        .filter(Node::is_element)
        .filter(|n| {
            let name = n.attribute("name").or_else(|| n.attribute("Name"));
            [Some(n.tag_name().name()), name]
                .into_iter()
                .flatten()
                .any(|text| squash(text) == "logfiledirectory")
        })
        .find_map(value_of)
}

fn squash(name: &str) -> String {
    name.chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn value_of(node: Node<'_, '_>) -> Option<String> {
    let text = |n: Node<'_, '_>| {
        n.text()
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(str::to_owned)
    };
    node.attribute("value")
        .or_else(|| node.attribute("Value"))
        .map(str::to_owned)
        .or_else(|| text(node))
        .or_else(|| {
            node.children()
                .find(|c| c.has_tag_name("Value"))
                .and_then(text)
        })
        .filter(|v| !v.is_empty())
}

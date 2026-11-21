// Project:   hyperi-agent
// File:      crates/agent-windows/src/services/mssql.rs
// Purpose:   SQL Server: each instance's ERRORLOG, from its startup parameters
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! SQL Server: each instance's `ERRORLOG`, from its startup parameters.
//!
//! `Instance Names\SQL` maps each instance name to an instance id, and that id's
//! `MSSQLServer\Parameters` key holds the startup arguments, one of which is `-e<path>`.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use agent_core::config::{EncodingSection, SourceSection};
use agent_core::discover::{Installed, LogSource, Service};

use super::{Machine, absolute_dir, escape_glob, file_log, key_of, registry_config};

const NAMES_KEY: &str = r"SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL";

/// SQL Server, every instance on the host.
pub struct SqlServer {
    machine: Arc<dyn Machine>,
}

impl SqlServer {
    /// SQL Server as `machine` has it.
    #[must_use]
    pub fn new(machine: Arc<dyn Machine>) -> Self {
        Self { machine }
    }

    fn instances(&self) -> Result<Vec<(String, String)>, String> {
        self.machine
            .string_values(NAMES_KEY)
            .ok_or_else(|| format!("HKLM\\{NAMES_KEY} is absent"))
    }
}

impl Service for SqlServer {
    fn id(&self) -> &'static str {
        "mssql"
    }

    fn installed(&self) -> Result<Vec<Installed>, String> {
        Ok(self
            .instances()?
            .into_iter()
            .filter(|(name, id)| !name.is_empty() && !id.is_empty())
            .map(|(name, id)| Installed {
                detail: format!("instance {name} ({id}) is listed in HKLM\\{NAMES_KEY}"),
                instance: Some(name),
            })
            .collect())
    }

    fn config_of(&self, installed: &Installed) -> Result<PathBuf, String> {
        let name = installed.instance.as_deref().unwrap_or_default();
        let id = self
            .instances()?
            .into_iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, id)| id)
            .ok_or_else(|| format!("HKLM\\{NAMES_KEY} no longer lists instance {name}"))?;
        let key = format!(r"SOFTWARE\Microsoft\Microsoft SQL Server\{id}\MSSQLServer\Parameters");
        if self.machine.key_exists(&key) {
            Ok(registry_config(&key))
        } else {
            Err(format!("HKLM\\{key} is absent"))
        }
    }

    fn logs_from(&self, _installed: &Installed, config: &Path) -> Result<Vec<LogSource>, String> {
        let key = key_of(config, self.id())?;
        let args = self
            .machine
            .string_values(&key)
            .ok_or_else(|| format!("HKLM\\{key} is absent"))?;
        let path = errorlog_from_startup_args(&args)
            .ok_or("its startup parameters have no -e<path> argument")?;
        let env = |name: &str| self.machine.var(name);
        let path = absolute_dir(&path, &env).map_err(|why| format!("the -e argument: {why}"))?;
        let mut log = file_log("errorlog", vec![escape_glob(&path)]);
        if let SourceSection::File(file) = &mut log.section {
            file.encoding = EncodingSection::Utf16Le;
        }
        Ok(vec![log])
    }
}

/// The path after `-e` in the `SQLArg<n>` startup values, the first such argument in order.
#[must_use]
pub fn errorlog_from_startup_args(values: &[(String, String)]) -> Option<String> {
    let mut args: Vec<(u32, &str)> = values
        .iter()
        .filter_map(|(name, value)| {
            let (prefix, number) = (name.get(..6)?, name.get(6..)?);
            prefix
                .eq_ignore_ascii_case("SQLArg")
                .then_some((number.parse().ok()?, value.as_str()))
        })
        .collect();
    args.sort_by_key(|(number, _)| *number);
    args.into_iter()
        .find_map(|(_, value)| value.strip_prefix("-e"))
        .map(str::trim)
        .filter(|path| !path.is_empty())
        .map(str::to_owned)
}

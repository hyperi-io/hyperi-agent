// Project:   hyperi-agent
// File:      crates/agent-windows/src/services/exchange.rs
// Purpose:   Exchange Server: the transport log folders under its install path
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Exchange Server: the transport log folders under its install path.
//!
//! Setup records the install folder in the registry, and the V15 transport logs sit at fixed
//! places beneath it. Each file opens with `#` directive lines, which are dropped.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use agent_core::config::SourceSection;
use agent_core::discover::{Installed, LogSource, Service};

use super::{Machine, absolute_dir, escape_glob, file_log, join};

const SETUP_KEY: &str = r"SOFTWARE\Microsoft\ExchangeServer\v15\Setup";
const ENVIRONMENT_KEY: &str = r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment";

/// Part, folder under the install folder, and file pattern.
const LOGS: [(&str, &str, &str); 4] = [
    (
        "messagetracking",
        r"TransportRoles\Logs\MessageTracking",
        "MSGTRK*.LOG",
    ),
    (
        "connectivity",
        r"TransportRoles\Logs\Hub\Connectivity",
        "CONNECTLOG*.LOG",
    ),
    (
        "smtp-receive",
        r"TransportRoles\Logs\Hub\ProtocolLog\SmtpReceive",
        "RECV*.LOG",
    ),
    (
        "smtp-send",
        r"TransportRoles\Logs\Hub\ProtocolLog\SmtpSend",
        "SEND*.LOG",
    ),
];

/// Exchange Server.
pub struct Exchange {
    machine: Arc<dyn Machine>,
}

impl Exchange {
    /// Exchange as `machine` has it.
    #[must_use]
    pub fn new(machine: Arc<dyn Machine>) -> Self {
        Self { machine }
    }

    /// The install folder as setup wrote it, and the value it came from.
    fn install(&self) -> Result<(String, String), String> {
        if let Some(path) = self.machine.string(SETUP_KEY, "MsiInstallPath") {
            return Ok((path, format!("HKLM\\{SETUP_KEY} MsiInstallPath")));
        }
        if let Some(path) = self.machine.string(ENVIRONMENT_KEY, "ExchangeInstallPath") {
            return Ok((path, format!("HKLM\\{ENVIRONMENT_KEY} ExchangeInstallPath")));
        }
        Err(format!(
            "neither MsiInstallPath under HKLM\\{SETUP_KEY} nor ExchangeInstallPath under \
             HKLM\\{ENVIRONMENT_KEY} is set"
        ))
    }
}

impl Service for Exchange {
    fn id(&self) -> &'static str {
        "exchange"
    }

    fn installed(&self) -> Result<Vec<Installed>, String> {
        let (path, from) = self.install()?;
        Ok(vec![Installed {
            instance: None,
            detail: format!("{from} is {path}"),
        }])
    }

    fn config_of(&self, _installed: &Installed) -> Result<PathBuf, String> {
        let env = |name: &str| self.machine.var(name);
        let root = PathBuf::from(install_root(&absolute_dir(&self.install()?.0, &env)?));
        if self.machine.exists(&root) {
            Ok(root)
        } else {
            Err(format!("{} does not exist", root.display()))
        }
    }

    fn logs_from(&self, _installed: &Installed, config: &Path) -> Result<Vec<LogSource>, String> {
        let root = config.to_string_lossy();
        let mut logs = Vec::new();
        for (part, folder, files) in LOGS {
            let dir = join(&root, folder);
            if self.machine.exists(Path::new(&dir)) {
                let mut log = file_log(part, vec![join(&escape_glob(&dir), files)]);
                if let SourceSection::File(file) = &mut log.section {
                    file.exclude = vec!["^#".to_owned()];
                }
                logs.push(log);
            }
        }
        if logs.is_empty() {
            return Err(format!(
                "none of the V15 log folders ({}) exist under {root}",
                LOGS.map(|(_, folder, _)| folder).join(", ")
            ));
        }
        Ok(logs)
    }
}

/// The install folder, without a trailing separator or the `bin` folder some setups record.
#[must_use]
pub fn install_root(recorded: &str) -> String {
    let trimmed = recorded.trim_end_matches(['\\', '/']);
    match trimmed.rsplit_once(['\\', '/']) {
        Some((parent, last)) if last.eq_ignore_ascii_case("bin") => parent.to_owned(),
        _ => trimmed.to_owned(),
    }
}

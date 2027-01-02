// Project:   hyperi-agent
// File:      crates/agent-windows/src/roles.rs
// Purpose:   Whether a server role is set to write the events the sources read of it
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Whether a server role is set to write the events the sources read of it.
//!
//! AD CS, SQL Server and IIS each have a switch of their own beside the audit policy. AD FS keeps
//! its switch in its database, so it isn't here.

use agent_core::config::SourceSection;

use crate::audit::Wanted;
use crate::services::Machine;

const CA: &str = r"SYSTEM\CurrentControlSet\Services\CertSvc\Configuration";
const SQL: &str = r"SOFTWARE\Microsoft\Microsoft SQL Server";
const IIS_LOG: &str = "Microsoft-IIS-Configuration/Operational";
const CHANNELS: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Channels";

/// Every group of a certificate authority's events.
const ALL_CA_EVENTS: u32 = 127;
/// The bit of SQL Server's `AuditLevel` for failed logins.
const FAILED_LOGINS: u32 = 2;

/// What each role on `host` is set not to write of what `chosen` reads, one line each.
#[must_use]
pub fn gaps(host: &dyn Machine, chosen: &[&SourceSection]) -> Vec<String> {
    let mut gaps = Vec::new();
    let security = Wanted::of(chosen, "Security");
    if (4868..=4900).any(|id| security.has(id)) {
        gaps.extend(authority(host));
    }
    gaps.extend(sql_server(host, &Wanted::of(chosen, "Application")));
    if Wanted::of(chosen, IIS_LOG).has(29) {
        gaps.extend(iis(host));
    }
    gaps
}

fn authority(host: &dyn Machine) -> Option<String> {
    let name = host.string(CA, "Active").filter(|name| !name.is_empty())?;
    let key = format!(r"{CA}\{name}");
    // With no such value, nothing is written. A key that can't be opened says nothing.
    if !host.key_exists(&key) {
        return None;
    }
    let filter = host.dword(&key, "AuditFilter").unwrap_or(0);
    let writes = match filter & ALL_CA_EVENTS {
        ALL_CA_EVENTS => return None,
        0 => "none".to_owned(),
        some => format!("some (AuditFilter is {some})"),
    };
    Some(format!(
        "AD CS: the certificate authority {name} writes {writes} of its audit events: run \
         `certutil -setreg CA\\AuditFilter 127` and restart CertSvc"
    ))
}

fn sql_server(host: &dyn Machine, application: &Wanted) -> Vec<String> {
    let is_read = |name: &str| {
        application.has(18456)
            || match name {
                "MSSQLSERVER" => application.takes_all_of(name),
                _ => application.takes_all_of(&format!("MSSQL${name}")),
            }
    };
    let instances = host.string_values(&format!(r"{SQL}\Instance Names\SQL"));
    let is_silent = |id: &str| {
        let level = host.dword(&format!(r"{SQL}\{id}\MSSQLServer"), "AuditLevel");
        level.is_some_and(|level| level & FAILED_LOGINS == 0)
    };
    let found = instances.into_iter().flatten();
    found
        .filter(|(name, id)| !name.is_empty() && is_read(name) && is_silent(id))
        .map(|(name, _)| {
            format!(
                "SQL Server: the instance {name} writes no failed login (18456): set its login \
                 auditing to failed logins and restart it"
            )
        })
        .collect()
}

fn iis(host: &dyn Machine) -> Option<String> {
    let log = format!(r"{CHANNELS}\{IIS_LOG}");
    let is_off = host.key_exists(&log) && host.dword(&log, "Enabled").unwrap_or(0) == 0;
    is_off.then(|| {
        "IIS: its configuration log is off: run `Set-ChannelAccess.ps1 -Grant` in the agent's \
         folder as an administrator, and restart the agent"
            .to_owned()
    })
}

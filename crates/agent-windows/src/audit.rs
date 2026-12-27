// Project:   hyperi-agent
// File:      crates/agent-windows/src/audit.rs
// Purpose:   Whether Windows is set to write the events the default selection reads
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Whether Windows is set to write the events the default selection reads.
//!
//! Read-only: the audit policy is set by edge-integration-windows. The service account lacks
//! `SeSecurityPrivilege`, so the heartbeat carries only the two switches under `HKLM\SOFTWARE`.
//! `validate --explain` run by an administrator also reads the subcategories, by GUID so the
//! output does not depend on the display language.

use serde_json::{Map, Value};

/// A switch under `HKLM\SOFTWARE`: a missing value reads as off.
struct Switch {
    field: &'static str,
    key: &'static str,
    name: &'static str,
    shows: &'static str,
}

const SWITCHES: [Switch; 2] = [
    Switch {
        field: "command_line",
        key: r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit",
        name: "ProcessCreationIncludeCmdLine_Enabled",
        shows: "command lines in 4688",
    },
    Switch {
        field: "script_blocks",
        key: r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging",
        name: "EnableScriptBlockLogging",
        shows: "script blocks in 4104",
    },
];

/// The subcategories the query lists depend on, with the last four hex digits of their
/// GUID (`auditpol /list /subcategory:* /v`).
const SUBCATEGORIES: [(&str, u16); 29] = [
    ("Process Creation", 0x922B),
    ("Logon", 0x9215),
    ("Logoff", 0x9216),
    ("Special Logon", 0x921B),
    ("Kerberos Authentication Service", 0x9242),
    ("Kerberos Service Ticket Operations", 0x9240),
    ("Credential Validation", 0x923F),
    ("Security Group Management", 0x9237),
    ("User Account Management", 0x9235),
    ("Audit Policy Change", 0x922F),
    ("Other System Events", 0x9214),
    ("Account Lockout", 0x9217),
    ("Other Logon/Logoff Events", 0x921C),
    ("Network Policy Server", 0x9243),
    ("Computer Account Management", 0x9236),
    ("Authentication Policy Change", 0x9230),
    ("Authorization Policy Change", 0x9231),
    ("Other Policy Change Events", 0x9234),
    ("Process Termination", 0x922C),
    ("Directory Service Access", 0x923B),
    ("Directory Service Changes", 0x923C),
    ("Other Object Access Events", 0x9227),
    ("File Share", 0x9224),
    ("Registry", 0x921E),
    ("Certification Services", 0x9221),
    ("Application Generated", 0x9222),
    ("Security State Change", 0x9210),
    ("Security System Extension", 0x9211),
    ("System Integrity", 0x9212),
];

/// The GUID of a subcategory: they all read `{0CCE<id>-69AE-11D9-BED3-505054503030}`.
#[cfg_attr(
    not(windows),
    allow(dead_code, reason = "only Windows reads the policy")
)]
const fn guid(id: u16) -> u128 {
    (0x0CCE_0000 | id as u128) << 96 | 0x69AE_11D9_BED3_5050_5450_3030
}

/// Why the audit subcategories could not be read.
#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    /// This process lacks the privilege.
    #[error("run validate --explain as an administrator to see the audit subcategories")]
    NotAllowed,
    /// Windows gave an error, or left a subcategory out.
    #[error("the audit subcategories could not be read: {0}")]
    Failed(#[source] std::io::Error),
}

/// Which outcomes a subcategory audits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Setting {
    /// Successful events are written.
    pub success: bool,
    /// Failed events are written.
    pub failure: bool,
}

impl Setting {
    /// From the `AuditingInformation` bits: 1 is success, 2 is failure, and 0 (unchanged) or 4
    /// (none) audits nothing.
    #[must_use]
    pub const fn from_bits(bits: u32) -> Self {
        Self {
            success: bits & 1 != 0,
            failure: bits & 2 != 0,
        }
    }
}

fn is_on(dword: &impl Fn(&str, &str) -> Option<u32>, switch: &Switch) -> bool {
    dword(switch.key, switch.name).is_some_and(|value| value != 0)
}

const fn on_off(on: bool) -> &'static str {
    if on { "on" } else { "off" }
}

/// The `audit` object of a heartbeat, from `dword`, which reads a value under `HKLM`.
pub fn report(dword: impl Fn(&str, &str) -> Option<u32>) -> Value {
    Value::Object(
        SWITCHES
            .iter()
            .map(|s| (s.field.to_owned(), Value::Bool(is_on(&dword, s))))
            .collect::<Map<String, Value>>(),
    )
}

/// The `validate --explain` lines. `policy` holds one setting per subcategory, in the order of
/// `SUBCATEGORIES`.
pub fn explain_lines(
    policy: &Result<Vec<Setting>, PolicyError>,
    dword: impl Fn(&str, &str) -> Option<u32>,
) -> Vec<String> {
    let mut lines: Vec<String> = policy.as_ref().map_or_else(
        |e| vec![format!("audit: {e}")],
        |settings| {
            SUBCATEGORIES
                .iter()
                .zip(settings)
                .map(|((name, _), s)| {
                    format!(
                        "audit: {name}: success {}, failure {}",
                        on_off(s.success),
                        on_off(s.failure)
                    )
                })
                .collect()
        },
    );
    lines.extend(
        SWITCHES
            .iter()
            .map(|s| format!("audit: {}: {}", s.shows, on_off(is_on(&dword, s)))),
    );
    lines
}

#[cfg(windows)]
fn registry_dword(key: &str, name: &str) -> Option<u32> {
    windows_registry::LOCAL_MACHINE
        .open(key)
        .ok()?
        .get_u32(name)
        .ok()
}

/// The `audit` object of a heartbeat, which the service account can read.
#[cfg(windows)]
#[must_use]
pub fn heartbeat() -> Value {
    report(registry_dword)
}

/// The lines `validate --explain` prints about the audit policy.
#[cfg(windows)]
#[must_use]
pub fn explain() -> Vec<String> {
    explain_lines(&policy(), registry_dword)
}

/// The settings of [`SUBCATEGORIES`].
#[cfg(windows)]
fn policy() -> Result<Vec<Setting>, PolicyError> {
    use std::io::{Error, ErrorKind};

    use windows_sys::Win32::Security::Authentication::Identity::{
        AUDIT_POLICY_INFORMATION, AuditFree, AuditQuerySystemPolicy,
    };
    use windows_sys::core::GUID;

    if !enable_security_privilege() {
        return Err(PolicyError::NotAllowed);
    }
    let guids: Vec<GUID> = SUBCATEGORIES
        .iter()
        .map(|(_, id)| GUID::from_u128(guid(*id)))
        .collect();
    let count = u32::try_from(guids.len()).unwrap_or(u32::MAX);
    let mut found: *mut AUDIT_POLICY_INFORMATION = std::ptr::null_mut();
    #[allow(unsafe_code)]
    // SAFETY: guids holds count GUIDs, and found is a local the call points at its own buffer.
    let ok = unsafe { AuditQuerySystemPolicy(guids.as_ptr(), count, &raw mut found) };
    if ok == 0 || found.is_null() {
        return Err(PolicyError::Failed(Error::last_os_error()));
    }
    #[allow(unsafe_code)]
    // SAFETY: on success found points at count entries, which stay valid until AuditFree.
    let entries = unsafe { std::slice::from_raw_parts(found, guids.len()) };
    let parts = |g: &GUID| (g.data1, g.data2, g.data3, g.data4);
    let settings: Option<Vec<Setting>> = guids
        .iter()
        .map(|guid| {
            let entry = entries
                .iter()
                .find(|e| parts(&e.AuditSubCategoryGuid) == parts(guid))?;
            Some(Setting::from_bits(entry.AuditingInformation))
        })
        .collect();
    #[allow(unsafe_code)]
    // SAFETY: found came from AuditQuerySystemPolicy, and entries is not used after this.
    unsafe {
        AuditFree(found.cast());
    }
    settings.ok_or_else(|| PolicyError::Failed(ErrorKind::NotFound.into()))
}

/// Switches `SeSecurityPrivilege` on in this process's token, which reading the audit policy
/// needs. An administrator's token holds it switched off, and a service account's lacks it.
#[cfg(windows)]
fn enable_security_privilege() -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE, LUID};
    use windows_sys::Win32::Security::{
        AdjustTokenPrivileges, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED,
        SE_SECURITY_NAME, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let mut token: HANDLE = std::ptr::null_mut();
    #[allow(unsafe_code)]
    // SAFETY: the pseudo handle of this process is always valid, and token is a local.
    let opened =
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &raw mut token) };
    if opened == 0 {
        return false;
    }
    let mut privileges = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        Privileges: [LUID_AND_ATTRIBUTES {
            Luid: LUID {
                LowPart: 0,
                HighPart: 0,
            },
            Attributes: SE_PRIVILEGE_ENABLED,
        }],
    };
    #[allow(unsafe_code)]
    // SAFETY: SE_SECURITY_NAME is NUL-terminated, and the LUID is a field of a live local.
    let found = unsafe {
        LookupPrivilegeValueW(
            std::ptr::null(),
            SE_SECURITY_NAME,
            &raw mut privileges.Privileges[0].Luid,
        )
    };
    #[allow(unsafe_code)]
    // SAFETY: token is open with TOKEN_ADJUST_PRIVILEGES, and privileges is a live local. A
    // token that lacks the privilege makes the call succeed with ERROR_NOT_ALL_ASSIGNED, so
    // the last error is read straight after it.
    let enabled = found != 0
        && unsafe {
            AdjustTokenPrivileges(
                token,
                0,
                &raw const privileges,
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            ) != 0
                && GetLastError() == 0
        };
    #[allow(unsafe_code)]
    // SAFETY: token was opened above and is closed once.
    unsafe {
        CloseHandle(token);
    }
    enabled
}

#[cfg(test)]
mod tests {
    use super::*;

    const CMD: (&str, &str) = (
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit",
        "ProcessCreationIncludeCmdLine_Enabled",
    );
    const SCRIPTS: (&str, &str) = (
        r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging",
        "EnableScriptBlockLogging",
    );

    /// A registry holding `values`, as (key, name, data).
    fn registry<'a>(
        values: &'a [(&'a str, &'a str, u32)],
    ) -> impl Fn(&str, &str) -> Option<u32> + 'a {
        move |key, name| {
            values
                .iter()
                .find(|(k, n, _)| *k == key && *n == name)
                .map(|(_, _, data)| *data)
        }
    }

    #[test]
    fn the_heartbeat_reads_a_missing_or_zero_value_as_off() {
        // (registry, command_line, script_blocks)
        let table = [
            (vec![], false, false),
            (vec![(CMD.0, CMD.1, 1)], true, false),
            (vec![(SCRIPTS.0, SCRIPTS.1, 1)], false, true),
            (
                vec![(CMD.0, CMD.1, 0), (SCRIPTS.0, SCRIPTS.1, 1)],
                false,
                true,
            ),
            (
                vec![(CMD.0, CMD.1, 1), (SCRIPTS.0, SCRIPTS.1, 1)],
                true,
                true,
            ),
            (
                vec![(CMD.0, "Other", 1), ("SOFTWARE\\Elsewhere", CMD.1, 1)],
                false,
                false,
            ),
        ];
        for (values, command_line, script_blocks) in table {
            let want = serde_json::json!({
                "command_line": command_line,
                "script_blocks": script_blocks,
            });
            assert_eq!(report(registry(&values)), want, "{values:?}");
        }
    }

    #[test]
    fn explain_prints_each_subcategory_and_both_switches() {
        // 0 is unchanged and 4 is none: both audit nothing
        let bits = [0, 1, 2, 3, 4].into_iter().chain(std::iter::repeat(2));
        let bits = bits.take(SUBCATEGORIES.len());
        let settings: Vec<Setting> = bits.map(Setting::from_bits).collect();
        let lines = explain_lines(&Ok(settings), registry(&[(CMD.0, CMD.1, 1)]));
        assert_eq!(
            &lines[..5],
            [
                "audit: Process Creation: success off, failure off",
                "audit: Logon: success on, failure off",
                "audit: Logoff: success off, failure on",
                "audit: Special Logon: success on, failure on",
                "audit: Kerberos Authentication Service: success off, failure off",
            ]
        );
        assert_eq!(lines.len(), SUBCATEGORIES.len() + 2);
        assert_eq!(guid(0x922B), 0x0CCE922B_69AE_11D9_BED3_505054503030);
        assert_eq!(
            &lines[SUBCATEGORIES.len() - 1..],
            [
                "audit: System Integrity: success off, failure on",
                "audit: command lines in 4688: on",
                "audit: script blocks in 4104: off",
            ]
        );
    }

    #[test]
    fn explain_says_why_the_subcategories_are_missing_and_still_prints_the_switches() {
        let failed = std::io::Error::other("error 1722");
        for (policy, wanted) in [
            (
                PolicyError::NotAllowed,
                "audit: run validate --explain as an administrator to see the audit subcategories",
            ),
            (
                PolicyError::Failed(failed),
                "audit: the audit subcategories could not be read: error 1722",
            ),
        ] {
            assert_eq!(
                explain_lines(&Err(policy), registry(&[])),
                [
                    wanted,
                    "audit: command lines in 4688: off",
                    "audit: script blocks in 4104: off",
                ]
            );
        }
    }
}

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

use std::sync::LazyLock;

use agent_core::config::SourceSection;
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

/// `rules/windows-audit.json`: the subcategory that writes each Security event the lists select.
#[derive(Debug, Default, serde::Deserialize)]
struct Table {
    subcategories: Vec<Subcategory>,
}

/// A subcategory and the events it writes.
#[derive(Debug, serde::Deserialize)]
struct Subcategory {
    name: String,
    /// The last four hex digits of the first part of its GUID.
    #[cfg_attr(
        not(windows),
        allow(dead_code, reason = "only Windows reads the policy")
    )]
    id: String,
    /// Events written with success auditing on.
    success: Vec<u16>,
    /// Events written with failure auditing on. One with either outcome is in both.
    failure: Vec<u16>,
    /// Providers whose events are selected without an id, with either outcome.
    #[serde(default)]
    providers: Vec<String>,
}

impl Subcategory {
    /// Whether `setting` has Windows write some of the events `id`.
    fn writes(&self, setting: Setting, id: u16) -> bool {
        setting.success && self.success.contains(&id)
            || setting.failure && self.failure.contains(&id)
    }

    /// The events in `wanted` that `setting` keeps Windows from writing. `writer` names a
    /// subcategory that still writes some of one.
    fn lost<'a>(
        &self,
        setting: Setting,
        wanted: &Wanted,
        writer: impl Fn(u16) -> Option<&'a str>,
    ) -> Option<String> {
        let lists = [
            (&self.success, setting.success, "successful"),
            (&self.failure, setting.failure, "failed"),
        ];
        let mut lost: Vec<String> = Vec::new();
        for (ids, _, outcome) in lists.iter().filter(|(_, on, _)| !on) {
            for id in ids.iter().filter(|id| wanted.has(u32::from(**id))) {
                let name = if self.writes(setting, *id) {
                    format!("{outcome} {id}")
                } else if let Some(other) = writer(*id) {
                    format!("{id} ({other} still writes some)")
                } else {
                    id.to_string()
                };
                if !lost.contains(&name) {
                    lost.push(name);
                }
            }
            let providers = self.providers.iter().filter(|name| wanted.names(name));
            lost.extend(providers.map(|name| format!("{outcome} {name}")));
        }
        (!lost.is_empty()).then(|| format!("no {}", lost.join(", ")))
    }
}

/// What the queries in force select of one log.
#[derive(Debug, Default)]
pub struct Wanted {
    /// A query takes the whole log, or one can't be read.
    everything: bool,
    ids: Vec<std::ops::RangeInclusive<u32>>,
    /// The providers the queries name.
    providers: Vec<String>,
    /// Those of them named with no event id beside them.
    whole: Vec<String>,
}

/// The provider of nearly every audit event.
const AUDITING: &str = "Microsoft-Windows-Security-Auditing";

impl Wanted {
    /// What the Event Log sources among `chosen` select of `channel`.
    #[must_use]
    pub fn of(chosen: &[&SourceSection], channel: &str) -> Self {
        let mut wanted = Self::default();
        for section in chosen {
            let SourceSection::WindowsEventLog(log) = section else {
                continue;
            };
            let list = log.query_list_text.clone().or_else(|| {
                // One that can't be read names no event, so it counts as all of them.
                let read = crate::read_query_list(log.query_list.as_ref()?);
                Some(read.unwrap_or_default())
            });
            let selects = match (list, &log.channel) {
                (Some(list), _) => crate::query::selects(&list, channel),
                (None, Some(name)) if name.eq_ignore_ascii_case(channel) => {
                    Some(vec![log.query.clone().unwrap_or_default()])
                }
                _ => continue,
            };
            match selects {
                Some(selects) => selects.iter().for_each(|xpath| wanted.add(xpath)),
                None => wanted.everything = true,
            }
        }
        wanted
    }

    fn add(&mut self, xpath: &str) {
        let (mut low, mut high) = (None, None);
        let mut others: Vec<u32> = Vec::new();
        let before = self.ids.len();
        for test in xpath.split("EventID").skip(1) {
            let Some(at) = test.find(|c: char| c.is_ascii_digit()) else {
                continue;
            };
            let (sign, number) = test.split_at(at);
            let end = number.find(|c: char| !c.is_ascii_digit());
            let Ok(id) = number[..end.unwrap_or(number.len())].parse::<u32>() else {
                continue;
            };
            match sign.trim() {
                "=" => self.ids.push(id..=id),
                "!=" => others.push(id),
                ">=" => low = Some(id),
                ">" => low = Some(id.saturating_add(1)),
                "<=" => high = Some(id),
                "<" => high = Some(id.saturating_sub(1)),
                _ => self.everything = true,
            }
            if let (Some(from), Some(to)) = (low, high) {
                // `EventID <= 10 or EventID >= 20` is two ranges, and any other pair one.
                if from > to {
                    self.ids.extend([0..=to, from..=u32::MAX]);
                } else {
                    self.ids.push(from..=to);
                }
                (low, high) = (None, None);
            }
        }
        self.ids.extend(low.map(|from| from..=u32::MAX));
        self.ids.extend(high.map(|to| 0..=to));
        if self.ids.len() == before && !others.is_empty() {
            others.sort_unstable();
            let mut from = 0;
            for id in others {
                self.ids.push(from..=id.saturating_sub(1));
                from = id.saturating_add(1);
            }
            self.ids.push(from..=u32::MAX);
        }
        let tests = xpath.split("Provider[").skip(1);
        let tests = tests.filter_map(|test| test.split(']').next());
        let named: Vec<&str> = tests
            .flat_map(|test| test.split("@Name").skip(1))
            .filter_map(|name| name.split(['\'', '"']).nth(1))
            .collect();
        let is_all = named.is_empty() || named.contains(&AUDITING);
        let is_unlimited = self.ids.len() == before;
        self.everything |= is_unlimited && is_all;
        if is_unlimited {
            self.whole.extend(named.iter().map(|&name| name.to_owned()));
        }
        self.providers.extend(named.into_iter().map(str::to_owned));
    }

    /// Whether one of them selects the event `id`.
    #[must_use]
    pub fn has(&self, id: u32) -> bool {
        self.everything || self.ids.iter().any(|ids| ids.contains(&id))
    }

    fn names(&self, provider: &str) -> bool {
        self.everything || self.providers.iter().any(|name| name == provider)
    }

    /// Whether one of them selects all that `provider` writes.
    #[must_use]
    pub fn takes_all_of(&self, provider: &str) -> bool {
        self.everything || self.whole.iter().any(|name| name == provider)
    }
}

/// A test holds the file to this form.
static TABLE: LazyLock<Table> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../../../rules/windows-audit.json")).unwrap_or_default()
});

/// The GUID of a subcategory: they all read `{0CCE<id>-69AE-11D9-BED3-505054503030}`.
#[cfg_attr(
    not(windows),
    allow(dead_code, reason = "only Windows reads the policy")
)]
fn guid(id: &str) -> Option<u128> {
    let id = u128::from(u16::from_str_radix(id, 16).ok()?);
    Some((0x0CCE_0000 | id) << 96 | 0x69AE_11D9_BED3_5050_5450_3030)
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
/// the table, and each line names the events in `wanted` that a setting costs.
pub fn explain_lines(
    policy: &Result<Vec<Setting>, PolicyError>,
    wanted: &Wanted,
    dword: impl Fn(&str, &str) -> Option<u32>,
) -> Vec<String> {
    let mut lines: Vec<String> = policy.as_ref().map_or_else(
        |e| vec![format!("audit: {e}")],
        |settings| {
            let rows = TABLE.subcategories.iter().zip(settings);
            let writer = |id| {
                let mut writing = rows.clone().filter(|(row, s)| row.writes(**s, id));
                writing.next().map(|(row, _)| row.name.as_str())
            };
            rows.clone()
                .map(|(row, s)| {
                    let lost = row.lost(*s, wanted, writer);
                    let lost = lost.map(|lost| format!(", so {lost}"));
                    format!(
                        "audit: {}: success {}, failure {}{}",
                        row.name,
                        on_off(s.success),
                        on_off(s.failure),
                        lost.unwrap_or_default()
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

/// The lines `validate --explain` prints about the audit policy, for the sources `chosen`.
#[cfg(windows)]
#[must_use]
pub fn explain(chosen: &[&SourceSection]) -> Vec<String> {
    let is_read = |section: &&SourceSection| matches!(section, SourceSection::WindowsEventLog(_));
    if !chosen.iter().any(is_read) {
        return Vec::new();
    }
    explain_lines(&policy(), &Wanted::of(chosen, "Security"), registry_dword)
}

/// The settings of the table's subcategories.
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
    let ids = TABLE.subcategories.iter().map(|row| row.id.as_str());
    let guids: Option<Vec<GUID>> = ids.map(|id| guid(id).map(GUID::from_u128)).collect();
    let guids = guids.ok_or_else(|| PolicyError::Failed(ErrorKind::InvalidData.into()))?;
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

    /// What an Event Log source with this channel or query list selects.
    fn wanted(channel: Option<&str>, list: Option<&str>) -> Wanted {
        let log =
            serde_json::json!({ "type": "windows_event_log", "name": "w", "channel": channel });
        let mut section: SourceSection = serde_json::from_value(log).unwrap();
        if let SourceSection::WindowsEventLog(log) = &mut section {
            log.query_list_text = list.map(str::to_owned);
        }
        Wanted::of(&[&section], "Security")
    }

    #[test]
    fn explain_prints_each_subcategory_the_events_it_costs_and_both_switches() {
        let rows = &TABLE.subcategories;
        assert!(rows.iter().all(|row| guid(&row.id).is_some()) && !rows.is_empty());
        assert_eq!(guid("922B"), Some(0x0CCE922B_69AE_11D9_BED3_505054503030));
        let list = "<QueryList><Query Id=\"0\">\
            <Select Path=\"Security\">*[System[(EventID=4688 or EventID=4768 or \
            (EventID &gt;= 4624 and EventID &lt;= 4625) or EventID=4771)]]</Select>\
            <Select Path=\"Security\">*[System[Provider[@Name='AD FS Auditing']]]</Select>\
            <Select Path=\"System\">*</Select></Query></QueryList>";
        let some = wanted(None, Some(list));
        let all = wanted(Some("security"), None);
        let kerberos = "Kerberos Authentication Service";
        // (what is read, subcategory, bits, its line), where 4 is none and 0 is unchanged
        let table = [
            (&some, "Logon", 1, "success on, failure off, so no 4625"),
            (&some, "Logon", 2, "success off, failure on, so no 4624"),
            (
                &all,
                "Logon",
                2,
                "success off, failure on, so no 4624, 4648",
            ),
            (&some, "Logon", 3, "success on, failure on"),
            (
                &some,
                kerberos,
                1,
                "success on, failure off, so no failed 4768, 4771",
            ),
            (
                &some,
                kerberos,
                0,
                "success off, failure off, so no 4768, 4771",
            ),
            (&some, "Account Lockout", 2, "success off, failure on"),
            (&some, "Process Creation", 1, "success on, failure off"),
            (&some, "Registry", 4, "success off, failure off"),
            (
                &some,
                "Application Generated",
                1,
                "success on, failure off, so no failed AD FS Auditing",
            ),
        ];
        for (read, name, bits, want) in table {
            let settings = vec![Setting::from_bits(bits); rows.len()];
            let lines = explain_lines(&Ok(settings), read, registry(&[(CMD.0, CMD.1, 1)]));
            assert!(
                lines.contains(&format!("audit: {name}: {want}")),
                "{want}: {lines:#?}"
            );
            assert_eq!(
                lines[rows.len()..],
                [
                    "audit: command lines in 4688: on",
                    "audit: script blocks in 4104: off",
                ]
            );
        }
    }

    #[test]
    fn a_query_wants_the_events_its_tests_leave_in() {
        let everything = [4616, 4624, 4688, 4720];
        // (the query, the ones of those it wants)
        for (query, want) in [
            ("*", &everything[..]),
            ("*[System[(EventID >= 4624)]]", &[4624, 4688, 4720]),
            ("*[System[(EventID > 4624 and EventID < 4720)]]", &[4688]),
            ("*[System[(EventID <= 4625 and EventID >= 4624)]]", &[4624]),
            (
                "*[System[(EventID <= 4616 or EventID >= 4700)]]",
                &[4616, 4720],
            ),
            (
                "*[System[(EventID=4616 or EventID >= 4700)]]",
                &[4616, 4720],
            ),
            (
                "*[System[(EventID != 4688 and EventID != 4616)]]",
                &[4624, 4720],
            ),
            ("*[System[Provider[@Name=\"AD FS Auditing\"]]]", &[]),
            (
                "*[System[Provider[@Name='Other' or @Name='AD FS Auditing']]]",
                &[],
            ),
            (
                "*[System[Provider[@Name='Other' or @Name='Microsoft-Windows-Security-Auditing']]]",
                &everything,
            ),
            (
                "*[System[Provider[@Name='Microsoft-Windows-Security-Auditing']]]",
                &everything,
            ),
            (
                "*[System[Provider[@Name='Microsoft-Windows-Security-Auditing'] and EventID=4688]]",
                &[4688],
            ),
            (
                "*[EventData[Data[@Name='TargetUserName']='x']]",
                &everything,
            ),
        ] {
            let mut wanted = Wanted::default();
            wanted.add(query);
            let got: Vec<u32> = everything
                .into_iter()
                .filter(|id| wanted.has(*id))
                .collect();
            assert_eq!(got, want, "{query}");
            let has_adfs = query.contains("AD FS") || wanted.everything;
            assert_eq!(wanted.names("AD FS Auditing"), has_adfs, "{query}");
        }
    }

    #[test]
    fn an_event_two_subcategories_write_is_lost_from_one_alone() {
        let rows = &TABLE.subcategories;
        let on = |name: &str| rows.iter().position(|row| row.name == name).unwrap();
        let mut settings = vec![Setting::from_bits(3); rows.len()];
        settings[on("Account Lockout")] = Setting::from_bits(1);
        settings[on("Audit Policy Change")] = Setting::from_bits(4);
        let all = wanted(Some("Security"), None);
        let lines = explain_lines(&Ok(settings), &all, registry(&[]));
        for line in [
            "audit: Account Lockout: success on, failure off, so no 4625 (Logon still writes some)",
            "audit: Audit Policy Change: success off, failure off",
        ] {
            assert!(lines.iter().any(|one| one == line), "{line}: {lines:#?}");
        }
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
                explain_lines(&Err(policy), &Wanted::default(), registry(&[])),
                [
                    wanted,
                    "audit: command lines in 4688: off",
                    "audit: script blocks in 4104: off",
                ]
            );
        }
    }
}

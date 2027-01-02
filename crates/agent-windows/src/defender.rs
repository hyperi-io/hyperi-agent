// Project:   hyperi-agent
// File:      crates/agent-windows/src/defender.rs
// Purpose:   Whether Defender went on logging after its last platform update
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Whether Defender went on logging after its last platform update.
//!
//! The update points the service at a new folder and starts it again. On some hosts its log takes
//! no event from then on, though Defender still finds files, so the log only looks quiet.

use std::time::{Duration, Instant};

/// Defender's own log.
#[cfg(windows)]
const CHANNEL: &str = "Microsoft-Windows-Windows Defender/Operational";

/// Defender's service, whose key a platform update writes just before the service starts.
#[cfg(windows)]
const SERVICE: &str = "WinDefend";

/// How long the log may stay empty after an update. One that works has an event in 2 minutes.
const GIVEN: Duration = Duration::from_hours(1);

/// What is known of Defender's log.
#[derive(Debug, Default)]
pub struct Watch {
    /// The update after which it was seen to log.
    logged: Option<u64>,
    /// The update with no event after it, and when that was first seen.
    silent: Option<(u64, Instant)>,
    is_told: bool,
}

/// What there is to say of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Said {
    /// It has logged nothing since its last update.
    Silent,
    /// It logs again after that was said.
    LogsAgain,
}

impl Watch {
    /// What changed in Defender's log. Another `channel` is passed over.
    #[cfg(windows)]
    pub fn look(&mut self, channel: &str) -> Option<Said> {
        if !channel.eq_ignore_ascii_case(CHANNEL) {
            return None;
        }
        let key = format!(r"SYSTEM\CurrentControlSet\Services\{SERVICE}");
        let updated = crate::ffi::key_written(&key)?;
        self.judge(updated, Instant::now(), || has_logged_since(updated))
    }

    /// What changed by `now`, with the last update at `updated`. `has_logged` says whether an event
    /// came after it, or `None` where that can't be told.
    fn judge(
        &mut self,
        updated: u64,
        now: Instant,
        has_logged: impl FnOnce() -> Option<bool>,
    ) -> Option<Said> {
        if self.logged == Some(updated) {
            return None;
        }
        if has_logged()? {
            (self.logged, self.silent) = (Some(updated), None);
            return std::mem::take(&mut self.is_told).then_some(Said::LogsAgain);
        }
        let since = match self.silent {
            Some((of, since)) if of == updated => since,
            _ => now,
        };
        self.silent = Some((updated, since));
        if self.is_told || now.saturating_duration_since(since) < GIVEN {
            return None;
        }
        self.is_told = true;
        Some(Said::Silent)
    }
}

/// Whether the newest event of Defender's log is from after `updated`, or `None` where the service
/// doesn't run or the log can't be read.
#[cfg(windows)]
fn has_logged_since(updated: u64) -> Option<bool> {
    use time::format_description::well_known::Rfc3339;

    if !is_running()? {
        return None;
    }
    let query = crate::query::from_xpath(CHANNEL, None).xml;
    let Some(newest) = crate::ffi::newest(&query).ok()? else {
        return Some(false);
    };
    let written = crate::event::parse(&newest).ok()?.time_created;
    let written = time::OffsetDateTime::parse(&written, &Rfc3339).ok()?;
    let ticks = u64::try_from(written.unix_timestamp_nanos() / 100).ok()?;
    Some(ticks + crate::host::UNIX_EPOCH_1601 > updated)
}

#[cfg(windows)]
fn is_running() -> Option<bool> {
    use windows_service::service::{ServiceAccess, ServiceState};
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT);
    let manager = manager.ok()?;
    let service = manager.open_service(SERVICE, ServiceAccess::QUERY_STATUS);
    let status = service.ok()?.query_status().ok()?;
    Some(status.current_state == ServiceState::Running)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_log_with_no_event_since_an_update_is_named_once_after_an_hour() {
        let start = Instant::now();
        let mut watch = Watch::default();
        // (minutes in, the update, whether it logged since, what is said)
        for (minutes, updated, has_logged, want) in [
            (0, 1, Some(true), None),
            (1, 2, Some(false), None),
            (30, 2, None, None),
            (60, 2, Some(false), None),
            (61, 2, Some(false), Some(Said::Silent)),
            (62, 2, Some(false), None),
            (200, 2, Some(true), Some(Said::LogsAgain)),
            (201, 3, Some(false), None),
            // Another update starts the hour again.
            (240, 4, Some(false), None),
            (262, 4, Some(false), None),
            (300, 4, Some(false), Some(Said::Silent)),
            (301, 5, Some(false), None),
            (302, 5, Some(true), Some(Said::LogsAgain)),
        ] {
            let now = start + Duration::from_mins(minutes);
            let said = watch.judge(updated, now, || has_logged);
            assert_eq!(said, want, "after {minutes} minutes");
        }
    }

    #[test]
    fn a_log_seen_to_work_is_not_read_again_until_the_next_update() {
        let mut watch = Watch::default();
        assert_eq!(watch.judge(1, Instant::now(), || Some(true)), None);
        let said = watch.judge(1, Instant::now(), || unreachable!("read again"));
        assert_eq!(said, None);
    }

    #[cfg(windows)]
    #[test]
    fn another_log_is_left_alone_and_defenders_own_can_be_looked_at() {
        let mut watch = Watch::default();
        assert_eq!(watch.look("System"), None);
        assert_eq!(watch.look(&CHANNEL.to_lowercase()), None);
    }
}

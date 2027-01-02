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

/// How long the log may take no event after an update. One that works has one in 2 minutes.
const GIVEN: Duration = Duration::from_hours(1);

/// The most one look adds to that, as the host can have slept since the last.
const A_LOOK: Duration = Duration::from_mins(2);

/// What is known of Defender's log.
#[derive(Debug, Default)]
pub struct Watch {
    /// The update after which it was seen to log.
    logged: Option<u64>,
    silent: Option<Silence>,
    /// The update whose silence was told.
    told: Option<u64>,
}

/// An update with no event after it.
#[derive(Debug, Clone, Copy)]
struct Silence {
    update: u64,
    looked: Instant,
    /// How long it was seen to be silent, with the host awake and the service running.
    lasted: Duration,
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
    /// came after it. `None` starts the wait again, and a look that failed leaves it as it was.
    fn judge(
        &mut self,
        updated: u64,
        now: Instant,
        has_logged: impl FnOnce() -> Result<Option<bool>, String>,
    ) -> Option<Said> {
        if self.logged == Some(updated) {
            return None;
        }
        let has_logged = match has_logged() {
            Ok(Some(has_logged)) => has_logged,
            Ok(None) => {
                self.silent = None;
                return None;
            }
            Err(error) => {
                tracing::debug!(error, "couldn't look at Defender's log");
                return None;
            }
        };
        let silent = self.silent.take().filter(|one| one.update == updated);
        if has_logged {
            self.logged = Some(updated);
            return self.told.take().map(|_| Said::LogsAgain);
        }
        let lasted = silent.map_or(Duration::ZERO, |one| {
            one.lasted + now.saturating_duration_since(one.looked).min(A_LOOK)
        });
        self.silent = Some(Silence {
            update: updated,
            looked: now,
            lasted,
        });
        if self.told == Some(updated) || lasted < GIVEN {
            return None;
        }
        self.told = Some(updated);
        Some(Said::Silent)
    }
}

/// Whether the newest event of Defender's log is from after `updated`. `None` where the service
/// doesn't run, or the log is off or empty.
#[cfg(windows)]
fn has_logged_since(updated: u64) -> Result<Option<bool>, String> {
    let is_off = || crate::ffi::is_off(CHANNEL).map_err(|e| e.to_string());
    if !is_running().map_err(|e| e.to_string())? || is_off()? {
        return Ok(None);
    }
    is_newest_after(CHANNEL, updated)
}

/// Whether the newest event of `channel` is from after `time`, or `None` for an empty one.
#[cfg(windows)]
fn is_newest_after(channel: &str, time: u64) -> Result<Option<bool>, String> {
    use time::format_description::well_known::Rfc3339;

    let query = crate::query::from_xpath(channel, None).xml;
    let Some(newest) = crate::ffi::newest(&query).map_err(|e| e.to_string())? else {
        return Ok(None);
    };
    let event = crate::event::parse(&newest).map_err(|e| e.to_string())?;
    let written = time::OffsetDateTime::parse(&event.time_created, &Rfc3339);
    let written = written.map_err(|e| e.to_string())?.unix_timestamp_nanos() / 100;
    let ticks = u64::try_from(written).map_err(|e| e.to_string())?;
    Ok(Some(ticks + crate::host::UNIX_EPOCH_1601 > time))
}

#[cfg(windows)]
fn is_running() -> windows_service::Result<bool> {
    use windows_service::service::{ServiceAccess, ServiceState};
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let service = manager.open_service(SERVICE, ServiceAccess::QUERY_STATUS)?;
    Ok(service.query_status()?.current_state == ServiceState::Running)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_log_with_no_event_since_an_update_is_named_once_after_an_hour() {
        let mut now = Instant::now();
        let mut watch = Watch::default();
        // (looks a minute apart, the update, whether it logged since, what the last look says)
        for (looks, updated, has_logged, want) in [
            (5, 1, Ok(Some(true)), None),
            (60, 2, Ok(Some(false)), None),
            (1, 2, Ok(Some(false)), Some(Said::Silent)),
            (90, 2, Ok(Some(false)), None),
            (1, 2, Ok(Some(true)), Some(Said::LogsAgain)),
            // The service stopped, or the log turned off, for a while.
            (40, 3, Ok(Some(false)), None),
            (1, 3, Ok(None), None),
            // A look that fails takes nothing off the hour.
            (30, 3, Ok(Some(false)), None),
            (1, 3, Err("timed out"), None),
            (29, 3, Ok(Some(false)), None),
            (1, 3, Ok(Some(false)), Some(Said::Silent)),
            // Another update that leaves it silent is told as well.
            (60, 4, Ok(Some(false)), None),
            (1, 4, Ok(Some(false)), Some(Said::Silent)),
            (1, 4, Ok(Some(true)), Some(Said::LogsAgain)),
            (70, 4, Ok(Some(false)), None),
        ] {
            for look in 1..=looks {
                now += Duration::from_mins(1);
                let said = watch.judge(updated, now, || has_logged.map_err(str::to_owned));
                let want = want.filter(|_| look == looks);
                assert_eq!(said, want, "update {updated}, look {look}");
            }
        }
    }

    #[test]
    fn a_night_asleep_is_not_an_hour_of_silence() {
        let mut watch = Watch::default();
        let now = Instant::now();
        let wake = now + Duration::from_hours(8);
        for now in [now, wake, wake + Duration::from_mins(1)] {
            assert_eq!(watch.judge(1, now, || Ok(Some(false))), None);
        }
    }

    #[test]
    fn a_log_seen_to_work_is_not_read_again_until_the_next_update() {
        let mut watch = Watch::default();
        assert_eq!(watch.judge(1, Instant::now(), || Ok(Some(true))), None);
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

    #[cfg(windows)]
    #[test]
    fn the_newest_event_of_a_log_is_told_from_an_update() {
        let started = crate::ffi::key_written(r"SYSTEM\CurrentControlSet\Services\EventLog");
        assert!(started.is_some_and(|time| time > crate::host::UNIX_EPOCH_1601));
        assert_eq!(is_newest_after("System", 0), Ok(Some(true)));
        assert_eq!(is_newest_after("System", u64::MAX), Ok(Some(false)));
        assert!(is_newest_after("No-Such/Log", 0).is_err());
    }
}

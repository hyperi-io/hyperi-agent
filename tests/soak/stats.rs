// Project:   hyperi-agent
// File:      tests/soak/stats.rs
// Purpose:   The soak's slope fit and its record of which lines the sink has stored
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The two checks the soak's verdict rests on, kept free of I/O so tests can feed them
//! made-up series and made-up deliveries.

use std::collections::BTreeSet;

/// One reading of the agent process.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Sample {
    /// Seconds since the load started.
    pub secs: f64,
    /// Resident memory in KiB.
    pub rss_kib: f64,
    /// Open file descriptors on Linux and macOS, handles on Windows.
    pub fds: f64,
    /// Threads.
    pub threads: f64,
    /// CPU time used, in seconds.
    pub cpu_secs: f64,
}

/// What one check decided. A check that could not look is not a pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Within the limit.
    Pass,
    /// Over the limit.
    Fail,
    /// Too few readings to say either way.
    Inconclusive,
}

/// The fitted slope of one metric over the second half of the run.
#[derive(Debug, Clone, PartialEq)]
pub struct SlopeCheck {
    /// The metric, such as `rss`.
    pub name: &'static str,
    /// Its unit, such as `MiB`.
    pub unit: &'static str,
    /// Fitted change per hour, in `unit`. `None` when it could not be fitted.
    pub per_hour: Option<f64>,
    /// Largest accepted change per hour.
    pub limit_per_hour: f64,
    /// The slope fails only when the fit also moves the metric by more than this over the
    /// window, in `unit`. Counts such as threads step by whole numbers, so over a short window
    /// one step is a large slope.
    pub min_rise: f64,
    /// What the fit moves the metric by over the window, in `unit`.
    pub rise: Option<f64>,
    /// Readings the fit used.
    pub points: usize,
    /// The verdict.
    pub outcome: Outcome,
}

/// Least-squares slope of `value` against `secs`, per hour. `None` for under two points or
/// points that all share one time.
pub fn slope_per_hour(points: &[(f64, f64)]) -> Option<f64> {
    if points.len() < 2 {
        return None;
    }
    #[expect(clippy::cast_precision_loss, reason = "a count of readings")]
    let n = points.len() as f64;
    let mean_x = points.iter().map(|p| p.0).sum::<f64>() / n;
    let mean_y = points.iter().map(|p| p.1).sum::<f64>() / n;
    let sxx: f64 = points.iter().map(|p| (p.0 - mean_x).powi(2)).sum();
    if sxx <= f64::EPSILON {
        return None;
    }
    let sxy: f64 = points.iter().map(|p| (p.0 - mean_x) * (p.1 - mean_y)).sum();
    Some(sxy / sxx * 3600.0)
}

/// The readings in the later half of the run, by time. The first half is warm-up: caches
/// fill and the allocator settles, so a slope over it says nothing about a leak.
pub fn second_half(samples: &[Sample]) -> &[Sample] {
    let Some(last) = samples.last() else {
        return samples;
    };
    let from = last.secs / 2.0;
    let start = samples.partition_point(|s| s.secs < from);
    &samples[start..]
}

/// What a metric is held to.
#[derive(Debug, Clone, Copy)]
pub struct Limit {
    /// Largest accepted rise per hour.
    pub per_hour: f64,
    /// A rise smaller than this over the window passes whatever the slope.
    pub min_rise: f64,
}

/// Fits `metric` over the second half and fails it when the slope is over `limit.per_hour` and
/// the fit moves the metric by more than `limit.min_rise` across that half.
/// `scale` turns the sample's unit into the report's, such as KiB into MiB.
pub fn check_slope(
    samples: &[Sample],
    name: &'static str,
    unit: &'static str,
    metric: fn(&Sample) -> f64,
    scale: f64,
    limit: Limit,
    min_points: usize,
) -> SlopeCheck {
    let later = second_half(samples);
    let points: Vec<(f64, f64)> = later.iter().map(|s| (s.secs, metric(s) * scale)).collect();
    let per_hour = if points.len() < min_points {
        None
    } else {
        slope_per_hour(&points)
    };
    let window_hours = match (points.first(), points.last()) {
        (Some(first), Some(last)) => (last.0 - first.0) / 3600.0,
        _ => 0.0,
    };
    let rise = per_hour.map(|slope| slope * window_hours);
    let outcome = match (per_hour, rise) {
        (Some(slope), Some(rise)) if slope > limit.per_hour && rise > limit.min_rise => {
            Outcome::Fail
        }
        (Some(_), Some(_)) => Outcome::Pass,
        _ => Outcome::Inconclusive,
    };
    SlopeCheck {
        name,
        unit,
        per_hour,
        limit_per_hour: limit.per_hour,
        min_rise: limit.min_rise,
        rise,
        points: points.len(),
        outcome,
    }
}

/// Which `(file, seq)` lines the sink has stored. Per file it keeps the count of lines stored
/// without a gap and the few stored beyond a gap, so a day at 500 lines a second doesn't
/// hold 43 million entries.
#[derive(Debug, Default)]
pub struct Ledger {
    files: Vec<FileLedger>,
    duplicates: u64,
}

#[derive(Debug, Default)]
struct FileLedger {
    /// Every `seq` below this is stored.
    next: u64,
    /// Stored `seq`s at or above `next`.
    ahead: BTreeSet<u64>,
}

/// A line that was written and never stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Gap {
    /// Index of the file it was written to.
    pub file: usize,
    /// Its sequence number in that file's stream.
    pub seq: u64,
}

impl Ledger {
    /// A ledger for `files` streams.
    pub fn new(files: usize) -> Self {
        Self {
            files: (0..files).map(|_| FileLedger::default()).collect(),
            duplicates: 0,
        }
    }

    /// Notes that line `seq` of `file` was stored. A line stored twice counts once, and
    /// adds to `duplicates`: delivery is at least once, so duplicates are allowed.
    pub fn record(&mut self, file: usize, seq: u64) {
        let Some(f) = self.files.get_mut(file) else {
            return;
        };
        if seq < f.next || f.ahead.contains(&seq) {
            self.duplicates += 1;
        } else if seq == f.next {
            f.next += 1;
            while f.ahead.remove(&f.next) {
                f.next += 1;
            }
        } else {
            f.ahead.insert(seq);
        }
    }

    /// Lines of `file` stored with nothing missing before them.
    pub fn stored_through(&self, file: usize) -> u64 {
        self.files.get(file).map_or(0, |f| f.next)
    }

    /// Lines stored more than once.
    pub const fn duplicates(&self) -> u64 {
        self.duplicates
    }

    /// Every line of `file` below `written` is stored.
    pub fn complete(&self, file: usize, written: u64) -> bool {
        self.files
            .get(file)
            .is_some_and(|f| f.next >= written && f.ahead.is_empty())
    }

    /// The lines below each file's `written` count that were never stored: the total, and the
    /// first `show` of them.
    pub fn missing(&self, written: &[u64], show: usize) -> (u64, Vec<Gap>) {
        let mut total = 0;
        let mut first = Vec::new();
        for (file, (f, &w)) in self.files.iter().zip(written).enumerate() {
            for seq in f.next..w {
                if f.ahead.contains(&seq) {
                    continue;
                }
                total += 1;
                if first.len() < show {
                    first.push(Gap { file, seq });
                }
            }
        }
        (total, first)
    }

    /// Stored lines that were never written, which means the harness or the agent invented
    /// them.
    pub fn unwritten(&self, written: &[u64]) -> u64 {
        let mut n = 0;
        for (f, &w) in self.files.iter().zip(written) {
            n += f.next.saturating_sub(w);
            n += f.ahead.range(w..).count() as u64;
        }
        n
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[expect(clippy::cast_precision_loss, reason = "test counters")]
    fn series(
        points: usize,
        step_secs: f64,
        rss: impl Fn(f64) -> f64,
        fds: impl Fn(f64) -> f64,
    ) -> Vec<Sample> {
        (0..points)
            .map(|i| {
                let secs = i as f64 * step_secs;
                Sample {
                    secs,
                    rss_kib: rss(secs),
                    fds: fds(secs),
                    threads: 12.0,
                    cpu_secs: 0.0,
                }
            })
            .collect()
    }

    fn rss_check(samples: &[Sample], limit_mib_per_hour: f64) -> SlopeCheck {
        check_slope(
            samples,
            "rss",
            "MiB",
            |s| s.rss_kib,
            1.0 / 1024.0,
            Limit {
                per_hour: limit_mib_per_hour,
                min_rise: 8.0,
            },
            8,
        )
    }

    #[test]
    fn slope_of_a_straight_line_is_exact_and_a_flat_one_is_zero() {
        let line: Vec<(f64, f64)> = (0..10)
            .map(|i| (f64::from(i) * 60.0, f64::from(i)))
            .collect();
        let slope = slope_per_hour(&line).unwrap();
        assert!((slope - 60.0).abs() < 1e-9, "{slope}");
        let flat: Vec<(f64, f64)> = (0..10).map(|i| (f64::from(i), 5.0)).collect();
        assert!(slope_per_hour(&flat).unwrap().abs() < 1e-9);
        assert_eq!(slope_per_hour(&[(1.0, 1.0)]), None);
        assert_eq!(slope_per_hour(&[(1.0, 1.0), (1.0, 3.0)]), None);
    }

    #[test]
    fn a_steady_process_passes_and_a_leaking_one_fails_each_metric() {
        // 1 hour at 15 s: 240 readings. 100 MiB with a 1 MiB wobble, 30 fds.
        let wobble = |t: f64| (t / 7.0).sin();
        let steady = series(
            240,
            15.0,
            |t| (100.0 + wobble(t)) * 1024.0,
            |t| 30.0 + wobble(t).round(),
        );
        assert_eq!(rss_check(&steady, 5.0).outcome, Outcome::Pass);
        let fds = |s: &[Sample]| {
            let limit = Limit {
                per_hour: 1.0,
                min_rise: 4.0,
            };
            check_slope(s, "fds", "fds", |x| x.fds, 1.0, limit, 8)
        };
        assert_eq!(fds(&steady).outcome, Outcome::Pass);

        // 50 MiB an hour of growth, on top of the same wobble.
        let leaky = series(
            240,
            15.0,
            |t| (100.0 + wobble(t) + 50.0 * t / 3600.0) * 1024.0,
            |t| 30.0 + 20.0 * t / 3600.0,
        );
        let rss = rss_check(&leaky, 5.0);
        assert_eq!(rss.outcome, Outcome::Fail, "{rss:?}");
        assert!((rss.per_hour.unwrap() - 50.0).abs() < 2.0, "{rss:?}");
        assert_eq!(fds(&leaky).outcome, Outcome::Fail);
    }

    #[test]
    fn growth_in_the_first_half_alone_does_not_fail() {
        // Warm-up to 200 MiB over the first 20 minutes, flat after.
        let warm = series(
            240,
            15.0,
            |t| (t / 1200.0).min(1.0).mul_add(100.0, 100.0) * 1024.0,
            |_| 30.0,
        );
        assert_eq!(rss_check(&warm, 5.0).outcome, Outcome::Pass);
    }

    #[test]
    fn a_step_of_one_thread_in_a_short_window_is_not_a_leak_but_a_long_climb_is() {
        let limit = Limit {
            per_hour: 0.5,
            min_rise: 4.0,
        };
        let threads =
            |s: &[Sample]| check_slope(s, "threads", "threads", |x| x.threads, 1.0, limit, 8);
        // One extra thread appears 40 minutes into an hour: a slope of several an hour,
        // and a rise of one.
        let mut stepped = series(240, 15.0, |_| 20.0 * 1024.0, |_| 30.0);
        for s in stepped.iter_mut().filter(|s| s.secs > 2400.0) {
            s.threads += 1.0;
        }
        let check = threads(&stepped);
        assert!(check.per_hour.unwrap() > limit.per_hour, "{check:?}");
        assert_eq!(check.outcome, Outcome::Pass, "{check:?}");

        // One thread every 20 minutes for 12 hours: 3 an hour, a rise of 18 over the window.
        let mut climbing = series(2880, 15.0, |_| 20.0 * 1024.0, |_| 30.0);
        for s in &mut climbing {
            s.threads += (s.secs / 1200.0).floor();
        }
        assert_eq!(threads(&climbing).outcome, Outcome::Fail);
    }

    #[test]
    fn too_few_readings_is_inconclusive_never_a_pass() {
        let short = series(10, 15.0, |_| 100.0 * 1024.0, |_| 30.0);
        let check = rss_check(&short, 5.0);
        assert_eq!(check.outcome, Outcome::Inconclusive, "{check:?}");
        assert_eq!(rss_check(&[], 5.0).outcome, Outcome::Inconclusive);
    }

    #[test]
    fn ledger_tracks_gaps_duplicates_and_catching_up() {
        let mut ledger = Ledger::new(2);
        for seq in [0, 1, 2, 4, 5] {
            ledger.record(0, seq);
        }
        ledger.record(0, 1);
        ledger.record(0, 4);
        for seq in 0..3 {
            ledger.record(1, seq);
        }
        assert_eq!(ledger.duplicates(), 2);
        assert_eq!(ledger.stored_through(0), 3);
        assert!(!ledger.complete(0, 6));
        assert!(ledger.complete(1, 3));

        let (total, first) = ledger.missing(&[6, 3], 5);
        assert_eq!(total, 1);
        assert_eq!(first, vec![Gap { file: 0, seq: 3 }]);

        ledger.record(0, 3);
        assert!(ledger.complete(0, 6));
        assert_eq!(ledger.missing(&[6, 3], 5).0, 0);
        assert_eq!(ledger.unwritten(&[6, 3]), 0);
        assert_eq!(ledger.unwritten(&[5, 3]), 1);
    }

    #[test]
    fn ledger_reports_every_line_lost_and_only_shows_the_first_few() {
        let mut ledger = Ledger::new(1);
        for seq in (0..100).filter(|s| s % 10 != 0) {
            ledger.record(0, seq);
        }
        let (total, first) = ledger.missing(&[100], 3);
        assert_eq!(total, 10);
        assert_eq!(first.len(), 3);
        assert_eq!(first[0], Gap { file: 0, seq: 0 });
    }
}

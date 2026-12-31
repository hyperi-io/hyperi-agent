// Project:   hyperi-agent
// File:      tests/soak/main.rs
// Purpose:   Soak: the real agent at a fixed rate with rotation and sink flaps
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Runs the built agent against a loopback HTTP intake for as long as `SOAK_SECS` says, while
//! writers append lines at a fixed rate, the tailed files rotate and the intake goes down and
//! comes back. It samples the agent's memory, descriptors (handles on Windows) and threads,
//! fits a slope over the second half of the run, and compares what was written with what the
//! intake stored.
//!
//! The run is `#[ignore]`d, as it takes as long as it is told to:
//!
//! ```text
//! env SOAK_SECS=3600 SOAK_RATE=500 cargo test --release --features jemalloc \
//!     --test soak soak_run -- --ignored --nocapture
//! ```
//!
//! | variable | default | meaning |
//! | --- | --- | --- |
//! | `SOAK_SECS` | 300 | how long the load runs |
//! | `SOAK_RATE` | 500 | lines a second across all files, 0 for an idle agent |
//! | `SOAK_FILES` | 4 | tailed files, rotated alternately by rename (even) and copytruncate (odd) |
//! | `SOAK_LINE_BYTES` | 100 | bytes a line, at least 24 |
//! | `SOAK_LINES` | none | a file of log lines to write in turn, in place of `SOAK_LINE_BYTES` of filler |
//! | `SOAK_ROTATE_SECS` | 120 | seconds between rotations of one file |
//! | `SOAK_FLAP_EVERY_SECS` | 60 | seconds between the intake going down, 0 for never |
//! | `SOAK_FLAP_DOWN_SECS` | 20 | seconds it stays down, refusing, then 503, then hanging in turn |
//! | `SOAK_SAMPLE_SECS` | 15 | seconds between readings of the agent |
//! | `SOAK_MAX_RSS_MIB_PER_H` | 5 | largest accepted rise of resident memory |
//! | `SOAK_MAX_FDS_PER_H` | 0.5 | largest accepted rise of descriptors or handles |
//! | `SOAK_MAX_THREADS_PER_H` | 0.5 | largest accepted rise of threads |
//! | `SOAK_MIN_RISE_RSS_MIB` | 8 | a slope over the limit still passes when it moves memory by less than this across the second half |
//! | `SOAK_MIN_RISE_FDS` | 4 | the same for descriptors or handles |
//! | `SOAK_MIN_RISE_THREADS` | 4 | the same for threads |
//! | `SOAK_MIN_POINTS` | 8 | readings the second half needs for a verdict |
//! | `SOAK_DRAIN_SECS` | 120 | how long after the load the intake gets to catch up |
//! | `SOAK_CATCHUP_SECS` | 120 | how long a copytruncate waits for the agent to catch up |
//! | `SOAK_DIR` | the temp dir | where the run directory goes |
//! | `SOAK_AGENT_BIN` | the built binary | the agent to run, such as an installed one |
//!
//! A run is `PASS`, `FAIL` or `INCONCLUSIVE`, and only `PASS` passes the test. A shorter run
//! gives a noisier slope, so a run of under an hour wants its limits set to match.
//!
//! A copytruncate waits until the agent has stored every line written to that file, then
//! copies and truncates. Logrotate's copytruncate loses whatever the reader hadn't read yet,
//! and the soak is after leaks, not that.

mod probe;
mod receiver;
mod stats;

use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use receiver::{Mode, Receiver, line_text};
use stats::{Gap, Ledger, Limit, Outcome, Sample, SlopeCheck, check_slope};

/// Everything a run is set by.
#[derive(Debug, Clone)]
struct Settings {
    secs: u64,
    rate: u64,
    files: usize,
    line_bytes: usize,
    rotate_secs: u64,
    flap_every_secs: u64,
    flap_down_secs: u64,
    sample_secs: u64,
    max_rss_mib: f64,
    max_fds: f64,
    max_threads: f64,
    min_rise_rss_mib: f64,
    min_rise_fds: f64,
    min_rise_threads: f64,
    min_points: usize,
    drain_secs: u64,
    catchup_secs: u64,
}

impl Settings {
    fn from_env() -> Result<Self> {
        let s = Self {
            secs: env_or("SOAK_SECS", 300)?,
            rate: env_or("SOAK_RATE", 500)?,
            files: env_or("SOAK_FILES", 4)?,
            line_bytes: env_or("SOAK_LINE_BYTES", 100)?,
            rotate_secs: env_or("SOAK_ROTATE_SECS", 120)?,
            flap_every_secs: env_or("SOAK_FLAP_EVERY_SECS", 60)?,
            flap_down_secs: env_or("SOAK_FLAP_DOWN_SECS", 20)?,
            sample_secs: env_or("SOAK_SAMPLE_SECS", 15)?,
            max_rss_mib: env_or("SOAK_MAX_RSS_MIB_PER_H", 5.0)?,
            max_fds: env_or("SOAK_MAX_FDS_PER_H", 0.5)?,
            max_threads: env_or("SOAK_MAX_THREADS_PER_H", 0.5)?,
            min_rise_rss_mib: env_or("SOAK_MIN_RISE_RSS_MIB", 8.0)?,
            min_rise_fds: env_or("SOAK_MIN_RISE_FDS", 4.0)?,
            min_rise_threads: env_or("SOAK_MIN_RISE_THREADS", 4.0)?,
            min_points: env_or("SOAK_MIN_POINTS", 8)?,
            drain_secs: env_or("SOAK_DRAIN_SECS", 120)?,
            catchup_secs: env_or("SOAK_CATCHUP_SECS", 120)?,
        };
        anyhow::ensure!(s.files >= 1, "SOAK_FILES must be at least 1");
        anyhow::ensure!(s.line_bytes >= 24, "SOAK_LINE_BYTES must be at least 24");
        anyhow::ensure!(s.sample_secs >= 1, "SOAK_SAMPLE_SECS must be at least 1");
        Ok(s)
    }
}

fn env_or<T>(name: &str, default: T) -> Result<T>
where
    T: std::str::FromStr,
    T::Err: std::error::Error + Send + Sync + 'static,
{
    std::env::var(name).map_or_else(
        |_| Ok(default),
        |text| text.parse().with_context(|| format!("{name}={text}")),
    )
}

/// What the writer did, for the report.
#[derive(Debug, Default)]
struct WriterReport {
    renames: u64,
    copytruncates: u64,
    /// Copytruncates left undone because the agent never caught up.
    skipped: u64,
    /// Lines per file written.
    written: Vec<u64>,
}

/// How a copytruncate's wait for the agent ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CatchUp {
    /// Every line written to the file is stored.
    Done,
    /// The load ended first, so there is no copytruncate to do.
    Stopped,
    /// The agent did not store every line within `SOAK_CATCHUP_SECS`.
    TimedOut,
}

/// A rotated file kept until the agent has stored all it held.
struct Retired {
    path: PathBuf,
    file: usize,
    /// Lines written to the file's stream when it was rotated.
    through: u64,
    since: Instant,
}

/// Longest a rotated file is kept when the agent never stores all of it.
const RETIRED_MAX_AGE: Duration = Duration::from_mins(30);

struct Writer {
    settings: Settings,
    /// The text after each line's number. Filler where there is none.
    lines: Vec<String>,
    dir: PathBuf,
    ledger: Arc<Mutex<Ledger>>,
    /// Lines written so far, per file. The report and a copytruncate read it.
    written: Arc<Vec<AtomicU64>>,
    stop: Arc<AtomicBool>,
}

impl Writer {
    fn live_path(&self, file: usize) -> PathBuf {
        self.dir.join(format!("app-{file}.log"))
    }

    fn stored_through(&self, file: usize) -> u64 {
        self.ledger
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .stored_through(file)
    }

    fn wait_until_caught_up(&self, file: usize) -> CatchUp {
        let want = self.written[file].load(Ordering::Relaxed);
        let until = Instant::now() + Duration::from_secs(self.settings.catchup_secs);
        loop {
            if self.stored_through(file) >= want {
                return CatchUp::Done;
            }
            if self.stop.load(Ordering::Relaxed) {
                return CatchUp::Stopped;
            }
            if Instant::now() >= until {
                return CatchUp::TimedOut;
            }
            thread::sleep(Duration::from_millis(50));
        }
    }

    fn open(&self, file: usize) -> Result<File> {
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.live_path(file))
            .with_context(|| format!("cannot open {}", self.live_path(file).display()))
    }

    /// Appends `lines` lines, one file after another, starting at file `*next_file`.
    fn append(&self, handles: &mut [File], lines: u64, next_file: &mut usize) -> Result<()> {
        let files = handles.len();
        let mut chunks = vec![String::new(); files];
        let mut counts = vec![0_u64; files];
        for _ in 0..lines {
            let file = *next_file;
            *next_file = (file + 1) % files;
            let seq = self.written[file].load(Ordering::Relaxed) + counts[file];
            if self.lines.is_empty() {
                chunks[file].push_str(&line_text(file, seq, self.settings.line_bytes - 1));
            } else {
                let at = usize::try_from(seq).unwrap_or(0) % self.lines.len();
                chunks[file].push_str(&line_text(file, seq, 0));
                chunks[file].push_str(&self.lines[at]);
            }
            chunks[file].push('\n');
            counts[file] += 1;
        }
        for (file, chunk) in chunks.iter().enumerate() {
            if chunk.is_empty() {
                continue;
            }
            handles[file]
                .write_all(chunk.as_bytes())
                .with_context(|| format!("write to {}", self.live_path(file).display()))?;
            self.written[file].fetch_add(counts[file], Ordering::Relaxed);
        }
        Ok(())
    }

    /// Rotates `file`: even files by rename, odd ones by copytruncate. Returns the rotated
    /// file to keep until it is drained, or `None` for a copytruncate that never ran.
    fn rotate(
        &self,
        file: usize,
        generation: u64,
        handles: &mut [File],
        report: &mut WriterReport,
    ) -> Result<Option<Retired>> {
        let kept = self.dir.join(format!("app-{file}.{generation}.old"));
        let through = if file.is_multiple_of(2) {
            let through = self.written[file].load(Ordering::Relaxed);
            fs::rename(self.live_path(file), &kept)
                .with_context(|| format!("rename app-{file}.log"))?;
            handles[file] = self.open(file)?;
            report.renames += 1;
            through
        } else {
            match self.wait_until_caught_up(file) {
                CatchUp::Done => {}
                CatchUp::Stopped => return Ok(None),
                CatchUp::TimedOut => {
                    report.skipped += 1;
                    return Ok(None);
                }
            }
            let through = self.written[file].load(Ordering::Relaxed);
            fs::copy(self.live_path(file), &kept)
                .with_context(|| format!("copy app-{file}.log"))?;
            // Through a handle of its own, as logrotate does: Windows refuses `set_len` on
            // the writer's append-only handle.
            OpenOptions::new()
                .write(true)
                .open(self.live_path(file))
                .and_then(|f| f.set_len(0))
                .with_context(|| format!("truncate app-{file}.log"))?;
            report.copytruncates += 1;
            through
        };
        Ok(Some(Retired {
            path: kept,
            file,
            through,
            since: Instant::now(),
        }))
    }

    fn run(&self) -> Result<WriterReport> {
        let s = &self.settings;
        let mut handles = (0..s.files)
            .map(|f| self.open(f))
            .collect::<Result<Vec<_>>>()?;
        let start = Instant::now();
        // File i first rotates a share of the interval in, so rotations don't land together.
        let mut next_rotate: Vec<Instant> = (0..s.files)
            .map(|i| {
                start
                    + Duration::from_secs(s.rotate_secs) * (u32::try_from(i + 1).unwrap_or(1))
                        / u32::try_from(s.files).unwrap_or(1)
            })
            .collect();
        let mut report = WriterReport::default();
        let mut retired: Vec<Retired> = Vec::new();
        let mut generation = 0_u64;
        let mut total = 0_u64;
        let mut next_file = 0_usize;

        while !self.stop.load(Ordering::Relaxed) {
            let due = lines_due(start.elapsed(), s.rate);
            self.append(&mut handles, due - total, &mut next_file)?;
            total = due;

            for (file, at) in next_rotate.iter_mut().enumerate() {
                if Instant::now() < *at {
                    continue;
                }
                *at = Instant::now() + Duration::from_secs(s.rotate_secs);
                generation += 1;
                retired.extend(self.rotate(file, generation, &mut handles, &mut report)?);
            }

            retired.retain(|r| {
                let done =
                    self.stored_through(r.file) >= r.through || r.since.elapsed() > RETIRED_MAX_AGE;
                if done {
                    let _ = fs::remove_file(&r.path);
                }
                !done
            });
            thread::sleep(Duration::from_millis(10));
        }
        for r in &retired {
            let _ = fs::remove_file(&r.path);
        }
        report.written = self
            .written
            .iter()
            .map(|w| w.load(Ordering::Relaxed))
            .collect();
        Ok(report)
    }
}

/// Lines that should exist `elapsed` into a run at `rate` a second.
fn lines_due(elapsed: Duration, rate: u64) -> u64 {
    u64::try_from(elapsed.as_micros() * u128::from(rate) / 1_000_000).unwrap_or(u64::MAX)
}

/// The agent's config: the tailed files in, the soak's intake out. Timeouts and backoff are
/// short so the agent is back within seconds of the intake, and `clean_removed_secs` lets the
/// positions of rotated files be dropped within the run.
fn agent_config(dir: &Path, url: &str) -> String {
    let logs = dir.join("logs").join("*.log");
    format!(
        "state_dir: '{state}'\n\
         pipeline:\n  attempt_timeout_ms: 5000\n  backoff_max_secs: 10\n\
         sources:\n  - type: file\n    name: soak\n    start: oldest\n    clean_removed_secs: 120\n    paths: ['{logs}']\n\
         sink:\n  type: http\n  body: ndjson\n  endpoints:\n    - url: '{url}'\n",
        state = dir.join("state").display(),
        logs = logs.display(),
    )
}

fn spawn_agent(bin: &Path, config: &Path, log: &Path) -> Result<Child> {
    let out = File::create(log)?;
    Command::new(bin)
        .args(["run", "--config"])
        .arg(config)
        .stdout(Stdio::from(out.try_clone()?))
        .stderr(Stdio::from(out))
        .spawn()
        .with_context(|| format!("cannot start {}", bin.display()))
}

/// Asks the agent to stop and waits for it. Returns how it ended.
fn stop_agent(child: &mut Child) -> Result<String> {
    if let Some(status) = child.try_wait()? {
        return Ok(format!("{status} (already gone)"));
    }
    #[cfg(unix)]
    {
        let _ = Command::new("kill")
            .args(["-TERM", &child.id().to_string()])
            .status();
    }
    #[cfg(not(unix))]
    child.kill()?;
    let until = Instant::now() + Duration::from_secs(30);
    while Instant::now() < until {
        if let Some(status) = child.try_wait()? {
            return Ok(status.to_string());
        }
        thread::sleep(Duration::from_millis(100));
    }
    child.kill()?;
    child.wait()?;
    Ok("did not stop within 30 s of SIGTERM, killed".to_owned())
}

/// The share of one core the agent used over the second half of the run, in percent.
fn cpu_percent(samples: &[Sample]) -> f64 {
    let settled = &samples[samples.len() / 2..];
    let (cpu0, cpu1) = ends(settled, |x| x.cpu_secs);
    let (at0, at1) = ends(settled, |x| x.secs);
    100.0 * (cpu1 - cpu0) / (at1 - at0).max(1.0)
}

/// The first and last reading of a metric.
fn ends(samples: &[Sample], metric: fn(&Sample) -> f64) -> (f64, f64) {
    (
        samples.first().map_or(0.0, metric),
        samples.last().map_or(0.0, metric),
    )
}

struct Finished {
    settings: Settings,
    samples: Vec<Sample>,
    checks: Vec<SlopeCheck>,
    writer: WriterReport,
    missing: u64,
    first_missing: Vec<Gap>,
    unwritten: u64,
    duplicates: u64,
    stored_lines: u64,
    requests: u64,
    bad_requests: u64,
    flaps: u64,
    agent_exit: String,
    reasons: Vec<String>,
    verdict: &'static str,
}

impl Finished {
    fn text(&self) -> String {
        let s = &self.settings;
        let written: u64 = self.writer.written.iter().sum();
        let (rss0, rss1) = ends(&self.samples, |x| x.rss_kib / 1024.0);
        let (fd0, fd1) = ends(&self.samples, |x| x.fds);
        let (th0, th1) = ends(&self.samples, |x| x.threads);
        let mut t = String::new();
        let _ = writeln!(
            t,
            "soak {}: {} s at {} lines/s over {} files, {} readings",
            self.verdict,
            s.secs,
            s.rate,
            s.files,
            self.samples.len()
        );
        let _ = writeln!(
            t,
            "lines    written {written}, stored {}, missing {}, duplicates {}, never written {}",
            self.stored_lines, self.missing, self.duplicates, self.unwritten
        );
        let _ = writeln!(
            t,
            "load     {} requests, {} unreadable, {} rotations by rename, {} by copytruncate ({} skipped), {} flaps",
            self.requests,
            self.bad_requests,
            self.writer.renames,
            self.writer.copytruncates,
            self.writer.skipped,
            self.flaps
        );
        let _ = writeln!(
            t,
            "agent    rss {rss0:.1} -> {rss1:.1} MiB, fds {fd0} -> {fd1}, threads {th0} -> {th1}, stopped: {}",
            self.agent_exit
        );
        let _ = writeln!(
            t,
            "cost     {:.2} percent of one core, {:.0} MiB at most",
            cpu_percent(&self.samples),
            (self.samples.iter().map(|x| x.rss_kib / 1024.0)).fold(0.0, f64::max)
        );
        for c in &self.checks {
            let slope = c
                .per_hour
                .map_or_else(|| "no fit".to_owned(), |v| format!("{v:+.2}"));
            let _ = writeln!(
                t,
                "slope    {:<8} {slope} {}/h, {:+.1} {} across {} readings, limit {}/h and {} {} -> {:?}",
                c.name,
                c.unit,
                c.rise.unwrap_or(f64::NAN),
                c.unit,
                c.points,
                c.limit_per_hour,
                c.min_rise,
                c.unit,
                c.outcome
            );
        }
        for r in &self.reasons {
            let _ = writeln!(t, "reason   {r}");
        }
        t
    }

    fn json(&self) -> serde_json::Value {
        let s = &self.settings;
        serde_json::json!({
            "verdict": self.verdict,
            "reasons": self.reasons,
            "settings": {
                "secs": s.secs, "rate": s.rate, "files": s.files, "line_bytes": s.line_bytes,
                "rotate_secs": s.rotate_secs, "flap_every_secs": s.flap_every_secs,
                "flap_down_secs": s.flap_down_secs, "sample_secs": s.sample_secs,
            },
            "lines": {
                "written_per_file": self.writer.written,
                "stored": self.stored_lines,
                "missing": self.missing,
                "first_missing": self.first_missing.iter()
                    .map(|g| serde_json::json!({"file": g.file, "seq": g.seq}))
                    .collect::<Vec<_>>(),
                "duplicates": self.duplicates,
                "never_written": self.unwritten,
            },
            "load": {
                "requests": self.requests,
                "unreadable_requests": self.bad_requests,
                "renames": self.writer.renames,
                "copytruncates": self.writer.copytruncates,
                "copytruncates_skipped": self.writer.skipped,
                "flaps": self.flaps,
            },
            "agent_exit": self.agent_exit,
            "slopes": self.checks.iter().map(|c| serde_json::json!({
                "metric": c.name, "unit": c.unit, "per_hour": c.per_hour,
                "limit_per_hour": c.limit_per_hour, "min_rise": c.min_rise,
                "rise": c.rise, "points": c.points,
                "outcome": format!("{:?}", c.outcome),
            })).collect::<Vec<_>>(),
            "samples": self.samples.iter().map(|x| serde_json::json!({
                "secs": x.secs, "rss_kib": x.rss_kib, "fds": x.fds, "threads": x.threads,
                "cpu_secs": x.cpu_secs,
            })).collect::<Vec<_>>(),
        })
    }
}

/// Takes the intake down for `down` in each mode in turn, every `every`, until aborted.
async fn flap(receiver: Arc<Receiver>, every: Duration, down: Duration, count: Arc<AtomicU64>) {
    let modes = [Mode::Refuse, Mode::Unavailable, Mode::Hang];
    let mut n = 0;
    loop {
        tokio::time::sleep(every).await;
        receiver.set(modes[n % modes.len()]);
        n += 1;
        count.fetch_add(1, Ordering::Relaxed);
        tokio::time::sleep(down).await;
        receiver.set(Mode::Up);
    }
}

/// Slope checks for memory, descriptors and threads over the second half of the run.
fn slope_checks(samples: &[Sample], settings: &Settings) -> Vec<SlopeCheck> {
    let min = settings.min_points;
    let rss = Limit {
        per_hour: settings.max_rss_mib,
        min_rise: settings.min_rise_rss_mib,
    };
    let fds = Limit {
        per_hour: settings.max_fds,
        min_rise: settings.min_rise_fds,
    };
    let threads = Limit {
        per_hour: settings.max_threads,
        min_rise: settings.min_rise_threads,
    };
    vec![
        check_slope(samples, "rss", "MiB", |s| s.rss_kib, 1.0 / 1024.0, rss, min),
        check_slope(samples, "fds", "fds", |s| s.fds, 1.0, fds, min),
        check_slope(
            samples,
            "threads",
            "threads",
            |s| s.threads,
            1.0,
            threads,
            min,
        ),
    ]
}

/// How a unix process that ended with no failure reports itself.
const CLEAN_EXIT: &str = "exit status: 0";

/// What a finished run is judged on, besides the failures found while it ran.
struct Findings<'a> {
    settings: &'a Settings,
    checks: &'a [SlopeCheck],
    missing: u64,
    unwritten: u64,
    renames: u64,
    copytruncates: u64,
    skipped: u64,
    flaps: u64,
    bad_requests: u64,
    agent_exit: &'a str,
}

/// `FAIL` when anything failed, `INCONCLUSIVE` when nothing failed but a slope had too few
/// readings to fit, else `PASS`. The reasons list the failures first.
fn judge(mut failures: Vec<String>, f: &Findings<'_>) -> (&'static str, Vec<String>) {
    let mut unsure: Vec<String> = Vec::new();
    for c in f.checks {
        match c.outcome {
            Outcome::Fail => failures.push(format!(
                "{} rose {:+.2} {}/h ({:+.1} {} over the second half), over the limit of {}/h",
                c.name,
                c.per_hour.unwrap_or(f64::NAN),
                c.unit,
                c.rise.unwrap_or(f64::NAN),
                c.unit,
                c.limit_per_hour
            )),
            Outcome::Inconclusive => unsure.push(format!(
                "{}: {} readings in the second half, {} needed for a slope",
                c.name, c.points, f.settings.min_points
            )),
            Outcome::Pass => {}
        }
    }
    if f.missing > 0 {
        failures.push(format!("{} lines were written and never stored", f.missing));
    }
    if f.unwritten > 0 {
        failures.push(format!("{} stored lines were never written", f.unwritten));
    }
    if f.skipped > 0 {
        failures.push(format!(
            "{} copytruncates skipped: the agent had not stored every line within {} s",
            f.skipped, f.settings.catchup_secs
        ));
    }
    if f.bad_requests > 0 {
        failures.push(format!(
            "{} requests the intake could not read",
            f.bad_requests
        ));
    }
    // Windows has no SIGTERM, so the run ends the agent there and its status says nothing.
    if cfg!(unix) && f.agent_exit != CLEAN_EXIT {
        failures.push(format!("the agent did not stop cleanly: {}", f.agent_exit));
    }
    for (what, count, asked) in [
        (
            "the intake never went down",
            f.flaps,
            f.settings.flap_every_secs > 0,
        ),
        ("no file was rotated by rename", f.renames, true),
        (
            "no file was rotated by copytruncate",
            f.copytruncates,
            f.settings.files > 1,
        ),
    ] {
        if asked && count == 0 {
            failures.push(format!("{what} in {} s of load", f.settings.secs));
        }
    }
    let verdict = if !failures.is_empty() {
        "FAIL"
    } else if !unsure.is_empty() {
        "INCONCLUSIVE"
    } else {
        "PASS"
    };
    (verdict, failures.into_iter().chain(unsure).collect())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "runs for SOAK_SECS, 300 by default"]
async fn soak_run() -> Result<()> {
    let settings = Settings::from_env()?;
    let bin = std::env::var_os("SOAK_AGENT_BIN").map_or_else(
        || PathBuf::from(env!("CARGO_BIN_EXE_hyperi-agent")),
        PathBuf::from,
    );
    let base = std::env::var_os("SOAK_DIR").map_or_else(std::env::temp_dir, PathBuf::from);
    let run_dir = base.join(format!("soak-{}", std::process::id()));
    let work = run_dir.join("work");
    fs::create_dir_all(work.join("logs"))?;
    fs::create_dir_all(work.join("state"))?;

    let receiver = Arc::new(Receiver::start(settings.files).await?);
    let config = work.join("agent.yaml");
    fs::write(&config, agent_config(&work, &receiver.url()))?;
    // Read before the agent starts, as an error here would leave it running.
    let lines =
        std::env::var_os("SOAK_LINES").map_or_else(|| Ok(String::new()), fs::read_to_string)?;
    let mut agent = spawn_agent(&bin, &config, &work.join("agent.log"))?;
    let pid = agent.id();

    let stop = Arc::new(AtomicBool::new(false));
    let writer = Writer {
        settings: settings.clone(),
        lines: lines.lines().map(str::to_owned).collect(),
        dir: work.join("logs"),
        ledger: Arc::clone(&receiver.ledger),
        written: Arc::new((0..settings.files).map(|_| AtomicU64::new(0)).collect()),
        stop: Arc::clone(&stop),
    };
    let writer_thread = thread::spawn(move || writer.run());
    let flaps = Arc::new(AtomicU64::new(0));
    let flapper = (settings.flap_every_secs > 0).then(|| {
        tokio::spawn(flap(
            Arc::clone(&receiver),
            Duration::from_secs(settings.flap_every_secs),
            Duration::from_secs(settings.flap_down_secs),
            Arc::clone(&flaps),
        ))
    });

    let mut failures: Vec<String> = Vec::new();
    let mut samples: Vec<Sample> = Vec::new();
    let begun = Instant::now();
    let mut tick = tokio::time::interval(Duration::from_secs(settings.sample_secs));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    while begun.elapsed() < Duration::from_secs(settings.secs) {
        tick.tick().await;
        if let Some(status) = agent.try_wait()? {
            failures.push(format!(
                "the agent exited {status} after {} s",
                begun.elapsed().as_secs()
            ));
            break;
        }
        match probe::read(pid) {
            Ok(r) => samples.push(Sample {
                secs: begun.elapsed().as_secs_f64(),
                rss_kib: r.rss_kib,
                fds: r.fds,
                threads: r.threads,
                cpu_secs: r.cpu_secs,
            }),
            Err(e) => failures.push(format!("could not read the agent: {e:#}")),
        }
    }

    // The load ends. The intake comes back and gets time to take what is outstanding.
    if let Some(f) = flapper {
        f.abort();
        let _ = f.await;
    }
    stop.store(true, Ordering::Relaxed);
    let writer_report = writer_thread
        .join()
        .map_err(|_| anyhow::anyhow!("the writer thread panicked"))??;
    receiver.set(Mode::Up);
    let drain_until = Instant::now() + Duration::from_secs(settings.drain_secs);
    loop {
        let done = {
            let ledger = receiver
                .ledger
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            writer_report
                .written
                .iter()
                .enumerate()
                .all(|(f, &w)| ledger.complete(f, w))
        };
        if done || Instant::now() >= drain_until {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let agent_exit = stop_agent(&mut agent)?;

    let checks = slope_checks(&samples, &settings);
    let (missing, first_missing, unwritten, duplicates) = {
        let ledger = receiver
            .ledger
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let (m, first) = ledger.missing(&writer_report.written, 10);
        (
            m,
            first,
            ledger.unwritten(&writer_report.written),
            ledger.duplicates(),
        )
    };
    let bad_requests = receiver.counters.bad_requests.load(Ordering::Relaxed);
    let (verdict, reasons) = judge(
        failures,
        &Findings {
            settings: &settings,
            checks: &checks,
            missing,
            unwritten,
            renames: writer_report.renames,
            copytruncates: writer_report.copytruncates,
            skipped: writer_report.skipped,
            flaps: flaps.load(Ordering::Relaxed),
            bad_requests,
            agent_exit: &agent_exit,
        },
    );

    let finished = Finished {
        settings,
        samples,
        checks,
        writer: writer_report,
        missing,
        first_missing,
        unwritten,
        duplicates,
        stored_lines: receiver.counters.stored_lines.load(Ordering::Relaxed),
        requests: receiver.counters.requests.load(Ordering::Relaxed),
        bad_requests,
        flaps: flaps.load(Ordering::Relaxed),
        agent_exit,
        reasons,
        verdict,
    };
    let report = run_dir.join("soak-report.json");
    fs::write(&report, serde_json::to_vec_pretty(&finished.json())?)?;
    let text = finished.text();
    eprintln!("{text}report   {}", report.display());
    if verdict == "PASS" {
        fs::remove_dir_all(&work)?;
    } else {
        eprintln!("kept     {}", work.display());
    }
    anyhow::ensure!(
        verdict == "PASS",
        "soak {verdict}: {}",
        finished.reasons.join("; ")
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn writer(catchup_secs: u64) -> Writer {
        let mut settings = Settings::from_env().unwrap();
        settings.catchup_secs = catchup_secs;
        settings.files = 1;
        Writer {
            settings,
            lines: Vec::new(),
            dir: PathBuf::new(),
            ledger: Arc::new(Mutex::new(Ledger::new(1))),
            written: Arc::new(vec![AtomicU64::new(2)]),
            stop: Arc::new(AtomicBool::new(false)),
        }
    }

    #[test]
    fn a_copytruncate_waits_for_the_agent_and_a_stopped_load_is_not_a_skip() {
        let w = writer(0);
        assert_eq!(w.wait_until_caught_up(0), CatchUp::TimedOut);

        w.stop.store(true, Ordering::Relaxed);
        assert_eq!(w.wait_until_caught_up(0), CatchUp::Stopped);

        for seq in 0..2 {
            w.ledger.lock().unwrap().record(0, seq);
        }
        assert_eq!(w.wait_until_caught_up(0), CatchUp::Done);
    }

    #[test]
    fn lines_are_due_at_the_rate_asked_for() {
        assert_eq!(lines_due(Duration::from_secs(2), 500), 1000);
        assert_eq!(lines_due(Duration::from_millis(10), 500), 5);
        assert_eq!(lines_due(Duration::ZERO, 500), 0);
    }

    #[test]
    fn a_failure_outranks_an_inconclusive_slope_and_nothing_wrong_passes() {
        let settings = Settings::from_env().unwrap();
        let unsure = SlopeCheck {
            name: "rss",
            unit: "MiB",
            per_hour: None,
            limit_per_hour: 5.0,
            min_rise: 8.0,
            rise: None,
            points: 2,
            outcome: Outcome::Inconclusive,
        };
        let findings = |missing, checks| Findings {
            settings: &settings,
            checks,
            missing,
            unwritten: 0,
            renames: 1,
            copytruncates: 1,
            skipped: 0,
            flaps: 1,
            bad_requests: 0,
            agent_exit: CLEAN_EXIT,
        };
        let none: &[SlopeCheck] = &[];
        assert_eq!(judge(vec![], &findings(0, none)).0, "PASS");
        assert_eq!(
            judge(vec![], &findings(0, std::slice::from_ref(&unsure))).0,
            "INCONCLUSIVE"
        );
        let (verdict, reasons) = judge(vec![], &findings(3, std::slice::from_ref(&unsure)));
        assert_eq!(verdict, "FAIL");
        assert!(reasons[0].contains("3 lines were written and never stored"));
        assert_eq!(
            judge(vec!["agent died".into()], &findings(0, none)).0,
            "FAIL"
        );
        for idle in [
            Findings {
                flaps: 0,
                ..findings(0, none)
            },
            Findings {
                renames: 0,
                ..findings(0, none)
            },
            Findings {
                copytruncates: 0,
                ..findings(0, none)
            },
        ] {
            let (verdict, reasons) = judge(vec![], &idle);
            assert_eq!(verdict, "FAIL", "a load that never happened: {reasons:?}");
        }
        #[cfg(unix)]
        for agent_exit in [
            "exit status: 1",
            "signal: 15 (SIGTERM)",
            "did not stop within 30 s of SIGTERM, killed",
        ] {
            let unclean = Findings {
                agent_exit,
                ..findings(0, none)
            };
            assert_eq!(judge(vec![], &unclean).0, "FAIL", "{agent_exit}");
        }
    }
}

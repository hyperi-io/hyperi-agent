// Project:   hyperi-agent
// File:      tests/soak/probe.rs
// Purpose:   Reads a process's memory, CPU time, descriptors or handles, and threads
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Reads the agent process from outside it, with no unsafe code: `/proc` on Linux, `ps` and
//! `lsof` on macOS, PowerShell on Windows.

use anyhow::{Context, Result};

/// One reading.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Reading {
    /// Resident memory in KiB (Windows: working set).
    pub rss_kib: f64,
    /// Open descriptors (Windows: handles).
    pub fds: f64,
    /// Threads.
    pub threads: f64,
    /// CPU time used since it started, in seconds.
    pub cpu_secs: f64,
}

/// Reads `pid`. Fails when the process is gone, which the caller treats as the agent dying.
#[cfg(target_os = "linux")]
pub fn read(pid: u32) -> Result<Reading> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status"))
        .with_context(|| format!("process {pid} is gone"))?;
    let rss_kib = field(&status, "VmRSS:")?;
    let threads = field(&status, "Threads:")?;
    let fds = std::fs::read_dir(format!("/proc/{pid}/fd"))
        .with_context(|| format!("cannot list the descriptors of {pid}"))?
        .count();
    Ok(Reading {
        rss_kib,
        fds: count(fds),
        threads,
        cpu_secs: cpu_secs(&std::fs::read_to_string(format!("/proc/{pid}/stat"))?)?,
    })
}

/// The user and system time of a `/proc/<pid>/stat`, which counts 100 ticks a second.
#[cfg(target_os = "linux")]
fn cpu_secs(stat: &str) -> Result<f64> {
    // The name comes before these, in brackets, and may hold spaces.
    let (_, after_name) = stat.rsplit_once(')').context("no name in /proc stat")?;
    let ticks: Vec<f64> = (after_name.split_whitespace().skip(11).take(2))
        .map(str::parse)
        .collect::<Result<_, _>>()?;
    anyhow::ensure!(ticks.len() == 2, "a short /proc stat");
    Ok(ticks.iter().sum::<f64>() / 100.0)
}

#[cfg(target_os = "linux")]
fn field(status: &str, name: &str) -> Result<f64> {
    status
        .lines()
        .find_map(|l| l.strip_prefix(name))
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|n| n.parse().ok())
        .with_context(|| format!("no {name} in /proc status"))
}

#[cfg(target_os = "macos")]
pub fn read(pid: u32) -> Result<Reading> {
    let rss = run("ps", &["-o", "rss=", "-p", &pid.to_string()])?;
    let rss_kib: f64 = rss.trim().parse().context("ps printed no rss")?;
    // `lsof -F f` prints one `f` line per descriptor.
    let open = run("lsof", &["-p", &pid.to_string(), "-F", "f"])?;
    let fds = open.lines().filter(|l| l.starts_with('f')).count();
    // `ps -M` prints a header and one line per thread.
    let threads = run("ps", &["-M", "-p", &pid.to_string()])?
        .lines()
        .count()
        .saturating_sub(1);
    // `ps` prints it as minutes and seconds, `3:07.52`.
    let time = run("ps", &["-o", "time=", "-p", &pid.to_string()])?;
    let (minutes, secs) = (time.trim().split_once(':')).context("ps printed no time")?;
    Ok(Reading {
        rss_kib,
        fds: count(fds),
        threads: count(threads),
        cpu_secs: minutes.parse::<f64>()?.mul_add(60.0, secs.parse()?),
    })
}

#[cfg(windows)]
pub fn read(pid: u32) -> Result<Reading> {
    let script = format!(
        "$p = Get-Process -Id {pid} -ErrorAction Stop; \
         '{{0}} {{1}} {{2}} {{3}}' -f $p.WorkingSet64, $p.HandleCount, $p.Threads.Count, \
         $p.TotalProcessorTime.TotalSeconds.ToString([cultureinfo]::InvariantCulture)"
    );
    let out = run(
        "powershell.exe",
        &["-NoProfile", "-NonInteractive", "-Command", &script],
    )?;
    let mut parts = out.split_whitespace().map(str::parse::<f64>);
    let mut next = || {
        parts
            .next()
            .context("Get-Process printed too few numbers")?
            .context("Get-Process printed a non-number")
    };
    Ok(Reading {
        rss_kib: next()? / 1024.0,
        fds: next()?,
        threads: next()?,
        cpu_secs: next()?,
    })
}

#[cfg(not(target_os = "linux"))]
fn run(program: &str, args: &[&str]) -> Result<String> {
    let out = std::process::Command::new(program)
        .args(args)
        .output()
        .with_context(|| format!("cannot run {program}"))?;
    anyhow::ensure!(
        out.status.success(),
        "{program} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

#[cfg(unix)]
#[expect(
    clippy::cast_precision_loss,
    reason = "a count of descriptors or threads"
)]
const fn count(n: usize) -> f64 {
    n as f64
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn this_process_reads_as_a_live_one_and_a_dead_pid_is_an_error() {
        let me = read(std::process::id()).unwrap();
        assert!(me.rss_kib > 100.0, "{me:?}");
        assert!(me.fds >= 3.0, "{me:?}");
        assert!(me.threads >= 1.0, "{me:?}");
        assert!(me.cpu_secs >= 0.0, "{me:?}");
        assert!(read(u32::MAX - 1).is_err());
        let stat = "7 (a) b) S 1 7 7 0 -1 4194560 1 2 3 4 250 50 9 9 20 0";
        assert!((cpu_secs(stat).unwrap() - 3.0).abs() < 1e-9);
        assert!(cpu_secs("7 (a) S 1").is_err());
    }
}

// Project:   hyperi-agent
// File:      crates/agent-core/src/host.rs
// Purpose:   What a platform reads of its host for the host metrics
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! What a platform reads of its host for the host metrics.
//!
//! A figure the OS doesn't give, or gives for less than the host, is absent. None is ever 0 in
//! its place, as a 0 reads as a healthy host.

use std::path::PathBuf;
use std::time::{Duration, SystemTime};

/// A `cpu.mode` of the OpenTelemetry system conventions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CpuMode {
    /// Running user code, guests included.
    User,
    /// Running user code at a lowered priority.
    Nice,
    /// Running kernel code.
    System,
    /// Doing nothing.
    Idle,
    /// Waiting on disk or network I/O.
    Iowait,
    /// Serving hardware and software interrupts.
    Interrupt,
    /// Held back by the hypervisor for another guest.
    Steal,
}

impl CpuMode {
    /// The attribute value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Nice => "nice",
            Self::System => "system",
            Self::Idle => "idle",
            Self::Iowait => "iowait",
            Self::Interrupt => "interrupt",
            Self::Steal => "steal",
        }
    }
}

/// CPU time since boot by mode. A mode the OS has no figure for is absent, and the modes listed
/// add up to all the time there is.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CpuTimes {
    modes: Vec<(CpuMode, Duration)>,
}

impl CpuTimes {
    /// Adds `time` to `mode`, so two OS counters that share a mode, such as hardware and
    /// software interrupts, are one figure.
    pub fn add(&mut self, mode: CpuMode, time: Duration) {
        match self.modes.iter_mut().find(|(m, _)| *m == mode) {
            Some((_, total)) => *total = total.saturating_add(time),
            None => self.modes.push((mode, time)),
        }
    }

    /// The time in `mode`, or None where the OS has no figure for it.
    #[must_use]
    pub fn get(&self, mode: CpuMode) -> Option<Duration> {
        self.modes.iter().find(|(m, _)| *m == mode).map(|(_, t)| *t)
    }

    /// Every mode with its time.
    pub fn iter(&self) -> impl Iterator<Item = (CpuMode, Duration)> + '_ {
        self.modes.iter().copied()
    }
}

/// Bytes in use and not, which add up to all there is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Used {
    /// In use.
    pub used: u64,
    /// What a program could still have.
    pub free: u64,
}

impl Used {
    /// `total` with `free` of it unused, held to the total.
    #[must_use]
    pub const fn of(total: u64, free: u64) -> Self {
        let free = if free < total { free } else { total };
        Self {
            used: total - free,
            free,
        }
    }
}

/// One direction of a disk's work since boot.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DiskWork {
    /// Bytes moved.
    pub bytes: u64,
    /// Operations done. None where the OS has no count.
    pub operations: Option<u64>,
    /// The time each operation took, added up. None where the OS has no count.
    pub time: Option<Duration>,
}

/// One disk's work since boot.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Disk {
    /// The OS's name for it.
    pub name: String,
    /// Another device holds this one's data, so its work is counted there too.
    pub layered: bool,
    /// Reads.
    pub read: DiskWork,
    /// Writes.
    pub written: DiskWork,
    /// The time it had work to do. None where the OS has no count.
    pub busy: Option<Duration>,
}

/// One direction of an interface's traffic since boot.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Traffic {
    /// Bytes moved.
    pub bytes: u64,
    /// Packets moved.
    pub packets: u64,
    /// Packets lost to an error.
    pub errors: u64,
    /// Packets dropped with no error. None where the OS has no count.
    pub dropped: Option<u64>,
}

/// One network interface's traffic since boot.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Interface {
    /// The OS's name for it, the one the interface filters match.
    pub name: String,
    /// Received.
    pub received: Traffic,
    /// Transmitted.
    pub transmitted: Traffic,
}

impl Interface {
    /// Whether it has moved or lost a packet since boot. A system makes interfaces it never uses.
    #[must_use]
    pub fn is_used(&self) -> bool {
        [self.received, self.transmitted].iter().any(|way| {
            way.packets > 0 || way.bytes > 0 || way.errors > 0 || way.dropped.is_some_and(|n| n > 0)
        })
    }
}

/// One pass over everything but the filesystems.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct HostReading {
    /// When the host started, which every count here runs from.
    pub booted: Option<SystemTime>,
    /// Over every logical CPU.
    pub cpu: Option<CpuTimes>,
    /// When the CPU times run from, where that isn't the boot.
    pub cpu_from: Option<SystemTime>,
    /// By logical CPU number. Empty unless asked for.
    pub per_cpu: Vec<(u32, CpuTimes)>,
    /// Logical CPUs in use.
    pub cpus: Option<u32>,
    /// Threads running or waiting, over 1, 5 and 15 minutes.
    pub load: Option<[f64; 3]>,
    /// Memory in use and what a program could have.
    pub memory: Option<Used>,
    /// Swap, or the pagefile. None when the host has none.
    pub paging: Option<Used>,
    /// Every disk.
    pub disks: Vec<Disk>,
    /// Every interface.
    pub interfaces: Vec<Interface>,
    /// Processes by `process.state`, or in all where the OS gives no state.
    pub processes: Vec<(Option<&'static str>, u64)>,
    /// Time work waited, by the conventions' metric name. Empty unless asked for.
    pub pressure: Vec<(&'static str, Duration)>,
    /// What was left out and why, one line each.
    pub left_out: Vec<&'static str>,
}

/// What a pass reads beyond the default.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Extras {
    /// CPU time for each logical CPU.
    pub per_cpu: bool,
    /// Linux's pressure stall figures.
    pub pressure: bool,
}

/// A mounted filesystem, before anything on it is read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mount {
    /// What it holds, the same for each place one filesystem is mounted.
    pub id: String,
    /// The device the OS names.
    pub device: String,
    /// Where the host has it.
    pub mountpoint: String,
    /// Where this process reaches it, which a sandbox can make another place.
    pub path: PathBuf,
    /// The OS's name for its type.
    pub fs_type: String,
    /// The host can't write to it.
    pub read_only: bool,
}

/// The room on one filesystem, in bytes and in files.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Space {
    /// Holding data.
    pub used: u64,
    /// Free to any account.
    pub free: u64,
    /// Free to root alone. None where the OS doesn't say.
    pub reserved: Option<u64>,
    /// Files there are and files there could still be. None where nothing limits them.
    pub inodes: Option<Used>,
}

impl Space {
    /// The room of `blocks` of `size` bytes, `free` of them unused and `available` to any
    /// account, with `files` in all and `free_files` unused.
    #[must_use]
    pub fn of_blocks(
        size: u64,
        (blocks, free, available): (u64, u64, u64),
        (files, free_files): (u64, u64),
    ) -> Self {
        let bytes = |count: u64| count.saturating_mul(size);
        // A block can be freed or used between the counts.
        let free = free.min(blocks);
        let available = available.min(free);
        Self {
            used: bytes(blocks.saturating_sub(free)),
            free: bytes(available),
            reserved: Some(bytes(free.saturating_sub(available))),
            inodes: (files > 0).then(|| Used::of(files, free_files)),
        }
    }

    /// The same, saying nothing of what is reserved.
    #[must_use]
    pub const fn without_reserved(self) -> Self {
        Self {
            reserved: None,
            ..self
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_counters_of_one_mode_are_one_figure() {
        let mut times = CpuTimes::default();
        times.add(CpuMode::Interrupt, Duration::from_secs(3));
        times.add(CpuMode::Interrupt, Duration::from_secs(4));
        assert_eq!(times.get(CpuMode::Interrupt), Some(Duration::from_secs(7)));
        assert_eq!(times.get(CpuMode::Steal), None);
    }

    #[test]
    fn what_is_free_is_never_more_than_there_is() {
        assert_eq!(Used::of(10, 4), Used { used: 6, free: 4 });
        assert_eq!(Used::of(10, 40), Used { used: 0, free: 10 });
    }

    #[test]
    fn room_is_split_into_used_free_and_reserved() {
        let got = Space::of_blocks(4096, (100, 40, 35), (10, 4));
        let want = Space {
            used: 60 * 4096,
            free: 35 * 4096,
            reserved: Some(5 * 4096),
            inodes: Some(Used { used: 6, free: 4 }),
        };
        assert_eq!(got, want);
        // A filesystem with no limit on its files, and one that frees a block between two counts.
        let odd = Space::of_blocks(1, (100, 40, 45), (0, 0));
        assert_eq!((odd.reserved, odd.inodes), (Some(0), None));
        assert_eq!(odd.used + odd.free, 100);
    }
}

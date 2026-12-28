// Project:   hyperi-agent
// File:      crates/agent-core/src/metrics/host_series.rs
// Purpose:   The host's readings as series
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The host's readings as series.

use std::time::SystemTime;

use super::request::{Attribute, Number, Points};
use super::series::{Attributes, Series};
use super::{
    CPU_COUNT, CPU_TIME, DISK_BUSY, DISK_IO, DISK_OPERATIONS, DISK_TIME, FILESYSTEM_USAGE,
    FILESYSTEM_UTILIZATION, INODES_USAGE, LOAD_1M, LOAD_5M, LOAD_15M, MEMORY_USAGE,
    MEMORY_UTILIZATION, NETWORK_DROPPED, NETWORK_ERRORS, NETWORK_IO, NETWORK_PACKETS, PAGING_USAGE,
    PROCESS_COUNT, UPTIME, fraction,
};
use crate::host::{CpuTimes, Disk, HostReading, Interface, Mount, Space, Used};

/// Every series of a pass read `now`.
pub(super) fn points(
    reading: &HostReading,
    filesystems: &[(Mount, Space)],
    now: SystemTime,
) -> Points {
    let mut all = Series::default();
    cpu(reading, &mut all);
    if let Some(Used { used, free }) = reading.memory {
        for (state, bytes) in [("used", used), ("available", free)] {
            let labels = || vec![("system.memory.state", state.into())];
            all.whole(MEMORY_USAGE, labels(), bytes);
            if let Some(share) = fraction(bytes, used.saturating_add(free)) {
                all.push(MEMORY_UTILIZATION, labels(), Number::Fraction(share));
            }
        }
    }
    if let Some(Used { used, free }) = reading.paging {
        for (state, bytes) in [("used", used), ("free", free)] {
            let labels = vec![("system.paging.state", state.into())];
            all.whole(PAGING_USAGE, labels, bytes);
        }
    }
    for one in &reading.disks {
        disk(one, &mut all);
    }
    for (mount, space) in filesystems {
        filesystem(mount, space, &mut all);
    }
    for one in &reading.interfaces {
        interface(one, &mut all);
    }
    for (state, count) in &reading.processes {
        let state = state.map(|state| ("process.state", state.into()));
        all.whole(PROCESS_COUNT, state.into_iter().collect(), *count);
    }
    for (metric, waited) in &reading.pressure {
        all.push(metric, Vec::new(), (*waited).into());
    }
    let up = reading.booted.and_then(|at| now.duration_since(at).ok());
    if let Some(up) = up {
        all.push(UPTIME, Vec::new(), up.into());
    }
    all.0
}

fn cpu(reading: &HostReading, all: &mut Series) {
    let mut times = |times: &CpuTimes, number: Option<u32>| {
        for (mode, time) in times.iter() {
            let number = number.map(|n| ("cpu.logical_number", Attribute::Number(n.into())));
            let mut labels: Attributes = number.into_iter().collect();
            labels.push(("cpu.mode", mode.as_str().into()));
            all.push_from(CPU_TIME, labels, time.into(), reading.cpu_from);
        }
    };
    for (number, one) in &reading.per_cpu {
        times(one, Some(*number));
    }
    // Beside each CPU's own time, the total would count it all twice.
    if let Some(total) = reading.cpu.as_ref().filter(|_| reading.per_cpu.is_empty()) {
        times(total, None);
    }
    if let Some(cpus) = reading.cpus {
        all.whole(CPU_COUNT, Vec::new(), cpus.into());
    }
    let load = reading.load.into_iter().flatten();
    for (metric, load) in [LOAD_1M, LOAD_5M, LOAD_15M].into_iter().zip(load) {
        all.push(metric, Vec::new(), Number::Fraction(load));
    }
}

fn disk(disk: &Disk, all: &mut Series) {
    let device = || ("system.device.name", Attribute::Text(disk.name.clone()));
    for (way, work) in [("read", disk.read), ("write", disk.written)] {
        let labels = || vec![("disk.io.direction", way.into()), device()];
        all.whole(DISK_IO, labels(), work.bytes);
        if let Some(operations) = work.operations {
            all.whole(DISK_OPERATIONS, labels(), operations);
        }
        if let Some(time) = work.time {
            all.push(DISK_TIME, labels(), time.into());
        }
    }
    if let Some(busy) = disk.busy {
        all.push(DISK_BUSY, vec![device()], busy.into());
    }
}

fn filesystem(mount: &Mount, space: &Space, all: &mut Series) {
    // A share whose server died, or one with no size of its own, has nothing to report.
    let Some(share) = fraction(space.used, space.used.saturating_add(space.free)) else {
        return;
    };
    let labels = |state: Option<&str>| {
        let mode = if mount.read_only { "ro" } else { "rw" };
        let place = Attribute::Text(mount.mountpoint.clone());
        // The conventions write the types they know in lower case.
        let fs_type = Attribute::Text(mount.fs_type.to_lowercase());
        let mut labels = vec![
            ("system.device.name", Attribute::Text(mount.device.clone())),
            ("system.filesystem.mode", mode.into()),
            ("system.filesystem.mountpoint", place),
        ];
        labels.extend(state.map(|state| ("system.filesystem.state", state.into())));
        labels.push(("system.filesystem.type", fs_type));
        labels
    };
    all.whole(FILESYSTEM_USAGE, labels(Some("used")), space.used);
    all.whole(FILESYSTEM_USAGE, labels(Some("free")), space.free);
    if let Some(reserved) = space.reserved.filter(|&bytes| bytes > 0) {
        all.whole(FILESYSTEM_USAGE, labels(Some("reserved")), reserved);
    }
    all.push(
        FILESYSTEM_UTILIZATION,
        labels(None),
        Number::Fraction(share),
    );
    if let Some(Used { used, free }) = space.inodes {
        all.whole(INODES_USAGE, labels(Some("used")), used);
        all.whole(INODES_USAGE, labels(Some("free")), free);
    }
}

fn interface(interface: &Interface, all: &mut Series) {
    let name = || Attribute::Text(interface.name.clone());
    for (way, traffic) in [
        ("receive", interface.received),
        ("transmit", interface.transmitted),
    ] {
        let way = || ("network.io.direction", way.into());
        let labels = || vec![("network.interface.name", name()), way()];
        all.whole(NETWORK_IO, labels(), traffic.bytes);
        all.whole(NETWORK_ERRORS, labels(), traffic.errors);
        if let Some(dropped) = traffic.dropped {
            all.whole(NETWORK_DROPPED, labels(), dropped);
        }
        // The one network metric the conventions key by device.
        let by_device = vec![way(), ("system.device.name", name())];
        all.whole(NETWORK_PACKETS, by_device, traffic.packets);
    }
}

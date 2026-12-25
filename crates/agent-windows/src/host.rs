// Project:   hyperi-agent
// File:      crates/agent-windows/src/host.rs
// Purpose:   CPU time by mode and dropped packets, from GetSystemTimes and the IP Helper table
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! CPU time by mode from `GetSystemTimes`, and discarded packets per interface from
//! `GetIfTable2`, the table the host metrics' byte and error counts come from.

use std::mem::MaybeUninit;

use agent_core::platform::{CpuMode, CpuTimes, InterfaceDrops};
use windows_sys::Win32::Foundation::{FILETIME, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetIfTable2, MIB_IF_ROW2, MIB_IF_TABLE2,
};
use windows_sys::Win32::NetworkManagement::Ndis::MediaConnectStateDisconnected;
use windows_sys::Win32::System::Threading::GetSystemTimes;

/// CPU time since boot over every CPU, in 100 ns units. None when the call fails.
pub fn cpu_times() -> Option<CpuTimes> {
    let (mut idle, mut kernel, mut user) = (
        FILETIME::default(),
        FILETIME::default(),
        FILETIME::default(),
    );
    #[allow(unsafe_code)]
    // SAFETY: each pointer is to a local FILETIME the call fills.
    let ok = unsafe { GetSystemTimes(&raw mut idle, &raw mut kernel, &raw mut user) };
    (ok != 0).then(|| times(ticks(idle), ticks(kernel), ticks(user)))
}

fn ticks(time: FILETIME) -> u64 {
    u64::from(time.dwHighDateTime) << 32 | u64::from(time.dwLowDateTime)
}

/// The kernel's time includes the idle time, so system is what is left of it.
fn times(idle: u64, kernel: u64, user: u64) -> CpuTimes {
    let mut times = CpuTimes::default();
    times.add(CpuMode::User, user);
    times.add(CpuMode::System, kernel.saturating_sub(idle));
    times.add(CpuMode::Idle, idle);
    times
}

/// One row of the interface table, cut to what the choice of interfaces and the counts need.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Row {
    name: String,
    /// The interface GUID without its first field. Rows that share it are layers of one adapter.
    group: (u16, u16, [u8; 8]),
    /// Has a link speed, a connection and a hardware address.
    physical: bool,
    discards_in: u64,
    discards_out: u64,
}

impl Row {
    fn of(row: &MIB_IF_ROW2) -> Self {
        let alias = row
            .Alias
            .iter()
            .position(|&c| c == 0)
            .map_or(&row.Alias[..], |end| &row.Alias[..end]);
        Self {
            name: String::from_utf16_lossy(alias),
            group: (
                row.InterfaceGuid.data2,
                row.InterfaceGuid.data3,
                row.InterfaceGuid.data4,
            ),
            physical: (row.TransmitLinkSpeed != 0 || row.ReceiveLinkSpeed != 0)
                && row.MediaConnectState != MediaConnectStateDisconnected
                && row.PhysicalAddressLength != 0,
            discards_in: row.InDiscards,
            discards_out: row.OutDiscards,
        }
    }
}

/// The interfaces the byte and error counts cover, which are the physical ones that are alone
/// in their GUID group, as the host metrics' reader picks them, so each drop count lines up with
/// them.
fn drops_of(rows: &[Row]) -> Vec<InterfaceDrops> {
    let physical = || rows.iter().filter(|r| r.physical);
    physical()
        .filter(|r| physical().filter(|o| o.group == r.group).count() == 1)
        .map(|r| InterfaceDrops {
            name: r.name.clone(),
            received: r.discards_in,
            transmitted: Some(r.discards_out),
        })
        .collect()
}

/// Packets discarded per interface since the host started. Empty when the table can't be read.
pub fn interface_drops() -> Vec<InterfaceDrops> {
    let mut table = MaybeUninit::<*mut MIB_IF_TABLE2>::uninit();
    #[allow(unsafe_code)]
    // SAFETY: table is a local the call fills with a pointer to a table it allocates.
    let status = unsafe { GetIfTable2(table.as_mut_ptr()) };
    if status != NO_ERROR {
        return Vec::new();
    }
    #[allow(unsafe_code)]
    // SAFETY: GetIfTable2 wrote the pointer, as it returned NO_ERROR.
    let table = unsafe { table.assume_init() };
    if table.is_null() {
        return Vec::new();
    }
    #[allow(unsafe_code)]
    // SAFETY: on success table holds NumEntries consecutive rows, valid until FreeMibTable.
    let rows: Vec<Row> = unsafe {
        // Not a reference to the declared array, which has one row and gives no access past it.
        let first = (&raw const (*table).Table).cast::<MIB_IF_ROW2>();
        std::slice::from_raw_parts(first, (*table).NumEntries as usize)
            .iter()
            .map(Row::of)
            .collect()
    };
    #[allow(unsafe_code)]
    // SAFETY: table came from GetIfTable2, and nothing reads it after this.
    unsafe {
        FreeMibTable(table.cast());
    }
    drops_of(&rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ft(ticks: u64) -> FILETIME {
        FILETIME {
            dwLowDateTime: u32::try_from(ticks & 0xFFFF_FFFF).unwrap(),
            dwHighDateTime: u32::try_from(ticks >> 32).unwrap(),
        }
    }

    #[test]
    fn system_time_is_the_kernels_less_idle_and_the_high_word_counts() {
        let big = (3u64 << 32) | 7;
        assert_eq!(ticks(ft(big)), big);
        let got = times(400, 1000, 250);
        assert_eq!(got.get(CpuMode::System), Some(600));
        assert_eq!(got.get(CpuMode::User), Some(250));
        assert_eq!(got.get(CpuMode::Idle), Some(400));
        // An idle count past the kernel's is a skew between the two reads, never a wrap.
        assert_eq!(times(900, 800, 1).get(CpuMode::System), Some(0));
    }

    fn row(name: &str, group: u16, physical: bool, discards: (u64, u64)) -> Row {
        Row {
            name: name.into(),
            group: (group, 0, [0; 8]),
            physical,
            discards_in: discards.0,
            discards_out: discards.1,
        }
    }

    #[test]
    fn only_a_physical_interface_alone_in_its_group_has_drops() {
        let rows = [
            row("Ethernet", 1, true, (5, 6)),
            row("Wi-Fi", 2, true, (7, 8)),
            // A filter driver on Wi-Fi shares its GUID group.
            row("Wi-Fi-QoS Packet Scheduler-0000", 2, true, (9, 9)),
            row("Loopback Pseudo-Interface 1", 3, false, (1, 1)),
        ];
        let got: Vec<_> = drops_of(&rows)
            .into_iter()
            .map(|d| (d.name, d.received, d.transmitted))
            .collect();
        assert_eq!(got, [("Ethernet".to_owned(), 5, Some(6))]);
    }

    #[test]
    fn this_hosts_clock_and_table_read() {
        let first = cpu_times().expect("GetSystemTimes reads");
        let sum = |t: &CpuTimes| t.iter().map(|(_, n)| n).sum::<u64>();
        assert!(sum(&first) > 0);
        let _ = interface_drops();
    }
}

// Project:   hyperi-agent
// File:      crates/agent-macos/src/host.rs
// Purpose:   CPU time by mode and dropped packets, from the Mach host and the interface MIB
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! CPU time by mode from `host_statistics`, and receive drops per interface from the interface
//! MIB. macOS keeps no count of packets dropped on transmit.

use std::ffi::CStr;
use std::mem::size_of;
use std::ptr;
use std::sync::{Mutex, OnceLock, PoisonError};

use agent_core::platform::{CpuMode, CpuTimes, InterfaceDrops};

/// The kernel's order of the four tick counters.
const MODES: [CpuMode; 4] = [CpuMode::User, CpuMode::System, CpuMode::Idle, CpuMode::Nice];

/// A 32-bit tick counter grown to 64 bits. The kernel's wraps in weeks on a many-core Mac.
#[derive(Debug, Clone, Copy)]
struct Counter {
    last: u32,
    total: u64,
}

impl Counter {
    fn start(now: u32) -> Self {
        Self {
            last: now,
            total: u64::from(now),
        }
    }

    /// Adds the ticks since the last read, across one wrap at most.
    fn advance(&mut self, now: u32) -> u64 {
        self.total += u64::from(now.wrapping_sub(self.last));
        self.last = now;
        self.total
    }
}

/// The tick counters, kept from one read to the next.
static COUNTERS: Mutex<Option<[Counter; 4]>> = Mutex::new(None);

/// CPU time since boot over every CPU, in ticks. None when the call fails.
pub fn cpu_times() -> Option<CpuTimes> {
    let ticks = load_ticks()?;
    let mut counters = COUNTERS.lock().unwrap_or_else(PoisonError::into_inner);
    Some(times(&mut counters, ticks))
}

/// The counters' totals as modes, after taking `ticks` into them. A first read starts them
/// at the kernel's own counts.
fn times(counters: &mut Option<[Counter; 4]>, ticks: [u32; 4]) -> CpuTimes {
    let counters = counters.get_or_insert_with(|| ticks.map(Counter::start));
    let mut times = CpuTimes::default();
    for ((mode, counter), now) in MODES.into_iter().zip(counters.iter_mut()).zip(ticks) {
        times.add(mode, counter.advance(now));
    }
    times
}

/// This process's name for the Mach host, which is the same for its life, so one send right is
/// taken and kept.
fn host_port() -> mach2::port::mach_port_t {
    static PORT: OnceLock<mach2::port::mach_port_t> = OnceLock::new();
    *PORT.get_or_init(|| {
        #[allow(unsafe_code)]
        // SAFETY: the call takes no arguments and returns a port name.
        unsafe {
            mach2::mach_init::mach_host_self()
        }
    })
}

/// The user, system, idle and nice ticks, summed over the CPUs.
fn load_ticks() -> Option<[u32; 4]> {
    let mut info = libc::host_cpu_load_info { cpu_ticks: [0; 4] };
    let mut count = libc::HOST_CPU_LOAD_INFO_COUNT;
    #[allow(unsafe_code)]
    // SAFETY: info is a local host_cpu_load_info of the HOST_CPU_LOAD_INFO_COUNT integers the
    // flavor fills, and count is the room for them.
    let status = unsafe {
        libc::host_statistics(
            host_port(),
            libc::HOST_CPU_LOAD_INFO,
            (&raw mut info).cast(),
            &raw mut count,
        )
    };
    (status == 0).then_some(info.cpu_ticks)
}

/// Packets dropped on receive per interface since boot. Empty when the interfaces can't be
/// listed.
pub fn interface_drops() -> Vec<InterfaceDrops> {
    interfaces()
        .into_iter()
        .filter_map(|(index, name)| {
            Some(InterfaceDrops {
                name,
                received: receive_drops(index)?,
                transmitted: None,
            })
        })
        .collect()
}

/// Every interface's index and name.
fn interfaces() -> Vec<(u32, String)> {
    #[allow(unsafe_code)]
    // SAFETY: the call takes no arguments, and the list it returns is freed below.
    let list = unsafe { libc::if_nameindex() };
    if list.is_null() {
        return Vec::new();
    }
    let mut found = Vec::new();
    let mut entry = list;
    loop {
        #[allow(unsafe_code)]
        // SAFETY: the list ends with an entry whose index is 0, and entry stops there.
        let item = unsafe { &*entry };
        if item.if_index == 0 || item.if_name.is_null() {
            break;
        }
        #[allow(unsafe_code)]
        // SAFETY: a listed name is a NUL-terminated string that lives until the list is freed.
        let name = unsafe { CStr::from_ptr(item.if_name) };
        found.push((item.if_index, name.to_string_lossy().into_owned()));
        #[allow(unsafe_code)]
        // SAFETY: the entry before the terminator has one after it.
        let next = unsafe { entry.add(1) };
        entry = next;
    }
    #[allow(unsafe_code)]
    // SAFETY: list came from if_nameindex, and nothing reads it after this.
    unsafe {
        libc::if_freenameindex(list);
    }
    found
}

/// The interface's receive drops, as its 64-bit MIB counters give them.
fn receive_drops(index: u32) -> Option<u64> {
    let mut mib = [
        libc::CTL_NET,
        libc::PF_LINK,
        libc::NETLINK_GENERIC,
        libc::IFMIB_IFDATA,
        libc::c_int::try_from(index).ok()?,
        libc::IFDATA_GENERAL,
    ];
    #[allow(unsafe_code)]
    // SAFETY: ifmibdata is plain integers and arrays, for which all-zero is a valid value.
    let mut data: libc::ifmibdata = unsafe { std::mem::zeroed() };
    let mut len = size_of::<libc::ifmibdata>();
    #[allow(unsafe_code)]
    // SAFETY: mib names six levels, data has len bytes for the answer, and no new value is set.
    let status = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            u32::try_from(mib.len()).ok()?,
            (&raw mut data).cast(),
            &raw mut len,
            ptr::null_mut(),
            0,
        )
    };
    (status == 0).then_some(data.ifmd_data.ifi_iqdrops)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_wrapped_tick_counter_keeps_counting_up() {
        // reads, running totals
        let cases: [(&[u32], &[u64]); 3] = [
            (&[100, 150, 400], &[100, 150, 400]),
            (
                &[u32::MAX - 5, 4],
                &[u64::from(u32::MAX) - 5, u64::from(u32::MAX) + 5],
            ),
            (&[7, 7, 7], &[7, 7, 7]),
        ];
        for (reads, want) in cases {
            let mut counter = Counter::start(reads[0]);
            let mut got = vec![counter.total];
            got.extend(reads[1..].iter().map(|&now| counter.advance(now)));
            assert_eq!(got, want, "{reads:?}");
        }
    }

    #[test]
    fn the_four_counters_become_user_system_idle_and_nice() {
        let mut state = None;
        let first = times(&mut state, [10, 20, 30, 40]);
        assert_eq!(
            first.iter().collect::<Vec<_>>(),
            [
                (CpuMode::User, 10),
                (CpuMode::System, 20),
                (CpuMode::Idle, 30),
                (CpuMode::Nice, 40)
            ]
        );
        let second = times(&mut state, [15, 20, 130, 40]);
        assert_eq!(second.get(CpuMode::Idle), Some(130));
        assert_eq!(second.get(CpuMode::User), Some(15));
    }

    /// Readings from this host, held to what must be true anywhere.
    #[test]
    fn this_hosts_ticks_and_interfaces_read() {
        let first = cpu_times().expect("host_statistics reads");
        std::thread::sleep(std::time::Duration::from_millis(300));
        let second = cpu_times().expect("host_statistics reads");
        for mode in MODES {
            assert!(
                second.get(mode) >= first.get(mode),
                "{mode:?} went backwards"
            );
        }
        let drops = interface_drops();
        assert!(drops.iter().any(|d| d.name.starts_with("lo")), "{drops:?}");
        assert!(drops.iter().all(|d| d.transmitted.is_none()));
    }
}

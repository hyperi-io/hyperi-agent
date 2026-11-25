// Project:   hyperi-agent
// File:      crates/agent-linux/src/host.rs
// Purpose:   CPU time by mode and dropped packets, read from /proc
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! CPU time by mode from `/proc/stat` and dropped packets per interface from `/proc/net/dev`.

use agent_core::platform::{CpuMode, CpuTimes, InterfaceDrops};

/// The columns of the `cpu` line, after its name. Guest time is left out because the kernel
/// already counts it in `user` and `nice`. Softirq folds into the interrupt mode, the one
/// conventions have for time spent in interrupts.
const STAT_MODES: [CpuMode; 8] = [
    CpuMode::User,
    CpuMode::Nice,
    CpuMode::System,
    CpuMode::Idle,
    CpuMode::Iowait,
    CpuMode::Interrupt,
    CpuMode::Interrupt,
    CpuMode::Steal,
];

/// CPU time since boot over every CPU, in `USER_HZ` ticks. None when `/proc/stat` can't be read.
pub fn cpu_times() -> Option<CpuTimes> {
    parse_stat(&std::fs::read_to_string("/proc/stat").ok()?)
}

/// Dropped packets per interface since boot. Empty when `/proc/net/dev` can't be read.
pub fn interface_drops() -> Vec<InterfaceDrops> {
    std::fs::read_to_string("/proc/net/dev")
        .map(|text| parse_net_dev(&text))
        .unwrap_or_default()
}

/// The summed `cpu` line of `/proc/stat`. A kernel with fewer columns gives fewer modes, and a
/// column that isn't a number makes the whole line unreadable.
fn parse_stat(text: &str) -> Option<CpuTimes> {
    let line = text.lines().find_map(|l| l.strip_prefix("cpu "))?;
    let mut times = CpuTimes::default();
    for (mode, column) in STAT_MODES.into_iter().zip(line.split_whitespace()) {
        times.add(mode, column.parse().ok()?);
    }
    times.get(CpuMode::Idle)?;
    Some(times)
}

/// The receive drops (column 4 of the receive half) and transmit drops (column 4 of the
/// transmit half) of each line. A line that doesn't parse is left out.
fn parse_net_dev(text: &str) -> Vec<InterfaceDrops> {
    text.lines()
        .filter_map(|line| {
            let (name, counters) = line.split_once(':')?;
            let counters: Vec<u64> = counters
                .split_whitespace()
                .map(str::parse)
                .collect::<Result<_, _>>()
                .ok()?;
            Some(InterfaceDrops {
                name: name.trim().to_owned(),
                received: *counters.get(3)?,
                transmitted: Some(*counters.get(11)?),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const STAT: &str = "\
cpu  4705 150 1120 16250 520 12 30 7 0 0
cpu0 2350 75 560 8125 260 6 15 3 0 0
intr 8801234 0 9
ctxt 14512
btime 1700000000
";

    #[test]
    fn the_cpu_line_gives_each_mode_with_softirq_in_interrupt_and_guest_left_out() {
        let times = parse_stat(STAT).unwrap();
        let got: Vec<_> = times.iter().collect();
        assert_eq!(
            got,
            [
                (CpuMode::User, 4705),
                (CpuMode::Nice, 150),
                (CpuMode::System, 1120),
                (CpuMode::Idle, 16250),
                (CpuMode::Iowait, 520),
                (CpuMode::Interrupt, 42),
                (CpuMode::Steal, 7),
            ]
        );
    }

    #[test]
    fn a_stat_that_is_not_readable_gives_nothing_and_a_short_one_gives_fewer_modes() {
        // text, modes read
        let cases = [
            ("", None),
            ("intr 1 2 3\n", None),
            ("cpu  1 2 x 4\n", None),
            ("cpu  1 2 3\n", None),
            ("cpu  1 2 3 4\n", Some(4)),
            ("cpu  1 2 3 4 5 6 7\n", Some(6)),
        ];
        for (text, want) in cases {
            assert_eq!(parse_stat(text).map(|t| t.iter().count()), want, "{text:?}");
        }
    }

    #[test]
    fn net_dev_gives_each_interfaces_drops_and_skips_the_header_and_a_bad_line() {
        let text = "\
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 1000 10 0 0 0 0 0 0 1000 10 0 0 0 0 0 0
  eth0: 987654 4321 2 17 0 0 0 5 123456 2100 1 9 0 0 0 0
veth0123abc:5 1 0 3 0 0 0 0 6 1 0 4 0 0 0 0
  bad0: 1 2 3
";
        let got = parse_net_dev(text);
        let want: Vec<_> = [("lo", 0, 0), ("eth0", 17, 9), ("veth0123abc", 3, 4)]
            .into_iter()
            .map(|(name, received, transmitted)| InterfaceDrops {
                name: name.into(),
                received,
                transmitted: Some(transmitted),
            })
            .collect();
        assert_eq!(got, want);
    }

    /// Readings from this host, held to what must be true anywhere.
    #[test]
    fn this_hosts_proc_files_read() {
        let times = cpu_times().expect("/proc/stat reads");
        assert!(times.get(CpuMode::Idle).is_some() && times.get(CpuMode::User).is_some());
        assert!(
            !interface_drops().is_empty(),
            "/proc/net/dev lists an interface"
        );
    }
}

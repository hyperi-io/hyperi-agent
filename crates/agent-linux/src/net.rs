// Project:   hyperi-agent
// File:      crates/agent-linux/src/net.rs
// Purpose:   The default gateway and a network fingerprint, for location routes
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The default gateway and a network fingerprint, read from `/proc`. Routes poll the
//! fingerprint, which changes with any IPv4 route or the gateway's MAC.

use std::hash::{BuildHasher, BuildHasherDefault, DefaultHasher};
use std::net::{IpAddr, Ipv4Addr};

use agent_core::route::{Gateway, Net, parse_mac};

/// Linux's network facts.
#[derive(Debug, Default)]
pub struct LinuxNet;

impl Net for LinuxNet {
    fn gateway(&self) -> Option<Gateway> {
        let routes = std::fs::read_to_string("/proc/net/route").ok()?;
        let neighbours = std::fs::read_to_string("/proc/net/arp").ok()?;
        gateway(&routes, &neighbours)
    }

    fn fingerprint(&self) -> u64 {
        let routes = std::fs::read_to_string("/proc/net/route").unwrap_or_default();
        BuildHasherDefault::<DefaultHasher>::default().hash_one((routes, self.gateway()))
    }
}

/// The lowest-metric default route's gateway, with its MAC from the neighbour table.
fn gateway(routes: &str, neighbours: &str) -> Option<Gateway> {
    // Iface Destination Gateway Flags RefCnt Use Metric Mask: addresses in host byte order.
    let (_, address) = routes
        .lines()
        .skip(1)
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            let flags = u16::from_str_radix(f.get(3)?, 16).ok()?;
            let default = f.get(1) == Some(&"00000000") && f.get(7) == Some(&"00000000");
            // RTF_UP and RTF_GATEWAY.
            if !default || flags & 0x3 != 0x3 {
                return None;
            }
            let address = Ipv4Addr::from(u32::from_str_radix(f.get(2)?, 16).ok()?.to_ne_bytes());
            Some((f.get(6)?.parse::<u32>().ok()?, address))
        })
        .min()?;
    let mac = neighbours.lines().skip(1).find_map(|line| {
        let f: Vec<&str> = line.split_whitespace().collect();
        let ip: Ipv4Addr = f.first()?.parse().ok()?;
        (ip == address).then(|| parse_mac(f.get(3)?))?
    })?;
    (mac != [0; 6]).then_some(Gateway {
        address: IpAddr::V4(address),
        mac,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROUTES: &str = "\
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
wlan0\t00000000\t0102010A\t0003\t0\t0\t600\t00000000\t0\t0\t0
eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0
eth0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0
";
    const ARP: &str = "\
IP address       HW type     Flags       HW address            Mask     Device
10.1.2.1         0x1         0x2         54:07:7d:dc:a7:94     *        wlan0
192.168.1.1      0x1         0x2         00:11:22:33:44:55     *        eth0
";

    #[test]
    fn the_lowest_metric_default_route_names_the_gateway_and_arp_its_mac() {
        let found = gateway(ROUTES, ARP);
        let want = cfg!(target_endian = "little").then_some(Gateway {
            address: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
            mac: [0, 0x11, 0x22, 0x33, 0x44, 0x55],
        });
        assert_eq!(found, want);
    }

    #[test]
    fn no_default_route_or_no_resolved_mac_is_no_gateway() {
        let lines: Vec<&str> = ROUTES.lines().collect();
        let local_only = [lines[0], lines[3]].join("\n");
        assert_eq!(gateway(&local_only, ARP), None);
        let incomplete = ARP.replace("00:11:22:33:44:55", "00:00:00:00:00:00");
        assert_eq!(gateway(ROUTES, &incomplete), None);
    }
}

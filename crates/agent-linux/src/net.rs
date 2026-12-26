// Project:   hyperi-agent
// File:      crates/agent-linux/src/net.rs
// Purpose:   The default gateway, the network's facts and its change signal, for location routes
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The default gateway, the network's facts and its change signal, for location routes.
//!
//! The IPv4 gateway comes from `/proc`, and with no IPv4 default route the IPv6 one comes from
//! rtnetlink. An rtnetlink socket subscribed to link, address and route changes wakes the
//! routes. `NetworkManager`, where it runs, says whether the network is metered or behind a
//! captive portal.

use std::hash::{BuildHasher, BuildHasherDefault, DefaultHasher};
use std::io;
use std::mem::DropGuard;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::process::Command;
use std::sync::Arc;

use agent_core::route::{Gateway, Link, Net, Reach, parse_mac};
use netlink_packet_core::{NLM_F_DUMP, NLM_F_REQUEST, NetlinkMessage, NetlinkPayload};
use netlink_packet_route::neighbour::{NeighbourAddress, NeighbourAttribute, NeighbourMessage};
use netlink_packet_route::route::{RouteAddress, RouteAttribute, RouteHeader, RouteMessage};
use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};
use netlink_sys::protocols::NETLINK_ROUTE;
use netlink_sys::{AsyncSocket, AsyncSocketExt, Socket, SocketAddr, TokioSocket};
use tokio::sync::Notify;

/// The rtnetlink groups for link, address and route changes, IPv4 and IPv6, from
/// `linux/rtnetlink.h`.
const CHANGES: u32 =
    RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV4_ROUTE | RTMGRP_IPV6_IFADDR | RTMGRP_IPV6_ROUTE;
const RTMGRP_LINK: u32 = 0x1;
const RTMGRP_IPV4_IFADDR: u32 = 0x10;
const RTMGRP_IPV4_ROUTE: u32 = 0x40;
const RTMGRP_IPV6_IFADDR: u32 = 0x100;
const RTMGRP_IPV6_ROUTE: u32 = 0x400;

/// Linux's network facts.
#[derive(Debug, Default)]
pub struct LinuxNet;

impl Net for LinuxNet {
    fn gateway(&self) -> Option<Gateway> {
        let routes = std::fs::read_to_string("/proc/net/route").ok();
        let neighbours = std::fs::read_to_string("/proc/net/arp").ok();
        let v4 = routes.zip(neighbours).and_then(|(r, n)| gateway(&r, &n));
        v4.or_else(|| ipv6_gateway().ok().flatten())
    }

    fn fingerprint(&self) -> u64 {
        let routes = std::fs::read_to_string("/proc/net/route").unwrap_or_default();
        BuildHasherDefault::<DefaultHasher>::default().hash_one((routes, self.gateway()))
    }

    fn link(&self) -> Link {
        let asked = Command::new("nmcli")
            .args(["-t", "-g", "METERED,CONNECTIVITY", "general"])
            .env("LC_ALL", "C")
            .output();
        match asked {
            Ok(out) if out.status.success() => {
                network_manager(&String::from_utf8_lossy(&out.stdout))
            }
            _ => Link::default(),
        }
    }

    fn watch(&self, changed: Arc<Notify>) -> Option<Box<dyn Send + Sync>> {
        let subscribed = TokioSocket::new(NETLINK_ROUTE).and_then(|mut socket| {
            socket.socket_mut().bind(&SocketAddr::new(0, CHANGES))?;
            Ok(socket)
        });
        match subscribed {
            Ok(socket) => {
                let task = tokio::spawn(wake_on_changes(socket, changed)).abort_handle();
                Some(Box::new(DropGuard::new(task, |task| task.abort())))
            }
            Err(e) => {
                tracing::warn!(error = %e, "no rtnetlink change signal: polling the gateway instead");
                None
            }
        }
    }
}

/// Wakes `changed` when a message leaves the routes or the default gateway other than they were.
/// A container host sends messages for every pod, and most move neither.
async fn wake_on_changes(socket: TokioSocket, changed: Arc<Notify>) {
    let mut last = None;
    loop {
        // The kernel drops messages once the socket's buffer fills, so something changed.
        if let Err(e) = socket.recv_from_full().await
            && e.raw_os_error() != Some(libc::ENOBUFS)
        {
            tracing::warn!(error = %e, "the rtnetlink change signal stopped: routes are proven again on their timer");
            return;
        }
        let now = tokio::task::spawn_blocking(|| LinuxNet.fingerprint()).await;
        let now = now.ok();
        if now.is_none() || now != last {
            last = now;
            changed.notify_one();
        }
    }
}

/// `NetworkManager`'s `METERED:CONNECTIVITY`, as `nmcli -t` writes them. A guess counts.
fn network_manager(text: &str) -> Link {
    let (metered, connectivity) = text.trim().split_once(':').unwrap_or_default();
    Link {
        metered: match metered {
            "yes" | "yes (guessed)" => Some(true),
            "no" | "no (guessed)" => Some(false),
            _ => None,
        },
        source: "NetworkManager",
        reach: match connectivity {
            "none" => Reach::None,
            "limited" => Reach::Local,
            "portal" => Reach::Captive,
            "full" => Reach::Internet,
            _ => Reach::Unknown,
        },
    }
}

/// The lowest-metric default route's gateway, with its MAC from the neighbour table.
fn gateway(routes: &str, neighbours: &str) -> Option<Gateway> {
    // Iface Destination Gateway Flags RefCnt Use Metric Mask: addresses in host byte order.
    let (_, address, interface) = routes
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
            Some((f.get(6)?.parse::<u32>().ok()?, address, *f.first()?))
        })
        .min()?;
    // IP address, HW type, Flags, HW address, Mask, Device.
    let mac = neighbours.lines().skip(1).find_map(|line| {
        let f: Vec<&str> = line.split_whitespace().collect();
        let ip: Ipv4Addr = f.first()?.parse().ok()?;
        (ip == address && f.get(5) == Some(&interface)).then(|| parse_mac(f.get(3)?))?
    })?;
    (mac != [0; 6]).then_some(Gateway {
        address: IpAddr::V4(address),
        mac,
    })
}

/// The lowest-metric IPv6 default route's gateway in the main table, with its MAC from the
/// neighbour table.
fn ipv6_gateway() -> io::Result<Option<Gateway>> {
    let mut request = RouteMessage::default();
    request.header.address_family = AddressFamily::Inet6;
    let routes = dump(RouteNetlinkMessage::GetRoute(request))?;
    let best = routes
        .iter()
        .filter_map(|m| match m {
            RouteNetlinkMessage::NewRoute(route) => default_via(route),
            _ => None,
        })
        .min_by_key(|&(metric, _, _)| metric);
    let Some((_, address, interface)) = best else {
        return Ok(None);
    };
    let mut request = NeighbourMessage::default();
    request.header.family = AddressFamily::Inet6;
    let neighbours = dump(RouteNetlinkMessage::GetNeighbour(request))?;
    let mac = neighbours.iter().find_map(|m| match m {
        RouteNetlinkMessage::NewNeighbour(n) if n.header.ifindex == interface => mac_of(n, address),
        _ => None,
    });
    Ok(mac.filter(|&m| m != [0; 6]).map(|mac| Gateway {
        address: IpAddr::V6(address),
        mac,
    }))
}

/// A main-table default route's metric, gateway and interface.
fn default_via(route: &RouteMessage) -> Option<(u32, Ipv6Addr, u32)> {
    if route.header.destination_prefix_length != 0
        || route.header.table != RouteHeader::RT_TABLE_MAIN
    {
        return None;
    }
    let (mut metric, mut via, mut interface) = (0, None, None);
    for attribute in &route.attributes {
        match attribute {
            RouteAttribute::Gateway(RouteAddress::Inet6(address)) => via = Some(*address),
            RouteAttribute::Priority(priority) => metric = *priority,
            RouteAttribute::Oif(index) => interface = Some(*index),
            _ => {}
        }
    }
    Some((metric, via?, interface?))
}

/// The neighbour's hardware address, when it is `address`.
fn mac_of(neighbour: &NeighbourMessage, address: Ipv6Addr) -> Option<[u8; 6]> {
    let (mut matched, mut mac) = (false, None);
    for attribute in &neighbour.attributes {
        match attribute {
            NeighbourAttribute::Destination(NeighbourAddress::Inet6(d)) => matched = *d == address,
            NeighbourAttribute::LinkLayerAddress(bytes) => {
                mac = <[u8; 6]>::try_from(&bytes[..]).ok();
            }
            _ => {}
        }
    }
    mac.filter(|_| matched)
}

/// Every message an rtnetlink dump of `request` answers with.
fn dump(request: RouteNetlinkMessage) -> io::Result<Vec<RouteNetlinkMessage>> {
    let mut socket = Socket::new(NETLINK_ROUTE)?;
    socket.bind_auto()?;
    socket.connect(&SocketAddr::new(0, 0))?;
    let mut message = NetlinkMessage::from(request);
    message.header.flags = NLM_F_REQUEST | NLM_F_DUMP;
    message.header.sequence_number = 1;
    message.finalize();
    let mut buf = vec![0; message.buffer_len()];
    message.serialize(&mut buf);
    socket.send(&buf, 0)?;
    let mut found = Vec::new();
    loop {
        let (reply, _) = socket.recv_from_full()?;
        let mut rest = &reply[..];
        while !rest.is_empty() {
            let message = NetlinkMessage::<RouteNetlinkMessage>::deserialize(rest)
                .map_err(io::Error::other)?;
            match message.payload {
                NetlinkPayload::Done(_) => return Ok(found),
                NetlinkPayload::Error(e) => return Err(e.to_io()),
                NetlinkPayload::InnerMessage(m) => found.push(m),
                _ => {}
            }
            // Each message starts on a 4-byte boundary.
            let length = usize::try_from(message.header.length).map_err(io::Error::other)?;
            if length == 0 {
                return Err(io::Error::other("an empty rtnetlink message"));
            }
            rest = rest.get(length.next_multiple_of(4)..).unwrap_or_default();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    const ROUTES: &str = "\
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
wlan0\t00000000\t0102010A\t0003\t0\t0\t600\t00000000\t0\t0\t0
eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0
eth0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0
ppp0\t00000000\t00000000\t0001\t0\t0\t10\t00000000\t0\t0\t0
tun0\t00000000\t0101A8C0\t0003\t0\t0\t5\t00000080\t0\t0\t0
";
    const ARP: &str = "\
IP address       HW type     Flags       HW address            Mask     Device
192.168.1.1      0x1         0x2         66:66:66:66:66:66     *        virbr0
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

    #[test]
    fn network_manager_reports_metered_and_portal_and_a_guess_counts() {
        let cases = [
            ("yes:full\n", Some(true), Reach::Internet),
            ("yes (guessed):portal", Some(true), Reach::Captive),
            ("no (guessed):limited", Some(false), Reach::Local),
            ("no:none", Some(false), Reach::None),
            ("unknown:unknown", None, Reach::Unknown),
            ("", None, Reach::Unknown),
        ];
        for (text, metered, reach) in cases {
            let link = network_manager(text);
            assert_eq!((link.metered, link.reach), (metered, reach), "{text:?}");
        }
    }

    /// Runs `test` again in a new network namespace, where it may change links and routes, and
    /// says whether this is that run. A CI host that allows no unprivileged namespace makes one
    /// with sudo. Outside CI a host that can't make one skips.
    fn in_namespace(test: &str) -> bool {
        if std::env::var_os("HYPERI_AGENT_IN_NETNS").is_some() {
            return true;
        }
        let in_ci = std::env::var_os("CI").is_some();
        let skip = |why: &str| {
            assert!(!in_ci, "{why}");
            eprintln!("skipped: {why}");
            false
        };
        if let Err(e) = Command::new("ip").arg("-V").output() {
            return skip(&format!("no `ip`: {e}"));
        }
        let unprivileged: &[&str] = &["unshare", "--user", "--map-root-user"];
        let ways = [unprivileged, &["sudo", "-n", "unshare"]];
        for way in &ways[..=usize::from(in_ci)] {
            let ran = Command::new(way[0])
                .args(&way[1..])
                .args(["--net", "--", "env", "HYPERI_AGENT_IN_NETNS=1"])
                .arg(std::env::current_exe().unwrap())
                .args(["--exact", test, "--nocapture", "--include-ignored"])
                .output();
            match ran {
                Ok(out) if out.status.success() => {
                    let printed = String::from_utf8_lossy(&out.stdout);
                    assert!(printed.contains("1 passed"), "{printed}");
                    return false;
                }
                Ok(out) if namespace_refused(&out.stderr) => {}
                Ok(out) => panic!(
                    "{}\n{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                ),
                Err(e) => return skip(&format!("no `{}`: {e}", way[0])),
            }
        }
        skip("no network namespace can be made here")
    }

    /// True where the host has no unprivileged user namespace, including where `AppArmor`
    /// restricts them (Ubuntu 23.10 on): unshare starts, then the uid map write is refused.
    fn namespace_refused(stderr: &[u8]) -> bool {
        let stderr = String::from_utf8_lossy(stderr);
        stderr.contains("unshare failed") || stderr.contains("/proc/self/uid_map")
    }

    fn ip(args: &str) {
        let done = Command::new("ip").args(args.split(' ')).status().unwrap();
        assert!(done.success(), "ip {args}");
    }

    /// A namespace has only `lo`, so the dummy link carries the only default route.
    #[tokio::test]
    async fn an_rtnetlink_change_wakes_the_watch_and_an_ipv6_gateway_is_found() {
        if !in_namespace(
            "net::tests::an_rtnetlink_change_wakes_the_watch_and_an_ipv6_gateway_is_found",
        ) {
            return;
        }
        assert_eq!(LinuxNet.gateway(), None, "a fresh namespace has no gateway");
        let changed = Arc::new(Notify::new());
        let watch = LinuxNet.watch(Arc::clone(&changed));
        assert!(watch.is_some(), "subscribed to rtnetlink");
        ip("link add d0 type dummy");
        let woke = tokio::time::timeout(Duration::from_secs(5), changed.notified()).await;
        assert!(woke.is_ok(), "no wake within 5 s of a new link");
        ip("link add d1 type dummy");
        let woke = tokio::time::timeout(Duration::from_secs(1), changed.notified()).await;
        assert!(woke.is_err(), "a link that moves no route woke the watch");

        ip("link set d0 up");
        ip("-6 addr add 2001:db8::2/64 dev d0 nodad");
        ip("-6 route add default via fe80::1 dev d0 metric 100");
        ip("-6 neigh add fe80::1 lladdr 00:11:22:33:44:55 dev d0");
        ip("-6 addr add 2001:db8::3/64 dev d0 nodad");
        let woke = tokio::time::timeout(Duration::from_secs(5), changed.notified()).await;
        assert!(woke.is_ok(), "no wake within 5 s of a new gateway");
        let want = Some(Gateway {
            address: "fe80::1".parse().unwrap(),
            mac: [0, 0x11, 0x22, 0x33, 0x44, 0x55],
        });
        assert_eq!(LinuxNet.gateway(), want);

        // A higher metric loses, and a route in another table is not the default.
        for (address, route) in [("fe80::8", "metric 200"), ("fe80::9", "metric 1 table 100")] {
            ip(&format!(
                "-6 neigh add {address} lladdr 66:66:66:66:66:66 dev d0"
            ));
            ip(&format!(
                "-6 route add default via {address} dev d0 {route}"
            ));
        }
        assert_eq!(LinuxNet.gateway(), want);
    }
}

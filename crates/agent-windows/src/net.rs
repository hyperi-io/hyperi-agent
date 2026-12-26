// Project:   hyperi-agent
// File:      crates/agent-windows/src/net.rs
// Purpose:   The default gateway, the network's facts and its change signals, for location routes
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The default gateway and the network's facts from the IP Helper API, and the signals that
//! prove location routes again: a route, address or connectivity change, and a resume from
//! sleep.

use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ptr;
use std::sync::{Arc, OnceLock};

use agent_core::route::{Gateway, Link, Net, Reach};
use tokio::sync::Notify;
use windows_sys::Win32::Foundation::{HANDLE, NO_ERROR, WIN32_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    CancelMibChangeNotify2, GetBestRoute2, GetIpNetEntry2, MIB_IPFORWARD_ROW2, MIB_IPNET_ROW2,
    MIB_NOTIFICATION_TYPE, MIB_UNICASTIPADDRESS_ROW, NotifyRouteChange2,
    NotifyUnicastIpAddressChange, PNETWORK_CONNECTIVITY_HINT_CHANGE_CALLBACK,
};
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, IN_ADDR, IN_ADDR_0, IN6_ADDR, IN6_ADDR_0,
    NL_NETWORK_CONNECTIVITY_HINT, NetworkConnectivityCostHintFixed,
    NetworkConnectivityCostHintUnrestricted, NetworkConnectivityCostHintVariable,
    NetworkConnectivityLevelHintConstrainedInternetAccess,
    NetworkConnectivityLevelHintInternetAccess, NetworkConnectivityLevelHintLocalAccess,
    NetworkConnectivityLevelHintNone, SOCKADDR_IN, SOCKADDR_IN6, SOCKADDR_INET,
};
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};
use windows_sys::Win32::System::Power::{
    DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS, HPOWERNOTIFY, PowerRegisterSuspendResumeNotification,
    PowerUnregisterSuspendResumeNotification,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    DEVICE_NOTIFY_CALLBACK, PBT_APMRESUMEAUTOMATIC, PBT_APMRESUMESUSPEND,
};

/// Windows' network facts and change signals.
#[derive(Debug, Default)]
pub struct WindowsNet;

impl Net for WindowsNet {
    fn gateway(&self) -> Option<Gateway> {
        // Any off-link address takes the default route. Nothing is sent to these.
        let (v4, v6) = (
            [198, 51, 100, 1],
            [0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        );
        // An IPv4 route with no router, as a VPN's, is still the way out, whatever IPv6 has.
        best_route(&ipv4(v4))
            .or_else(|| best_route(&ipv6(v6)))
            .and_then(|route| router(&route))
    }

    fn link(&self) -> Link {
        let Some(hints) = hints() else {
            return Link::default();
        };
        let mut hint = NL_NETWORK_CONNECTIVITY_HINT::default();
        #[allow(unsafe_code)]
        // SAFETY: hint is a local the call fills.
        let status = unsafe { (hints.get)(&raw mut hint) };
        if status == NO_ERROR {
            link_of(hint)
        } else {
            Link::default()
        }
    }

    fn watch(&self, changed: Arc<Notify>) -> Option<Box<dyn Send + Sync>> {
        match Watch::start(changed) {
            Ok(watch) => Some(Box::new(watch)),
            Err(e) => {
                tracing::warn!(error = %e, "no network change signal: polling the gateway instead");
                None
            }
        }
    }
}

/// The route Windows takes to `destination`.
fn best_route(destination: &SOCKADDR_INET) -> Option<MIB_IPFORWARD_ROW2> {
    let mut route = MIB_IPFORWARD_ROW2::default();
    let mut source = SOCKADDR_INET::default();
    #[allow(unsafe_code)]
    // SAFETY: every pointer is to a local or to `destination`, and the null interface and source
    // let the stack choose them.
    let status = unsafe {
        GetBestRoute2(
            ptr::null(),
            0,
            ptr::null(),
            destination,
            0,
            &raw mut route,
            &raw mut source,
        )
    };
    (status == NO_ERROR).then_some(route)
}

/// The router `route` goes through, with its MAC from the neighbour table.
fn router(route: &MIB_IPFORWARD_ROW2) -> Option<Gateway> {
    let address = address_of(route.NextHop).filter(|a| !a.is_unspecified())?;
    let mut neighbour = MIB_IPNET_ROW2 {
        Address: route.NextHop,
        InterfaceIndex: route.InterfaceIndex,
        ..MIB_IPNET_ROW2::default()
    };
    #[allow(unsafe_code)]
    // SAFETY: neighbour is a local row with the address and interface the call looks up.
    let status = unsafe { GetIpNetEntry2(&raw mut neighbour) };
    if status != NO_ERROR || neighbour.PhysicalAddressLength != 6 {
        return None;
    }
    let mut mac = [0; 6];
    mac.copy_from_slice(&neighbour.PhysicalAddress[..6]);
    (mac != [0; 6]).then_some(Gateway { address, mac })
}

const fn ipv4(octets: [u8; 4]) -> SOCKADDR_INET {
    SOCKADDR_INET {
        Ipv4: SOCKADDR_IN {
            sin_family: AF_INET,
            sin_port: 0,
            sin_addr: IN_ADDR {
                S_un: IN_ADDR_0 {
                    S_addr: u32::from_ne_bytes(octets),
                },
            },
            sin_zero: [0; 8],
        },
    }
}

fn ipv6(octets: [u8; 16]) -> SOCKADDR_INET {
    SOCKADDR_INET {
        Ipv6: SOCKADDR_IN6 {
            sin6_family: AF_INET6,
            sin6_addr: IN6_ADDR {
                u: IN6_ADDR_0 { Byte: octets },
            },
            ..SOCKADDR_IN6::default()
        },
    }
}

fn address_of(address: SOCKADDR_INET) -> Option<IpAddr> {
    #[allow(unsafe_code)]
    // SAFETY: every view starts with the family, and each view is read only under its own.
    unsafe {
        match address.si_family {
            AF_INET => {
                let octets = address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes();
                Some(Ipv4Addr::from(octets).into())
            }
            AF_INET6 => Some(Ipv6Addr::from(address.Ipv6.sin6_addr.u.Byte).into()),
            _ => None,
        }
    }
}

/// What a connectivity hint says of the network. A data plan, a per-byte charge or roaming is
/// metered.
const fn link_of(hint: NL_NETWORK_CONNECTIVITY_HINT) -> Link {
    #[expect(
        non_upper_case_globals,
        reason = "the constants keep the names Windows gives them"
    )]
    let metered = match hint.ConnectivityCost {
        NetworkConnectivityCostHintUnrestricted => {
            Some(hint.Roaming != 0 || hint.OverDataLimit != 0)
        }
        NetworkConnectivityCostHintFixed | NetworkConnectivityCostHintVariable => Some(true),
        _ => None,
    };
    #[expect(
        non_upper_case_globals,
        reason = "the constants keep the names Windows gives them"
    )]
    let reach = match hint.ConnectivityLevel {
        NetworkConnectivityLevelHintNone => Reach::None,
        NetworkConnectivityLevelHintLocalAccess => Reach::Local,
        NetworkConnectivityLevelHintConstrainedInternetAccess => Reach::Captive,
        NetworkConnectivityLevelHintInternetAccess => Reach::Internet,
        _ => Reach::Unknown,
    };
    Link {
        metered,
        source: "GetNetworkConnectivityHint",
        reach,
    }
}

type GetHint = unsafe extern "system" fn(*mut NL_NETWORK_CONNECTIVITY_HINT) -> WIN32_ERROR;
type NotifyHint = unsafe extern "system" fn(
    PNETWORK_CONNECTIVITY_HINT_CHANGE_CALLBACK,
    *const c_void,
    bool,
    *mut HANDLE,
) -> WIN32_ERROR;

/// The connectivity hint calls.
struct Hints {
    get: GetHint,
    notify: NotifyHint,
}

/// The connectivity hint calls, which Windows has from build 19041: Windows 10 2004 and Server
/// 2022. They are looked up as the agent runs, so it still starts on Server 2016 and 2019,
/// which report no metered network.
fn hints() -> Option<&'static Hints> {
    static HINTS: OnceLock<Option<Hints>> = OnceLock::new();
    HINTS
        .get_or_init(|| {
            #[allow(unsafe_code)]
            // SAFETY: the name is a constant, and the search stays in System32.
            let module = unsafe {
                LoadLibraryExW(
                    windows_sys::w!("iphlpapi.dll"),
                    ptr::null_mut(),
                    LOAD_LIBRARY_SEARCH_SYSTEM32,
                )
            };
            if module.is_null() {
                return None;
            }
            #[allow(unsafe_code)]
            // SAFETY: the module stays loaded, the names are constants, and each export has the
            // signature netioapi.h declares for it.
            unsafe {
                let get = GetProcAddress(module, c"GetNetworkConnectivityHint".as_ptr().cast())?;
                let notify = GetProcAddress(
                    module,
                    c"NotifyNetworkConnectivityHintChange".as_ptr().cast(),
                )?;
                Some(Hints {
                    get: std::mem::transmute::<unsafe extern "system" fn() -> isize, GetHint>(get),
                    notify: std::mem::transmute::<unsafe extern "system" fn() -> isize, NotifyHint>(
                        notify,
                    ),
                })
            }
        })
        .as_ref()
}

/// Route, address, connectivity and resume registrations, each waking one `Notify`. Cancelled
/// on drop.
struct Watch {
    route: HANDLE,
    address: HANDLE,
    connectivity: HANDLE,
    power: HPOWERNOTIFY,
}

// SAFETY: the handles are registration ids, used again only to cancel them in drop.
#[allow(unsafe_code)]
unsafe impl Send for Watch {}
// SAFETY: as above, and nothing reads them through a shared reference.
#[allow(unsafe_code)]
unsafe impl Sync for Watch {}

impl Watch {
    fn start(changed: Arc<Notify>) -> Result<Self, String> {
        // Never freed, nor are the resume parameters: the OS does not say a resume callback has
        // finished when its registration is cancelled.
        let context = Arc::into_raw(changed).cast::<c_void>();
        let params = Box::leak(Box::new(DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS {
            Callback: Some(on_power),
            Context: context.cast_mut(),
        }));
        let mut watch = Self {
            route: ptr::null_mut(),
            address: ptr::null_mut(),
            connectivity: ptr::null_mut(),
            power: 0,
        };
        #[allow(unsafe_code)]
        // SAFETY: context lives for the process, and the handle is a field the call fills.
        let status = unsafe {
            NotifyRouteChange2(AF_UNSPEC, Some(on_route), context, 0, &raw mut watch.route)
        };
        if status != NO_ERROR {
            return Err(format!("NotifyRouteChange2 failed: error {status}"));
        }
        #[allow(unsafe_code)]
        // SAFETY: as above.
        let status = unsafe {
            NotifyUnicastIpAddressChange(
                AF_UNSPEC,
                Some(on_address),
                context,
                0,
                &raw mut watch.address,
            )
        };
        if status != NO_ERROR {
            return Err(format!(
                "NotifyUnicastIpAddressChange failed: error {status}"
            ));
        }
        if let Some(hints) = hints() {
            #[allow(unsafe_code)]
            // SAFETY: as above.
            let status = unsafe {
                (hints.notify)(
                    Some(on_connectivity),
                    context,
                    false,
                    &raw mut watch.connectivity,
                )
            };
            if status != NO_ERROR {
                return Err(format!(
                    "NotifyNetworkConnectivityHintChange failed: error {status}"
                ));
            }
        }
        let recipient: HANDLE = ptr::from_mut(params).cast();
        let mut power: *mut c_void = ptr::null_mut();
        #[allow(unsafe_code)]
        // SAFETY: the recipient is the leaked parameters, which outlive the registration.
        let status = unsafe {
            PowerRegisterSuspendResumeNotification(
                DEVICE_NOTIFY_CALLBACK,
                recipient,
                &raw mut power,
            )
        };
        if status != NO_ERROR {
            return Err(format!(
                "PowerRegisterSuspendResumeNotification failed: error {status}"
            ));
        }
        watch.power = power as HPOWERNOTIFY;
        Ok(watch)
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        for handle in [self.route, self.address, self.connectivity] {
            if !handle.is_null() {
                #[allow(unsafe_code)]
                // SAFETY: the handle came from its Notify call and is cancelled once.
                unsafe {
                    CancelMibChangeNotify2(handle);
                }
            }
        }
        if self.power != 0 {
            #[allow(unsafe_code)]
            // SAFETY: the handle came from PowerRegisterSuspendResumeNotification.
            unsafe {
                PowerUnregisterSuspendResumeNotification(self.power);
            }
        }
    }
}

#[allow(unsafe_code)]
unsafe extern "system" fn on_route(
    context: *const c_void,
    _row: *const MIB_IPFORWARD_ROW2,
    _kind: MIB_NOTIFICATION_TYPE,
) {
    wake(context);
}

#[allow(unsafe_code)]
unsafe extern "system" fn on_address(
    context: *const c_void,
    _row: *const MIB_UNICASTIPADDRESS_ROW,
    _kind: MIB_NOTIFICATION_TYPE,
) {
    wake(context);
}

#[allow(unsafe_code)]
unsafe extern "system" fn on_connectivity(
    context: *const c_void,
    _hint: NL_NETWORK_CONNECTIVITY_HINT,
) {
    wake(context);
}

#[allow(unsafe_code)]
unsafe extern "system" fn on_power(context: *const c_void, kind: u32, _: *const c_void) -> u32 {
    if kind == PBT_APMRESUMEAUTOMATIC || kind == PBT_APMRESUMESUSPEND {
        wake(context);
    }
    NO_ERROR
}

fn wake(context: *const c_void) {
    #[allow(unsafe_code)]
    // SAFETY: context is the `Notify` that `Watch::start` leaked, so it lives for the process.
    let changed = unsafe { &*context.cast::<Notify>() };
    changed.notify_one();
}

#[cfg(test)]
mod tests {
    use std::process::Command;
    use std::time::Duration;

    use super::*;

    #[test]
    fn this_host_has_a_default_gateway_with_a_mac() {
        let gateway = WindowsNet.gateway();
        assert!(gateway.is_some_and(|g| g.mac != [0; 6]), "{gateway:?}");
    }

    #[test]
    fn an_address_of_either_family_reads_back_and_ipv6_finds_no_ipv4_gateway() {
        let (v4, v6) = (
            [192, 0, 2, 7],
            [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9],
        );
        assert_eq!(address_of(ipv4(v4)), Some(Ipv4Addr::from(v4).into()));
        assert_eq!(address_of(ipv6(v6)), Some(Ipv6Addr::from(v6).into()));
        assert_eq!(address_of(SOCKADDR_INET::default()), None);
        // A host with no IPv6 router has none here.
        let gateway = best_route(&ipv6(v6)).and_then(|route| router(&route));
        assert!(gateway.is_none_or(|g| g.address.is_ipv6()), "{gateway:?}");
    }

    /// Server 2016 and 2019 lack the hint, and report nothing.
    #[test]
    fn the_connectivity_hint_names_its_source_where_windows_has_it() {
        let link = WindowsNet.link();
        if hints().is_none() {
            assert_eq!(link, Link::default());
            return;
        }
        assert_eq!(link.source, "GetNetworkConnectivityHint");
        assert_ne!(link.reach, Reach::None, "this host is online: {link:?}");
    }

    #[test]
    fn a_costed_or_roaming_network_is_metered_and_a_portal_is_captive() {
        let hint = |level, cost, roaming: bool| NL_NETWORK_CONNECTIVITY_HINT {
            ConnectivityLevel: level,
            ConnectivityCost: cost,
            Roaming: u8::from(roaming),
            ..NL_NETWORK_CONNECTIVITY_HINT::default()
        };
        let internet = NetworkConnectivityLevelHintInternetAccess;
        let free = NetworkConnectivityCostHintUnrestricted;
        let cases = [
            (hint(internet, free, false), Some(false), Reach::Internet),
            (hint(internet, free, true), Some(true), Reach::Internet),
            (
                hint(
                    NetworkConnectivityLevelHintConstrainedInternetAccess,
                    NetworkConnectivityCostHintFixed,
                    false,
                ),
                Some(true),
                Reach::Captive,
            ),
            (
                hint(
                    NetworkConnectivityLevelHintLocalAccess,
                    NetworkConnectivityCostHintVariable,
                    false,
                ),
                Some(true),
                Reach::Local,
            ),
            (hint(0, 0, false), None, Reach::Unknown),
        ];
        for (hint, metered, reach) in cases {
            let link = link_of(hint);
            assert_eq!((link.metered, link.reach), (metered, reach));
        }
    }

    /// Adds and removes a host route through the gateway, which needs an elevated session.
    #[tokio::test]
    async fn a_route_change_wakes_the_watch() {
        let Some(gateway) = WindowsNet.gateway() else {
            panic!("no default gateway to route through")
        };
        let changed = Arc::new(Notify::new());
        let watch = WindowsNet.watch(Arc::clone(&changed));
        assert!(watch.is_some(), "every registration succeeds");
        let target = "198.51.100.77";
        let added = Command::new("route")
            .args(["ADD", target, "MASK", "255.255.255.255"])
            .arg(gateway.address.to_string())
            .status()
            .is_ok_and(|s| s.success());
        if !added {
            eprintln!("skipped: `route ADD` needs an elevated session");
            return;
        }
        let woke = tokio::time::timeout(Duration::from_secs(10), changed.notified()).await;
        let _ = Command::new("route").args(["DELETE", target]).status();
        assert!(woke.is_ok(), "no wake within 10 s of a route change");
    }
}

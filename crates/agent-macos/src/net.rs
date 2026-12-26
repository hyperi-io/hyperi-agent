// Project:   hyperi-agent
// File:      crates/agent-macos/src/net.rs
// Purpose:   Network change and wake signals, and whether the path is metered, for routes
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The signals that prove location routes again, and whether the network is metered.
//!
//! Network.framework's path monitor reports each path change and whether the path is expensive
//! or constrained. The `IOKit` system power notifications report a wake from sleep. Both deliver
//! on one serial dispatch queue. macOS reports no default gateway here, so only `verified` and
//! `static` routes can be proven.

// The module is the FFI to Network.framework and IOKit, so unsafe code is its job.
#![allow(unsafe_code)]

use std::ffi::c_void;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::Duration;

use agent_core::route::{Gateway, Link, Net, Reach};
use block2::{Block, RcBlock};
use dispatch2::{DispatchQueue, DispatchRetained};
use objc2_io_kit::{
    IOAllowPowerChange, IODeregisterForSystemPower, IONotificationPort, IONotificationPortRef,
    IORegisterForSystemPower, IOServiceClose, io_connect_t, io_object_t, io_service_t,
    kIOMessageCanSystemSleep, kIOMessageSystemHasPoweredOn, kIOMessageSystemWillSleep,
};
use tokio::sync::Notify;

/// A Network.framework object, such as a path monitor or a path.
type NwObject = *mut c_void;

#[link(name = "Network", kind = "framework")]
unsafe extern "C" {
    fn nw_path_monitor_create() -> NwObject;
    fn nw_path_monitor_set_queue(monitor: NwObject, queue: &DispatchQueue);
    fn nw_path_monitor_set_update_handler(monitor: NwObject, handler: &Block<dyn Fn(NwObject)>);
    fn nw_path_monitor_start(monitor: NwObject);
    fn nw_path_monitor_cancel(monitor: NwObject);
    fn nw_path_get_status(path: NwObject) -> i32;
    fn nw_path_is_expensive(path: NwObject) -> bool;
    fn nw_path_is_constrained(path: NwObject) -> bool;
    fn nw_release(object: NwObject);
}

/// `nw_path_status_unsatisfied`: no usable route.
const PATH_UNSATISFIED: i32 = 2;

/// macOS's network facts and change signals.
#[derive(Debug, Default)]
pub struct MacosNet {
    link: Arc<Reported>,
}

/// What the path monitor last reported, `None` until it has.
#[derive(Debug, Default)]
struct Reported {
    link: Mutex<Option<Link>>,
    first: Condvar,
}

impl Reported {
    fn set(&self, link: Link) {
        *self.link.lock().unwrap_or_else(PoisonError::into_inner) = Some(link);
        self.first.notify_all();
    }
}

/// How long the first question about the network waits for the path monitor's first report, as
/// a metered network read before it looks like any other.
const FIRST_REPORT: Duration = Duration::from_secs(1);

impl Net for MacosNet {
    fn gateway(&self) -> Option<Gateway> {
        None
    }

    fn link(&self) -> Link {
        let Reported { link, first } = &*self.link;
        first
            .wait_timeout_while(
                link.lock().unwrap_or_else(PoisonError::into_inner),
                FIRST_REPORT,
                |link| link.is_none(),
            )
            .unwrap_or_else(PoisonError::into_inner)
            .0
            .unwrap_or_default()
    }

    fn watch(&self, changed: Arc<Notify>) -> Option<Box<dyn Send + Sync>> {
        match Watch::start(changed, Arc::clone(&self.link)) {
            Ok(watch) => Some(Box::new(watch)),
            Err(e) => {
                self.link.set(Link::default());
                tracing::warn!(error = %e, "no network change signal: polling the clock instead");
                None
            }
        }
    }
}

/// The path monitor and the power registration, cancelled on drop.
struct Watch {
    monitor: NwObject,
    power: Option<Power>,
    _queue: DispatchRetained<DispatchQueue>,
}

// SAFETY: the monitor is used again only to cancel and release it in drop, which
// Network.framework allows from any thread.
unsafe impl Send for Watch {}
// SAFETY: as above, and nothing reads it through a shared reference.
unsafe impl Sync for Watch {}

/// The system power registration and the port its notifications arrive on.
struct Power {
    root: io_connect_t,
    port: IONotificationPortRef,
    notifier: io_object_t,
}

// SAFETY: the port is used again only to destroy it in `stop`, which `IOKit` allows from any
// thread.
unsafe impl Send for Power {}
// SAFETY: as above, and nothing reads it through a shared reference.
unsafe impl Sync for Power {}

/// What a power notification needs: the signal to wake, and the root port sleep is
/// acknowledged on.
struct PowerContext {
    changed: Arc<Notify>,
    root: AtomicU32,
}

impl Watch {
    fn start(changed: Arc<Notify>, link: Arc<Reported>) -> Result<Self, String> {
        let queue = DispatchQueue::new("io.hyperi.agent.net", None);
        // SAFETY: the call takes no arguments and returns a retained monitor or null.
        let monitor = unsafe { nw_path_monitor_create() };
        if monitor.is_null() {
            return Err("nw_path_monitor_create failed".into());
        }
        let notify = Arc::clone(&changed);
        let handler = RcBlock::new(move |path: NwObject| {
            // SAFETY: Network.framework passes a live path for the length of the call.
            let read = unsafe { link_of(path) };
            link.set(read);
            notify.notify_one();
        });
        // SAFETY: the monitor is live, the queue outlives it in `Watch`, and the monitor copies
        // the handler block.
        unsafe {
            nw_path_monitor_set_queue(monitor, &queue);
            nw_path_monitor_set_update_handler(monitor, &handler);
            nw_path_monitor_start(monitor);
        }
        let power = match Power::start(changed, &queue) {
            Ok(power) => Some(power),
            Err(e) => {
                tracing::warn!(error = %e, "no wake signal from IOKit: watching the clock instead");
                None
            }
        };
        Ok(Self {
            monitor,
            power,
            _queue: queue,
        })
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        // SAFETY: the monitor came from nw_path_monitor_create and is released once.
        unsafe {
            nw_path_monitor_cancel(self.monitor);
            nw_release(self.monitor);
        }
        if let Some(power) = self.power.take() {
            power.stop();
        }
    }
}

impl Power {
    fn start(changed: Arc<Notify>, queue: &DispatchQueue) -> Result<Self, String> {
        // Never freed: IOKit does not say a callback has finished when the registration ends.
        let context = Box::into_raw(Box::new(PowerContext {
            changed,
            root: AtomicU32::new(0),
        }));
        let mut port: IONotificationPortRef = std::ptr::null_mut();
        let mut notifier: io_object_t = 0;
        // SAFETY: the context lives for the process, and the port and notifier are locals.
        let root = unsafe {
            IORegisterForSystemPower(
                context.cast(),
                &raw mut port,
                Some(on_power),
                &raw mut notifier,
            )
        };
        if root == 0 || port.is_null() {
            return Err("IORegisterForSystemPower failed".into());
        }
        // SAFETY: the context was leaked above, so it is live.
        unsafe { &*context }.root.store(root, Ordering::Release);
        // SAFETY: the port came from the registration, and the queue outlives it in `Watch`.
        unsafe { IONotificationPort::set_dispatch_queue(port, Some(queue)) };
        Ok(Self {
            root,
            port,
            notifier,
        })
    }

    fn stop(mut self) {
        // SAFETY: each handle came from the registration and is closed once.
        unsafe {
            IODeregisterForSystemPower(&raw mut self.notifier);
            IONotificationPort::destroy(self.port);
        }
        IOServiceClose(self.root);
    }
}

/// The facts a path reports. Network.framework reports no captive portal, so a usable path
/// reaches somewhere unknown.
///
/// # Safety
///
/// `path` must be a live `nw_path_t`.
unsafe fn link_of(path: NwObject) -> Link {
    // SAFETY: the caller passes a live path.
    let (status, expensive, constrained) = unsafe {
        (
            nw_path_get_status(path),
            nw_path_is_expensive(path),
            nw_path_is_constrained(path),
        )
    };
    Link {
        metered: Some(expensive || constrained),
        source: "NWPathMonitor",
        reach: if status == PATH_UNSATISFIED {
            Reach::None
        } else {
            Reach::Unknown
        },
    }
}

unsafe extern "C-unwind" fn on_power(
    context: *mut c_void,
    _service: io_service_t,
    message: u32,
    argument: *mut c_void,
) {
    // SAFETY: the context is the one `Power::start` leaked, so it lives for the process.
    let context = unsafe { &*context.cast::<PowerContext>() };
    if message == kIOMessageSystemHasPoweredOn {
        context.changed.notify_one();
    } else if message == kIOMessageCanSystemSleep || message == kIOMessageSystemWillSleep {
        // Sleep waits up to 30 s for this answer.
        IOAllowPowerChange(context.root.load(Ordering::Acquire), argument as isize);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_path_monitor_reports_the_path_and_wakes_the_watch() {
        let net = MacosNet::default();
        let changed = Arc::new(Notify::new());
        let watch = net.watch(Arc::clone(&changed));
        assert!(watch.is_some(), "the path monitor started");
        let woke = tokio::time::timeout(Duration::from_secs(10), changed.notified()).await;
        assert!(woke.is_ok(), "no first path within 10 s");
        let link = net.link();
        assert_eq!(link.source, "NWPathMonitor");
        assert!(link.metered.is_some(), "{link:?}");
    }

    #[test]
    fn the_first_question_waits_for_the_first_report() {
        let net = MacosNet::default();
        let reported = Arc::clone(&net.link);
        let monitor = std::thread::spawn(move || {
            std::thread::sleep(FIRST_REPORT / 10);
            reported.set(Link {
                source: "test",
                ..Link::default()
            });
        });
        assert_eq!(net.link().source, "test");
        monitor.join().unwrap();
    }

    #[test]
    fn the_power_registration_succeeds() {
        let queue = DispatchQueue::new("io.hyperi.agent.test", None);
        let power = Power::start(Arc::new(Notify::new()), &queue);
        assert!(
            power.as_ref().is_ok_and(|p| p.root != 0),
            "{:?}",
            power.as_ref().err()
        );
        if let Ok(power) = power {
            power.stop();
        }
    }
}

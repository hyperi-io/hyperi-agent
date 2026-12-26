// Project:   hyperi-agent
// File:      crates/agent-linux/src/notify.rs
// Purpose:   Tells systemd the agent is ready and still alive
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Tells systemd the agent is ready and still alive, for a `Type=notify` unit with
//! `WatchdogSec`. Outside systemd `NOTIFY_SOCKET` is unset and nothing is sent.

use std::ffi::{OsStr, OsString};
use std::io;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::{SocketAddr, UnixDatagram};
use std::time::Duration;

/// Sends `READY=1`, then `WATCHDOG=1` at half the unit's `WatchdogSec`, on the runtime it is
/// called from.
pub fn started() {
    let Some(socket) = std::env::var_os("NOTIFY_SOCKET") else {
        return;
    };
    let watchdog = std::env::var("WATCHDOG_USEC").ok();
    start(socket, ping_every(watchdog.as_deref()));
}

/// Half the `WATCHDOG_USEC` given. None when the unit has no watchdog.
fn ping_every(watchdog: Option<&str>) -> Option<Duration> {
    let half = watchdog?.parse::<u64>().ok()? / 2;
    (half > 0).then(|| Duration::from_micros(half))
}

fn start(socket: OsString, ping: Option<Duration>) {
    tell(&socket, "READY=1", "telling systemd the agent is ready");
    let Some(every) = ping else {
        return;
    };
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(every);
        loop {
            tick.tick().await;
            tell(&socket, "WATCHDOG=1", "pinging the systemd watchdog");
        }
    });
}

/// Sends `RELOADING=1`, so `systemctl reload` holds until [`reloaded`].
pub fn reloading() {
    if let Some(socket) = std::env::var_os("NOTIFY_SOCKET") {
        tell(
            &socket,
            "RELOADING=1",
            "telling systemd the agent is reloading",
        );
    }
}

/// Sends `READY=1` once a reload has finished, whether or not it took.
pub fn reloaded() {
    if let Some(socket) = std::env::var_os("NOTIFY_SOCKET") {
        tell(&socket, "READY=1", "telling systemd the reload is done");
    }
}

/// Sends `message`, and logs `what` when it fails.
fn tell(socket: &OsStr, message: &str, what: &str) {
    if let Err(e) = notify(socket, message) {
        tracing::warn!(error = %e, "{what}");
    }
}

/// Sends one message to `socket`, a path or, after `@`, an abstract socket name.
fn notify(socket: &OsStr, message: &str) -> io::Result<()> {
    let bytes = socket.as_bytes();
    let address = match bytes.strip_prefix(b"@") {
        Some(name) => SocketAddr::from_abstract_name(name)?,
        None => SocketAddr::from_pathname(socket)?,
    };
    UnixDatagram::unbound()?.send_to_addr(message.as_bytes(), &address)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn received(listener: &UnixDatagram) -> String {
        let mut buf = [0_u8; 64];
        let n = listener.recv(&mut buf).unwrap();
        String::from_utf8_lossy(&buf[..n]).into_owned()
    }

    #[test]
    fn sends_to_a_path_and_an_abstract_name() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notify");
        let listener = UnixDatagram::bind(&path).unwrap();
        notify(path.as_os_str(), "READY=1").unwrap();
        assert_eq!(received(&listener), "READY=1");

        let name = format!("hyperi-agent-test-{}", std::process::id());
        let address = SocketAddr::from_abstract_name(name.as_bytes()).unwrap();
        let listener = UnixDatagram::bind_addr(&address).unwrap();
        notify(OsStr::new(&format!("@{name}")), "WATCHDOG=1").unwrap();
        assert_eq!(received(&listener), "WATCHDOG=1");
    }

    #[test]
    fn the_watchdog_is_pinged_twice_in_each_period_and_never_without_one() {
        let cases = [
            (Some("30000000"), Some(Duration::from_secs(15))),
            (None, None),
            (Some("0"), None),
            (Some("1"), None),
            (Some("soon"), None),
        ];
        for (usec, want) in cases {
            assert_eq!(ping_every(usec), want, "{usec:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_agent_says_it_is_ready_and_pings_at_the_period_given() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notify");
        let listener = UnixDatagram::bind(&path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let begun = tokio::time::Instant::now();
        start(path.into_os_string(), Some(Duration::from_secs(15)));
        let mut told = Vec::new();
        for _ in 0..40 {
            let mut buf = [0_u8; 64];
            while let Ok(len) = listener.recv(&mut buf) {
                let text = String::from_utf8_lossy(&buf[..len]).into_owned();
                told.push((begun.elapsed().as_secs(), text));
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        let want = [
            (0, "READY=1"),
            (1, "WATCHDOG=1"),
            (15, "WATCHDOG=1"),
            (30, "WATCHDOG=1"),
        ];
        // A ping and a look can fall in the same second, in either order.
        let near = told.len() == want.len()
            && told
                .iter()
                .zip(want)
                .all(|((at, text), (due, what))| text == what && at.abs_diff(due) <= 1);
        assert!(near, "{told:?}");
    }

    #[test]
    fn a_missing_socket_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        assert!(notify(dir.path().join("none").as_os_str(), "READY=1").is_err());
    }
}

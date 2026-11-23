// Project:   hyperi-agent
// File:      crates/agent-linux/src/notify.rs
// Purpose:   Tells systemd the agent is ready and still alive
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Tells systemd the agent is ready and still alive, for a `Type=notify` unit with
//! `WatchdogSec`. Outside systemd `NOTIFY_SOCKET` is unset and nothing is sent.

use std::ffi::OsStr;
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
    tell(&socket, "READY=1", "telling systemd the agent is ready");
    let Some(every) = std::env::var("WATCHDOG_USEC")
        .ok()
        .and_then(|usec| usec.parse::<u64>().ok())
        .filter(|usec| *usec > 0)
        .map(|usec| Duration::from_micros(usec / 2))
    else {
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
    fn a_missing_socket_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        assert!(notify(dir.path().join("none").as_os_str(), "READY=1").is_err());
    }
}

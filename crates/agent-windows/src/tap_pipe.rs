// Project:   hyperi-agent
// File:      crates/agent-windows/src/tap_pipe.rs
// Purpose:   The tap's named pipe, for SYSTEM, Administrators and the agent's own account
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The tap's named pipe.
//!
//! Its DACL grants SYSTEM, Administrators and the account the agent runs as, which is
//! `NT SERVICE\HyperIAgent` under the service, and no one else. Windows checks it when a viewer
//! opens the pipe, so a refused viewer never reaches the agent. An administrator's unelevated
//! token holds Administrators for deny only, so tapping needs an elevated prompt. Remote clients
//! are rejected.

use std::ffi::c_void;
use std::io;
use std::ptr;
use std::sync::Arc;
use std::time::Duration;

use agent_core::tap::{Tap, serve_client};
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use tokio_util::sync::CancellationToken;
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};

use crate::acl;

/// The pipe `hyperi-agent tap` opens.
pub const PIPE: &str = r"\\.\pipe\hyperi-agent-tap";

/// The wait before trying again after a pipe instance could not be made.
const RETRY: Duration = Duration::from_millis(100);

/// The DACL as SDDL: no inherited entries, and full access for SYSTEM, Administrators and `own`.
fn sddl(own: &str) -> String {
    format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{own})")
}

/// One instance of the pipe `name` with the tap's DACL. With `first`, creating it fails when the
/// name is taken, so the agent never serves a pipe another process made.
fn instance(name: &str, own: &str, first: bool) -> io::Result<NamedPipeServer> {
    let sddl: Vec<u16> = sddl(own).encode_utf16().chain(Some(0)).collect();
    let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
    #[allow(unsafe_code)]
    // SAFETY: sddl is NUL-terminated, and descriptor is a local the call fills.
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &raw mut descriptor,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut attributes = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(u32::MAX),
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    };
    let mut options = ServerOptions::new();
    options
        .first_pipe_instance(first)
        .reject_remote_clients(true);
    #[allow(unsafe_code)]
    // SAFETY: attributes is a valid SECURITY_ATTRIBUTES, its descriptor freed only after the call.
    let created = unsafe {
        options.create_with_security_attributes_raw(name, (&raw mut attributes).cast::<c_void>())
    };
    #[allow(unsafe_code)]
    // SAFETY: the descriptor came from ConvertStringSecurityDescriptorToSecurityDescriptorW,
    // which says to free it so, and nothing holds it after the call above.
    unsafe {
        LocalFree(descriptor);
    }
    created
}

/// The tap pipe, its first instance waiting for a viewer.
#[derive(Debug)]
pub struct Pipe {
    name: String,
    own: String,
    waiting: NamedPipeServer,
}

impl Pipe {
    /// Creates the pipe `name`.
    ///
    /// # Errors
    ///
    /// The agent's own account could not be read, or the name is taken: another agent runs, or
    /// another process made it first.
    pub fn create(name: &str) -> io::Result<Self> {
        let own = acl::process_user().map_err(io::Error::other)?;
        let waiting = instance(name, &own, true)?;
        Ok(Self {
            name: name.to_owned(),
            own,
            waiting,
        })
    }

    /// Hands each viewer that opens the pipe to [`serve_client`] until `shutdown`.
    pub async fn serve(mut self, tap: Arc<Tap>, shutdown: CancellationToken) {
        loop {
            let connected = tokio::select! {
                () = shutdown.cancelled() => return,
                connected = self.waiting.connect() => connected,
            };
            let next = match instance(&self.name, &self.own, false) {
                Ok(next) => next,
                Err(e) => {
                    tracing::warn!(error = %e, "tap pipe: no new instance; trying again");
                    tokio::time::sleep(RETRY).await;
                    continue;
                }
            };
            let taken = std::mem::replace(&mut self.waiting, next);
            match connected {
                Ok(()) => {
                    tokio::spawn(serve_client(Arc::clone(&tap), taken, shutdown.clone()));
                }
                Err(e) => tracing::warn!(error = %e, "tap pipe: a viewer's connect failed"),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::os::windows::io::AsRawHandle;

    use agent_core::tap::{Frame, Stage};
    use serde_json::Value;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::windows::named_pipe::ClientOptions;
    use windows_sys::Win32::Security::ACL;
    use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT};
    use windows_sys::Win32::Security::DACL_SECURITY_INFORMATION;

    use super::*;

    fn unique_name(test: &str) -> String {
        format!(
            r"\\.\pipe\hyperi-agent-tap-test-{test}-{}",
            std::process::id()
        )
    }

    /// The SIDs the DACL of `server` allows anything.
    fn allowed_sids(server: &NamedPipeServer) -> BTreeSet<String> {
        let mut dacl: *mut ACL = ptr::null_mut();
        let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
        #[allow(unsafe_code)]
        // SAFETY: the handle is the live pipe's, and every out pointer is a local the call fills.
        let status = unsafe {
            GetSecurityInfo(
                server.as_raw_handle(),
                SE_KERNEL_OBJECT,
                DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                &raw mut dacl,
                ptr::null_mut(),
                &raw mut descriptor,
            )
        };
        assert_eq!(status, 0, "reading the pipe's DACL");
        assert!(!dacl.is_null(), "a null DACL lets everyone in");
        let allowed = acl::entries(dacl).unwrap();
        #[allow(unsafe_code)]
        // SAFETY: the descriptor came from GetSecurityInfo, which says to free it so.
        unsafe {
            LocalFree(descriptor);
        }
        allowed.into_iter().map(|entry| entry.sid).collect()
    }

    #[tokio::test]
    async fn only_system_administrators_and_the_agent_may_open_it() {
        let name = unique_name("dacl");
        let pipe = Pipe::create(&name).unwrap();
        let own = acl::process_user().unwrap();
        let want: BTreeSet<String> = ["S-1-5-18", "S-1-5-32-544", own.as_str()]
            .into_iter()
            .map(str::to_owned)
            .collect();
        assert_eq!(allowed_sids(&pipe.waiting), want);
        let next = instance(&name, &own, false).unwrap();
        assert_eq!(allowed_sids(&next), want, "every instance has the DACL");

        let taken = Pipe::create(&name).unwrap_err();
        assert!(
            taken.raw_os_error().is_some(),
            "a second first instance fails: {taken}"
        );
    }

    #[tokio::test]
    async fn an_administrator_taps_through_the_pipe() {
        let name = unique_name("serve");
        let tap = Arc::new(Tap::default());
        let shutdown = CancellationToken::new();
        tokio::spawn(
            Pipe::create(&name)
                .unwrap()
                .serve(Arc::clone(&tap), shutdown.clone()),
        );
        let mut lines = Vec::new();
        for _ in 0..2 {
            let mut client = ClientOptions::new().open(&name).unwrap();
            acl::check_owner(&client).unwrap();
            client.write_all(b"{\"stage\":\"before\"}\n").await.unwrap();
            let mut read = BufReader::new(client).lines();
            let first = read.next_line().await.unwrap().unwrap();
            assert_eq!(
                serde_json::from_str::<Frame<Value>>(&first).unwrap(),
                Frame::Ready
            );
            lines.push(read);
        }
        let record = agent_core::record::Record {
            id: "1".into(),
            time: None,
            collected: time::OffsetDateTime::UNIX_EPOCH,
            stamp: agent_core::record::Interned::new(agent_core::record::Stamp {
                host: agent_core::record::Host {
                    id: None,
                    name: "build1".into(),
                    os: "windows".into(),
                    via: None,
                },
                agent: agent_core::record::AgentInfo {
                    version: "0".into(),
                    id: "a".into(),
                },
                source: agent_core::record::SourceInfo {
                    kind: "test".into(),
                    name: "test".into(),
                },
            }),
            labels: agent_core::record::Interned::default(),
            threat: None,
            tags: agent_core::tags::Tags::default(),
            sequence: None,
            event: serde_json::json!({"message": "through the pipe"}),
        };
        tap.offer(Stage::After, &record);
        tap.offer(Stage::Before, &record);
        for read in &mut lines {
            let line = read.next_line().await.unwrap().unwrap();
            let Frame::Record(seen) = serde_json::from_str::<Frame<Value>>(&line).unwrap() else {
                panic!("{line}")
            };
            assert_eq!(seen["event"]["message"], "through the pipe");
        }
        shutdown.cancel();
    }
}

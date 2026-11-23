// Project:   hyperi-agent
// File:      crates/agent-core/src/tap/unix.rs
// Purpose:   The tap's Unix socket, for root and the agent's own account
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The tap's Unix socket, mode 0600 in a folder of the state directory with mode 0700.
//!
//! The file modes keep other accounts out of the folder. The peer credentials of each
//! connection decide, so a connection from anyone but root or the agent's own account is
//! refused whatever the modes are.

use std::fs::{self, DirBuilder, Permissions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tokio::net::{UnixListener, UnixStream};
use tokio_util::sync::CancellationToken;

use super::{Frame, Tap, send_line, serve_client};

/// The folder under the state directory that holds the socket.
const DIR: &str = "tap";
const SOCKET: &str = "tap.sock";
/// The wait after a failed accept, so a full file table is not spun on.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);

/// The tap socket under `state_dir`.
#[must_use]
pub fn socket_path(state_dir: &Path) -> PathBuf {
    state_dir.join(DIR).join(SOCKET)
}

/// Whether the account `peer` may tap an agent running as `agent`: root, or the same account.
#[must_use]
pub const fn admits(peer: u32, agent: u32) -> bool {
    peer == 0 || peer == agent
}

/// The bound tap socket. Dropping it removes the socket file.
#[derive(Debug)]
pub struct Listener {
    socket: UnixListener,
    path: PathBuf,
    /// The account the agent runs as, read from the socket file it made.
    agent: u32,
}

impl Listener {
    /// Binds the socket under `state_dir`, replacing one a stopped agent left behind.
    ///
    /// # Errors
    ///
    /// The folder or socket could not be made, another agent serves the socket, something
    /// other than a socket is in the way, or the folder belongs to another account.
    pub fn bind(state_dir: &Path) -> io::Result<Self> {
        let dir = state_dir.join(DIR);
        match DirBuilder::new().mode(0o700).create(&dir) {
            Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
            _ => {}
        }
        let path = dir.join(SOCKET);
        match fs::symlink_metadata(&path) {
            Ok(found) if found.file_type().is_socket() => {
                if std::os::unix::net::UnixStream::connect(&path).is_ok() {
                    return Err(io::Error::new(
                        io::ErrorKind::AddrInUse,
                        format!("another agent serves {}", path.display()),
                    ));
                }
                fs::remove_file(&path)?;
            }
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("{} is in the way and is not a socket", path.display()),
                ));
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let listener = UnixListener::bind(&path)?;
        let bound = Self {
            agent: fs::symlink_metadata(&path)?.uid(),
            socket: listener,
            path,
        };
        bound.lock_down(&dir)?;
        Ok(bound)
    }

    /// The socket file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn lock_down(&self, dir: &Path) -> io::Result<()> {
        let folder = fs::symlink_metadata(dir)?;
        if !folder.is_dir() || folder.uid() != self.agent {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "{} is not a folder of the agent's account (uid {})",
                    dir.display(),
                    self.agent
                ),
            ));
        }
        fs::set_permissions(dir, Permissions::from_mode(0o700))?;
        fs::set_permissions(&self.path, Permissions::from_mode(0o600))
    }

    /// Hands each admitted connection to [`serve_client`] until `shutdown`.
    pub async fn serve(self, tap: Arc<Tap>, shutdown: CancellationToken) {
        loop {
            let accepted = tokio::select! {
                () = shutdown.cancelled() => return,
                accepted = self.socket.accept() => accepted,
            };
            match accepted {
                Ok((stream, _)) => self.admit(stream, &tap, &shutdown),
                Err(e) => {
                    tracing::warn!(error = %e, "tap socket accept failed");
                    tokio::time::sleep(ACCEPT_BACKOFF).await;
                }
            }
        }
    }

    fn admit(&self, stream: UnixStream, tap: &Arc<Tap>, shutdown: &CancellationToken) {
        match stream.peer_cred() {
            Ok(peer) if admits(peer.uid(), self.agent) => {
                tokio::spawn(serve_client(Arc::clone(tap), stream, shutdown.clone()));
            }
            Ok(peer) => {
                tracing::warn!(
                    uid = peer.uid(),
                    pid = ?peer.pid(),
                    "tap refused an account that is neither root nor the agent's"
                );
                tokio::spawn(refuse(
                    stream,
                    "only root or the agent's own account may tap",
                ));
            }
            Err(e) => tracing::warn!(error = %e, "tap refused a peer it could not identify"),
        }
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

async fn refuse(mut stream: UnixStream, reason: &str) {
    // The viewer may have gone, and nothing else is owed to it.
    let _ = send_line(&mut stream, &Frame::<()>::Refused(reason.to_owned())).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::tests_support::record;
    use crate::tap::Stage;
    use serde_json::Value;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    #[test]
    fn root_and_the_agents_account_are_admitted_and_no_one_else() {
        // (peer uid, agent uid, admitted)
        let cases = [
            (0, 998, true),
            (998, 998, true),
            (1000, 998, false),
            (0, 0, true),
            (1000, 0, false),
            (u32::MAX, 998, false),
        ];
        for (peer, agent, admitted) in cases {
            assert_eq!(admits(peer, agent), admitted, "{peer} tapping {agent}");
        }
    }

    fn mode(path: &Path) -> u32 {
        fs::symlink_metadata(path).unwrap().mode() & 0o777
    }

    #[tokio::test]
    async fn the_socket_is_private_and_replaces_only_a_dead_one() {
        let state = tempfile::tempdir().unwrap();
        let dir = state.path().join(DIR);
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, Permissions::from_mode(0o755)).unwrap();

        let bound = Listener::bind(state.path()).unwrap();
        assert_eq!(bound.path(), socket_path(state.path()));
        assert_eq!(mode(&dir), 0o700, "a looser folder is tightened");
        assert_eq!(mode(bound.path()), 0o600);
        assert_eq!(
            bound.agent,
            fs::symlink_metadata(state.path()).unwrap().uid()
        );

        let err = Listener::bind(state.path()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AddrInUse, "{err}");

        drop(bound);
        assert!(!socket_path(state.path()).exists(), "dropping removes it");

        // A socket left by an agent that stopped without removing it.
        drop(std::os::unix::net::UnixListener::bind(socket_path(state.path())).unwrap());
        assert!(socket_path(state.path()).exists());
        drop(Listener::bind(state.path()).unwrap());

        fs::write(socket_path(state.path()), "not a socket").unwrap();
        let err = Listener::bind(state.path()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists, "{err}");
    }

    /// Connects to `bound` served on its own task, sends `request` and returns the first frame.
    async fn first_frame(
        bound: Listener,
        tap: &Arc<Tap>,
    ) -> (Frame<Value>, tokio::io::Lines<BufReader<UnixStream>>) {
        let path = bound.path().to_path_buf();
        tokio::spawn(bound.serve(Arc::clone(tap), CancellationToken::new()));
        let mut stream = UnixStream::connect(&path).await.unwrap();
        stream.write_all(b"{\"stage\":\"after\"}\n").await.unwrap();
        let mut lines = BufReader::new(stream).lines();
        let line = tokio::time::timeout(Duration::from_secs(5), lines.next_line())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        (serde_json::from_str(&line).unwrap(), lines)
    }

    #[tokio::test]
    async fn the_agents_account_taps_through_the_socket() {
        let state = tempfile::tempdir().unwrap();
        let tap = Arc::new(Tap::default());
        let (first, mut lines) = first_frame(Listener::bind(state.path()).unwrap(), &tap).await;
        assert_eq!(first, Frame::Ready);
        tap.offer(Stage::After, &record("through the socket"));
        let line = lines.next_line().await.unwrap().unwrap();
        let frame: Frame<Value> = serde_json::from_str(&line).unwrap();
        let Frame::Record(seen) = frame else {
            panic!("{line}")
        };
        assert_eq!(seen["event"]["message"], "through the socket");
    }

    /// The peer is this test's own account, so an agent running as any other account refuses
    /// it, unless the test runs as root.
    #[tokio::test]
    async fn another_account_is_refused_by_its_peer_credentials() {
        let state = tempfile::tempdir().unwrap();
        let tap = Arc::new(Tap::default());
        let mut bound = Listener::bind(state.path()).unwrap();
        let tester = bound.agent;
        bound.agent = tester.wrapping_add(1);
        let (first, _) = first_frame(bound, &tap).await;
        if admits(tester, tester.wrapping_add(1)) {
            assert_eq!(first, Frame::Ready, "root is admitted");
        } else {
            assert_eq!(
                first,
                Frame::Refused("only root or the agent's own account may tap".into())
            );
        }
    }
}

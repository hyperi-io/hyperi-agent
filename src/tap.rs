// Project:   hyperi-agent
// File:      src/tap.rs
// Purpose:   `hyperi-agent tap`, and the listener the running agent opens for it
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `hyperi-agent tap`, and the listener the running agent opens for it.

use std::borrow::Cow;
use std::fmt::Write as _;
use std::io::{self, IsTerminal as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use agent_core::platform::Platform;
use agent_core::tap::{Frame, Request, Tap};
use anyhow::{Result, anyhow, bail};
use serde_json::value::RawValue;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio_util::sync::CancellationToken;

/// Opens this OS's tap listener for the running agent. `None`, with the reason logged, when it
/// cannot open, and the agent runs on without it.
pub fn start(state_dir: &Path, shutdown: &CancellationToken) -> Option<Arc<Tap>> {
    let tap = Arc::new(Tap::default());
    match listen(state_dir, &tap, shutdown) {
        Ok(at) => {
            tracing::info!(%at, "tap open to administrators");
            Some(tap)
        }
        Err(e) => {
            tracing::warn!(error = %e, "tap not opened; the agent runs without it");
            None
        }
    }
}

#[cfg(unix)]
fn listen(state_dir: &Path, tap: &Arc<Tap>, shutdown: &CancellationToken) -> io::Result<String> {
    let listener = agent_core::tap::unix::Listener::bind(state_dir)?;
    let at = listener.path().display().to_string();
    tokio::spawn(listener.serve(Arc::clone(tap), shutdown.clone()));
    Ok(at)
}

#[cfg(windows)]
fn listen(_state_dir: &Path, tap: &Arc<Tap>, shutdown: &CancellationToken) -> io::Result<String> {
    use agent_windows::tap_pipe::{PIPE, Pipe};
    let pipe = Pipe::create(PIPE)?;
    tokio::spawn(pipe.serve(Arc::clone(tap), shutdown.clone()));
    Ok(PIPE.to_owned())
}

/// Prints the records the running agent shows for `request`, one JSON object a line, until the
/// agent stops or the output is closed.
///
/// # Errors
///
/// The agent could not be reached, refused the request, or broke the protocol.
pub async fn view(
    platform: &dyn Platform,
    config: Option<PathBuf>,
    request: &Request,
) -> Result<()> {
    #[cfg(unix)]
    {
        let path = agent_core::tap::unix::socket_path(&state_dir(platform, config));
        let stream = tokio::net::UnixStream::connect(&path)
            .await
            .map_err(|e| tap_error(&e, &path.display().to_string()))?;
        watch(stream, request).await
    }
    #[cfg(windows)]
    {
        let _ = (platform, config);
        watch(open_pipe().await?, request).await
    }
}

/// The state folder the agent runs with: its config's, else this OS's default. A config that
/// does not load gives the default and says so.
#[cfg(unix)]
fn state_dir(platform: &dyn Platform, config: Option<PathBuf>) -> PathBuf {
    use agent_core::config::AgentConfig;
    let defaults = platform.paths();
    let path = config.unwrap_or(defaults.config);
    match AgentConfig::load(&path) {
        Ok(loaded) => loaded.state_dir.unwrap_or(defaults.state),
        Err(e) => {
            eprintln!(
                "tap: {e}. Trying the agent on the default state folder, {}",
                defaults.state.display()
            );
            defaults.state
        }
    }
}

/// Opens the agent's pipe, waiting out the moment between one viewer taking the waiting
/// instance and the agent making the next. A pipe an untrusted account serves is refused.
#[cfg(windows)]
async fn open_pipe() -> Result<tokio::net::windows::named_pipe::NamedPipeClient> {
    use agent_windows::tap_pipe::PIPE;
    use tokio::net::windows::named_pipe::ClientOptions;
    /// `ERROR_PIPE_BUSY`: every instance is taken.
    const PIPE_BUSY: i32 = 231;
    for _ in 0..50 {
        match ClientOptions::new().open(PIPE) {
            Err(e) if e.raw_os_error() == Some(PIPE_BUSY) => {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            Err(e) => return Err(tap_error(&e, PIPE)),
            Ok(client) => {
                agent_windows::acl::check_owner(&client)
                    .map_err(|e| anyhow!("{PIPE} is not the agent's: {e}"))?;
                return Ok(client);
            }
        }
    }
    bail!("{PIPE} stayed busy: the agent may be stuck")
}

fn tap_error(e: &io::Error, at: &str) -> anyhow::Error {
    match e.kind() {
        io::ErrorKind::NotFound => {
            anyhow!("no tap at {at}: the agent isn't running, or tap.enabled is false")
        }
        io::ErrorKind::PermissionDenied => anyhow!(
            "{at}: permission denied. Tap as root or the agent's own account, or on Windows as an administrator from an elevated prompt"
        ),
        io::ErrorKind::ConnectionRefused => {
            anyhow!("no agent serves {at}: it has stopped, or tap.enabled is false")
        }
        _ => anyhow!("{at}: {e}"),
    }
}

/// `json` with the control characters JSON leaves as they are, U+007F to U+009F, escaped. A
/// terminal could act on them, and anyone who can write to a collected log can put them there.
fn printable(json: &str) -> Cow<'_, str> {
    let acts = |c: char| ('\u{7f}'..='\u{9f}').contains(&c);
    if !json.contains(acts) {
        return Cow::Borrowed(json);
    }
    let mut out = String::with_capacity(json.len() + 16);
    for c in json.chars() {
        if acts(c) {
            let _ = write!(out, "\\u{:04x}", u32::from(c));
        } else {
            out.push(c);
        }
    }
    Cow::Owned(out)
}

/// Sends `request` on `stream` and prints what comes back.
async fn watch<S>(stream: S, request: &Request) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let (read, mut write) = tokio::io::split(stream);
    agent_core::tap::send_line(&mut write, request).await?;
    let mut lines = BufReader::new(read).lines();
    let mut out = tokio::io::stdout();
    let terminal = io::stdout().is_terminal();
    let mut answered = false;
    while let Some(line) = lines.next_line().await? {
        match serde_json::from_str::<Frame<Box<RawValue>>>(&line)? {
            Frame::Ready => answered = true,
            Frame::Refused(reason) => bail!("the agent refused the tap: {reason}"),
            Frame::Skipped(missed) => {
                eprintln!("tap: {missed} records skipped, as the view fell behind");
            }
            Frame::Record(record) => {
                let mut text = if terminal {
                    printable(record.get()).into_owned()
                } else {
                    record.get().to_owned()
                };
                text.push('\n');
                let written = async {
                    out.write_all(text.as_bytes()).await?;
                    out.flush().await
                };
                match written.await {
                    Err(e) if e.kind() == io::ErrorKind::BrokenPipe => return Ok(()),
                    written => written?,
                }
            }
        }
    }
    if !answered {
        bail!("the agent closed the tap without answering");
    }
    eprintln!("tap: the agent closed the tap");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_terminal_gets_control_characters_escaped_and_the_same_value() {
        for (text, escapes) in [
            ("plain \u{e9} \u{4e2d}", false),
            ("hide \u{9b}2J this", true),
            ("\u{7f}\u{80}\u{9f}\u{a0}", true),
        ] {
            let json = serde_json::to_string(&serde_json::json!({ "event": text })).unwrap();
            let shown = printable(&json);
            assert_eq!(matches!(shown, Cow::Owned(_)), escapes, "{text:?}");
            assert!(!shown.contains(|c: char| ('\u{7f}'..='\u{9f}').contains(&c)));
            let back: serde_json::Value = serde_json::from_str(&shown).unwrap();
            assert_eq!(back["event"], text);
        }
    }
}

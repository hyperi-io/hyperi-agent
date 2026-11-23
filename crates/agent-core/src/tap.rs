// Project:   hyperi-agent
// File:      crates/agent-core/src/tap.rs
// Purpose:   A live view of the records in the pipeline, for a local administrator
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A live view of the records in the pipeline, for a local administrator.
//!
//! The pipeline offers each record at two points: as a source hands it over, and as it joins
//! a batch for the sink. With no viewer attached an offer is one atomic load. Viewers read
//! from a bounded broadcast channel, so one that falls behind is told how many records it
//! missed and the pipeline never waits for it.
//!
//! Each OS has its own listener, a Unix socket in [`unix`] and a named pipe in
//! `agent-windows`, and both hand an admitted connection to [`serve_client`].
//!
//! The protocol is one JSON object per line. The viewer sends a [`Request`], and the agent
//! answers with [`Frame`]s: `ready` or `refused` first, then records.

#[cfg(unix)]
pub mod unix;

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use scalo::expression::{ProfileConfig, build_context, compile_with_config};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::{Semaphore, broadcast};
use tokio_util::sync::CancellationToken;

use crate::record::Record;

/// Viewers attached at once, at most.
pub const MAX_VIEWERS: usize = 4;
/// Records a viewer may fall behind by before it misses some.
const BACKLOG: usize = 1024;
/// The longest request line read.
const REQUEST_LIMIT: u64 = 64 * 1024;
/// How long a viewer has to send its request.
const REQUEST_WAIT: Duration = Duration::from_secs(10);
/// How long one write to a viewer may block before the viewer is dropped.
const WRITE_WAIT: Duration = Duration::from_secs(10);

/// Where in the pipeline a viewer watches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    /// As a source hands the record to the pipeline.
    Before,
    /// As the record joins a batch for the sink.
    After,
}

/// What a viewer asks to see.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    /// Where to watch.
    pub stage: Stage,
    /// A CEL expression over the record's fields. Only records it matches are sent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter: Option<String>,
    /// Only records from the source of this name are sent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
}

/// One line from the agent to a viewer. `R` is the record's type as read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Frame<R> {
    /// The request was taken, and records follow.
    Ready,
    /// A record.
    Record(R),
    /// The viewer fell behind and missed this many records.
    Skipped(u64),
    /// The request was not taken, and why. The connection closes after it.
    Refused(String),
}

/// The records offered at one point, and how many viewers watch it.
#[derive(Debug)]
struct Point {
    watching: AtomicUsize,
    records: broadcast::Sender<Arc<Record>>,
}

impl Point {
    fn new() -> Self {
        Self {
            watching: AtomicUsize::new(0),
            records: broadcast::channel(BACKLOG).0,
        }
    }
}

/// The two points the pipeline offers records at, and the viewer slots.
#[derive(Debug)]
pub struct Tap {
    before: Point,
    after: Point,
    viewers: Arc<Semaphore>,
}

impl Default for Tap {
    fn default() -> Self {
        Self {
            before: Point::new(),
            after: Point::new(),
            viewers: Arc::new(Semaphore::new(MAX_VIEWERS)),
        }
    }
}

impl Tap {
    /// Sends a copy of `record` to the viewers at `stage`, if there are any.
    #[inline]
    pub fn offer(&self, stage: Stage, record: &Record) {
        let point = self.point(stage);
        if point.watching.load(Ordering::Relaxed) == 0 {
            return;
        }
        // An error means the last viewer left since the load, and the copy has nowhere to go.
        let _ = point.records.send(Arc::new(record.clone()));
    }

    const fn point(&self, stage: Stage) -> &Point {
        match stage {
            Stage::Before => &self.before,
            Stage::After => &self.after,
        }
    }

    fn watch(&self, stage: Stage) -> Watch<'_> {
        let point = self.point(stage);
        let records = point.records.subscribe();
        point.watching.fetch_add(1, Ordering::Relaxed);
        Watch { point, records }
    }
}

/// A viewer's subscription. Dropping it lets the pipeline skip the copy again.
struct Watch<'t> {
    point: &'t Point,
    records: broadcast::Receiver<Arc<Record>>,
}

impl Drop for Watch<'_> {
    fn drop(&mut self) {
        self.point.watching.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Whether a record, as its top-level JSON fields, matches a viewer's filter.
type Matcher = Box<dyn Fn(&serde_json::Map<String, serde_json::Value>) -> bool + Send + Sync>;

/// What one viewer sees.
struct View {
    source: Option<String>,
    filter: Option<Matcher>,
}

impl View {
    fn new(request: &Request) -> Result<Self, String> {
        let filter = request.filter.as_deref().map(compile).transpose()?;
        Ok(Self {
            source: request.source.clone(),
            filter,
        })
    }

    /// The `record` frame for `record`, or `None` when this view leaves it out.
    fn line(&self, record: &Record) -> Option<Vec<u8>> {
        if self
            .source
            .as_deref()
            .is_some_and(|name| name != record.source.name)
        {
            return None;
        }
        if let Some(filter) = &self.filter {
            let serde_json::Value::Object(fields) = serde_json::to_value(record).ok()? else {
                return None;
            };
            if !filter(&fields) {
                return None;
            }
        }
        let json = serde_json::to_vec(record).ok()?;
        let mut line = Vec::with_capacity(json.len() + 12);
        line.extend_from_slice(b"{\"record\":");
        line.extend_from_slice(&json);
        line.extend_from_slice(b"}\n");
        Some(line)
    }
}

/// `expression` compiled by scalo's CEL profile with regex, iteration and time allowed: only an
/// administrator attaches a view, and one that falls behind misses records rather than holding
/// the pipeline. Each top-level field of the record is a variable, so `event.message` reaches
/// into the event. An expression that errors on a record, such as one naming a field the record
/// lacks, does not match it.
fn compile(expression: &str) -> Result<Matcher, String> {
    let profile = ProfileConfig {
        allow_regex: true,
        allow_iteration: true,
        allow_time: true,
    };
    let program = compile_with_config(expression, &profile).map_err(|e| format!("filter: {e}"))?;
    Ok(Box::new(move |fields| {
        build_context(fields).is_ok_and(|context| {
            program
                .execute(&context)
                .is_ok_and(|matched| matched == true.into())
        })
    }))
}

/// Serves one admitted viewer on `stream` until it hangs up, a write to it stalls, or
/// `shutdown`.
pub async fn serve_client<S>(tap: Arc<Tap>, stream: S, shutdown: CancellationToken)
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let (read, mut write) = tokio::io::split(stream);
    let served = tokio::select! {
        () = shutdown.cancelled() => Ok(()),
        served = serve(&tap, read, &mut write) => served,
    };
    if let Err(e) = served {
        tracing::debug!(error = %e, "tap viewer dropped");
    }
}

async fn serve<R, W>(tap: &Tap, read: R, write: &mut W) -> io::Result<()>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    let Ok(_slot) = Arc::clone(&tap.viewers).try_acquire_owned() else {
        let reason = format!("{MAX_VIEWERS} viewers are attached already");
        return send_line(write, &Frame::<()>::Refused(reason)).await;
    };
    let mut reader = BufReader::new(read);
    let request = match read_request(&mut reader).await {
        Ok(request) => request,
        Err(reason) => return send_line(write, &Frame::<()>::Refused(reason)).await,
    };
    let view = match View::new(&request) {
        Ok(view) => view,
        Err(reason) => return send_line(write, &Frame::<()>::Refused(reason)).await,
    };
    let mut watch = tap.watch(request.stage);
    tracing::info!(
        stage = ?request.stage,
        filter = request.filter.as_deref().unwrap_or_default(),
        source = request.source.as_deref().unwrap_or_default(),
        "tap viewer attached"
    );
    send_line(write, &Frame::<()>::Ready).await?;
    let mut ignored = [0_u8; 256];
    loop {
        tokio::select! {
            received = watch.records.recv() => match received {
                Ok(record) => {
                    if let Some(line) = view.line(&record) {
                        send(write, &line).await?;
                    }
                }
                Err(broadcast::error::RecvError::Lagged(missed)) => {
                    send_line(write, &Frame::<()>::Skipped(missed)).await?;
                }
                Err(broadcast::error::RecvError::Closed) => return Ok(()),
            },
            // A viewer sends nothing after its request, so a read only ends when it hangs up.
            read = reader.read(&mut ignored) => {
                if read? == 0 {
                    return Ok(());
                }
            }
        }
    }
}

async fn read_request<R>(reader: &mut BufReader<R>) -> Result<Request, String>
where
    R: AsyncRead + Unpin + Send,
{
    let mut line = String::new();
    let read = tokio::time::timeout(
        REQUEST_WAIT,
        reader.take(REQUEST_LIMIT).read_line(&mut line),
    )
    .await
    .map_err(|_| "no request within 10 seconds".to_owned())?
    .map_err(|e| format!("reading the request: {e}"))?;
    if read == 0 || !line.ends_with('\n') {
        return Err("the request is not one line of JSON".into());
    }
    serde_json::from_str(&line).map_err(|e| format!("the request: {e}"))
}

/// Writes `value` as one line of JSON: a viewer's [`Request`], or the agent's [`Frame`].
///
/// # Errors
///
/// The write failed, or did not finish within 10 seconds.
pub async fn send_line<W, T>(write: &mut W, value: &T) -> io::Result<()>
where
    W: AsyncWrite + Unpin + Send,
    T: Serialize + Sync,
{
    let mut line = serde_json::to_vec(value)?;
    line.push(b'\n');
    send(write, &line).await
}

async fn send<W>(write: &mut W, line: &[u8]) -> io::Result<()>
where
    W: AsyncWrite + Unpin + Send,
{
    tokio::time::timeout(WRITE_WAIT, async {
        write.write_all(line).await?;
        write.flush().await
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "the viewer stopped reading"))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::tests_support::record;
    use serde_json::{Value, json};
    use tokio::io::DuplexStream;

    /// A viewer attached to `tap` through an in-memory pipe of `buffer` bytes, its first frame
    /// read.
    async fn attach(
        tap: &Arc<Tap>,
        request: &Value,
        buffer: usize,
    ) -> (tokio::io::Lines<BufReader<DuplexStream>>, Frame<Value>) {
        let (mut viewer, agent) = tokio::io::duplex(buffer);
        tokio::spawn(serve_client(
            Arc::clone(tap),
            agent,
            CancellationToken::new(),
        ));
        viewer
            .write_all(format!("{request}\n").as_bytes())
            .await
            .unwrap();
        let mut lines = BufReader::new(viewer).lines();
        let first = next(&mut lines, "the first frame").await;
        (lines, first)
    }

    async fn next(
        lines: &mut tokio::io::Lines<BufReader<DuplexStream>>,
        waiting_for: &str,
    ) -> Frame<Value> {
        let line = tokio::time::timeout(Duration::from_secs(5), lines.next_line())
            .await
            .unwrap_or_else(|_| panic!("no frame while waiting for {waiting_for}"))
            .unwrap()
            .unwrap();
        serde_json::from_str(&line).unwrap()
    }

    fn message(frame: &Frame<Value>) -> &str {
        match frame {
            Frame::Record(record) => record["event"]["message"].as_str().unwrap(),
            other => panic!("not a record: {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_viewer_sees_its_stage_through_its_filter_and_source() {
        let tap = Arc::new(Tap::default());
        tap.offer(Stage::After, &record("before anyone watched"));
        // (request, the first messages it sees of b1 before, a1 a2 after, a3 after from `other`)
        let cases = [
            (json!({"stage": "after"}), vec!["a1", "a2"]),
            (json!({"stage": "before"}), vec!["b1"]),
            (
                json!({"stage": "after", "filter": r#"event.message == "a2""#}),
                vec!["a2"],
            ),
            (
                json!({"stage": "after", "filter": r#"event.message.matches("^a")"#}),
                vec!["a1", "a2"],
            ),
            (
                json!({"stage": "after", "filter": r#"source.name == "other" && event.message.startsWith("a")"#}),
                vec!["a3"],
            ),
            (json!({"stage": "after", "source": "other"}), vec!["a3"]),
        ];
        for (request, want) in cases {
            let (mut lines, first) = attach(&tap, &request, 1 << 16).await;
            assert_eq!(first, Frame::Ready, "{request}");
            tap.offer(Stage::Before, &record("b1"));
            tap.offer(Stage::After, &record("a1"));
            tap.offer(Stage::After, &record("a2"));
            let mut other = record("a3");
            other.source.name = "other".into();
            tap.offer(Stage::After, &other);
            for expected in want {
                let frame = next(&mut lines, &format!("{expected} for {request}")).await;
                assert_eq!(message(&frame), expected, "{request}");
            }
            drop(lines);
            let stage = serde_json::from_value(request["stage"].clone()).unwrap();
            let gone = async {
                while tap.point(stage).watching.load(Ordering::Relaxed) > 0 {
                    tokio::task::yield_now().await;
                }
            };
            tokio::time::timeout(Duration::from_secs(5), gone)
                .await
                .expect("a viewer that hangs up stops the copies");
        }
    }

    #[tokio::test]
    async fn a_bad_request_is_refused_with_its_reason() {
        let tap = Arc::new(Tap::default());
        // (request, part of the reason)
        let cases = [
            (json!({"stage": "sideways"}), "unknown variant"),
            (json!({"stage": "after", "extra": 1}), "unknown field"),
            (
                json!({"stage": "after", "filter": "event.message =="}),
                "filter",
            ),
        ];
        for (request, reason) in cases {
            let (_, first) = attach(&tap, &request, 1 << 16).await;
            match first {
                Frame::Refused(said) => assert!(said.contains(reason), "{request}: {said}"),
                other => panic!("{request}: {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn a_viewer_that_falls_behind_is_told_what_it_missed() {
        let tap = Arc::new(Tap::default());
        // Room for less than one record line, so the agent's side waits on the viewer.
        let (mut lines, first) = attach(&tap, &json!({"stage": "after"}), 64).await;
        assert_eq!(first, Frame::Ready);
        let offered = BACKLOG + 100;
        for n in 0..offered {
            tap.offer(Stage::After, &record(&n.to_string()));
        }
        let mut seen = 0_u64;
        let mut skipped = 0_u64;
        while seen + skipped < offered as u64 {
            match next(&mut lines, "the rest of the backlog").await {
                Frame::Record(_) => seen += 1,
                Frame::Skipped(n) => skipped += n,
                other => panic!("{other:?}"),
            }
        }
        assert!(skipped >= 100, "skipped {skipped}");
    }

    #[tokio::test]
    async fn viewers_past_the_limit_are_refused_until_one_leaves() {
        let tap = Arc::new(Tap::default());
        let request = json!({"stage": "after"});
        let mut held = Vec::new();
        for _ in 0..MAX_VIEWERS {
            let (lines, first) = attach(&tap, &request, 1 << 16).await;
            assert_eq!(first, Frame::Ready);
            held.push(lines);
        }
        let (_, first) = attach(&tap, &request, 1 << 16).await;
        assert!(matches!(first, Frame::Refused(_)), "{first:?}");

        assert_eq!(held.len(), MAX_VIEWERS);
        held.pop();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let (_, first) = attach(&tap, &request, 1 << 16).await;
            if first == Frame::Ready {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "the slot never came back"
            );
            tokio::task::yield_now().await;
        }
    }
}

// Project:   hyperi-agent
// File:      crates/agent-core/tests/common/receiver.rs
// Purpose:   A real HTTP intake on a loopback port, answering by a test's rule
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A real HTTP intake on a loopback port. Each test sets the rule that answers a batch, so
//! the sink meets the statuses a receiver gives under load or misconfiguration.

use std::io::Read;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agent_core::record::Record;
use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use flate2::read::GzDecoder;
use tokio::net::TcpListener;

/// What the receiver answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    Status(u16),
    StatusRetryAfter(u16, u64),
    /// Never answers.
    Hang,
}

type Rule = Box<dyn Fn(&[Record]) -> Answer + Send + Sync>;

#[derive(Default)]
struct Shared {
    rule: Mutex<Option<Rule>>,
    stored: Mutex<Vec<Record>>,
    requests: Mutex<Vec<RequestSeen>>,
}

/// What one request carried.
#[derive(Debug, Clone)]
pub struct RequestSeen {
    pub records: usize,
    pub content_type: String,
    pub gzip: bool,
    pub authorization: Option<String>,
    pub tenant: Option<String>,
    /// `object`, `array` or `lines`.
    pub shape: &'static str,
}

#[derive(Clone)]
pub struct Receiver {
    pub url: String,
    shared: Arc<Shared>,
}

impl Receiver {
    /// Starts on a free loopback port, storing everything with 200.
    pub async fn start() -> Self {
        let shared = Arc::new(Shared::default());
        let app = Router::new()
            .route("/ingest", post(ingest))
            .with_state(Arc::clone(&shared));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/ingest", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Self { url, shared }
    }

    /// Answers each batch by `rule`. Records are stored only on a 2xx.
    pub fn answer(&self, rule: impl Fn(&[Record]) -> Answer + Send + Sync + 'static) {
        *self.shared.rule.lock().unwrap() = Some(Box::new(rule));
    }

    pub fn stored(&self) -> Vec<Record> {
        self.shared.stored.lock().unwrap().clone()
    }

    pub fn requests(&self) -> Vec<RequestSeen> {
        self.shared.requests.lock().unwrap().clone()
    }
}

async fn ingest(State(shared): State<Arc<Shared>>, headers: HeaderMap, body: Bytes) -> Response {
    let gzip = headers.get("content-encoding").is_some_and(|v| v == "gzip");
    let mut raw = Vec::new();
    if gzip {
        GzDecoder::new(body.as_ref()).read_to_end(&mut raw).unwrap();
    } else {
        raw = body.to_vec();
    }
    let content_type = header(&headers, "content-type").unwrap_or_default();
    let (shape, records): (_, Vec<Record>) = if content_type == "application/x-ndjson" {
        let lines = raw
            .split(|b| *b == b'\n')
            .filter(|l| !l.is_empty())
            .map(|l| serde_json::from_slice(l).unwrap());
        ("lines", lines.collect())
    } else {
        let value: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        let shape = if value.is_array() { "array" } else { "object" };
        let list = value.get("events").cloned().unwrap_or(value);
        (shape, serde_json::from_value(list).unwrap())
    };
    shared.requests.lock().unwrap().push(RequestSeen {
        records: records.len(),
        content_type,
        gzip,
        authorization: header(&headers, "authorization"),
        tenant: header(&headers, "x-tenant"),
        shape,
    });

    let answer = shared
        .rule
        .lock()
        .unwrap()
        .as_ref()
        .map_or(Answer::Status(200), |rule| rule(&records));
    let (status, retry_after) = match answer {
        Answer::Status(code) => (code, None),
        Answer::StatusRetryAfter(code, secs) => (code, Some(secs)),
        Answer::Hang => {
            tokio::time::sleep(Duration::from_secs(3600)).await;
            (200, None)
        }
    };
    if (200..300).contains(&status) {
        shared.stored.lock().unwrap().extend(records);
    }
    let mut response = StatusCode::from_u16(status).unwrap().into_response();
    if let Some(secs) = retry_after {
        response.headers_mut().insert(
            "retry-after",
            HeaderValue::from_str(&secs.to_string()).unwrap(),
        );
    }
    response
}

fn header(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
}

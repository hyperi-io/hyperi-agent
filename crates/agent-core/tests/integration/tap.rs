// Project:   hyperi-agent
// File:      crates/agent-core/tests/integration/tap.rs
// Purpose:   Tailed records reach tap viewers at both points of the pipeline
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use std::sync::Arc;

use agent_core::config::FilterSection;
use agent_core::file_sink::{FileSink, NdjsonFile, Rotation};
use agent_core::filter::RecordFilter;
use agent_core::pipeline::PipelineConfig;
use agent_core::tap::{Frame, Tap, serve_client};
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio_util::sync::CancellationToken;

use crate::common::{Fixture, WAIT, append, lines, pipeline_config};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_line_the_sinks_filter_drops_reaches_the_viewer_before_it_alone() {
    let fixture = Fixture::new();
    let tap = Arc::new(Tap::default());
    let mut viewers = Vec::new();
    for stage in ["before", "after"] {
        let (mut viewer, agent) = tokio::io::duplex(1 << 16);
        tokio::spawn(serve_client(
            Arc::clone(&tap),
            agent,
            CancellationToken::new(),
        ));
        let request = format!("{{\"stage\":\"{stage}\",\"source\":\"logs\"}}\n");
        viewer.write_all(request.as_bytes()).await.unwrap();
        let mut read = BufReader::new(viewer).lines();
        let first = read.next_line().await.unwrap().unwrap();
        assert_eq!(
            serde_json::from_str::<Frame<Value>>(&first).unwrap(),
            Frame::Ready
        );
        viewers.push((stage, read));
    }
    let sink = FileSink::new(NdjsonFile::new(
        fixture.out(),
        Rotation {
            max_bytes: u64::MAX,
            keep: 1,
        },
    ));
    let drop = FilterSection::drop(r#"event.message == "t-00002""#);
    let config = PipelineConfig {
        tap: Some(Arc::clone(&tap)),
        sink_filter: RecordFilter::new(&[drop], false, Arc::new(|| {})).unwrap(),
        ..pipeline_config()
    };
    let running = fixture.start_with(fixture.tail_config("*.log"), Arc::new(sink), config);
    let written = lines("t", 0..5);
    append(&fixture.log("app.log"), &written);

    let mut sent = written.clone();
    sent.retain(|line| line != "t-00002");
    assert_eq!(sent.len(), 4);
    for (stage, read) in &mut viewers {
        let want = if *stage == "before" { &written } else { &sent };
        let mut seen = Vec::new();
        while seen.len() < want.len() {
            let line = tokio::time::timeout(WAIT, read.next_line())
                .await
                .unwrap_or_else(|_| panic!("{stage}: saw only {seen:?}"))
                .unwrap()
                .unwrap();
            if let Frame::Record(record) = serde_json::from_str::<Frame<Value>>(&line).unwrap() {
                seen.push(record["event"]["message"].as_str().unwrap().to_owned());
            }
        }
        assert_eq!(seen, *want, "{stage}");
    }
    running.stop().await;
}

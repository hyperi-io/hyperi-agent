// Project:   hyperi-agent
// File:      crates/agent-core/tests/integration/agent_metrics.rs
// Purpose:   The agent's counts and send times reach the metrics facade as records flow
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use std::sync::Arc;
use std::time::Duration;

use agent_core::file_sink::{FileSink, NdjsonFile, Rotation};
use agent_core::file_tail::FileTailSource;
use agent_core::metrics::record_agent;
use agent_core::pipeline::{PipelineConfig, PipelineStats};
use metrics_util::debugging::{DebugValue, DebuggingRecorder};

use crate::common::{Fixture, append, eventually, lines, pipeline_config, regex};

/// A recorded series: its name, its attributes and its value.
type Series = (String, Vec<(String, String)>, DebugValue);

/// A recorded value: a counter's total, or how many values a histogram holds.
fn value_of(series: &[Series], name: &str, label: (&str, &str)) -> Option<u64> {
    let (_, _, value) = series.iter().find(|(n, labels, _)| {
        n == name
            && labels
                .iter()
                .any(|(k, v)| (k.as_str(), v.as_str()) == label)
    })?;
    match value {
        DebugValue::Counter(n) => Some(*n),
        DebugValue::Histogram(h) => u64::try_from(h.len()).ok(),
        DebugValue::Gauge(_) => None,
    }
}

#[test]
fn records_through_a_pipeline_move_the_agent_series_and_time_each_send() {
    let recorder = DebuggingRecorder::new();
    let snapshotter = recorder.snapshotter();
    // One thread runs the pipeline's tasks, so the recorder set on it sees every send.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    metrics::with_local_recorder(&recorder, || {
        runtime.block_on(async {
            let fixture = Fixture::new();
            let mut tail = fixture.tail_config("*.log");
            tail.exclude = vec![regex("^skip-")];
            let mut written = lines("keep", 0..9);
            written.extend(lines("skip", 0..4));
            append(&fixture.log("app.log"), &written);

            let stats = Arc::new(PipelineStats::default());
            let sink = FileSink::new(NdjsonFile::new(
                fixture.out(),
                Rotation {
                    max_bytes: u64::MAX,
                    keep: 1,
                },
            ));
            let config = PipelineConfig {
                transport: "file",
                ..pipeline_config()
            };
            let running = fixture.start_counting(
                vec![Arc::new(FileTailSource::new(tail))],
                Arc::new(sink),
                config,
                Arc::clone(&stats),
            );
            let read = || stats.sources.find("logs").map(|s| s.snapshot("logs").read);
            assert!(
                eventually(Duration::from_secs(10), || {
                    stats.snapshot().delivered == 9 && read() == Some(13)
                })
                .await,
                "delivered {}, read {:?}",
                stats.snapshot().delivered,
                read()
            );
            record_agent(&stats, "file");
            running.stop().await;
        });
    });

    let series: Vec<Series> = snapshotter
        .snapshot()
        .into_vec()
        .into_iter()
        .map(|(key, _, _, value)| {
            let (_, key) = key.into_parts();
            let labels = key
                .labels()
                .map(|l| (l.key().to_owned(), l.value().to_owned()))
                .collect();
            (key.name().to_owned(), labels, value)
        })
        .collect();
    let cases = [
        ("records_received_total", ("source", "logs"), 13),
        ("records_filtered_total", ("source", "logs"), 4),
        ("records_delivered_total", ("transport", "file"), 9),
        ("records_dlq_total", ("transport", "file"), 0),
        ("agent_sink_filtered_total", ("transport", "file"), 0),
    ];
    for (name, label, want) in cases {
        assert_eq!(value_of(&series, name, label), Some(want), "{name}");
    }
    // The start record and at least one batch were each timed.
    let sends = value_of(
        &series,
        "transport_send_duration_seconds",
        ("transport", "file"),
    );
    assert!(sends >= Some(2), "send times recorded: {sends:?}");
}

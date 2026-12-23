// Project:   hyperi-agent
// File:      benches/instr/w1.rs
// Purpose:   W1, the file tail: a file's bytes read into records
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! - `copy_b64`: the file's bytes copied, the control arm.
//! - `split_b64`: the bytes split into lines.
//! - `read_b64`: one poll's read, from the file to the envelopes the pipeline takes.

use agent_core::bench::OneFile;
use agent_core::record::{AgentInfo, Host};
use bench_harness::Arm;

use crate::arms::arm;
use crate::digests::LINES;
use crate::records::{B, Digest, lines, message, outcome, path};

const FIXTURE: &str = "lines.txt";

fn one_file() -> OneFile {
    let host = Host {
        id: None,
        name: "web-01".into(),
        os: "linux".into(),
        via: None,
    };
    let agent = AgentInfo {
        version: "0.0.0".into(),
        id: "bench".into(),
    };
    OneFile::new(&path(FIXTURE), host, agent, B).expect("the fixture is tracked")
}

/// W1's arms.
pub fn arms() -> Vec<Arm> {
    vec![
        arm("W1", "copy_b64", LINES, || {
            let mut at = 0;
            let mut spans = Vec::new();
            for line in lines(FIXTURE) {
                spans.push(at..at + line.len());
                at += line.len() + 1;
            }
            let chunk = bench_harness::fixture(FIXTURE);
            Box::new(move |_| {
                let copy = chunk.clone();
                let mut digest = Digest::new();
                for span in &spans {
                    digest.add(outcome(&copy[span.clone()]));
                }
                (digest.0, spans.len() as u64)
            })
        }),
        arm("W1", "split_b64", LINES, || {
            lines(FIXTURE);
            let chunk = bench_harness::fixture(FIXTURE);
            let mut file = one_file();
            Box::new(move |_| {
                let (mut digest, mut count) = (Digest::new(), 0);
                file.split(&chunk, |line| {
                    digest.add(outcome(line));
                    count += 1;
                });
                (digest.0, count)
            })
        }),
        arm("W1", "read_b64", LINES, || {
            let want = lines(FIXTURE);
            let mut file = one_file();
            let mut read = Vec::new();
            file.read(|record| read.push(message(record).to_vec()));
            assert_eq!(read, want, "the read gives the file's lines");
            Box::new(move |_| {
                let (mut digest, mut count) = (Digest::new(), 0);
                file.read(|record| {
                    digest.add(outcome(message(record)));
                    count += 1;
                });
                (digest.0, count)
            })
        }),
    ]
}

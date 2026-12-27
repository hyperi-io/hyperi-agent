// Project:   hyperi-agent
// File:      benches/instr/w3.rs
// Purpose:   W3, the filter rules a config adds
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! - `copy_b64`: the batch cloned, the control arm and the first step of the others.
//! - `drop_b64`: then one drop rule on the level.
//! - `mask_b64`: one mask rule on the message instead, an A/B against `drop_b64`.
//! - `label_b64`: the built-in ATT&CK rules instead, which find nothing in these lines.
//! - `label_sudo_b64`: the same rules on lines rewritten as sudo's, every one labelled.
//! - `label_site_b64`: the built-in rules and 100 of a site's own, which find nothing either.

use std::sync::Arc;

use agent_core::attack::Tables;
use agent_core::config::{FilterActionSection, FilterSection};
use agent_core::filter::RecordFilter;
use agent_core::record::Record;
use bench_harness::BatchIteration;

use crate::arms::Row;
use crate::digests::{KEPT, LABELLED, MASKED, MESSAGES};
use crate::records::{B, Digest, check, copy, digest, message, outcome, records};

/// `filter` over `batch`. Every record is judged, so every one counts, kept or dropped.
fn judge(
    filter: Result<Option<Arc<RecordFilter>>, String>,
    batch: Vec<Record>,
) -> impl Fn() -> Vec<Record> {
    let filter = filter
        .expect("the rules compile")
        .expect("the filter has something to do");
    move || {
        let mut copy = batch.clone();
        copy.retain_mut(|record| filter.apply(record));
        copy
    }
}

fn filter(rule: &FilterSection, want: &str) -> BatchIteration {
    let rules = std::slice::from_ref(rule);
    let run = judge(RecordFilter::new(rules, false, Arc::new(|| {})), records());
    check(&run(), want);
    Box::new(move |_| (digest(&run()), B as u64))
}

/// 100 rules of a site's own, half on a field's whole value and half on text in the message.
fn site_rules() -> Vec<FilterSection> {
    (0..50)
        .flat_map(|n| {
            [
                format!(r#"event.level == "level{n}""#),
                format!(r#"event.message.contains("tool-{n} ")"#),
            ]
        })
        .map(|expression| FilterSection {
            action: FilterActionSection::Label,
            techniques: vec!["T1053.003".into()],
            ..FilterSection::drop(expression)
        })
        .collect()
}

fn label(batch: Vec<Record>, rules: &[FilterSection]) -> BatchIteration {
    let tables = Arc::new(Tables::builtin());
    let on_drop = Arc::new(|| {});
    let run = judge(
        RecordFilter::with_labels(rules, false, on_drop, None, Some(&tables)),
        batch,
    );
    Box::new(move |_| (labelled(&run()), B as u64))
}

/// The fixture's records, each one's line rewritten as a command sudo ran.
fn sudo_records() -> Vec<Record> {
    let mut batch = records();
    for record in &mut batch {
        let line = record.event["message"].as_str().expect("a message");
        let line = line
            .replace(" app[", " sudo[")
            .replace("request_id=", "USER=root ; COMMAND=");
        record.event["message"] = line.into();
    }
    batch
}

/// The digest of the records' messages, each followed by every byte of the ids it is labelled with.
fn labelled(records: &[Record]) -> u64 {
    let mut digest = Digest::new();
    for record in records {
        digest.add(outcome(message(record)));
        if let Some(threat) = &record.threat {
            let technique = &threat.technique;
            for id in technique.id.iter().chain(&technique.subtechnique.id) {
                id.bytes().for_each(|byte| digest.add(byte.into()));
            }
        }
    }
    digest.0
}

/// W3's arms.
pub fn rows() -> Vec<Row> {
    vec![
        Row::new("W3", "copy_b64", MESSAGES, copy),
        Row::new("W3", "drop_b64", KEPT, || {
            filter(
                &FilterSection::drop(r#"event.level == "debug""#),
                "kept.txt",
            )
        }),
        Row::new("W3", "mask_b64", MASKED, || {
            let rule = FilterSection {
                action: FilterActionSection::Mask,
                field: Some("event.message".into()),
                pattern: Some("request_id=[0-9a-f]+".into()),
                replace: Some("request_id=***".into()),
                ..FilterSection::drop(r#"source.name == "logs""#)
            };
            filter(&rule, "masked.txt")
        }),
        Row::new("W3", "label_b64", MESSAGES, || label(records(), &[])),
        Row::new("W3", "label_sudo_b64", LABELLED, || {
            label(sudo_records(), &[])
        }),
        Row::new("W3", "label_site_b64", MESSAGES, || {
            label(records(), &site_rules())
        }),
    ]
}

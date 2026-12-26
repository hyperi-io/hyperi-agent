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

use agent_core::attack::Labeller;
use agent_core::config::{AttackRuleSection, FilterActionSection, FilterSection};
use agent_core::filter::RecordFilter;
use agent_core::record::Record;
use bench_harness::{Arm, BatchIteration};

use crate::arms::arm;
use crate::digests::{KEPT, LABELLED, MASKED, MESSAGES};
use crate::records::{Digest, copy, digest, message, outcome, records};

fn filter(rule: &FilterSection) -> BatchIteration {
    let rules = std::slice::from_ref(rule);
    let filter = RecordFilter::new(rules, false, Arc::new(|| {})).expect("the rule compiles");
    judge(filter, records(), digest)
}

/// 100 rules of a site's own, half on a field's whole value and half on text in the message.
fn site_rules() -> Vec<AttackRuleSection> {
    (0..50)
        .flat_map(|n| {
            [
                format!(r#"event.level == "level{n}""#),
                format!(r#"event.message.contains("tool-{n} ")"#),
            ]
        })
        .map(|expression| AttackRuleSection {
            expression,
            techniques: vec!["T1053.003".into()],
        })
        .collect()
}

fn label(batch: Vec<Record>, rules: &[AttackRuleSection]) -> BatchIteration {
    let labeller = Arc::new(Labeller::new(rules, false).expect("the rules load"));
    let filter = RecordFilter::with_labels(&[], false, Arc::new(|| {}), None, Some(labeller));
    judge(filter.expect("the filter builds"), batch, labelled)
}

/// The fixture's records, each one's line rewritten as a command sudo ran.
fn sudo_records() -> Vec<Record> {
    let mut batch = records();
    for record in &mut batch {
        let line = record.event["message"].as_str().expect("a message");
        let line = line
            .replace(" app[", " sudo[")
            .replace("request_id=", "COMMAND=");
        record.event["message"] = line.into();
    }
    batch
}

/// The digest of the records' messages, each followed by the ids it is labelled with.
fn labelled(records: &[Record]) -> u64 {
    let mut digest = Digest::new();
    for record in records {
        digest.add(outcome(message(record)));
        if let Some(threat) = &record.threat {
            let technique = &threat.technique;
            for id in technique.id.iter().chain(&technique.subtechnique.id) {
                digest.add(outcome(id.as_bytes()));
            }
        }
    }
    digest.0
}

/// `filter` over `batch`. Every record is judged, so every one counts, kept or dropped.
fn judge(
    filter: Option<Arc<RecordFilter>>,
    batch: Vec<Record>,
    digest: fn(&[Record]) -> u64,
) -> BatchIteration {
    let filter = filter.expect("the filter has something to do");
    Box::new(move |_| {
        let mut copy = batch.clone();
        let judged = copy.len() as u64;
        copy.retain_mut(|record| filter.apply(record));
        (digest(&copy), judged)
    })
}

/// W3's arms.
pub fn arms() -> Vec<Arm> {
    vec![
        arm("W3", "copy_b64", MESSAGES, copy),
        arm("W3", "drop_b64", KEPT, || {
            filter(&FilterSection::drop(r#"event.level == "debug""#))
        }),
        arm("W3", "mask_b64", MASKED, || {
            filter(&FilterSection {
                action: FilterActionSection::Mask,
                field: Some("event.message".into()),
                pattern: Some("request_id=[0-9a-f]+".into()),
                replace: Some("request_id=***".into()),
                ..FilterSection::drop(r#"source.name == "logs""#)
            })
        }),
        arm("W3", "label_b64", MESSAGES, || label(records(), &[])),
        arm("W3", "label_sudo_b64", LABELLED, || {
            label(sudo_records(), &[])
        }),
        arm("W3", "label_site_b64", MESSAGES, || {
            label(records(), &site_rules())
        }),
    ]
}

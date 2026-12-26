// Project:   hyperi-agent
// File:      benches/instr/arms.rs
// Purpose:   The workloads, and the iterations each arm counts
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use bench_harness::{Arm, BatchIteration, Workload, row_id};

use crate::records::B;
use crate::{w1, w2, w3, w4};

/// Row id and iterations of every arm, each about 8 s on a build host so a faster bench host still
/// passes 4 s. Changing one makes a new baseline for it.
const SIZES: [(&str, usize); 16] = [
    ("W1/copy_b64", 800_000),
    ("W1/split_b64", 400_000),
    ("W1/read_b64", 40_000),
    ("W2/copy_b64", 400_000),
    ("W2/secrets_b64", 17_000),
    ("W2/default_b64", 12_000),
    ("W3/copy_b64", 400_000),
    ("W3/drop_b64", 70_000),
    ("W3/mask_b64", 45_000),
    ("W3/label_b64", 250_000),
    ("W3/label_sudo_b64", 150_000),
    ("W3/label_site_b64", 20_000),
    ("W4/copy_b64", 400_000),
    ("W4/json_b64", 160_000),
    ("W4/http_b64", 120_000),
    ("W4/otlp_b64", 125_000),
];

/// Each workload, the bench function that runs it, and its arms.
pub fn workloads() -> Vec<Workload<'static>> {
    vec![
        ("W1", "tail", w1::arms()),
        ("W2", "scrub", w2::arms()),
        ("W3", "filter", w3::arms()),
        ("W4", "encode", w4::arms()),
    ]
}

/// The arm `name` of `workload`: one batch of the fixture an iteration, on one thread with no
/// timer or retry, returning `digest`.
pub fn arm(
    workload: &str,
    name: &'static str,
    digest: u64,
    setup: impl Fn() -> BatchIteration + 'static,
) -> Arm {
    let id = row_id(workload, name);
    let n = SIZES.iter().find(|(have, _)| *have == id).map(|&(_, n)| n);
    let n = n.unwrap_or_else(|| panic!("{id} has no iteration count in arms.rs"));
    let arm = Arm::batch(name, n, B, setup)
        .expect(digest)
        .interference_sensitive(false);
    if name == "copy_b64" {
        arm.control()
    } else {
        arm
    }
}

/// Every entry of the size table names one arm, so a renamed arm leaves no stale entry.
///
/// # Panics
///
/// When an entry repeats or names no arm.
pub fn check(workloads: &[Workload<'_>]) {
    let arms: Vec<String> = workloads
        .iter()
        .flat_map(|(label, _, arms)| arms.iter().map(|arm| row_id(label, arm.name())))
        .collect();
    for (at, (id, _)) in SIZES.iter().enumerate() {
        assert!(
            !SIZES[..at].iter().any(|(have, _)| have == id),
            "{id} is in the size table twice"
        );
        assert!(
            arms.iter().any(|arm| arm == id),
            "{id} has an iteration count and names no arm"
        );
    }
    assert_eq!(arms.len(), SIZES.len(), "an arm shares another's id");
}

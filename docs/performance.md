# Performance

Instruction counts for the paths every record takes through the agent: the file read, the scrub, the filter rules and the encoding for a sink. They compare one revision with another and don't size a host. Pattern matching is benched in [grippo](https://github.com/hyperi-io/grippo-rs) and wire encoding in [scalo](https://github.com/hyperi-io/scalo-rs).

Every count is `instructions:u` on x86_64, read by [Gungraun](https://github.com/gungraun/gungraun)'s perf backend. The build is cargo's `bench` profile with jemalloc. It takes the settings in `[profile.release]`.

## Running the bench

Run it on a quiet Linux host with `perf` access.

```bash
hyperi-ci bench install-runner --features bench-internals,jemalloc
cargo bench --bench instr --features bench-internals,jemalloc -- --default-tool=perf
```

A plain run checks each arm's work and records nothing. To run one workload, add a filter on its function (`'*::scrub::*'` for W2).

`hyperi-ci bench table` compares two revisions and writes the rows:

1. `--before <rev> --after <rev> --build-only --out <dir>` builds both.
2. `--wait-load <dir> --cpus 0,2` waits for a quiet host and warms the CPUs.
3. `taskset -c 0,2 hyperi-ci bench table --reuse <dir> --cpus 0,2` runs both sides and writes the verdicts.

`scripts/gen_instr_fixture.py` writes the fixtures and each arm's expected digest from a fixed seed. `--check` fails when a committed file differs.

## Workloads

Each arm takes one batch of 64 log lines. Some have an email address or a password. `copy_b64` is each workload's control arm.

The counts are the median of 12 reads on an Intel i7-1255U, over the 64 lines of a batch. [performance.tsv](performance.tsv) has each row whole, with its revision. An arm that adds a step includes the copy.

A change is judged against the arm's noise, the spread of those reads. Four arms are over 1% and get no verdict: W2's `copy_b64`, `drop_b64`, `label_b64` and `label_sudo_b64`. An occasional read of theirs takes 9,000 to 10,000 instructions a batch more, and the cause isn't known.

W1 is the file tail (`crates/agent-core/src/file_tail.rs`).

| Arm | What it does | Instructions a line | Noise [%] |
| --- | --- | ---: | ---: |
| `copy_b64` | copies the file's bytes | 28 | 0.00 |
| `split_b64` | splits the bytes into lines | 428 | 0.00 |
| `read_b64` | one read, from the file to the pipeline | 12,508 | 0.00 |

W2 is the scrub (`crates/agent-core/src/scrub.rs`).

| Arm | What it does | Instructions a line | Noise [%] |
| --- | --- | ---: | ---: |
| `copy_b64` | clones the batch | 2,191 | 6.60 |
| `secrets_b64` | then scrubs with `pii: false` | 26,579 | 0.26 |
| `default_b64` | then scrubs as shipped, for secrets and personal data | 35,258 | 0.36 |

W3 is the filter rules (`crates/agent-core/src/filter.rs`, `record.rs` and `attack.rs`). The rules are alternatives. A site's label rules are tried one after another, at about 370 instructions a line each.

| Arm | What it does | Instructions a line | Noise [%] |
| --- | --- | ---: | ---: |
| `copy_b64` | clones the batch | 2,192 | 0.00 |
| `drop_b64` | then drops debug lines with one CEL rule | 11,838 | 1.26 |
| `mask_b64` | then masks each request id with one CEL rule | 19,069 | 0.00 |
| `label_b64` | then looks for ATT&CK ids by the built-in rules, no hits | 4,662 | 3.22 |
| `label_sudo_b64` | the same on `sudo` lines, all labelled | 5,555 | 2.70 |
| `label_site_b64` | the built-in rules and 100 of a site's own, no hits | 41,780 | 0.03 |

W4 is the encoding. It stops where a sink hands the batch to its transport (`crates/agent-core/src/sink.rs`, `record.rs`, `http_sink.rs` and `otlp_sink.rs`). OTLP is an alternative to HTTP.

| Arm | What it does | Instructions a line | Noise [%] |
| --- | --- | ---: | ---: |
| `copy_b64` | clones the batch | 2,192 | 0.00 |
| `json_b64` | writes each record as JSON | 6,807 | 0.00 |
| `http_b64` | then builds the HTTP transport's records | 6,867 | 0.00 |
| `otlp_b64` | builds OTLP log entries | 7,320 | 0.03 |

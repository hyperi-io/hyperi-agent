# Performance

Instruction counts for the paths every record takes through the agent: the file read, the scrub, the filter rules and the encoding for a sink. [grippo](https://github.com/hyperi-io/grippo-rs) counts the pattern matching and [scalo](https://github.com/hyperi-io/scalo-rs) counts the wire.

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

W1 is the file tail (`crates/agent-core/src/file_tail.rs`).

| Arm | What it does |
| --- | --- |
| `copy_b64` | copies the file's bytes |
| `split_b64` | splits the bytes into lines |
| `read_b64` | one read, from the file to the pipeline |

W2 is the scrub (`crates/agent-core/src/scrub.rs`).

| Arm | What it does |
| --- | --- |
| `copy_b64` | clones the batch |
| `secrets_b64` | then scrubs with `pii: false` |
| `default_b64` | then scrubs as shipped, for secrets and personal data |

W3 is the filter rules (`crates/agent-core/src/filter.rs`). The rules are alternatives.

| Arm | What it does |
| --- | --- |
| `copy_b64` | clones the batch |
| `drop_b64` | then drops debug lines with one CEL rule |
| `mask_b64` | then masks each request id with one CEL rule |

W4 is the encoding. It stops where a sink hands the batch to its transport (`crates/agent-core/src/sink.rs`, `http_sink.rs` and `otlp_sink.rs`). OTLP is an alternative to HTTP.

| Arm | What it does |
| --- | --- |
| `copy_b64` | clones the batch |
| `json_b64` | writes each record as JSON |
| `http_b64` | then builds the HTTP transport's records |
| `otlp_b64` | builds OTLP log entries |

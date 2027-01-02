# Performance

What the agent costs a host, then the instruction counts of the file read, the scrub, filter and label rules and the encoding for a sink. Pattern matching is benched in [grippo](https://github.com/hyperi-io/grippo-rs) and wire encoding in [scalo](https://github.com/hyperi-io/scalo-rs).

## What it costs a host

At 1,000 log lines a second the agent uses about 1% of one CPU core and 60 MiB of memory. Idle, it uses under 0.1% and about 50 MiB.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="charts/what-a-host-pays-dark.svg">
  <img alt="The agent uses about 0.2% of one CPU core at 100 log lines a second, 1.2% to 1.4% at 1,000 and 13% to 15% at 10,000." src="charts/what-a-host-pays-light.svg">
</picture>

| Lines a second | Linux CPU [%] | Linux memory [MiB] | Mac CPU [%] | Mac memory [MiB] |
| ---: | ---: | ---: | ---: | ---: |
| 100 | 0.2 | 56 | 0.2 | 52 |
| 1,000 | 1.4 | 60 | 1.2 | 59 |
| 10,000 | 15.3 | 67 | 12.7 | 68 |

CPU is the share of one core over the second half of a run, and memory is the highest. Each is the median of 3 one-minute runs of the released binary. Linux is a quiet Intel i7-1255U and the Mac an Apple M5 laptop in use. The agent reads 4 files that rotate, scrubs secrets and personal data, and sends gzipped HTTP to a receiver on the same host. The lines are about 235 bytes, and every one arrived.

TLS to the receiver isn't in it. Nor are filter rules of yours or other sources such as the journal.

The installed service has a ceiling too. With systemd it's one core and the agent gives way to other work (`CPUQuota=100%`, `CPUWeight=20`, `Nice=10`). On Alpine, OpenRC lowers its CPU and I/O priority and sets no ceiling. On Windows it's 25% of the host's CPU unless [`pipeline.cpu_cap_percent`](configuration.md) says otherwise.

To measure a host of yours (on a Mac the program is `/usr/local/bin/hyperi-agent`):

```bash
env SOAK_AGENT_BIN=/usr/bin/hyperi-agent SOAK_RATE=1000 SOAK_SECS=60 \
    SOAK_ROTATE_SECS=40 SOAK_SAMPLE_SECS=3 SOAK_FLAP_EVERY_SECS=0 \
    SOAK_LINES="$PWD/benches/instr/fixtures/lines.txt" \
    cargo test --release --features jemalloc --test soak soak_run -- --ignored --nocapture
```

## What a line costs

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="charts/what-a-line-costs-dark.svg">
  <img alt="As shipped, masking secrets and personal data takes more than twice the instructions of reading the line from its file, and encoding it for HTTP takes the least. Each of the two filter rules takes less than the masking." src="charts/what-a-line-costs-light.svg">
</picture>

Gzip and TLS aren't in these counts, which are for comparing one revision with another.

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

`scripts/performance.py` writes the counts below from the newest run in performance.tsv, and CI runs its `--check`. After a change to a chart's `.tsv`, draw it again in `docs/charts` with `merrow chart render <chart>.yaml --out .`.

## Workloads

Each arm takes one batch of 64 log lines. Some have an email address or a password. `copy_b64` is each workload's control arm.

The counts are the median of 6 reads on an Intel i7-1255U, over the 64 lines of a batch. They are from the newest run in [performance.tsv](performance.tsv), which has each full row and its revision. In W2 and W3 an arm that adds a step includes the copy.

A change is judged against the arm's noise (the spread of those reads). Where performance.tsv has a build floor (the spread between builds of the same code), the larger of the two counts. An arm over 1% gets no verdict. In each run a few arms have reads that take about 9,600 instructions a batch more. The cause isn't known.

W1 is the file tail (`crates/agent-core/src/file_tail.rs`).

| Arm | What it does | Instructions a line | Noise [%] |
| --- | --- | ---: | ---: |
| `copy_b64` | copies the file's bytes | 28 | 0.00 |
| `split_b64` | splits the bytes into lines | 428 | 0.00 |
| `read_b64` | one read, from the file to the pipeline | 12,551 | 0.00 |

W2 is the scrub (`crates/agent-core/src/scrub.rs`).

| Arm | What it does | Instructions a line | Noise [%] |
| --- | --- | ---: | ---: |
| `copy_b64` | clones the batch | 2,191 | 0.00 |
| `secrets_b64` | then scrubs with `pii: false` | 26,585 | 0.13 |
| `default_b64` | then scrubs as shipped, for secrets and personal data | 35,237 | 0.32 |

W3 is the filter rules (`crates/agent-core/src/filter.rs`, `record.rs` and `attack.rs`). The rules are alternatives.

| Arm | What it does | Instructions a line | Noise [%] |
| --- | --- | ---: | ---: |
| `copy_b64` | clones the batch | 2,192 | 0.00 |
| `drop_b64` | then drops debug lines with one CEL rule | 11,848 | 0.00 |
| `mask_b64` | then masks each request id with one CEL rule | 19,079 | 0.00 |
| `label_b64` | then looks for ATT&CK ids by the built-in rules, no hits | 4,652 | 3.23 |
| `label_sudo_b64` | the same on `sudo` lines, all labelled | 5,475 | 2.74 |
| `label_site_b64` | the built-in rules and 100 of a site's own, no hits | 41,768 | 0.03 |

W4 is the encoding. It stops where a sink hands the batch to its transport (`crates/agent-core/src/sink.rs`, `record.rs`, `http_sink.rs` and `otlp_sink.rs`). OTLP is an alternative to HTTP.

| Arm | What it does | Instructions a line | Noise [%] |
| --- | --- | ---: | ---: |
| `copy_b64` | clones the batch | 2,192 | 6.62 |
| `json_b64` | writes each record as JSON | 6,807 | 0.00 |
| `http_b64` | then builds the HTTP transport's records | 6,867 | 0.00 |
| `otlp_b64` | builds OTLP log entries | 7,321 | 0.04 |

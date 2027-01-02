# Contributing

This guide covers this repository, which is licensed Apache-2.0.

## Issues

- Pick the form that fits: bug report, feature request or task. A maintainer triages it, so leave labels alone.
- Search open and closed issues first. Add to an existing one rather than opening a duplicate.
- Security problems never go in a public issue. Follow the [security policy](https://github.com/hyperi-io/.github/blob/main/.github/SECURITY.md).

## Pull requests

1. Open or find the issue first. One issue, one pull request. No drive-by changes alongside it.
2. Fork and branch from `main`. Members of the organisation branch in the repository itself.
3. Name the issue it fixes, as in `Fixes #NNN`.
4. Title it as a Conventional Commit, such as `fix: handle an empty config file`. A squash merge uses the title as the commit subject.
5. The type sets the release. `fix:` ships a patch and `feat:` a minor, and most changes are `fix:`. Leave versions, tags and the changelog alone, because CI writes them.
6. Don't add a dependency unless the issue asked for one.
7. Run the repository's own checks before you push. Repositories with a `.hyperi-ci.yaml` use `hyperi-ci check`. Read the workflow files too, as some repos add their own steps.

In repositories that use hyperi-ci, pull requests from forks skip its checks, which then read as passed. A repo's own workflows still run on them. A maintainer runs the full checks before merging.

## Tests

Change the fewest tests that prove the fix, in this order.

1. Run the existing tests and find the one that should have caught it.
2. Amend that test, or add a case to its table.
3. Write a new test only when nothing existing covers the behaviour.

Test the failure cases, not only the happy path: bad input, empty input, the boundary. Test data is made up or scrubbed. No real hostnames, addresses, tokens, customer names or log lines.

## Using AI tools

You can use AI tools here. Most of us do. But a person opens the issue or pull request, and that person answers for every line of it. So leave AI attribution out: no co-author trailer and no tool named in the change. An agent never files, comments or pushes on its own.

Agents get the cause wrong far more often than they get the code wrong. They see a symptom, find something nearby that looks guilty, and fix that. So whether you are a person or an agent, the rules below are the same.

**Reproduce a bug first.** Run it on the latest release or `main`, and write down the version or commit you ran. If you can't reproduce it, say so.

**Write the root cause out step by step.** From the input to the wrong output, one step a line, each pointing at a file and line or a command you ran. "Probably a race in X" is a guess, not a cause.

**Keep facts and guesses apart.** Facts are things you ran or read, with the output. Guesses are labelled as guesses, with how confident you are and what result would prove them wrong.

**Review your own change before anyone else sees it.** Assume it is wrong. Re-read the diff and every caller of every function you changed, then run the checks again. With an agent, start a fresh session for this, so it isn't marking its own homework.

**Don't push straight away.** Open the pull request only once the cause is written out, the checks pass and the review is done. A draft pull request is fine for asking a question.

Pull requests that skip these get closed without review. Not personal. Reviewer time is the scarce part.

## Licence

Your contribution is licensed under this repository's LICENSE, the same terms everyone receives it under. Section D.6 of GitHub's Terms of Service says so for any licence, and section 5 of the Apache License 2.0 says it again for an Apache repository. There is no sign-off and no contributor agreement to sign.

## Context

### What this is

hyperi-agent collects a host's log files, the Windows Event Log, the journal and the macOS unified log or audit spool, and optional host, service and agent metrics. It delivers each record at least once over HTTPS, gRPC, OTLP or to a local file (within the limits in [delivery](docs/delivery.md)). Syslog and one-way UDP confirm nothing, so a record sent over them can be lost. It opens no listening port, never changes the host's audit policy and isn't a Windows Event Forwarding client. The design is in [docs/architecture.md](docs/architecture.md).

### Where things live

- `src/`: the binary. The command line, the log and its level, wiring the config into sources, the pipeline and a sink, and reloading it.
- `crates/agent-core/`: everything shared. Config, pipeline, cursor store, file tail, the service discovery core, the sinks and the secret file reader.
- `crates/agent-linux/`, `agent-windows/`, `agent-macos/`: one `Platform` each, with host facts, default paths, detected sources and the sources that OS alone has.
- `crates/agent-core/tests/`: `integration.rs` is the integration test binary, with its modules in `integration/` and `common/`. `own_events.rs` is a separate one, because the log layer it installs is the process's global subscriber.
- `catalogue/` and `installer/`: the service definitions discovery uses, then the MSI, the Linux and macOS packages and the policy templates.
- `tests/smoke.rs`: runs the built binary for version, `validate`, a tailed line reaching a sink, and a config reload.
- `fuzz/`: cargo-fuzz targets for parsers of untrusted input, in a workspace of its own. `fuzz/seeds/<target>/` holds the seed inputs, which a normal test run replays through the same entry point. CI also runs every target nightly.

### Commands that test a change

- `cargo clippy --workspace --lib --bins --features jemalloc,mimalloc -- -D warnings` lints the code as CI does. `cargo clippy --workspace --tests --features jemalloc,mimalloc -- -D warnings -A clippy::unwrap_used -A clippy::expect_used -A clippy::panic` lints the tests.
- `cargo nextest run --workspace --features jemalloc,mimalloc,bench-internals` runs the workspace tests CI runs on your OS. CI also runs the FIPS and installer tests.
- `env HYPERI_AGENT_WRITE_SCHEMA=1 cargo nextest run -p agent-core -E 'test(the_committed_schemas)'` rewrites `schema/` after a change to a config key. `hyperi-ai docs gen --surface json-schema` makes `docs/reference/` from it, and `uv run installer/admx/generate.py` makes the Group Policy and Jamf templates.
- `env RUSTC_BOOTSTRAP=1 cargo fuzz run <target> fuzz/corpus/<target> fuzz/seeds/<target> -- -max_total_time=600` fuzzes one parser, after `cargo install cargo-fuzz --locked` and `mkdir -p fuzz/corpus/<target>`. `definition` takes `catalogue/linux` and `catalogue/windows` after its seeds folder. `RUSTC_BOOTSTRAP=1` lets the stable toolchain take the sanitizer flags, so no nightly toolchain is needed. An input that crashes a target goes into `fuzz/seeds/<target>/` with its fix.
- `cargo bench --bench instr --features bench-internals,jemalloc -- --default-tool=perf` counts the instructions the hot paths take, on Linux, once its runner is installed ([performance.md](docs/performance.md)). A change to a file that page lists needs a before and after. CI never runs it.
- `hyperi-ci check` runs the whole gate: format, both clippy passes, audit, deny, the licence gate, the feature matrix and the tests.
- A passing Linux run proves nothing about Windows code, because `cfg(windows)` paths compile only on the Windows CI leg. `scripts/windows-check.sh <user@host>` runs both clippy passes and every test on a Windows host over ssh before you push.
- `scripts/mac_check.py <user@host> setup|binary|put|run|stop|clean` runs a release or a local build on an Apple silicon Mac over ssh, as that user in `~/hyperi-agent-check`, with nothing installed. `run SECONDS SCRIPT` ends the script's whole process group at the limit, because the agent reads SIGHUP as a reload and outlives a closed ssh session.

`cargo kani -p agent-core -j 4` proves that a stored file position decodes to what was encoded. The ordinary tests cover a CSV or W3C log's column names, a count of rewrites outside a long line and a container log cut in both its streams at once. Install it first with `cargo install --locked kani-verifier` and `cargo kani setup`. hyperi-ci's `rust-ci.yml` runs the proofs on main and on a release, not on a pull request. So run them after a change to `encode_position`, `decode_position` or `Listed`. They need far more memory than the tests: lower `-j` on a small host.

### What tends to bite

- Put an import that only a `cfg(unix)` test uses inside that test. Windows clippy fails on it as unused at the top of the file.
- Set `Identity::Native` in Rust tests, or `identity: native` in YAML fixtures, for short files. The default `Identity::Auto` fingerprints files on Windows and waits for 1024 bytes.
- Never store a cursor from a source. Send it in an envelope and let the pipeline commit it, as the pipeline stores a position once its batch is delivered, rejected or synced to the disk queue.
- A build needs `protoc`, and a C compiler and `make`, or Visual Studio's C++ build tools on Windows. Pass explicit features, such as `--features jemalloc`, on a host without Go and CMake. `--all-features` turns on `fips`, and its `aws-lc-fips-sys` build script runs Go and CMake ([delivery.md](docs/delivery.md)).
- Read a catalogue service's log path from the service's config. Use a fixed path only where it is the service's documented default, because services move their logs and a guessed path reads nothing.

### Where this sits

- Depends on scalo-rs, through the `scalo` crate in the version range `Cargo.toml` pins. It provides the logger, shutdown handling, the YAML reader, the config cascade and its policy layer, and the CEL filter engine. The memory guard, the gRPC Vector client and the OTLP and UDP transports come from it too.
- Depends on hyperi-ci. `.github/workflows/` calls its reusable `rust-ci.yml` and `linux-repo.yml` workflows and its `setup-uv` action, configured by `.hyperi-ci.yaml`.
- Gives the edge integrations `rules/`, the shared event rules, which they copy with `scripts/shared_files.py` ([rules/README.md](rules/README.md)). `scripts/rules.py` checks the event rules, `scripts/profiles.py` the profiles and `scripts/settings.py` the settings' names. After a change to `rules/collect/`, `rules/profiles/` or an installer script the Ansible role copies, run each writer. `uv run scripts/wef_lists.py` writes the query lists in `crates/agent-windows/assets/` that the MSI installs. `uv run scripts/profiles.py` writes `docs/reference/profiles.md`, `uv run scripts/coverage_page.py` writes `docs/reference/coverage.md` and `uv run scripts/test_ansible.py --write` writes the Ansible role's copies. After a change to `rules/settings.json`, `uv run scripts/settings.py` writes the tables in `docs/endpoint-alignment.md`. A goal added to `rules/profiles/goals.json` needs its sources in `docs/data/coverage.json`.
- Gives the edge integrations `attack/`, the technique ids and names of a MITRE ATT&CK release. `scripts/attack.py` makes it, and `.github/workflows/attack.yml` looks for a new version each week and opens a pull request.
- Ships records to a receiver over HTTPS, such as EdgeStream Hub's intake, or to a syslog, Vector gRPC, OTLP or one-way UDP receiver. Nothing depends on this repo, and dfe-infra's `suite.yaml` has no edge to it.

# Contributing to hyperi-agent

This guide covers this repository, which is licensed Apache-2.0 or MIT as its LICENSE file says.

Two audiences, two paths.

## External contributors - the short path

**You do NOT need to install `hyperi-ci` or activate any repo-local git hooks.** Standard tooling is enough.

1. Fork the repository, clone your fork, create a topic branch.
2. Make your change. Run the tests with `cargo nextest run --workspace` and lint with `cargo clippy --workspace --lib --bins -- -D warnings`. Cargo.toml carries the lint config, and your IDE picks it up without further setup.
3. Commit with whatever message format your workflow uses. Open a PR against `main`.

**What happens to your PR's CI checks:**

PRs from forks intentionally do not auto-trigger this repo's full CI pipeline. You will see green checks because all jobs are skipped, not because they ran and passed. A maintainer will pull your PR locally to validate it against the full pipeline. This avoids exposing internal CI credentials and self-hosted runners to fork-originated workflows, which is the standard GitHub-side security recommendation.

If a maintainer requests changes, push to the same branch on your fork. They will re-validate.

## Maintainers - the strict path

Maintainers opt in to the project's stricter tooling:

```bash
# install the CLI
uv tool install hyperi-ci          # or: pipx install hyperi-ci

# activate the repo-local git hooks (commit-msg validation +
# pre-push enforcement of `hyperi-ci push` over bare `git push`)
git config core.hooksPath .githooks

# verify
hyperi-ci --version
hyperi-ci check                    # quality + test, pre-push gate
```

Maintainer workflow:

1. Land changes on `main` via PR or direct push (your call).
2. `hyperi-ci push` instead of `git push`. The pre-push hook enforces this. `HYPERCI_PUSH=1 git push` skips the hook.
3. `hyperi-ci push --release` when you want to ship a release. Amends a `Release: true` trailer to HEAD. The CI pipeline picks that up, predicts the next version, stamps it, and publishes.

## What happens when you push commits to your fork

Nothing on this repo's side. Your fork has its own GitHub Actions context, and this repo's workflows are not triggered until you open a PR. Your fork's own CI (if you enabled it) runs in your namespace.

## Commit message conventions

Maintainers follow Conventional Commits and the hooks enforce it. External contributors do not need to follow this format -- the maintainer who merges your PR rewrites the merge commit as needed.

## Security disclosures

Do NOT open a public issue or PR for a security vulnerability. Email it to <security@hyperi.io>.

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

In repositories that use hyperi-ci, pull requests from forks skip CI and every check reads as passed. A maintainer runs the full checks before merging.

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

hyperi-agent collects a host's log files, the Windows Event Log, the journal and the macOS unified log or audit spool, and optional host and agent metrics. It delivers each record at least once over HTTPS, gRPC, OTLP or to a local file, within the limits in [delivery](docs/delivery.md), or sends it over syslog. It opens no listening port, never changes the host's audit policy, and is not a Windows Event Forwarding client: forwarded events go straight to the receiver. The design is in [docs/architecture.md](docs/architecture.md).

### Where things live

- `src/`: the binary. The command line, the log and its level, wiring the config into sources, the pipeline and a sink, and reloading it.
- `crates/agent-core/`: everything shared. Config, pipeline, cursor store, file tail, the service discovery core, the sinks and the secret file reader.
- `crates/agent-linux/`, `agent-windows/`, `agent-macos/`: one `Platform` each, with host facts, default paths, detected sources and the sources that OS alone has.
- `crates/agent-core/tests/integration.rs`: the integration test binary. Its modules sit in `crates/agent-core/tests/integration/` and `crates/agent-core/tests/common/`.
- `crates/agent-core/tests/own_events.rs`: a separate test binary, because the log layer it installs is the process's global subscriber.
- `tests/smoke.rs`: runs the built binary for version, `validate`, a tailed line reaching a sink, and a config reload.
- `fuzz/`: one cargo-fuzz target per parser of untrusted input, in a workspace of its own. `fuzz/seeds/<target>/` holds the seed inputs, which a normal test run replays through the same entry point.

### Commands that test a change

- `cargo clippy --workspace --lib --bins --features jemalloc -- -D warnings` lints as CI does. CI lints tests with `unwrap`, `expect` and `panic` allowed, so `--all-targets -D warnings` fails on the unwraps in the test helpers where CI passes.
- `cargo nextest run --workspace --features jemalloc` runs every test.
- `env RUSTC_BOOTSTRAP=1 cargo fuzz run <target> fuzz/corpus/<target> fuzz/seeds/<target> -- -max_total_time=600` fuzzes one parser, after `cargo install cargo-fuzz --locked`. `RUSTC_BOOTSTRAP=1` lets the pinned stable toolchain take the sanitizer flags, so no nightly toolchain is needed. An input that crashes a target goes into `fuzz/seeds/<target>/` with its fix.
- `hyperi-ci check` runs the whole gate: format, both clippy passes, audit, deny, the licence gate, the feature matrix and the tests.
- A passing Linux run proves nothing about Windows code, because `cfg(windows)` paths compile only on the Windows CI leg. `scripts/windows-check.sh <user@host>` runs both clippy passes and the agent-windows tests on a Windows host over ssh before you push.
- `scripts/mac_check.py <user@host> setup|binary|put|run|stop|clean` runs a release or a local build on any Mac over ssh, as that user in `~/hyperi-agent-check`, with nothing installed. `run SECONDS SCRIPT` ends the script's whole process group at the limit, because the agent reads SIGHUP as a reload and outlives a closed ssh session.

### What tends to bite

- Put an import that only a `cfg(unix)` test uses inside that test. Windows clippy fails on it as unused at the top of the file.
- Set `Identity::Native` in Rust tests, or `identity: native` in YAML fixtures, for short files. The default `Identity::Auto` fingerprints files on Windows and waits for 1024 bytes.
- Never store a cursor from a source. Send it in an envelope and let the pipeline commit it, as the pipeline stores a position once its batch is delivered, rejected or synced to the disk queue.
- Pass explicit features, such as `--features jemalloc`, to build, test or `cargo doc` on a host without Go and CMake. `--all-features` turns on `fips`, and its `aws-lc-fips-sys` build script runs Go and CMake ([delivery.md](docs/delivery.md)).
- Read a catalogue service's log path from the service's config. Use a fixed path only where it is the service's documented default, because services move their logs and a guessed path reads nothing.

### Where this sits

- Depends on scalo-rs, through the `scalo` crate in the version range `Cargo.toml` pins. It provides the logger, shutdown handling, the YAML reader, the config cascade and its policy layer, and the CEL filter engine. The memory guard, the gRPC Vector client and the OTLP transport come from it too.
- Depends on hyperi-ci. `.github/workflows/` calls its reusable `rust-ci.yml` and `linux-repo.yml` workflows and its `setup-uv` action, configured by `.hyperi-ci.yaml`.
- Copies the Windows Event Log query lists in `crates/agent-windows/assets/` from edge-integration-windows releases with `scripts/sync_wef.py`, which `.github/workflows/wef-sync.yml` checks daily.
- Ships records to a receiver over HTTPS, such as EdgeStream Hub's intake, or to a syslog, Vector gRPC or OTLP collector. Nothing depends on this repo, and dfe-infra's `suite.yaml` has no edge to it.

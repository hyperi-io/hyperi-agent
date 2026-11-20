# Contributing to hyperi-agent

Two audiences, two paths.

## External contributors - the short path

**You do NOT need to install `hyperi-ci` or activate any
repo-local git hooks.** Standard tooling is enough.

1. Fork the repository, clone your fork, create a topic branch.
2. Make your change. Run the project's tests with whatever the
   language ecosystem provides (`pytest`, `cargo test`,
   `npm test`, `go test ./...`). Lint via the standard tools
   the project declares in its manifest (`ruff`, `clippy`,
   `eslint`, `golangci-lint`, etc.). The project's pyproject /
   Cargo.toml / package.json carries the lint config; your IDE
   picks it up without further setup.
3. Commit with whatever message format your workflow uses.
   Open a PR against `main`.

**What happens to your PR's CI checks:**

PRs from forks intentionally do not auto-trigger this repo's
full CI pipeline. You will see green checks because all jobs
are skipped, not because they ran and passed. A maintainer
will pull your PR locally to validate it against the full
pipeline. This avoids exposing internal CI credentials and
self-hosted runners to fork-originated workflows, which is the
standard GitHub-side security recommendation.

If a maintainer requests changes, push to the same branch on
your fork. They will re-validate.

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
2. `hyperi-ci push` instead of `git push`. The pre-push hook
   enforces this; bypass with `HYPERCI_PUSH=1 git push` if you
   know what you are doing.
3. `hyperi-ci push --release` when you want to ship a release.
   Amends a `Release: true` trailer to HEAD; the CI pipeline
   picks that up, predicts the next version, stamps it, and
   publishes.

## What happens when you push commits to your fork

Nothing on this repo's side. Your fork has its own GitHub
Actions context; this repo's workflows are not triggered until
you open a PR. Your fork's own CI (if you enabled it) runs in
your namespace.

## Commit message conventions

Maintainers follow Conventional Commits and the hooks enforce
it. External contributors do not need to follow this format --
the maintainer who merges your PR rewrites the merge commit
as needed.

## Security disclosures

Do NOT open a public issue or PR for security vulnerabilities.
See the repository's `SECURITY.md` (if present) or the
organisation's security contact for the disclosure process.

## Context

### What this is

hyperi-agent collects a host's log files and delivers them at least once over HTTPS or syslog. It never changes what the host logs, opens no listening port, and is not a Windows Event Forwarding client: forwarded events go straight to the receiver. The design is in [docs/architecture.md](docs/architecture.md).

### Where things live

| Path | Holds |
|---|---|
| `src/` | The binary: the command line, and wiring the config into sources, the pipeline and a sink |
| `crates/agent-core/` | Everything shared: config, pipeline, cursor store, file tail, the service discovery core (no OS implements a catalogue service yet), the sinks, the secret file reader |
| `crates/agent-linux/`, `agent-windows/`, `agent-macos/` | One `Platform` each: host facts, default paths, detected sources, the sources that OS alone has |
| `crates/agent-core/tests/integration.rs` | One integration test binary. Its modules sit in `crates/agent-core/tests/integration/` and `crates/agent-core/tests/common/` |
| `tests/smoke.rs` | Runs the built binary: version, `validate`, a tailed line reaching a sink |

### Commands that test a change

- `cargo clippy --workspace --lib --bins --features jemalloc -- -D warnings` lints as CI does. CI lints tests with `unwrap`, `expect` and `panic` allowed, so `--all-targets -D warnings` fails on the unwraps in the test helpers where CI passes.
- `cargo nextest run --workspace --features jemalloc` runs every test.
- `hyperi-ci check` runs the whole gate: format, both clippy passes, audit, deny, the licence gate, the feature matrix and the tests.
- A passing Linux run proves nothing about Windows code: `cfg(windows)` paths compile on the Windows CI leg and nowhere else.

### What tends to bite

| Don't | Do | Why |
|---|---|---|
| Import at the top of a test file what a `cfg(unix)` test alone uses | Import it inside that test | Windows clippy fails on the unused import |
| Leave a test's file identity on `auto` | Use `Identity::Native` in tests with short files | `auto` is a fingerprint on Windows, which waits for 1024 bytes |
| Store a cursor from a source | Send it in an envelope and let the pipeline commit it | The pipeline stores a position once its batch is delivered or rejected |
| Give a catalogue service a fixed log path | Read the path from the service's config, and leave fixed paths to `discover.overrides` | Services move their logs, and a guessed path reads nothing |

### Where this sits

- Depends on scalo-rs: the logger, shutdown handling and the YAML reader come from the `scalo` crate, in the version range `Cargo.toml` pins.
- Depends on hyperi-ci: `.github/workflows/ci.yml` calls hyperi-ci's reusable `rust-ci.yml`, configured by `.hyperi-ci.yaml`.
- Shares the "Agents are a last resort" README banner with edge-integration-windows and edge-integration-linux. `tests/smoke.rs` fails if this copy drifts.
- Sends JSON batches to an HTTPS intake, such as EdgeStream Hub's. Nothing depends on this repo: dfe-infra's `suite.yaml` has no edge to it.

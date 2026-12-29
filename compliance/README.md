# Periodic checks

hyperi-agent and the edge integrations use the same checks, profiles and record format. Each has to give the records in the shared cases.

| File | Holds |
|---|---|
| `profiles/` | The built-in reporting profiles, `cnsa2` and `cnsa2-strict` |
| `names.yaml` | Each algorithm's IANA name, code point and other spellings |
| `checks.yaml` | The checks, by stable id |
| `defaults/` | What a stock OS uses, by the version measured |
| `services/` | Where a service keeps its settings |
| `compliance.json` | The five above, for a reporter with no YAML reader |
| `schema/` | JSON Schemas for the files, records and state |
| `cases/` | What a reader found, and the records it has to give |
| `config-cases/` | A service's files, and the facts a reader has to give |
| `examples/` | The product record, and records the schema rejects |
| `reader-rules.md` | What a reader may open |
| `fact-rules.md` | What a fact says, and how several make one record |
| `profile-rules.md` | What a profile may hold |

In hyperi-agent, `uv run scripts/compliance.py` runs every file in `cases/` through a reference judge and checks `compliance.json`. It checks the schema rejects each row of `examples/rejected.json` (a case's record with an RFC 7396 merge patch) by the rule the row names. `scripts/measure_defaults.py` takes each row of `defaults/linux.yaml` again in the container image it names and says which differ. An integration copies this folder from a release tag and never edits its copy.

## Reader and judge

Only facts pass between the two.

- The reader finds the settings and gives each value as the TLS stack spells it, or a code point where it reads a ClientHello. It says why when it can't read one. It never guesses a default it has no source for.
- The judge takes facts, a profile, the time and the last state. It gives records and the next state.

A judge passes when each case gives the same `records` and `state_after`, whatever the key order and white space. The records follow the first fact of each target and check, then the checks that went away in the order of `target/check`, then the summary.

## Results

A record has one status, `compliance.status_id`, and one `status_code`.

| Status | Means | Codes |
|---|---|---|
| 1 Pass | Within the profile | `met` |
| 2 Warning | Passes until a date | `allowed_until` |
| 3 Fail | Outside it | `not_allowed`, `missing`, `version_limit` and more |
| 0 Unknown | Couldn't be told | `not_set`, `unrecognized`, `error` and more |
| 99 Other | Nothing to check | `tls_off`, `not_in_profile`, `removed` |

The summary's code is the worst its checks gave: `fail`, `unknown`, `warn` or `met`, and `none_apply` with nothing to check. Where nothing could be judged it says why: `untrusted`, `error`, `profile_error` or `checks_error`.

`expired` is a failure that passed until its date, and `live_differs` one that only the live test saw. `version_limit` is a failure no setting of the installed version can fix. An unknown is never counted as a pass. One that the last scan could still tell has the severity of a failure, unless it is `not_set`. The summary has the highest severity of its checks. Every code is in [the record schema](schema/record.schema.json).

Each finding's id starts with `device.hostname` in lower case. That is the name set on the host. Linux falls back to the running name where `/etc/hostname` gives none. Where each OS keeps it is in [the record schema](schema/record.schema.json).

## The live test

The live test asks a running service what it takes, on loopback or the host's own address in its config. It asks for TLS 1.0 to 1.3. Where every name in the config's lists is known it also asks for the cipher suites of 1.2 and 1.3 and the groups of 1.3. It's off by default and hyperi-agent alone has it.

| `check.live` | When |
|---|---|
| empty | No live fact to compare |
| `agrees` | The test found no difference |
| `differs` | It takes more, or rejects a version its config lists |
| `only` | The config couldn't be read |
| `failed` | An address didn't answer, with nothing new from the rest |

- A rejected version changes no result. Nor does a `failed` test.
- A service that takes TLS with it off in its config is judged by the live test alone, for what no other part of its config lists. Where it takes such a value and the test didn't end, the result is a failure or an unknown.
- It asks PostgreSQL even with `ssl` off, as a running one may not have read that yet.
- It doesn't prove who answered. A service with no process running isn't asked. Where one runs without its port any local account can listen on a port above 1023.
- It has a deadline and a read limit. It drops nothing from the service's log. PostgreSQL logs a line for a connection it gets no further with.

## When records go

- The check runs at start and every hour, or in hyperi-agent at a site's interval of 5 minutes to a day. A scan waits out the second the last one ran in, over a restart too. So no two records of one check share a `time`.
- A summary goes after every scan, one for the TLS checks and one for a site's own.
- Every check's record goes at the first scan after the host or the agent starts, which is one with a new `boot` or no usable state. They all go again at the first scan 24 hours after the last start or daily one. An integration can give a new `boot` when its own program, data or config changes. Between those a record goes only for a check that is new or whose result changed. A long interval is cut short for the daily one.
- A check that goes away sends a last record, `removed`, over a restart too.
- The state moves on only once the records are handed over. One that breaks its schema or comes from the future counts as none.

### The product record

An integration says what it is at start and once a day, in `schema/product.schema.json`. It's one record on the path the integration's other records take. The text of hyperi-agent's is the pattern:

> hyperi-agent `<version>` by HyperI started, <https://hyperi.io/open-source/hyperi-agent/>

hyperi-agent puts that text and `product` in its start record and `product` in its heartbeat. It sends no daily record of its own for it. A start on the last good config says that in place of the text, and so does a reload that restarts the pipeline. No product changes a customer's events.

## Security

Only administrators may change a reporter's program, checks and profile. A reporter that can't tell judges nothing and says `untrusted`.

- A profile and a check are data. No value from one is ever run, put in a command line or used as a pattern. An integration's file can't use a YAML alias or nest more than 16 deep. hyperi-agent reads both from its own config, with that file's limits.
- The profile, the check file, the program, the job and every folder above them can be written by an administrator alone. The reporter checks that at each run. hyperi-agent also checks as it loads its config, and a failure there stands until a reload.
- Where that fails one `untrusted` summary names the first such path, with the profile's fields and `checker_hash` empty. The reporter judges no fact, leaves the state alone and always gives `interval`. A long path is cut, never the reason. An error it didn't expect goes out the same way as `error`.
- The state can be written by an administrator and the job's own account.
- hyperi-agent checks in its own process, with no job, script or child.
- An integration's job is a oneshot of the OS's own scheduler, or on a Mac a child of the forwarder's LaunchDaemon with a time limit. It runs under a low-rights account that nothing else uses. It holds no credential. It starts only the programs on a fixed list, each by full path with a clean environment. On Linux systemd takes its network away.
- An integration writes records where its own account and an administrator alone can write. The forwarder knows them by that place. A file's folder is an administrator's, whose job rotates it. The account can't create, rename, delete or link there. An install follows no link above it. A receiver that can tell which host sent a record should check `device` against it.
- `checker_hash` shows drift between hosts. For tampering the host's audit rules watch the program, the profile, the job and the state. A host whose summary stops is a finding.

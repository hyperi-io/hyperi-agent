# Configuring hyperi-agent

The agent reads one YAML file, and a key it doesn't know is an error naming the file and the key. Every key, with its type and default, is in [reference/agent-config.md](reference/agent-config.md), generated from [the schema](../schema/agent-config.schema.json). This page covers the keys most sites touch.

## Collection and delivery

- `profiles`: what to collect, by name, such as `[high, web, tls-check]`. The names add up in any order. With no level named it's `medium`. More in [profiles](profiles.md).
- `leave_out`: overlays and services to turn off, whether `profiles` names them or the agent found them.
- `sources`: leave it out and the agent reads what the profiles pick for this OS ([collection](collection.md)). A list here replaces that whole selection, every Event Log list on Windows included. Service discovery still runs for the services `profiles` picks, or all with `discover.services: all`.
- `collection.budget.eps`: a rate for the default selection, in events per second over 5 minutes. Forwarded events don't count. It changes what is read and never caps what is sent. Over it for 10 minutes the level steps down. It steps back up after an hour under half of it. A level `profiles` names never steps. On macOS it only reports, as `low` and `medium` read the same there. Beside the macOS endpoint integration, that integration's own profiles decide what is in its spool. Off by default.
- A file source's `encoding`: `auto` reads UTF-8, or UTF-16 by its byte order mark or its NUL bytes. A file in a Windows ANSI or CJK code page names it, such as `windows-1252` or `shift_jis`. Bytes that don't decode become U+FFFD, and each record that has one counts in `agent_source_undecodable_total`.
- A `journald` source run by a user other than root needs `systemd-journal`, `adm` or `wheel` membership to see the whole journal.
- A source's `start`: `now`, the default, skips what a log already holds when the agent first starts. `oldest` sends that too.
- `sink.endpoints`: tried in order. Credentials are `basic` or `bearer`. A plain `http://` URL is rejected unless its host is `localhost` or a loopback address.
- `password_file` and `token_file`: a credential in its own file, readable by root and the agent's account alone. One written into `agent.yaml` is open to any account that can read that file, so give the config mode 0600.
- `sink.tls.extra_ca`: CAs added to the ones the host trusts, or the only ones trusted when `tls.exclusive` is set.
- `spool.enabled`: queue batches on disk under `state_dir/spool` while the sink fails, so sources keep reading. Off by default. More in [delivery](delivery.md).
- `scrub`: secrets and personal data are replaced with tokens in every record a source reads. On by default, and `scrub.mode: observe` counts without changing anything. More in [scrubbing](filters.md#scrubbing).
- `agent.routing_tags`: each record says what kind of log it is, as `_tags.hyperi.dataset`, for a receiver to route on. On by default. `dataset` on a file source names your own logs, and `agent.host_detail` adds the host's version and addresses. More in [routing tags](routing-tags.md).
- `state_dir`: where positions are kept. Defaults per OS. On Linux, make any other folder first, give it to the `hyperi-agent` user and add it as `ReadWritePaths=` in a drop-in for `hyperi-agent.service`. On Windows the agent's account has to be able to write to it.

On Unix the config, CA bundles, client key, `password_file`, `token_file`, `header_files` and `scrub.hash_key_file` must be owned by root or the agent's user and writable by nobody else. The same goes for every folder above those files. The key and credential files must be readable by them alone too. A group named like the agent's user, with the agent a member, counts as that user. On Windows the same rule reads the ACLs, trusting SYSTEM, Administrators, TrustedInstaller and the agent's account. More in [security](security.md).

## Reporting

- `pipeline.heartbeat_secs`: how often the agent reports its counts, when it last delivered, how old its oldest unsent record is, when the first of its client certificates expires and any clock step. It lists each source's records read, dropped, errors, gaps, last error and queue depth. It also reports the bytes held in deleted files the agent still has open, and the SHA-256 of the config and the binary, which the start record has too. 0 turns it off.
- On Windows the heartbeat also says whether command lines in event 4688 and script block logging (4104) are on, as `audit`. The agent never changes the audit policy. Run as an administrator, `validate --explain` prints each audit subcategory and, where one is off, the events the agent loses.
- `pipeline.sink_failing_secs`: how long the sink may keep failing before the agent warns, in the Windows Application log and as a record once the sink is back. Defaults to 300, 0 turns it off. The event ids are in [events.md](events.md).
- `metrics.enabled` and `metrics.otlp`: metrics are off until `enabled: true` or a `metrics.otlp` collector turns them on. `enabled: false` always turns them off, and an OTLP sink alone sends none.
- `metrics.interval_secs` and `metrics.host`: how often the agent measures the host's CPU, memory, disks, filesystems, network and processes, and its record counts, and which disks, filesystems and interfaces count. Every 60 seconds by default, 10 at least. What is left out by default is in [metrics.md](metrics.md) with the series.
- `metrics.services`: whether the agent also sends the figures nginx, Apache, IIS and SQL Server keep of themselves, and the Prometheus pages of other services on this host to read. Off by default, and not on macOS. [metrics.md](metrics.md) says what each service needs.
- `tls-check` in `profiles` and `checks.site`: compare the host's settings with a list. Off by default. Each sends a summary at start and every `checks.interval_secs`. A check's own result goes at start, once a day and when it changes. More in [checks](checks.md) and [your own checks](site-checks.md).
- `secrets.scan`: counts the files on a Linux or macOS host that hold a token, once a day, by owner, sort of place and rule. Off by default. No path or token is sent. More in [counting files that hold tokens](secret-files.md).
- `noise_filter`: leaves [known noise](filters.md#known-noise) out of the default selection on Windows and macOS. On by default. The macOS list is empty. `noise_filter_except` takes the ids of the drops to turn off.
- `filters`: rules that run on every source ([filters.md](filters.md)).
- `attack_labels`: adds the MITRE ATT&CK techniques an event is relevant to. Off by default ([attack-labels.md](attack-labels.md)).
- `tap.enabled`: whether `hyperi-agent tap` can watch the running agent. On by default, as only an administrator or the agent's account can open it. A change takes effect at the next restart.

## Resources and reloads

`pipeline.cpu_cap_percent` is the share of the host's CPU the Windows service may use. It defaults to 25, 0 turns the cap off, and a change takes effect at the next restart. The service also runs at below-normal priority with low I/O priority. On Linux the service runs at nice 10 with the lowest best-effort I/O priority, and systemd caps it at one core.

A config change applies on a reload: `systemctl reload hyperi-agent` or `kill -HUP` on Linux and macOS, `sc.exe control HyperIAgent paramchange` on Windows. A config the agent rejects leaves it running on the one it has, and the log says why. At start it falls back to the last config that started. A misspelt key in the file is an error, and so is the retired `tls` section or TLS profile (`standard`, `strong`, `commercial`, `prod`, `devtest` or `highsec`).

A start and `validate` warn of a setting that loads but can't work, such as:

- a relative source path, or a file sink inside its own source
- a proxy that is blank or has no `://`
- a `pin` on a route with no beacon, where the sink still trusts the host's CAs
- a failover endpoint that would use another default port than the one its route proved
- a route filter that doesn't compile
- with no config file, a misspelt section set by policy or the environment. Over a file that section is an error.

`validate` warns of a `state_dir` below a file. A start or a reload rejects it.

`log.level` (`error`, `warn`, `info` by default, `debug` or `trace`) applies without a restart. `LOG_LEVEL`, or a `RUST_LOG` that names a level alone, overrides it from the environment.

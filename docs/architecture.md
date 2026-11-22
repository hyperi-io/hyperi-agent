# hyperi-agent architecture

hyperi-agent tails a host's log files and delivers every line at least once to a receiver over HTTPS, syslog or gRPC. It is the last resort below agentless and platform-native collection, for what neither reaches.

![L3 Components -- hyperi-agent](architecture.svg#gh-light-mode-only)
![L3 Components -- hyperi-agent](architecture-dark.svg#gh-dark-mode-only)

*Figure 1. L3 Components -- hyperi-agent. A record's position is stored after the receiver has it, or has rejected it.* Up: none. Down: none. Source: [architecture.mmd](architecture.mmd).

## How data flows

Each step is a box or arrow in Figure 1.

1. Service discovery, when `discover.services` names any, finds each installed catalogue service's config, reads its log locations from it, and starts a source for each log: a File tail, a journal read or an Event Log channel. It looks again every `discover.rescan_secs`. A journal read turns journald's `Suppressed N messages` and `Missed N kernel messages`, and the kernel's `audit_lost` total, into gap records sent ahead of the entry that reported them.
2. File tail lists its globs every `scan_ms` and reads each file every `poll_ms`, from the stored cursor where there is one. Each complete line becomes a record whose id comes from the host, the stream, the byte offset and the line's bytes, so a resent line keeps its id and a line whose bytes changed gets a different one. `max_events_per_sec` caps the records a source sends in a second: past it the source stops reading until the next is due, so nothing is dropped.
3. Pipeline batches records by count, size and wait, stamps the config's `tags` and `fields` on each, numbers each in its stream (`stream` and `seq`, from 1, stored with the stream's cursor so a restart carries on from it), and hands the batch to the Sink. A receiver that finds a `seq` missing has lost a record between the agent and itself. A stream's first position is stored at once, before any batch, so a restart never moves `start: now` forward.
4. Sink answers delivered, retry, hold or reject. A retry waits with backoff, honouring a `Retry-After` given in seconds, up to an hour. A hold (a redirect, or a 401, 403, 404, 405, 407 or other 4xx that says the address or credentials are wrong) waits the longest backoff and never rejects. A reject is split in halves until the one rejected record is left, which goes to the reject file.
5. Once every record in a batch is delivered or rejected, Pipeline writes every stream's last position to one cursor file: temp file, sync, rename, once per flush however many streams moved, and not at all when none did. A crash before that resends the batch. A graceful stop gives the batch in hand up to 5 seconds to finish first.

## Components

| Part | Role | Page |
|---|---|---|
| Service discovery | Finds catalogue services in three steps (installed, its config, the logs that config names) and starts a source per log: a File tail, a journal read or an Event Log channel. Off by default. Each service is a YAML definition, built in from `catalogue/` or a site's own in `services.d/` ([services.md](services.md)): seven Windows services, eleven Linux ones and seventeen for container hosts (Kubernetes node services, Docker, keepalived and the pod families). IIS, PostgreSQL and BIND name a handler in code | [services.md](services.md) |
| File tail | One stream per file, keyed by inode or by a hash of its first 1024 bytes. Survives rename, truncation and an in-place rewrite | this page |
| Pipeline | Batching, the start record probe, delivery retries, reject narrowing and cursor commits | this page |
| Sink | Delivers a batch: HTTPS, syslog over TCP or TLS, gRPC over TLS or plain to a loopback receiver, or an NDJSON file | this page |

## External dependencies

The agent needs one receiver, chosen by `sink.type`. An HTTPS intake gets JSON batches and must answer with a status: 200, 201 and 204 mean stored by default. A syslog receiver gets RFC 5424 messages with octet framing (RFC 6587), the record as the JSON message body. A gRPC receiver gets each batch as one Vector `PushEvents` call, over TLS with the `tls` settings at an `https://` address, or plain at a loopback `http://` one. The `file` sink writes NDJSON to a local path, for tests and air gaps.

TLS trust comes from the OS certificate store, so an enterprise's roots and intermediates are trusted with no extra config. `tls.extra_ca` adds PEM roots, and `tls.exclusive` trusts those and nothing else.

`sink.type: routes` lists ways to reach that one receiver in order, such as an internal collector and an external one. Records go through the first route whose proof holds. `verified` is a TLS handshake that trusts only the route's pinned CA files, `checked` is the default gateway's MAC and the host's subnet plus an accepted TCP connect, and `static` is never probed. A proven route's sink connects only to the address its proof checked, and keeps the name for TLS, so an http sink there takes one host and no proxy. An address that stops accepting connections drops the route until a new proof passes. With no route proven the agent holds and keeps every cursor where it is, then proves the routes again on a network change or a wake from sleep.

A route's name is looked up through the OS, or through the DNS servers in its `dns.servers`. When a TLS proof fails and no route is `verified`, the agent asks DNS over HTTPS resolvers named by IP, Cloudflare, Quad9 and Google by default (`dns.fallback`, `[]` to turn it off), and trusts only its built-in roots for them. A different address that passes the proof is used, and the log and heartbeat name the hijack. The same address means the path is intercepted, and no answer means a captive portal, so the route holds. While the OS reports a captive portal the agent asks nothing and waits for the change. On a network the OS reports as metered, bulk records wait for one that is not, unless `metered: send`. Heartbeats still go, and so do the gap records in the held batch. Linux reads metered and portal from NetworkManager, Windows from its connectivity hint, and macOS from the network path.

## Deployment variants

One binary per OS, built from a shared core and one crate per OS. All three builds run the same pipeline and sinks. With no `sources` in the config, the Linux build reads `auth.log` or `secure`, else the journal's auth and authpriv entries through `journalctl`. The Windows build reads the Event Log selection the MSI installs for the `collection` level (`low`, `medium` or `high`, each holding the level below), plus an overlay for each of the host's roles, such as `dc` on a domain controller. They are the same query lists WEF uses in edge-integration-windows, merged into one, with every channel but Security, System and Application optional. `collection.budget.eps` sets a load budget for the default selection, measured over 5 minutes. Over it for 10 minutes, an `auto` level steps down one level, never below `low`, and it steps back up after an hour under half the budget, never above `medium`. Each step resumes every channel from its last position and is logged with its reason. A channel the higher level adds catches up from where it last stopped, and the two hold times damp a catch-up that goes back over budget. Linux and macOS detect the same sources at every level, so there the budget only reports. A pinned level (`collection.level: low`, `medium` or `high`) never steps. The heartbeat's `collection` field has the level, whether it is pinned, the budget, the measured rate, the 10 busiest streams and the last step. CAPI2/Operational and SMBClient/Operational grant read to Administrators alone, and a domain controller has no local Event Log Readers group for Security, so the MSI adds a read entry for the agent's own account to each and puts the original back on uninstall. The macOS build detects nothing, so its config lists its sources.

On Windows, File tail keys files by fingerprint, so a file under 1024 bytes is not read until it grows past that.

Each Linux and Windows release artefact has a CycloneDX 1.6 SBOM of the crates in its binary, written by cargo-cyclonedx in CI: `hyperi-agent-linux-<arch>.cdx.json` beside the tarball and packages, and `hyperi-agent-<version>.cdx.json` beside the MSI, which also goes to the update feed's folder.

`cargo build --features fips` runs TLS on aws-lc-rs's FIPS 140-3 module for the HTTPS, gRPC and syslog sinks alike. It is off by default. The agent logs `crypto: FIPS 140-3 module` at start and exits if the provider is not in FIPS mode. It builds with CMake and Go. Windows adds Perl, NASM and libclang, and its module is a DLL (`aws_lc_fips_<version>_crypto.dll`, in the `aws-lc-fips-sys` build output) that sits beside `hyperi-agent.exe`. The MSI does not carry it. `fips.yml` builds both OS versions and starts them on each CI run, and no release artefact uses the feature.

## Design considerations

- No network port. The agent connects out. The one way in is `hyperi-agent tap`, and only from the same host: on Unix a socket with mode 0600 in `<state_dir>/tap`, a folder with mode 0700, which admits a connection only when its peer credentials are root or the agent's account. On Windows the named pipe `\\.\pipe\hyperi-agent-tap`, whose DACL grants SYSTEM, Administrators and the agent's account and which rejects remote clients. A viewer that falls behind misses records and is told how many, so the pipeline never waits on it. `tap.enabled: false` opens neither, and a change to it takes effect at the next restart, not on a config reload.
- No TLS verification bypass. A self-signed receiver needs its certificate in `tls.extra_ca`.
- Symbolic links are skipped unless `follow_symlinks` is set. A link in the fixed part of a pattern is followed only when root or the agent's account owns it. Skipped, a user who can write a log folder cannot point the agent at a file they cannot read themselves: the listing never descends a linked folder, and on Linux the path the kernel reports for the opened file must match the listed one. On Unix a file with more than one hard link is skipped too: a hard link keeps its target's owner, so no owner can be trusted.
- The config, its CA bundles and its client key are read through a trust check on Unix: each file and every folder above it must be owned by root or the agent's user and writable by nobody else. A key, `password_file` and `token_file` must also be readable by nobody else. Windows reads each file's ACL instead: only SYSTEM, Administrators, TrustedInstaller and the agent's own account may change the file or a folder above it, and the readers rule is the same.
- Linux service discovery holds every service config file, include, unit file and `envvars` file it reads to the same check. A definition's `config_owners` may own that service's files too, as stock PostgreSQL (`postgres`) and slapd (`openldap`, `ldap`) install them. That account can then choose which files the agent reads into the SIEM, never where the data goes. A link is followed only when the link and its folder pass it too. A log folder those configs name may have any owner, and is refused only when it or a folder above it is writable by anyone without the sticky bit. A path that fails is passed over and named by `validate --explain`.
- A plain `http://` endpoint is refused unless its host is `localhost` or a loopback address.
- Disk use is bounded. Cursors are one file, rewritten at most once per flush. The reject file holds 10 MB plus 2 rotated files, 30 MB at most, the oldest dropped first.
- Syslog has no acknowledgement. A syslog batch counts as delivered once written and flushed, so a receiver that fails after that loses it.

## Why it's built this way

- Every default is a trade-off between security and upkeep. We take the secure option where it needs no config, and make the rest opt-in. When the agent can't confirm it's reaching the real collector, it sends nothing and keeps its place in every log, then catches up once it can.
- The cursor moves after delivery, not before. Losing a line is worse than sending it twice, and the stable record id lets a receiver drop the duplicate. The id hashes the install's own id, not the host name, so VMs cloned from one image don't share ids.
- A key the config does not know is an error naming the file and the key. A misspelt key in a security agent's config would otherwise be ignored without a word.
- A rejected batch is narrowed by halves. One bad record never holds up the rest, and that one record is set aside.
- The start record goes alone first after every start, so a receiver that rejects the agent's envelope is found before any real record could be rejected.
- Discovery reads a log's location from the service's config, because services move their logs and a guessed path reads nothing. A fixed path is used only where it is the service's documented default and no config names one, such as the kubelet's `/var/log/pods`.

## Diagram map

- Figure 1. L3 Components -- hyperi-agent

## What's next

- Config keys: [the generated reference](reference/agent-config.md), from `schema/agent-config.schema.json`.
- Operations: `hyperi-agent validate --explain` prints what a config will run and why, and `pipeline.heartbeat_secs` sets how often the agent reports its own counts.
- Local health: [the agent's own events](events.md), the Windows Application log ids and the `source.type: agent` records, and `pipeline.sink_failing_secs` sets how long the sink may fail before the agent says so.
- Reload: SIGHUP, or the Windows service's parameter-change control, re-reads the config. A refused config leaves the agent on the one it has. Any change but `log.level` stops the pipeline, which stores the cursors of what it delivered, and starts a new one from them, so a batch read under the old config is never acknowledged into the new. A `log.level` change applies with no restart. The heartbeat carries `last_delivered`, `oldest_unread_age_secs` (0 when nothing waits) and, on Windows with the update task on, `latest_version`.
- Source health: each heartbeat lists up to 20 sources as `sources`, those with errors or gaps first and then the busiest, and `sources_omitted` counts the rest. Per source: `read`, `dropped` (read and not sent, by its `include` and `exclude` patterns), `errors` with `last_error` (160 bytes at most), `gaps` and `depth` (its records waiting in the pipeline's channel). A file a source rejects, such as one with a second hard link, is an error. `held_deleted_bytes` is the size of deleted files the agent still holds open, which keep their disk space until it lets go. The start record and every heartbeat have `config_hash` and `binary_hash`, both SHA-256. The config is hashed as loaded with its keys in order and without its `log` section, so whitespace, comments and the log level change nothing. Credentials, header values and URL user info are masked first, so a rotated credential changes nothing either.
- Memory: `pipeline.memory_limit_mb` is off by default. Over the limit the agent stops reading, so no cursor moves and no record is dropped, and it resumes below 90% of it. The heartbeat carries `memory_paused` and `memory_pauses`. The limit reads the cgroup or `VmRSS` on Linux and never trips on a host with no readable usage, which the log says at start.
- Working on the code: [CONTRIBUTING.md](../CONTRIBUTING.md#context).

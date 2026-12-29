# hyperi-agent architecture

hyperi-agent tails a host's logs and masks the secrets and personal data its rules find in them by default ([filters.md](filters.md#scrubbing)). It delivers each line at least once to a receiver over HTTPS, gRPC or OTLP, within the limits [delivery.md](delivery.md) sets out, or sends it over syslog or one-way UDP.

![L3 Components -- hyperi-agent](architecture.svg#gh-light-mode-only)
![L3 Components -- hyperi-agent](architecture-dark.svg#gh-dark-mode-only)

*Figure 1. L3 Components -- hyperi-agent. The pipeline alone writes the cursor store and the reject file.* Up: top of hyperi-agent. Source: [architecture.mmd](architecture.mmd).

hyperi-agent is the last resort below agentless and platform-native collection, for what neither reaches.

## How data flows

Each step is a box or arrow in Figure 1.

1. Service discovery, when `discover.services` names any, finds each installed catalogue service, reads its log locations from its config, and starts a source per log. Every `discover.rescan_secs` it starts sources for services it hadn't found and restarts a source whose log locations changed from its stored position. Each rescan stops the source of a service that is gone.
2. File tail lists its globs every `scan_ms` and reads each file every `poll_ms`, from the stored cursor. Each line's record id hashes the install's id, the stream, the byte offset, the line's bytes and how often the file has been rewritten in place. So a resent line keeps its id and a line whose bytes changed gets a different one. Past `max_events_per_sec` a source stops reading until the next second, so nothing is dropped.
3. Pipeline batches records by count, size and wait, stamps the config's `tags` and `fields`, and numbers each record in its stream (`stream` and `seq`, from 1). A missing `seq` is a record that was lost, rejected or dropped by the sink's filters.
4. Sink delivers the batch, retries it, holds it, or narrows a rejected batch to the one bad record ([delivery.md](delivery.md)).
5. Once every record in a batch is delivered, rejected or synced to the disk queue, Pipeline writes every stream's position to one cursor file: temp file, sync, rename. A crash before that resends the batch. A stream's first position is stored at once, so a restart never moves `start: now` forward. With the disk queue on, a first position waits its turn behind the batches before it, and longer while the queue is full. A log made while the agent was down is read from its first line. A graceful stop gives the batch in hand up to 5 seconds.

## Components

The boxes inside the agent in Figure 1, and the page for each:

| Part | Role | Page |
|---|---|---|
| Service discovery | Finds installed services and their logs, off by default | [services.md](services.md) |
| Sources | Files, the journal, Event Log, unified log and host checks | [collection.md](collection.md), [checks.md](checks.md) |
| Pipeline | Filters, batches, retries, rejects and cursor commits | [filters.md](filters.md) |
| Sink | HTTPS, syslog, gRPC, OTLP, one-way UDP or an NDJSON file | [delivery.md](delivery.md) |

- Service discovery reads YAML definitions, built in from `catalogue/` or a site's own in `services.d/`, and starts a File tail, journal read or Event Log channel per log.
- A File tail, one of the sources, keys each stream by inode or by a hash of its first 1024 bytes, and survives rename, truncation and an in-place rewrite.
- The Pipeline writes the start record, and narrows a rejected batch to the bad record.
- The Sink sends through one route, or the first of several that proves itself.

## External dependencies

One receiver, chosen by `sink.type`: an HTTPS intake, a syslog receiver, a gRPC receiver taking Vector's `PushEvents`, an OpenTelemetry collector taking OTLP logs, a one-way UDP receiver, or a local file. `metrics.otlp` can name a second collector for metrics. TLS trust comes from the OS certificate store unless the config names a CA alone. A list of routes can reach the receiver several ways, with DNS over HTTPS to catch a hijacked name ([delivery.md](delivery.md)).

## Deployment variants

One binary per OS, from a shared core and one crate per OS, all running the same pipeline and sinks. With no `sources` in the config, the agent picks a default, sized by `collection.level` on Linux and Windows. Linux reads its auth and audit logs, the system log and the package logs. Windows reads an Event Log selection, an overlay per detected role and `ForwardedEvents`. macOS reads the macOS endpoint integration's spool, or the unified log where the integration isn't installed ([collection.md](collection.md)).

Each Linux, macOS and Windows release artefact has a CycloneDX 1.6 SBOM of the crates in its binary. On the download host the files are `hyperi-agent-linux-<arch>.cdx.json`, `hyperi-agent-macos-<arch>.cdx.json` and, beside the MSI, `hyperi-agent-<version>.cdx.json`. On the GitHub release each is `hyperi-agent-<version>-<os>-<arch>.cdx.json`. A FIPS 140-3 build is a cargo feature that no release uses ([delivery.md](delivery.md)).

## Design considerations

- No listening port. The one way in is `hyperi-agent tap`, from the same host: as root or the agent's account on Unix, and as SYSTEM, an administrator or the agent's account on Windows.
- Only trusted accounts may control a file that steers the agent: its config, its keys and the service configs discovery reads. Symbolic and hard links that would let a user point the agent elsewhere are skipped. The accounts for each OS are in [security](security.md).
- No TLS verification bypass, and plain `http://` only to a loopback address or a proxy. Records stay under TLS inside the proxy's tunnel, but a user name and password in the proxy's URL cross to it unencrypted.
- Disk use is bounded. There is one cursor file, with one entry a stream. A reject file takes 30 MB at most, and so does the log on Windows and macOS. The disk queue, when on, takes up to `spool.max_mb`, and the newest queue set aside as damaged stays beside it.
- Memory is bounded when `pipeline.memory_limit_mb` is set: over it the agent pauses its reads, and drops nothing.
- SIGHUP, or the Windows service's parameter-change control, reloads the config. A rejected config leaves the agent on the one it has. A config rejected at start runs the last one that started, kept as `last-good-config.yaml` in the platform's state folder. Another `--config` file has its copy in a `config-` folder there. Give a trial run beside the service its own `state_dir`, or it takes over the read positions and disk queue. Where the OS has a policy store, `last-good-policy.json` is kept beside it, so a bad policy value falls back too. The log says so, as Application log id 30 on Windows, or 31 for a rejected reload ([events.md](events.md)).
- A `log.level` change applies at once, unless the checks were `untrusted` when loaded. Any other restarts the pipeline from its stored cursors, so a batch read under the old config is never acknowledged under the new. These wait for a restart: `tap.enabled`, `pipeline.cpu_cap_percent`, the connection and the interval of the agent's own metrics. Metrics turned off stop at once, and turned on again they wait too.
- A new `state_dir` leaves the read positions and the disk queue in the old folder. What is in that queue isn't sent, so let it drain first. `hyperi-agent tap` on Linux and macOS finds the new folder after a restart.

## Why it's built this way

- Every default is a trade-off between security and upkeep. We take the secure option where it needs no config, and make the rest opt-in. Over TLS the agent sends nothing until the certificate checks out, keeps its place in every log and catches up once it can. A `checked` or `static` route, plain syslog and one-way UDP are opt-ins that weaken this.
- The cursor moves after delivery. Losing a line is worse than sending it twice, and the stable record id lets a receiver drop the duplicate. The id hashes the install's own id, and a cloned VM gets its own once its machine id differs, so reset the machine id before cloning an image.
- A key the config doesn't know is an error naming the file and the key. A misspelt key in a security agent's config would otherwise be ignored without a word.
- A rejected batch is narrowed by halves, so one bad record never holds up the rest, unless `stored_count` is set.
- Discovery reads a log's location from the service's config, because services move their logs and a guessed path reads nothing. A fixed path is used only where it's the service's documented default and no config names one, such as the kubelet's `/var/log/pods`.

### Shared event rules

hyperi-agent and the Linux, Windows and macOS endpoint integrations are four products that grew separately. They share one rule set on purpose, so an event is collected, left out or labelled the same way whichever of them reads it.

- This repo holds the master in [rules/](../rules/README.md) and MITRE's table in [attack/](../attack/README.md). Rules flow one way, from here to the integrations.
- Each product stands alone. An integration builds from its own copy, pinned by commit and hash, and needs neither this repo nor a network to build, test or install. The agent has its copy built in.
- A rule one product alone can run stays in that product: auditd rules in edge-integration-linux, Sysmon modules in edge-integration-windows and the macOS integration's audit rules and their labels in its own repo.
- The rules are data, not CEL. A drop goes into the OS's own query, so the event is never read. A label is filed under a key, a program or an event id, so a record is tested against the rules filed there and no others.

## Diagram map

- Figure 1. L3 Components -- hyperi-agent

## What's next

- For receivers, retries, TLS, routes and DNS, read [delivery](delivery.md). [OTLP](otlp.md) and [one-way UDP](one-way-udp.md) have pages of their own.
- For the field a receiver routes on, read [routing tags](routing-tags.md).
- For what the agent reads by default and the load budget, read [collection](collection.md).
- For the checks of the host's settings, read [checks](checks.md) and [your own checks](site-checks.md).
- For the tap, the file trust checks and links, read [security](security.md).
- For the Windows Application log ids, the heartbeat and the agent's own records, read [events](events.md).
- For every key, read the [config reference](reference/agent-config.md), generated from `schema/agent-config.schema.json`. `hyperi-agent validate --explain` prints what a config will run and why.
- To work on the code, start at [CONTRIBUTING.md](../CONTRIBUTING.md#context).

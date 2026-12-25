# hyperi-agent architecture

hyperi-agent tails a host's logs and masks the secrets and personal data in them by default ([filters.md](filters.md#scrubbing)). It delivers each line at least once to a receiver over HTTPS, gRPC or OTLP, within the limits [delivery.md](delivery.md) sets out, or sends it over syslog.

![L3 Components -- hyperi-agent](architecture.svg#gh-light-mode-only)
![L3 Components -- hyperi-agent](architecture-dark.svg#gh-dark-mode-only)

*Figure 1. L3 Components -- hyperi-agent. Dashed boxes are external, and the dashed arrow is the error path.* Up: top of hyperi-agent. Source: [architecture.mmd](architecture.mmd).

hyperi-agent is the last resort below agentless and platform-native collection, for what neither reaches.

A record's position is stored once the receiver has it, has rejected it, or the disk queue has synced it.

## How data flows

Each step is a box or arrow in Figure 1.

1. Service discovery, when `discover.services` names any, finds each installed catalogue service, reads its log locations from its config, and starts a source per log. Every `discover.rescan_secs` it starts sources for services it hadn't found and restarts a source whose log locations changed from its stored position. Each rescan stops the source of a service that is gone.
2. File tail lists its globs every `scan_ms` and reads each file every `poll_ms`, from the stored cursor. Each line's record id hashes the install's id, the stream, the byte offset, the line's bytes and how often the file has been rewritten in place. So a resent line keeps its id and a line whose bytes changed gets a different one. Past `max_events_per_sec` a source stops reading until the next second, so nothing is dropped.
3. Pipeline batches records by count, size and wait, stamps the config's `tags` and `fields`, and numbers each record in its stream (`stream` and `seq`, from 1). A receiver that finds a `seq` missing has lost a record on the way.
4. Sink delivers the batch, retries it, holds it, or narrows a rejected batch to the one bad record ([delivery.md](delivery.md)).
5. Once every record in a batch is delivered or rejected, Pipeline writes every stream's position to one cursor file: temp file, sync, rename. A crash before that resends the batch. A stream's first position is stored at once, so a restart never moves `start: now` forward. With the disk queue on it waits behind the batches before it, for as long as the queue is full. A log made while the agent was down is read from its first line. A graceful stop gives the batch in hand up to 5 seconds.

## Components

The boxes inside the agent in Figure 1, and the page for each:

| Part | Role | Page |
|---|---|---|
| Service discovery | Finds installed services and their logs, off by default | [services.md](services.md) |
| Sources | File tails, the journal, the Event Log and the unified log | [collection.md](collection.md) |
| Pipeline | Filters, batches, retries, rejects and cursor commits | [filters.md](filters.md) |
| Sink | HTTPS, syslog, gRPC, OTLP or an NDJSON file | [delivery.md](delivery.md) |

- Service discovery reads YAML definitions, built in from `catalogue/` or a site's own in `services.d/`, and starts a File tail, journal read or Event Log channel per log.
- A File tail, one of the sources, keys each stream by inode or by a hash of its first 1024 bytes, and survives rename, truncation and an in-place rewrite.
- The Pipeline writes the start record, and narrows a rejected batch to the bad record.
- The Sink sends through one route, or the first of several that proves itself.

## External dependencies

One receiver, chosen by `sink.type`: an HTTPS intake, a syslog receiver, a gRPC receiver taking Vector's `PushEvents`, an OpenTelemetry collector taking OTLP logs, or a local file. TLS trust comes from the OS certificate store. A list of routes can reach the receiver several ways, with DNS over HTTPS to catch a hijacked name ([delivery.md](delivery.md)).

## Deployment variants

One binary per OS, from a shared core and one crate per OS, all running the same pipeline and sinks. With no `sources` in the config, the agent picks a default, sized by `collection.level` on Linux and Windows. Linux reads its auth and audit logs, the system log and the package logs. Windows reads an Event Log selection plus an overlay per detected role. macOS reads the macOS endpoint integration's spool, or the unified log where the integration isn't installed ([collection.md](collection.md)).

Each Linux, macOS and Windows release artefact has a CycloneDX 1.6 SBOM of the crates in its binary. On the download host the files are `hyperi-agent-linux-<arch>.cdx.json`, `hyperi-agent-macos-<arch>.cdx.json` and, beside the MSI, `hyperi-agent-<version>.cdx.json`. On the GitHub release each is `hyperi-agent-<version>-<os>-<arch>.cdx.json`. A FIPS 140-3 build is a cargo feature that no release uses ([delivery.md](delivery.md)).

## Design considerations

- No listening port. The one way in is `hyperi-agent tap`, from the same host: as root or the agent's account on Unix, and as SYSTEM, an administrator or the agent's account on Windows.
- Every file that steers the agent, its config, keys and the service configs discovery reads, must be controlled by root or the agent's account. Symbolic and hard links that would let a user point the agent elsewhere are skipped ([security.md](security.md)).
- No TLS verification bypass, and plain `http://` only to a loopback address.
- Disk use is bounded. There is one cursor file, rewritten at most once per flush. A reject file takes 30 MB at most, and so does the log on Windows and macOS. The disk queue, when on, takes up to `spool.max_mb`, and the newest queue set aside as damaged stays beside it.
- Memory is bounded when `pipeline.memory_limit_mb` is set: over it the agent pauses its reads, and drops nothing.
- SIGHUP, or the Windows service's parameter-change control, reloads the config. A refused config leaves the agent on the one it has. A config refused at start runs the last one that started, kept as `last-good-config.yaml` in the platform's state folder. Where the OS has a policy store, `last-good-policy.json` is kept beside it, so a bad policy value falls back too. The log says so, as Application log id 30 on Windows, or 31 for a refused reload ([events.md](events.md)). A `log.level` change applies at once. Any other change restarts the pipeline from the cursors of what it delivered, so a batch read under the old config is never acknowledged under the new.

## Why it's built this way

- Every default is a trade-off between security and upkeep. We take the secure option where it needs no config, and make the rest opt-in. When the agent can't confirm it's reaching the real collector, it sends nothing and keeps its place in every log, then catches up once it can.
- The cursor moves after delivery. Losing a line is worse than sending it twice, and the stable record id lets a receiver drop the duplicate. The id hashes the install's own id, so VMs cloned from one image get different ids.
- A key the config doesn't know is an error naming the file and the key. A misspelt key in a security agent's config would otherwise be ignored without a word.
- A rejected batch is narrowed by halves, so one bad record never holds up the rest.
- Discovery reads a log's location from the service's config, because services move their logs and a guessed path reads nothing. A fixed path is used only where it's the service's documented default and no config names one, such as the kubelet's `/var/log/pods`.

## Diagram map

- Figure 1. L3 Components -- hyperi-agent

## What's next

- [delivery.md](delivery.md): receivers, retries, TLS, routes and DNS.
- [collection.md](collection.md): what the agent reads by default, and the load budget.
- [security.md](security.md): the tap, the file trust checks and links.
- [events.md](events.md): the Windows Application log ids, the heartbeat and the agent's own records.
- [Config reference](reference/agent-config.md), generated from `schema/agent-config.schema.json`. `hyperi-agent validate --explain` prints what a config will run and why.
- To work on the code, start at [CONTRIBUTING.md](../CONTRIBUTING.md#context).

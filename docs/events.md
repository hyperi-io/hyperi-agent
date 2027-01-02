# The agent's own events

The agent reports its own trouble two ways: as events in the Windows Application log, and as records in the stream it ships. Both work with the sink down.

## Windows Application log

The service writes under the source `HyperIAgent`, which the MSI registers with `EventCreate.exe` as its message file. Event Viewer shows each event's own text. Every kind has its own id, and the event's type follows how serious the agent judged it.

| Id | Type | Written when |
|---|---|---|
| 1 | Information | The service started |
| 2 | Information | The service stopped cleanly |
| 3 | Error | The service couldn't start, or stopped with an error |
| 4 | Warning | The agent's log file can't be written |
| 10 | Warning | The sink has failed for `pipeline.sink_failing_secs` |
| 11 | Information | The sink works again after id 10 |
| 20 | Warning | An Event Log channel denies the agent |
| 21 | Warning or Error | Events may have been lost between two reads |
| 30 | Error | The config was rejected at start |
| 31 | Warning | A reload was rejected, so the running config stays |
| 40 | Error | The update task stopped |
| 41 | Information | A release installed and stayed healthy |
| 42 | Warning | The feed's release is held, so not installed |
| 43 | Warning | The agent is below the feed's `minimum_safe` |
| 44 | Warning | A failed release was rolled back |

- 4 is said once, about `state\agent.log`.
- 10 fires after 300 seconds by default, and again each time that long passes while the sink still fails.
- 20 is looked at again every 60 seconds, and warns again only if the cause changes.
- 21 is a Warning for a channel that was cleared or wrapped, and an Error for a cursor file it couldn't read.
- 30's text says whether the agent runs the last config that started, or has none to run.
- 40 to 44 are written by `Update-HyperIAgent.ps1`. 41 means the release installed and passed its checks for 15 minutes. If the agent had crashed or stopped on an error in the day before, 41 says it took 3 or more such failures to roll the release back. It names any check left out because the agent already had that trouble, or says the release wasn't watched because the agent was stopped.
- 42's text gives the hold's reason, and 43 is written at each run until it no longer applies.
- 44 means a release crashed, rejected its config, failed its sink or stopped within 15 minutes, and the previous one was put back, at the next restart if the text says so. That release is skipped until the feed names another. A failed rollback is a 40. So is a watch cut short by a Windows restart, which rolls nothing back.

The update task judges a release by three things: whether the service still runs, its crashes in the System log, and ids 3, 10, 11 and 30. It reads the ids from `state\events\<id>.last`, the time each last happened, and not from the Application log, which any local user can write under the agent's source.

A call site in the agent logs at most 5 of these events a minute, and all of them together at most 60. The ones over the cap are counted and reported once the minute ends, as a record.

The agent writes its events only when it runs as the service. From a console it logs the same trouble to stderr.

## Checking an install

- Event Viewer, Windows Logs, Application: events from `HyperIAgent` show their text and not "The description for Event ID ... cannot be found".
- `Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='HyperIAgent'}` lists them with their ids.
- Take the sink down for longer than `pipeline.sink_failing_secs`: id 10 is written while it is down, and a record with `kind: sink_failing` reaches the sink once it is back.

## Records with `source.type: agent`

On every OS the agent's own WARN and ERROR log lines also ship as records, in the stream `agent:log` with `source.name: log` (bar those below). The start record, the heartbeat, the [checks](checks.md) of the host's settings and the daily [count of files with tokens](secret-files.md) (`source.name: secrets`) are the other `agent` records.

The start record's `message` is `hyperi-agent <version> by HyperI started, https://hyperi.io/open-source/hyperi-agent/`. A start on the last good config and a reload that restarts the pipeline have their own message. A reload that changes `log.level` alone sends none, unless the config, the program or a site's service definition was `untrusted` when the agent loaded it. All three have `product`, with its `name`, `vendor_name`, `version` and `url_string`.

```json
{
  "source": {"type": "agent", "name": "log"},
  "event": {
    "message": "the sink has been failing for 300s",
    "level": "warn",
    "target": "agent_core::pipeline",
    "kind": "sink_failing",
    "event_id": 10,
    "fields": {"down_secs": 300, "reason": "connection refused"}
  }
}
```

- `level` is `warn` or `error`. `kind` and `event_id` are there on the lines that are also Application log events 10, 20, 21, 30 and 31. Ids 1 to 4 are written to the log alone, and 11 is information, which doesn't ship.
- `fields` are the line's own key-value pairs. A key that names a credential, and a credential in the text, are replaced with `[REDACTED]`.
- `dropped` marks a note that lines were lost. A call site over its cap says "repeated, not sent", and a full queue says the agent's own events were dropped.

These records are rate-capped as the Application log events are, and wait in a queue of 256 that the pipeline sends from. A warning raised while the sink is down is delivered once the sink is back.

A failed delivery is not itself shipped. The pipeline's retry and rejection lines stay in the log, so a sink that is down doesn't fill the queue with records about being down.

## The heartbeat

The agent sends a heartbeat every `pipeline.heartbeat_secs`, with its own counts.

- `last_delivered` is when a batch last reached the receiver, or was written for syslog and one-way UDP. `oldest_unread_age_secs` is the age of the oldest record not yet sent, 0 when nothing waits. A record in the disk queue counts from when it was queued.
- `sources` lists up to 20 sources, those with errors or gaps first and then the busiest, and `sources_omitted` counts the rest. Each has `read`, `dropped` (read and not sent, by its filters and its `include` and `exclude` patterns), `errors` with `last_error` (160 bytes at most) and `gaps`. Each source has `depth` (its records waiting in the pipeline) and `undecodable` when not 0. A file the source rejects, such as one with a second hard link, counts as an error.
- `delivered` and `rejected` count records the receiver took, or the sink wrote for syslog and one-way UDP, and records sent to the reject file. `retries` counts failed delivery attempts and failed writes to the disk queue, `restarts` source restarts after a failure, and `filtered` records the sink's filters dropped. `scrub` totals what [scrubbing](filters.md#scrubbing) found by kind, with `records_changed` and `skipped_rules`.
- `scrub.by_source` lists up to 50 pairs of a source and a rule that knew a token there by its form, such as `github-pat`, and `by_source_omitted` counts the rest of the latest 1,024. `masked` tokens were replaced before they left the host. The log on the host still has them so fix the program that writes them. `observed` ones (left as written because the source only observes) come first. A sink rule may still have masked them. A pair counts from the agent's start, or from when it last rejoined those 1,024. A token in a field with a name like `api_key` is masked by that name, so it is in the totals alone.
- `uptime_secs`, `version` and `instance` (this install's id) say which agent sent it. `product` names it as the start record does. `clock_steps` counts jumps of the system clock of more than 5 minutes between heartbeats.
- `client_cert` has the `not_after` and `days_left` of the loaded client certificate that ends first. The log names each one that ends within 30 days, at start and once a day with heartbeats on or off. A replaced certificate file needs a reload, which it says once.
- `sink`, with `sink.type: routes`, has the `route` in use and its `proof`, why records are `held` when no route is proven, `holds` and `held_secs`. It has `metered`, `network_source`, `reach` and `bulk_held`, and `dns_findings`, which names a hijack per route ([delivery.md](delivery.md)).

## Host state and hashes

The heartbeat also reports the host's limits and what the agent runs.

- `held_deleted_bytes` is the size of deleted files the agent still holds open, which keep their disk space until it lets go.
- `spool`, with `spool.enabled`, has `available`, false when the disk queue would not open, and the `records` waiting in it. It has the `bytes` they take and `oldest_age_secs`, the age of the oldest ([delivery.md](delivery.md#disk-queue)).
- `memory_paused` and `memory_pauses` report `pipeline.memory_limit_mb`. The limit is off by default. Over it the agent stops reading, so no cursor moves and nothing is dropped, and it resumes below 90% of the limit. It reads the cgroup or `VmRSS` on Linux, the working set on Windows and the resident size on macOS. On a host with no readable usage it never trips, which the log says at start.
- `collection` has the default selection's level and load budget ([collection.md](collection.md)). `rules` has the `version` of the built-in event rules, `noise_filter` and `noise_filter_except` as set, and `noise_drops`, the ids of the [noise drops](filters.md#known-noise) the OS is running now. On Windows `audit` says whether command lines in event 4688 and script block logging (4104) are on. With the update task on, `update` has the task's state (`current`, `waiting`, `held` or `rolled_back`), the feed's `latest` and `minimum_safe`, and when it last checked. A feed the task rejects leaves `update` as it was, so an old check time means the task is failing.

The start record and every heartbeat carry `config_hash` and `binary_hash`, both SHA-256. The config is hashed as loaded, keys in order, without its `log` section, so whitespace, comments and the log level change nothing. Credentials, header values and URL user info are masked first, so a rotated credential changes nothing either.

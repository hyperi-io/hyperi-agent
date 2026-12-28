# Metrics

Metrics are off until you turn them on. Set `metrics.enabled: true` and they go over the OTLP sink's connection, or name a collector in `metrics.otlp` and they go there, which turns them on by itself. An OTLP sink alone sends none. `enabled: true` with neither a collector nor an OTLP sink is a config error. `enabled: false` always wins, with or without a collector.

```yaml
metrics:
  enabled: true
```

Once on, the agent measures the host and itself every `metrics.interval_secs` seconds, 60 by default and 10 at least. An unmounted disk leaves no series behind, and a source a reload removed leaves its counters where they stood. The name, type, unit and attributes of every series the agent defines are in [metrics-manifest.json](metrics-manifest.json), in the format scalo's `/metrics/manifest` serves. The tables here give each unit as OTLP writes it, `By` and `s` where the manifest has `bytes` and `seconds`. scalo's own series, such as the process gauges and `tls_client_handshakes_total`, aren't in it.

## Where they go

Metrics leave over OTLP, on one of two routes, whatever the sink is. `metrics.otlp` names a collector and takes the keys of `sink.type: otlp`, `filters` excepted: `endpoint`, `protocol`, `headers`, `tls`, `proxy`, `gzip` and `timeout_ms`. The metrics then use a separate connection. With `enabled: true` and no `metrics.otlp`, the OTLP sink's connection sends them, with the sink's endpoint, TLS, proxy and headers. A `routes` sink has no connection to share, so it needs `metrics.otlp`.

```yaml
sink:
  type: http
  endpoints: [{ url: https://intake.example.com/v1/events }]
metrics:
  otlp:
    endpoint: https://collector.example.com:4317
```

Both routes name the same resource as the OTLP logs do: `service.name`, `service.version`, `service.instance.id`, `host.name`, `host.id`, `host.arch`, `os.type`, `deployment.environment.name` and what `OTEL_RESOURCE_ATTRIBUTES` sets. Units are UCUM, with an annotation such as `{packet}` for a count.

A reload that changes `metrics.otlp` or the OTLP sink moves the host's and the services' metrics at once. The agent's own keep the connection they started with until the agent restarts, and a warning says so. A reload that turns metrics off, or leaves them no destination, ends the push until the next start. At a stop the agent sends its own last counts, and the host's last pass stands.

Group Policy and Jamf set `metrics.enabled`, `metrics.otlp.endpoint`, `protocol` and the `tls` keys, and reject `headers`, as they do for the OTLP sink.

## The host

`metrics.host.enabled` (on by default) measures the host. Names, types, units and attributes are the OpenTelemetry semantic conventions for system metrics, v1.46.0: <https://opentelemetry.io/docs/specs/semconv/system/system-metrics/>. The three load averages and `system.filesystem.inodes.usage` aren't in them, and have the OpenTelemetry Collector's names. <!-- prose-disable-line DOC-AGE-1 -->

<details>
<summary>The host series</summary>

| Series | Type | Unit | Attributes | Where |
|---|---|---|---|---|
| `system.cpu.time` | counter | `s` | `cpu.mode` | all |
| `system.cpu.logical.count` | sum | `{cpu}` | - | all |
| `system.cpu.load_average.1m`, `.5m`, `.15m` | gauge | `{thread}` | - | Linux, macOS |
| `system.memory.usage` | sum | `By` | `system.memory.state` | all |
| `system.memory.utilization` | gauge | `1` | `system.memory.state` | all |
| `system.paging.usage` | sum | `By` | `system.paging.state` | all |
| `system.disk.io` | counter | `By` | `system.device.name`, `disk.io.direction` | all |
| `system.disk.operations` | counter | `{operation}` | the same two | all |
| `system.disk.operation_time` | counter | `s` | the same two | all |
| `system.disk.io_time` | counter | `s` | `system.device.name` | Linux |
| `system.filesystem.usage` | sum | `By` | the five filesystem attributes | all |
| `system.filesystem.utilization` | gauge | `1` | the same but `state` | all |
| `system.filesystem.inodes.usage` | sum | `{inode}` | the five | Linux, macOS |
| `system.network.io` | counter | `By` | `network.interface.name`, `network.io.direction` | all |
| `system.network.errors` | counter | `{error}` | the same two | all |
| `system.network.packet.dropped` | counter | `{packet}` | the same two | all, on macOS received only |
| `system.network.packet.count` | counter | `{packet}` | `system.device.name`, `network.io.direction` | all |
| `system.process.count` | sum | `{process}` | `process.state` | all, by state on Linux |
| `system.uptime` | gauge | `s` | - | all |

</details>

- A counter runs from the host's start and says so, so an agent restart isn't a reset. One that goes down belongs to a disk or interface that was replaced, and starts again. macOS gives no CPU total that lasts, so `system.cpu.time` there counts from the agent's start.
- Linux wraps a disk's times, and Windows its operations, at 32 bits. The agent counts on past a wrap until it restarts, and then from what the OS has.
- `system.cpu.time` has each mode the OS counts, over every CPU. Linux gives `user`, `nice`, `system`, `idle`, `iowait`, `interrupt` and `steal`, macOS `user`, `nice`, `system` and `idle`, and Windows `user`, `system`, `idle` and `interrupt`.
- Memory `used` is the total less `available`, which is what a program could still have.
- The filesystem attributes are `system.device.name`, `system.filesystem.mode`, `system.filesystem.mountpoint`, `system.filesystem.state` and `system.filesystem.type`. Room kept for root is `reserved`, and `system.filesystem.utilization` is used over used and free, as `df` has it.
- A figure the OS doesn't give is left out, never sent as 0. The log says why once where a setting asked for it or the agent can't read it.

Two are off by default. `metrics.host.per_cpu` gives `system.cpu.time` for each CPU on Linux and Windows, by `cpu.logical_number`, in place of the total. `metrics.host.pressure` adds how long work waited, from Linux's pressure figures: `system.cpu.linux.pressure.some_time`, and `some_time` and `full_time` under `system.memory.linux.pressure` and `system.io.linux.pressure`, and `system.irq.linux.pressure.full_time`.

An application in a container sees the host's CPU, memory and disks but its own interfaces, processes and mounts. There the agent leaves those three out. Share the host's process and network namespaces with its container to send the first two, and mount the host's root in it as well (`-v /:/host:ro,rslave`) for the filesystems.

## Reading them in Prometheus and the Collector

Prometheus takes the metrics with `--web.enable-otlp-receiver`, at `protocol: http` and the endpoint `https://<host>:9090/api/v1/otlp`, or `http://127.0.0.1:9090/api/v1/otlp` on the same host. It names them its own way: `system.cpu.time` is `system_cpu_time_seconds_total`. How busy the CPU is, and how fast a disk is filling:

```promql
1 - sum by (instance) (rate(system_cpu_time_seconds_total{cpu_mode="idle"}[5m]))
  / sum by (instance) (rate(system_cpu_time_seconds_total[5m]))

predict_linear(system_filesystem_usage_bytes{system_filesystem_state="free"}[6h], 86400) < 0
```

The Collector's own `hostmetrics` receiver has older names for some of these, so a dashboard made for it needs these changes:

| Collector's `hostmetrics` | The agent |
|---|---|
| `state` on `system.cpu.time` | `cpu.mode`, `wait` as `iowait`, `softirq` in `interrupt` |
| `cpu` on every `system.cpu.time` | `cpu.logical_number`, with `metrics.host.per_cpu` |
| `state` on memory, with `free`, `cached` and `buffered` | `system.memory.state`, `used` and `available` |
| `state` on paging | `system.paging.state`, with no `cached` |
| `state` on filesystems | `system.filesystem.state` |
| `device` on disks and filesystems | `system.device.name` |
| `device` on interfaces | `network.interface.name` |
| `device` on `system.network.packets` | `system.device.name` |
| `direction` | `disk.io.direction`, `network.io.direction` |
| `mode`, `mountpoint` and `type` | `system.filesystem.mode`, `.mountpoint` and `.type` |
| `system.network.packets` | `system.network.packet.count` |
| `system.network.dropped` | `system.network.packet.dropped` |
| `system.processes.count` by `status` | `system.process.count` by `process.state` |
| `zombies` in `status` | `defunct` in `process.state` |

TCP connections, page faults and the busiest processes aren't sent. The cheap TCP count on each OS takes closing connections as open ones, and a process picks its own name.

## Which disks, filesystems and interfaces

One is reported when its name matches an include pattern (an empty list passes all) and no exclude pattern. A filesystem has to pass by its mount point and by its type. `*` is any run of characters and `[0-9a-f]` one character from a set. Case counts in a mount point alone, and not on Windows. Setting a list replaces its default, so copy the default from the [config reference](reference/agent-config.md) to add to it.

```yaml
metrics:
  host:
    disks:
      include: ["sd*", "vg0-data"]
    filesystems:
      include_mountpoints: ["/", "/data/*"]
    interfaces:
      include: ["eth*", "bond0"]
```

- Disks are whole ones, so nothing is counted twice. A logical volume, an encrypted volume, a RAID array or a mounted disk image is sent only when `disks.include` names it, and a loop device never. On Windows a disk is a physical one, such as `PhysicalDrive0`, because Windows counts a volume's work only once a program has asked for it.
- A filesystem is sent once, at its shortest mount point. Left out by default are the kernel's and memory's, container layers, read-only images, which are always full, and network and FUSE filesystems. So are the mounts of each container, snaps, removable media, and a Mac's helper volumes under `/System/Volumes`.
- An interface with no traffic since the host started isn't sent. Left out by default are the loopback, those that container runtimes, libvirt and Kubernetes CNIs make, and Apple's own links.
- At most 200 of each are sent, in name order.

A filesystem that doesn't answer in 2 seconds, or a disk on Windows in 5, is left out alone until it does, and the log says so once. Group Policy and Jamf set `metrics.host.enabled` and `metrics.interval_secs`, and the lists belong in the config file.

## The services

`metrics.services.enabled` (off by default) reads the figures nginx, Apache, IIS and SQL Server keep of themselves. The agent finds the ones on the host as [service discovery](collection.md) does, whether or not their logs are collected, and leaves out what `discover.exclude` names. `hyperi-agent validate --explain` lists what it would read and why a service has none. macOS has no service metrics, and the setting is a config error there.

```yaml
metrics:
  enabled: true
  services:
    enabled: true
    scrape:
      - { name: haproxy, url: "http://127.0.0.1:8405/metrics" }
```

`scrape` reads any other service that has a Prometheus page, 20 at most. The url is `http://` on `localhost` or a loopback address, with no user or password.

Each service has a resource of its own: the host's, with its own `service.name` and `service.instance.id`. The names are the OpenTelemetry Collector's receivers'. The `active` state of `nginx.connections_current` holds the other three, so leave it out of a sum. A `scrape` page names its own.

<details>
<summary>The service series</summary>

| Series | Type | Unit | Attributes |
|---|---|---|---|
| `nginx.requests` | counter | `{request}` | - |
| `nginx.connections_accepted` | counter | `{connection}` | - |
| `nginx.connections_handled` | counter | `{connection}` | - |
| `nginx.connections_current` | sum | `{connection}` | `state` |
| `apache.request.count` | counter | `{request}` | - |
| `apache.request.time` | counter | `ms` | - |
| `apache.traffic` | counter | `By` | - |
| `apache.connection.active` | sum | `{connection}` | - |
| `apache.connection.status` | sum | `{connection}` | `apache.connection.state` |
| `apache.worker.active` | sum | `{worker}` | - |
| `apache.worker.idle` | sum | `{worker}` | - |
| `apache.worker.limit` | sum | `{worker}` | - |
| `apache.uptime` | counter | `s` | - |
| `iis.connection.active` | sum | `{connection}` | `iis.site` |
| `iis.connection.attempt.count` | counter | `{attempt}` | `iis.site` |
| `iis.network.io` | counter | `By` | `iis.site`, `network.io.direction` |
| `iis.request.count` | counter | `{request}` | `http.request.method`, `iis.site` |
| `iis.uptime` | gauge | `s` | `iis.site` |
| `iis.request.queue.count` | sum | `{request}` | `iis.application_pool` |
| `iis.request.rejected` | counter | `{request}` | `iis.application_pool` |
| `iis.application_pool.state` | gauge | `{state}` | `iis.application_pool` |
| `sqlserver.user.connection.count` | gauge | `{connection}` | - |
| `sqlserver.batch.request.rate` | gauge | `{request}/s` | - |
| `sqlserver.batch.sql_compilation.rate` | gauge | `{compilation}/s` | - |
| `sqlserver.lock.wait.rate` | gauge | `{request}/s` | - |
| `sqlserver.page.buffer_cache.hit_ratio` | gauge | `%` | - |
| `sqlserver.page.life_expectancy` | gauge | `s` | - |
| `sqlserver.page.operation.rate` | gauge | `{operation}/s` | `type` |
| `sqlserver.transaction.rate` | gauge | `{transaction}/s` | `sqlserver.database.name` |
| `sqlserver.transaction_log.usage` | gauge | `%` | `sqlserver.database.name` |

</details>

nginx and Apache need a status page the agent can ask for on loopback. The agent reads their config to find it and never changes it.

```nginx
server {
    listen 127.0.0.1:8080;
    location = /basic_status { stub_status; }
}
```

```apache
<Location "/server-status">
    SetHandler server-status
    Require local
</Location>
```

Apache's page has every figure with `ExtendedStatus On`, its default once `mod_status` is loaded. IIS and SQL Server need no change: Windows gives their performance counters to the Performance Monitor Users group, which the MSI puts the agent's account in. A domain controller has no such local group, so there they have none. Where Windows gives SQL Server's hit ratio with nothing to divide it by, it isn't sent.

A service that doesn't answer in 5 seconds is left out of that pass alone, and the log says so once. A service definition that can't be used costs its own metrics alone. The agent leaves out a point whose name or label holds a credential or whose label renames the service or host. It sends at most 2,000 points a service, with 100 sites, 200 pools or 200 databases. What it leaves out is counted in `agent_service_metrics_dropped_total`. Each point has the time its page was read, not a timestamp the page gives.

## The agent

The agent's own CPU time and memory come from scalo-rs's process gauges, read for this process alone on every `metrics.interval_secs`. scalo describes them, so they are not in the manifest.

| Series | Type | Unit | What it is |
|---|---|---|---|
| `process_cpu_seconds_total` | gauge | `s` | CPU time the agent has used |
| `process_resident_memory_bytes` | gauge | `By` | Memory the agent holds in RAM |
| `process_virtual_memory_bytes` | gauge | `By` | Address space the agent has mapped |
| `process_start_time_seconds` | gauge | `s` | Unix time the agent started |
| `process_open_fds` | gauge | - | Open file descriptors, on Linux |
| `process_open_handles` | gauge | - | Open handles, on Windows |

The pipeline series come from the counts the heartbeat reports, so a counter and the heartbeat never disagree. `transport_send_duration_seconds` is timed on each attempt instead. Names are scalo's `ServiceMetrics` names where it has one. The agent's own start with `agent_`. `transport` is the sink's `type` in the config.

<details>
<summary>The pipeline series</summary>

| Series | Type | Unit | Attributes | What it counts |
|---|---|---|---|---|
| `records_received_total` | counter | - | `source` | Records a source read, dropped and reread ones included |
| `records_filtered_total` | counter | - | `source` | Records a source read and did not send |
| `records_delivered_total` | counter | - | `transport` | Records the sink stored |
| `records_dlq_total` | counter | - | `transport` | Records rejected for good, sent to the reject file |
| `agent_sink_filtered_total` | counter | - | `transport` | Records the sink's filter rules dropped |
| `pipeline_retries_total` | counter | - | `stage` | Source restarts, and delivery retries or holds |
| `transport_send_duration_seconds` | histogram | `s` | `transport` | One delivery attempt, failed or timed out included |
| `agent_source_queue_depth` | gauge | `{record}` | `source` | Records a source queued that the pipeline hasn't taken |
| `agent_pipeline_oldest_unread_age_seconds` | gauge | `s` | - | Age of the oldest record not delivered or rejected |
| `agent_pipeline_last_delivery_timestamp_seconds` | gauge | `s` | - | Unix time of the last stored batch, 0 before one |
| `agent_pipeline_memory_paused` | gauge | `{state}` | - | 1 while paused at `pipeline.memory_limit_mb` |
| `agent_pipeline_memory_pauses_total` | counter | - | - | Times reading paused at that limit |
| `agent_source_errors_total` | counter | - | `source` | Errors a source has hit, as the heartbeat counts them |
| `agent_source_gaps_total` | counter | - | `source` | Gap records sent, for what a source couldn't read |
| `agent_source_undecodable_total` | counter | - | `source` | Records read with bytes that didn't decode |
| `agent_held_deleted_bytes` | gauge | `By` | - | Bytes in deleted files that sources still hold open |
| `agent_tls_client_cert_expiry_timestamp_seconds` | gauge | `s` | - | Unix time the first of the client certificates expires |
| `agent_scrub_findings_total` | counter | - | `rule`, `layer`, `kind` | What scrubbing found, by rule and kind |
| `agent_service_metrics_dropped_total` | counter | - | `service`, `reason` | Points a service gave that the agent left out |

</details>

- `records_received_total` includes records read again after a reload. `records_filtered_total` counts a source's include and exclude patterns, its filter rules, and lines it could not use.
- `pipeline_retries_total` has `stage` `source` for source restarts and `sink` for delivery attempts answered with a retry or a hold.
- `agent_pipeline_oldest_unread_age_seconds` counts a record in the disk queue from when it was queued.
- `agent_source_undecodable_total` counts records from a file source with bytes that didn't decode in the file's encoding, each written as U+FFFD.
- `agent_tls_client_cert_expiry_timestamp_seconds` covers the certificates the agent loaded for its sink, or for each route, and not the one `metrics.otlp` uses. It's 0 after a reload removes the last, so an expiry alert needs `> 0`.
- `agent_scrub_findings_total` kinds are `redacted`, `observed`, `allowlisted_value`, `excepted_field`, `low_entropy`, `malformed` and `log_fp`. `log_fp` is a log value such as a millisecond timestamp that a check would wrongly take for PII or a secret, left alone. `skipped_rule` is 1 for a rule the scrubber left out. `rule` is a gitleaks or grippo rule id, `credential-field` or a personal data check, so the series are bounded by the rule set.

Counters hold the agent's running totals since it started. A config reload keeps them. OpenTelemetry has no metric for a certificate's expiry, only the `tls.client.not_after` attribute, so that series takes the Prometheus name.

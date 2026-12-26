# Metrics

Metrics are off until you turn them on. Set `metrics.enabled: true` and they go over the OTLP sink's connection, or name a collector in `metrics.otlp` and they go there, which turns them on by itself. An OTLP sink alone sends none. `enabled: true` with neither a collector nor an OTLP sink is a config error, because the metrics would have nowhere to go. `enabled: false` always wins, so a site can turn metrics off and keep the collector in the config.

```yaml
metrics:
  enabled: true
```

Once on, the agent measures the host and itself every `metrics.interval_secs` seconds, 60 by default and 10 at least. Each value goes through the `metrics` crate's facade, the one scalo's metrics use, except the filesystem and paging gauges and `agent_source_queue_depth`, which go to OpenTelemetry so a series ends with what it measures. The name, type, unit and attributes of every series the agent defines are in [metrics-manifest.json](metrics-manifest.json), in the format scalo's `/metrics/manifest` serves. The tables here give each unit as OTLP writes it, `By` and `s` where the manifest has `bytes` and `seconds`. scalo's own series, such as the process gauges and `tls_client_handshakes_total`, aren't in it.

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

Both routes name the same resource as the OTLP logs do: `service.name`, `service.version`, `service.instance.id`, `host.name`, `host.id` and `os.type`. Units are UCUM, `By`, `s` and `1`, `system.network.errors` is `{error}` and `system.network.packet.dropped` is `{packet}`. A reload keeps the connection the metrics started with until the agent restarts, and warns when `metrics.otlp` or the OTLP sink changed. A reload that turns metrics off, or leaves them no destination, ends the push until the next start. The agent flushes the last interval when it stops. Group Policy and Jamf set `metrics.enabled`, `metrics.otlp.endpoint`, `protocol` and the `tls` keys, and reject `headers`, as they do for the OTLP sink.

## The host

`metrics.host.enabled` (on by default) measures the host's CPU, memory, filesystems and network. Names and attributes follow the OpenTelemetry semantic conventions for system metrics, v1.45.0: <https://opentelemetry.io/docs/specs/semconv/system/system-metrics/> <!-- prose-disable-line DOC-AGE-1 -->

| Series | Type | Unit | Attributes |
|---|---|---|---|
| `system.cpu.utilization` | gauge | `1` | `cpu.mode` |
| `system.memory.usage` | gauge | `By` | `system.memory.state` |
| `system.memory.utilization` | gauge | `1` | `system.memory.state` |
| `system.paging.usage` | gauge | `By` | `system.paging.state` |
| `system.uptime` | gauge | `s` | - |
| `system.filesystem.usage` | gauge | `By` | the five filesystem attributes |
| `system.filesystem.utilization` | gauge | `1` | the same five |
| `system.network.io` | counter | `By` | `network.interface.name`, `network.io.direction` |
| `system.network.errors` | counter | `{error}` | the same two |
| `system.network.packet.dropped` | counter | `{packet}` | the same two |

- CPU is the whole host, with no per-core series. `system.cpu.utilization` is a fraction from 0 to 1 per `cpu.mode`, taken over the last interval, and the modes add up to 1. The modes are what the OS counts. Linux gives `user`, `nice`, `system`, `idle`, `iowait`, `interrupt` (hardware and software interrupts together) and `steal`. macOS gives `user`, `system`, `idle` and `nice`. Windows gives `user`, `system` and `idle`. Busy is 1 minus `idle`. Each OS crate reads its own counters: `/proc/stat`, `host_statistics` and `GetSystemTimes`.
- Memory `used` is the total less `available`, so the two add up to the total.
- Paging is swap, or the pagefile on Windows. A host with no swap reports none.
- The five filesystem attributes are `system.device.name`, `system.filesystem.mode`, `system.filesystem.mountpoint`, `system.filesystem.state` and `system.filesystem.type`.
- Filesystem `free` is the space an unprivileged user can use, so blocks held back for root count as `used`. A filesystem's `type` is the name the OS gives it, such as `ext4`, `apfs` or `NTFS`.
- The network counters run from the host's start, per interface, and `direction` is `receive` or `transmit`. Dropped packets are the OS's count of packets an interface discarded with no error: `/proc/net/dev` on Linux, `InDiscards` and `OutDiscards` on Windows. macOS counts receive drops only, so `direction=transmit` has no series there.
- Linux, macOS and Windows report the same series, with the modes and the macOS drops above the only differences.
- The host is read apart from the agent series, and its filesystems apart from the rest. While a filesystem read hangs, such as on a dead network mount, no filesystem is reported and one warning says so. A read that never returns doesn't hold up a stop. An unmounted filesystem leaves no gauge behind.

## Which filesystems and interfaces

The config says which filesystems and interfaces are reported. A filesystem is reported when it passes every list that is set. Its mount point matches an include pattern (an empty list passes all) and no exclude pattern, and the same goes for its type. Mount point and interface patterns use `*` for any run of characters and `[0-9a-f]` for one character from a set. Types match whole names. Types and interface names ignore case. Setting `exclude_mountpoints`, `exclude_types` or `interfaces.exclude` replaces the default list.

```yaml
metrics:
  interval_secs: 60
  host:
    enabled: true
    filesystems:
      include_mountpoints: []
      exclude_mountpoints: ["/var/lib/kubelet/*", "/var/lib/containerd/*", "/snap/*", "/media/*", "/run/media/*", "/Volumes/*"]
      include_types: []
      exclude_types: [tmpfs, overlay, squashfs, proc, sysfs, cgroup2]  # part of the default list
    interfaces:
      include: []
      exclude: [lo, lo0, "Loopback*", "veth[0-9a-f][0-9a-f][0-9a-f]*", "docker*", "br-*", "cni*", "flannel*", "cali*", "cilium*", "lxc*"]
```

The default `exclude_mountpoints` is pod and CSI volumes under `/var/lib/kubelet` and `/var/lib/containerd`, snap mounts, and removable media under `/media`, `/run/media` and `/Volumes`. Their paths hold pod ids, user names and volume names, so each would add a series. One list serves every OS, and a pattern for another OS's folder matches nothing. The default `exclude_types` is the kernel, memory and container filesystems. The default interface exclude is the loopback on each OS and the per-container interfaces Docker and the Kubernetes CNIs create, which come and go with each container. Group Policy and Jamf set `metrics.host.enabled` and `metrics.interval_secs`. The lists belong in the config file. Every key, with its default, is in the [config reference](reference/agent-config.md).

## The agent

The agent's own CPU time and memory come from scalo-rs's process gauges, read for this process alone on every `metrics.interval_secs`. scalo describes them, so they are not in the manifest.

| Series | Type | Unit | What it is |
|---|---|---|---|
| `process_cpu_seconds_total` | gauge | `s` | CPU time the agent has used |
| `process_resident_memory_bytes` | gauge | `By` | Memory the agent holds in RAM |
| `process_virtual_memory_bytes` | gauge | `By` | Address space the agent has mapped |
| `process_start_time_seconds` | gauge | `s` | Unix time the agent started |
| `process_open_fds` | gauge | `1` | Open file descriptors, on Linux |
| `process_open_handles` | gauge | `1` | Open handles, on Windows |

The pipeline series come from the counts the heartbeat reports, so a counter and the heartbeat never disagree. `transport_send_duration_seconds` is timed on each attempt instead. Names are scalo's `ServiceMetrics` names where it has one. The agent's own start with `agent_`. `transport` is the sink's `type` in the config.

<details>
<summary>The pipeline series</summary>

| Series | Type | Unit | Attributes | What it counts |
|---|---|---|---|---|
| `records_received_total` | counter | `1` | `source` | Records a source read, dropped and reread ones included |
| `records_filtered_total` | counter | `1` | `source` | Records a source read and did not send |
| `records_delivered_total` | counter | `1` | `transport` | Records the sink stored |
| `records_dlq_total` | counter | `1` | `transport` | Records rejected for good, sent to the reject file |
| `agent_sink_filtered_total` | counter | `1` | `transport` | Records the sink's filter rules dropped |
| `pipeline_retries_total` | counter | `1` | `stage` | Source restarts, and delivery retries or holds |
| `transport_send_duration_seconds` | histogram | `s` | `transport` | One delivery attempt, failed or timed out included |
| `agent_source_queue_depth` | gauge | `1` | `source` | Records a source queued that the pipeline hasn't taken |
| `agent_pipeline_oldest_unread_age_seconds` | gauge | `s` | - | Age of the oldest record not delivered or rejected |
| `agent_pipeline_last_delivery_timestamp_seconds` | gauge | `s` | - | Unix time of the last stored batch, 0 before one |
| `agent_pipeline_memory_paused` | gauge | `1` | - | 1 while reading is paused at the memory limit |
| `agent_pipeline_memory_pauses_total` | counter | `1` | - | Times reading paused at that limit |
| `agent_source_errors_total` | counter | `1` | `source` | Errors a source has hit, as the heartbeat counts them |
| `agent_source_gaps_total` | counter | `1` | `source` | Gap records sent, for what a source couldn't read |
| `agent_source_undecodable_total` | counter | `1` | `source` | Records read with bytes that didn't decode |
| `agent_held_deleted_bytes` | gauge | `By` | - | Bytes in deleted files that sources still hold open |
| `agent_tls_client_cert_expiry_timestamp_seconds` | gauge | `s` | - | Unix time the first of the client certificates expires |
| `agent_scrub_findings_total` | counter | `1` | `rule`, `layer`, `kind` | What scrubbing found, by rule and kind |

</details>

- `records_received_total` includes records read again after a reload. `records_filtered_total` counts a source's include and exclude patterns, its filter rules, and lines it could not use.
- `pipeline_retries_total` has `stage` `source` for source restarts and `sink` for delivery attempts answered with a retry or a hold.
- `agent_source_queue_depth` counts records a source has sent into the pipeline's channel that it has not taken out yet.
- `agent_pipeline_memory_paused` and `agent_pipeline_memory_pauses_total` track pauses at `pipeline.memory_limit_mb`.
- `agent_pipeline_oldest_unread_age_seconds` counts a record in the disk queue from when it was queued.
- `agent_source_undecodable_total` counts records from a file source with bytes that didn't decode in the file's encoding, each written as U+FFFD.
- `agent_tls_client_cert_expiry_timestamp_seconds` covers the certificates the agent loaded for its sink, or for each route, and not the one `metrics.otlp` uses. It's absent when there are none, and 0 after a reload removes the last, so an expiry alert needs `> 0`.
- `agent_scrub_findings_total` kinds are `redacted`, `observed`, `allowlisted_value`, `excepted_field`, `low_entropy`, `malformed` and `log_fp`. `log_fp` is a log value such as a millisecond timestamp that a check would wrongly take for PII or a secret, left alone. It is 1 as `skipped_rule` for a rule the running scrubber left out. `rule` is a gitleaks or grippo rule id, `credential-field` or a personal data check, so the series are bounded by the rule set.

Counters hold the agent's running totals since it started. A config reload keeps them. OpenTelemetry has no metric for a certificate's expiry, only the `tls.client.not_after` attribute, so that series takes the Prometheus name.

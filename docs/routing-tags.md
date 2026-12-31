# Routing tags

Each record says what kind of log it is in one field, so a receiver can route it without reading the event:

```json
{ "_tags": { "hyperi": { "product": "hyperi-agent", "dataset": "linux.auth" } }, "id": "..." }
```

The names don't change with the host, the distribution or the file's path. `/var/log/secure`, `/var/log/auth.log` and the journal's auth entries are all `linux.auth`.

| Sink | Dataset field |
|---|---|
| `http`, `grpc`, `file` | `_tags.hyperi.dataset` |
| `syslog` | the MSGID, and `_tags.hyperi.dataset` in the body |
| `otlp` | `hyperi_dataset` on the log record |
| `udp` | the `dataset` header, and `_tags.hyperi.dataset` in the body |

## Names

[tags/datasets.json](../tags/datasets.json) has every name, for a receiver to build its routes from. Each is at most 32 characters, as that's all a syslog MSGID holds.

- An Event Log event has the name of the channel it was written to, on a collector too. A channel with no name of its own is `windows.other`, and `event.system.channel` says which.
- A journal entry is `linux.auditd` from the kernel's audit system, `linux.auth` in the `auth` and `authpriv` facilities and `linux.sysmon` from Sysmon. After those, a built-in [discovered service](services.md)'s entry is `<service>.journal`, your own service's has the `dataset` of the log sent there, and any other is `linux.system`.
- A discovered service's log has one name for each kind, such as `nginx.access`. Several copies of a service share it, and `source.name` says which copy.
- The macOS sources are `macos.audit`, `macos.log` and `macos.packages`.
- The agent's own records are `hyperi.status` (start and heartbeats), `hyperi.compliance` ([checks](checks.md)), `hyperi.secrets` ([the count of files that hold tokens](secret-files.md)) and `hyperi.log`.
- Any other file is `custom.file`. A source that reads one of the agent's default files alone keeps that file's name.

## Naming your own logs

Set `dataset` on a file source, on a service in `discover.overrides` or on a log in [your own service definition](services.md). An Event Log record keeps its channel's name:

```yaml
sources:
  - type: file
    name: billing
    paths: ["/srv/billing/*.log"]
    dataset: acme.billing
```

A name is 1 to 32 lower case letters, digits, `.`, `_` and `-`. Names that start with `hyperi.` are the agent's.

`hyperi-agent validate` warns when a pattern takes in a default file, such as `/var/log/*.log` with `/var/log/auth.log`. Those lines go out as `custom.file` with the rest.

## Settings

Two keys under `agent` set what goes in `_tags.hyperi`:

| Setting | Default | What it does |
|---|---|---|
| `routing_tags` | `true` | Sends `product` and `dataset` |
| `host_detail` | `false` | Adds `os_version`, `arch`, `ip` and `mac` |

With `routing_tags` off, the syslog MSGID and the UDP `dataset` header are the source's type, such as `file`. With both off, `_tags` isn't sent.

Over OTLP each field is an attribute of its own, such as `hyperi_product` and `hyperi_os_version`.

`host_detail` is about the machine the agent runs on. On a Windows Event Collector that's the collector and `host` is still the event's own machine. `ip` and `mac` come from the interfaces the default routes use, with at most 4 addresses of each family. They are read at start and every 10 minutes.

A dataset is for routing and isn't evidence of where a record came from, as any sender can write one.

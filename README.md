# hyperi-agent

Collects a host's logs and ships them over HTTPS

> **Agents are a last resort.** Nobody running IT infrastructure wants yet another agent on every host. So we collect in this order, and drop to the next only where the one before cannot reach:
>
> 1. Agentless: what the platform already sends, set up centrally. Windows Event Forwarding, syslog.
> 2. Platform-native, opinionated and automated: the platform's own logging, configured and deployed by us. Sysmon and the Windows audit policy (edge-integration-windows), auditd and rsyslog (edge-integration-linux), Endpoint Security and the unified log (edge-integration-macos).
> 3. An agent, for what neither reaches: hosts outside a domain, log files, and channels WEF cannot carry, such as DNS server analytic logging. Ours is hyperi-agent. Third-party agents a site already runs, such as Elastic Beats, are taken natively too.

[![CI](https://github.com/hyperi-io/hyperi-agent/actions/workflows/ci.yml/badge.svg)](https://github.com/hyperi-io/hyperi-agent/actions/workflows/ci.yml) [![Licence](https://img.shields.io/badge/licence-Apache--2.0-blue?style=flat)](LICENSE)

## What it does

- Tails log files by glob, and resumes each file where it left off after a restart or a crash.
- Delivers at least once over HTTPS: a stream's position moves only past records the receiver answered with a `delivered_status` code, or that went to the reject file. Syslog has no acknowledgement, so there a batch counts as delivered once written and flushed.
- Posts JSON batches to an HTTPS intake, sends syslog over TLS or TCP, or pushes over gRPC with TLS, or plain to a receiver on the same machine (Vector's `PushEvents`, which dfe-receiver takes). It also sends OTLP logs to an OpenTelemetry collector over gRPC or HTTP/protobuf. TLS trusts the host's certificate store plus any CAs you add, or with `tls.exclusive` your CAs alone.
- Narrows a batch the receiver refuses down to the bad record, and parks that record in a reject file.
- Opens no network port. It never changes what the host logs.
- Shows records live as they pass with `hyperi-agent tap`, to root or the agent's account on Linux and macOS, and to SYSTEM, an elevated administrator or the agent's account on Windows.

## Platforms

On Windows it reads the Event Log by channel or by a WEF `QueryList`. It finds IIS, SQL Server, DHCP, DNS, NPS and Exchange and reads the logs their config names, plus the Event Log channels of AD CS and AD FS. It runs as the service account `NT SERVICE\HyperIAgent`.

On Linux it reads the systemd journal through `journalctl`, all of it or by field and unit. It finds nginx, Apache httpd, PostgreSQL, MySQL and MariaDB, HAProxy, Squid, BIND, Postfix, Dovecot, OpenLDAP and Samba and reads the logs their config names, or a service's journal entries by its unit. It runs as the `hyperi-agent` user with `CAP_DAC_READ_SEARCH`.

On a Kubernetes node it finds kubelet, containerd, CRI-O, etcd, k3s, RKE2, Docker and keepalived, and reads the pod logs of CoreDNS, Rancher, the control plane, kube-proxy, Calico, Cilium, Flannel, ingress-nginx and Traefik from `/var/log/pods`, with each record naming its namespace, pod and container. Docker's own container logs are read from their json-file logs.

On macOS it reads the files the config lists, and nothing by default. It has no unified log source, and runs as root under a LaunchDaemon.

Every service it finds is a YAML definition, and a site adds its own the same way with no code: [docs/services.md](docs/services.md). `hyperi-agent services list` prints the catalogue, and `services show <id>` prints a definition to start from.

## Quick start

Build from source:

```bash
git clone https://github.com/hyperi-io/hyperi-agent.git && cd hyperi-agent
cargo build --release
./target/release/hyperi-agent validate --config agent.yaml --explain
```

With a config that tails `/var/log/*.log`, the last command prints each source and why it runs:

```text
logs (file): listed in the config
agent.yaml: ok, 1 sources, plus a heartbeat every 300s
```

`hyperi-agent run --config agent.yaml` then runs it in the foreground.

To install, put the config in place and run the platform's installer. It starts the service once a config is there:

| Platform | Config | Install |
|---|---|---|
| Windows 10, Server 2016 or later | `C:\ProgramData\HyperI\Agent\agent.yaml` | `msiexec /i hyperi-agent-<version>.msi /qn` |
| Linux | `/etc/hyperi-agent/agent.yaml` | `sudo sh install.sh`, from HyperI's signed apt, dnf, zypper or apk repo |
| macOS | `/Library/Application Support/HyperI/Agent/agent.yaml` | `sudo sh install.sh` from the release's macOS folder |

[docs/install.md](docs/install.md) covers the MSI's `ENDPOINT` and `TOKENFILE` properties, the Windows update task, upgrades, the service accounts and where each logs.

## Configuration

One YAML file. A key the agent does not know is an error naming the file and the key.

```yaml
sources:
  - type: file
    name: logs
    paths: ['/var/log/*.log']
sink:
  type: http
  endpoints:
    - url: https://intake.example/ingest
      auth: { type: bearer, token: '...' }
```

Leave `sources` out and the agent picks a default: the auth logs on Linux, the Event Log selection for the host's roles on Windows. macOS needs sources listed. Config files and credentials must be writable by root or the agent's account alone.

A config change applies on a reload: `systemctl reload hyperi-agent` or `kill -HUP` on Linux and macOS, `sc.exe control HyperIAgent paramchange` on Windows. A config the agent refuses leaves it running on the one it has.

[docs/configuration.md](docs/configuration.md) covers the keys most sites touch: default collection and its budget, endpoints and TLS, the disk spool, the heartbeat, metrics, `tap` and the CPU cap. Every key, with its type and default, is in [docs/reference/agent-config.md](docs/reference/agent-config.md), generated from [schema/agent-config.schema.json](schema/agent-config.schema.json).

## Why it's open source

We built hyperi-agent as the proprietary agent inside DFE and EdgeStream Hub. Releasing it as it was would have meant BSL. Meanwhile the open host agents had been pulled into the ecosystems of the companies behind them: Beats' Elasticsearch output has taken only Elastic's own clusters since 7.13, and NXLog points Community Edition users to its commercial platform.

So we made it Apache-2.0, so there is at least one open agent you can put on a host and point anywhere. The Rust port was done in 2025, so the timing worked.

Open pipelines such as [Fluent Bit](https://fluentbit.io) and the [OpenTelemetry Collector](https://opentelemetry.io/docs/collector/) run on a host too, if you write the collection for each kind of host yourself. hyperi-agent picks a collection on its own, finds a service's logs from that service's config, takes its settings from Group Policy or Jamf, and delivers at least once.

## Privacy

The agent sends records only to the destinations its config names, and nothing to HyperI. It makes two other kinds of request:

- When a TLS check of a destination fails, it asks DNS over HTTPS resolvers (Cloudflare, Quad9 and Google by default) for that destination's name, to spot a hijack or a captive portal. `dns.fallback: []` turns this off ([delivery](docs/delivery.md)).
- On Windows, the update task, off unless the MSI's `UpdateTask` feature is chosen, fetches the release feed from downloads.hyperi.io.

## Documentation

- [Install](docs/install.md) and [configuration](docs/configuration.md): each platform's installer and service, and the keys most sites set.
- [Architecture](docs/architecture.md): what the agent is made of, how a line reaches the receiver, and why.
- [Delivery](docs/delivery.md), [default collection](docs/collection.md) and [what the agent trusts](docs/security.md): the detail behind the architecture page.
- [Filters](docs/filters.md): [CEL](https://cel.dev/overview/cel-overview) rules that drop records at the host, per source or before the sink.
- [Metrics](docs/metrics.md): what the agent measures about the host and itself, the series' names, and which filesystems and interfaces count.
- [Managed config](docs/managed-config.md): Group Policy, Jamf and macOS managed preferences, and how they layer over agent.yaml.
- [Working on the code](CONTRIBUTING.md#context): layout, the commands that test a change, and what tends to bite.
- `hyperi-agent validate --explain` prints what a given config will run, and why. `hyperi-agent tap` prints the records the running agent sends, one JSON object a line. `--before-filter` shows them after each source's filter rules and before the sink's, `--source <name>` narrows them to one source, and `--filter '<CEL>'` to the ones the expression matches, such as `event.message.contains("denied")`.

## Help, contributing and licence

- Help: open an issue at <https://github.com/hyperi-io/hyperi-agent/issues>.
- Contributing: see [CONTRIBUTING.md](CONTRIBUTING.md).
- Licence: Apache-2.0. See [LICENSE](LICENSE).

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

On Windows it reads the Event Log by channel or by a WEF `QueryList`. It finds IIS, SQL Server, DHCP, DNS, NPS and Exchange and reads the logs their config names, plus the Event Log channels of AD CS and AD FS. It runs as a service under the account `NT SERVICE\HyperIAgent`, installed by an MSI that upgrades in place. The service logs to `C:\ProgramData\HyperI\Agent\state\agent.log`, 10 MB plus 2 rotated files.

On Linux it reads the systemd journal through `journalctl`, all of it or by field and unit. With no sources listed it reads `auth.log` or `secure`, else the journal's auth entries, and says why. It finds nginx, Apache httpd, PostgreSQL, MySQL and MariaDB, HAProxy, Squid, BIND, Postfix, Dovecot, OpenLDAP and Samba and reads the logs their config names, or a service's journal entries by its unit when it logs to syslog or stderr.

The deb, rpm and apk run it as the `hyperi-agent` user, which reads every log through `CAP_DAC_READ_SEARCH`. Under systemd it can write nothing but `/var/lib/hyperi-agent` and `/var/log/hyperi-agent`. OpenRC sets the user and capability and confines no writes. systemd restarts it if it stops answering its watchdog, and OpenRC's `supervise-daemon` if it dies. It logs to the journal, or to syslog under OpenRC.

On a Kubernetes node it finds kubelet, containerd, CRI-O, etcd, k3s, RKE2, Docker and keepalived, and reads the pod logs of CoreDNS, Rancher, the control plane, kube-proxy, Calico, Cilium, Flannel, ingress-nginx and Traefik from `/var/log/pods`, with each record naming its namespace, pod and container. Docker's own container logs are read from their json-file logs.

On macOS it reads the files the config lists, and nothing by default. It has no unified log source. A LaunchDaemon runs it as root, as macOS has no capability that reads every log without it. launchd restarts it whenever it stops, and it logs to `/Library/Logs/HyperI/agent.log`, 10 MB plus 2 rotated files.

To install on macOS, put the config at `/Library/Application Support/HyperI/Agent/agent.yaml`, writable by root alone, then run `sudo sh install.sh` from the release's macOS folder. It checks the tarball against the signed `SHA256SUMS` with the system's LibreSSL. The daemon starts once a config or managed profile is there. `install.sh --uninstall` keeps the config and state.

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

Windows builds run on Windows 10 and Windows Server 2016 or later, the floor of Rust's Windows target. Everything the MSI and the update task run uses the Windows PowerShell 5.1 those versions ship, so nothing extra is installed.

On Windows, put the config at `C:\ProgramData\HyperI\Agent\agent.yaml` and install the MSI:

```powershell
msiexec /i hyperi-agent-<version>.msi /qn
```

Opening the MSI shows the licence, an accept box and an Install button, and `/qn` shows no window. The service starts once that config exists. With no config there, `ENDPOINT=<https URL>` writes one that ships the default Event Log selection to that intake, and `TOKENFILE=<absolute path>` adds a bearer token read from that file. The token goes in by file alone, as MSI properties land in the install log. The file must be readable by SYSTEM, Administrators and `NT SERVICE\HyperIAgent` alone, in folders only they can change. The account doesn't exist until the service is installed, so grant it by SID before the install: `icacls <file> /grant *S-1-5-80-3245711374-147322624-2467462954-752962561-3779156915:R`. An install never replaces an existing config, so a later `ENDPOINT` is ignored. It fails with a message in the log when the drive holding `C:\ProgramData\HyperI\Agent\state` has less than 200 MB free beyond the program files.

```powershell
msiexec /i hyperi-agent-<version>.msi /qn ENDPOINT=https://intake.example/ingest TOKENFILE=C:\ProgramData\Site\token.txt
```

A newer MSI upgrades in place and keeps the config and state. `ADDLOCAL=Agent,UpdateTask UPDATEKEY=<base64 RSA modulus>` adds a daily task that installs a newer release when `feed.json` carries a valid signature from that key, names the MSI's channel, has not expired, and the MSI matches its SHA-256. The task reads its feed and keys from `update-settings.json` beside it at every run, so an upgrade can replace the package's default key while a site's own `UPDATEFEED` and `UPDATEKEY` are kept. It stages each release across hosts (`UPDATERING=0` goes first) and puts the previous one back if the new one fails within 15 minutes. Any other older MSI needs `ALLOWDOWNGRADE=1`.

On Linux, put the config at `/etc/hyperi-agent/agent.yaml`, writable by root alone, then run `install.sh`. It adds HyperI's signed apt, dnf, zypper or apk repo for the distro and installs from it:

```bash
sudo sh install.sh
```

The package starts the service when the config is there at install, else start it once you place one. Each build is a static binary needing no system libraries. Where no package fits, or rpm is older than 4.16 (EL8, SLES 15), `install.sh` installs the tarball after checking it against the release's signed `SHA256SUMS`. Removing the package keeps the config, the state and the user. A first deb or rpm install, and any tarball install, stops when the filesystem holding `/var/lib/hyperi-agent` has under 200 MB free. apk runs its scripts after it unpacks, so Alpine isn't checked.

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

- `sources`: leave it out on Linux and the agent reads `auth.log` or `secure`, or with neither, the journal's auth and authpriv entries. On Windows it reads the Event Log selection the MSI installs for the `collection` level, `medium` by default, plus the overlays for the host's roles, such as `dc` on a domain controller. macOS needs it listed.
- `collection.budget.eps`: events per second the default selection may send. Over it for 10 minutes, an `auto` level steps down, and it steps back up after an hour under half of it. A pinned `collection.level` never steps, and on Linux and macOS the budget only reports. Off by default.
- `sink.endpoints`: tried in order. Credentials are `basic` or `bearer`. A plain `http://` URL is refused unless its host is `localhost` or a loopback address.
- `sink.tls.extra_ca`: CAs added to the ones the host trusts.
- On Unix the config, CA bundles, client key, `password_file` and `token_file`, and every folder above them, must be writable by root or the agent's user alone. The key and credential files must be readable by them alone too. A group named like the agent's user, with the agent a member, counts as that user. On Windows the same rule reads the ACLs, trusting SYSTEM, Administrators, TrustedInstaller and the agent's own account.
- A `journald` source run by a user other than root needs `systemd-journal`, `adm` or `wheel` membership to see the whole journal.
- `state_dir`: where positions are kept. Defaults per OS.
- `pipeline.heartbeat_secs`: how often the agent reports its counts, when it last delivered, how old its oldest unsent record is, its client certificate's expiry and any clock step. It lists each source's records read, dropped, errors, gaps, last error and queue depth, the bytes held in deleted files the agent still has open, and the SHA-256 of the config and the binary (the start record has both hashes). 0 turns it off. On Windows the heartbeat also says whether command lines in event 4688 and script block logging (4104) are on, as `audit`. The agent never changes the audit policy, and `validate --explain` run as an administrator prints the audit subcategories the default selection needs.
- `pipeline.sink_failing_secs`: how long the sink may keep failing before the agent warns, in the Windows Application log and as a record once the sink is back. Defaults to 300, 0 turns it off. The event ids are in [docs/events.md](docs/events.md).
- `metrics.enabled` and `metrics.otlp`: metrics are off until `enabled: true` or a `metrics.otlp` collector turns them on, `enabled: false` always turns them off, and an OTLP sink alone sends none.
- `metrics.interval_secs` and `metrics.host`: how often the agent measures the host's CPU, memory, filesystems and network, and its record counts, and which filesystems and interfaces count. Every 60 seconds by default, 10 at least. Pseudo filesystems and the loopback are left out. The series are in [docs/metrics.md](docs/metrics.md).
- `tap.enabled`: whether `hyperi-agent tap` can watch the running agent. On by default, as only an administrator can open it. A change takes effect at the next restart.
- `pipeline.cpu_cap_percent`: the share of the host's CPU the Windows service may use. Defaults to 25, 0 turns the cap off. The service also runs at below-normal priority with low I/O priority. On Linux the service runs at nice 10 with the lowest I/O priority, and systemd caps it at one core.

A config change applies on a reload: `systemctl reload hyperi-agent` or `kill -HUP` on Linux and macOS, `sc.exe control HyperIAgent paramchange` on Windows. A config the agent refuses leaves it running on the one it has, and the log says why. At start it falls back to the last config that started. `log.level` (`error`, `warn`, `info` by default, `debug` or `trace`) applies without a restart, and `LOG_LEVEL` or `RUST_LOG` in the environment overrides it.

Every key, with its type and default: [docs/reference/agent-config.md](docs/reference/agent-config.md), generated from [schema/agent-config.schema.json](schema/agent-config.schema.json).

## Why it's open source

We built hyperi-agent as the proprietary agent inside DFE and EdgeStream Hub. Releasing it as it was would have meant BSL. Meanwhile the open host agents had been pulled into the ecosystems of the companies behind them: Beats' Elasticsearch output has taken only Elastic's own clusters since 7.13, and NXLog points Community Edition users to its commercial platform.

So we made it Apache-2.0, so there is at least one open agent you can put on a host and point anywhere. The Rust port was done in 2025, so the timing worked.

Open pipelines such as [Fluent Bit](https://fluentbit.io) and the [OpenTelemetry Collector](https://opentelemetry.io/docs/collector/) run on a host too, if you write the collection for each kind of host yourself. hyperi-agent picks a collection on its own, finds a service's logs from that service's config, takes its settings from Group Policy or Jamf, and delivers at least once.

## Privacy

The agent sends records only to the destinations its config names, and nothing to HyperI. It makes two other kinds of request:

- When a TLS check of a destination fails, it asks DNS over HTTPS resolvers (Cloudflare, Quad9 and Google by default) for that destination's name, to spot a hijack or a captive portal. `dns.fallback: []` turns this off ([delivery](docs/delivery.md)).
- On Windows, the update task, off unless the MSI's `UpdateTask` feature is chosen, fetches the release feed from downloads.hyperi.io.

## Documentation

- [Architecture](docs/architecture.md): what the agent is made of, how a line reaches the receiver, and why.
- [Delivery](docs/delivery.md), [default collection](docs/collection.md) and [what the agent trusts](docs/security.md): the detail behind the architecture page.
- [Filters](docs/filters.md): CEL rules that drop records at the host, per source or before the sink.
- [Metrics](docs/metrics.md): what the agent measures about the host and itself, the series' names, and which filesystems and interfaces count.
- [Managed config](docs/managed-config.md): Group Policy, Jamf and macOS managed preferences, and how they layer over agent.yaml.
- [Working on the code](CONTRIBUTING.md#context): layout, the commands that test a change, and what tends to bite.
- `hyperi-agent validate --explain` prints what a given config will run, and why.
- `hyperi-agent tap` prints the records the running agent sends, one JSON object a line. `--before-filter` shows them after each source's filter rules and before the sink's, `--source <name>` narrows them to one source, and `--filter '<CEL>'` to the ones the expression matches, such as `event.message.contains("denied")`.

## Help, contributing and licence

- Help: open an issue at <https://github.com/hyperi-io/hyperi-agent/issues>.
- Contributing: see [CONTRIBUTING.md](CONTRIBUTING.md).
- Licence: Apache-2.0. See [LICENSE](LICENSE).

# hyperi-agent

[![CI](https://github.com/hyperi-io/hyperi-agent/actions/workflows/ci.yml/badge.svg)](https://github.com/hyperi-io/hyperi-agent/actions/workflows/ci.yml) [![Licence](https://img.shields.io/github/license/hyperi-io/hyperi-agent)](https://github.com/hyperi-io/hyperi-agent/blob/main/LICENSE)

Open source log and metrics agent for Windows, Linux and macOS. It ships over open protocols such as syslog and OTLP to a receiver you choose.

![hyperi-agent on Linux sending a log to an OpenTelemetry collector, then delivering every line after the collector goes down and the agent is killed](https://hyperi.io/wp-content/uploads/capture/hyperi-agent.d5b2b691.gif)

The agents from the big log platforms have all gone back to steering your data into their backends. This one hasn't, and an Apache-2.0 release stays open for good. It opens no listening port and never changes the host's audit policy. Point it where you like, and move it when you change your mind.

> **Why we build it this way:** "If you want people to do the right thing, make that the easy option"
>
> The best setup is the one you get for free by default. Name a receiver and the agent reads what matters for that host, masks the secrets it detects and opens no port. One more line collects the logs of the services it finds.

## What it does

- Reads what matters for the host's OS and roles when you list no [sources](docs/collection.md).
- Tails log files and resumes each one where it left off after a crash.
- Delivers at least once over HTTPS, gRPC and OTLP, and sends [syslog](docs/delivery.md) too.
- Masks the secrets and personal data it detects, by default ([scrubbing](docs/filters.md#scrubbing)).
- Drops or trims records at the host with [CEL](docs/filters.md) rules.
- Can hold batches in a [disk spool](docs/delivery.md) while the receiver is down.
- Can send host and agent [metrics](docs/metrics.md) over OTLP.

| Platform | Can read | Install and manage |
|---|---|---|
| Windows 10, Server 2016 or later | Event Log, IIS, SQL Server, Exchange, DNS, DHCP, AD | MSI, Group Policy |
| Linux, x86_64 and arm64 | journal, auditd, web, DNS, databases, mail, Kubernetes | signed deb, rpm and apk repos |
| macOS on Apple silicon | unified log, log files | LaunchDaemon, Jamf or a managed profile |

<details>
<summary>Services it knows on Linux</summary>

- Web and proxy: nginx, Apache httpd, HAProxy, Traefik, Squid, ingress-nginx
- DNS: BIND, CoreDNS
- Databases: PostgreSQL, MySQL and MariaDB, etcd
- Mail: Postfix, Dovecot
- Directory and file: OpenLDAP slapd, Samba
- Containers: Docker, Docker (snap), containerd, CRI-O
- Kubernetes: control plane, kubelet, kube-proxy, k3s, RKE2, Rancher
- Cluster networking: Calico, Cilium, Flannel, keepalived

</details>

<details>
<summary>Services it knows on Windows</summary>

- Web: IIS
- Databases: SQL Server
- Mail: Exchange Server
- Network: DNS Server, DHCP Server, Network Policy Server
- Identity: AD Certificate Services, AD FS
- Containers: Docker

</details>

`hyperi-agent services list` prints them on any host.

## What we do differently

- Turn on discovery and it finds the host's services and collects their logs.
- It's opt-in, and one line: `discover: { services: all }`. Container and pod logs need `containers: true` too.
- Most agents need a module or a second agent per service, and paths typed in.
- It reads log paths from each service's own config, so a moved log is found.
- A service it doesn't know is a short [YAML file](docs/services.md): no code, no plugin.
- On Linux and Windows an optional budget steps default collection down under load.
- Fleets are managed with Group Policy, Jamf or a YAML file, and no management server.
- Open at both ends: an Apache-2.0 licence, and open protocols out.

If you know these:

| You run | What changes here |
|---|---|
| Elastic Beats | Any open-protocol receiver, and can read service config |
| NXLog Community Edition | The fleet runs on Group Policy and Jamf |
| Fluent Bit, Vector, OpenTelemetry Collector | These are pipelines, and the agent feeds them |

Beats' Elasticsearch output has worked with Elastic's own clusters alone since 7.13. NXLog points Community Edition users to its commercial platform. The agent feeds [Fluent Bit](https://fluentbit.io), [Vector](https://vector.dev) and the [OpenTelemetry Collector](https://opentelemetry.io/docs/collector/) over OTLP, syslog or Vector's gRPC.

hyperi-agent started as proprietary code for HyperI's own products. It's now Apache-2.0 and open protocol, with no dependency on them.

## Quick start

On Linux, write `agent.yaml` with your receiver in place of `intake.example`:

```yaml
sources:
  - type: file
    name: logs
    paths: ['/var/log/*.log']
sink:
  type: http
  endpoints:
    - url: https://intake.example/ingest
      auth: { type: bearer, token_file: /etc/hyperi-agent/token }
```

The default TLS profile rejects RSA and P-256 certificates. A receiver on a public site takes `tls: { profile: public-web }` under `sink`. One whose CA the host doesn't trust, a self-signed one included, needs that certificate in `tls.extra_ca`, and a `tls.exception` as well if it's RSA or P-256 ([delivery](docs/delivery.md#tls)).

Make the folder with `sudo install -d -m 0755 /etc/hyperi-agent`. Put the config in it as `agent.yaml`, writable by root alone, and the token as `token`, owned by root with mode 0600. Then install. The script adds HyperI's signed apt, dnf, zypper or apk repo and installs from it, and the service starts. A distro with no repo of ours, or an rpm too old for it, gets the signed tarball, which the package manager won't upgrade.

```bash
curl -fsSLO https://downloads.hyperi.io/hyperi-agent/linux/latest/install.sh
sudo sh install.sh
```

`sudo hyperi-agent validate --explain` then prints each source and why it runs:

```text
logs (file): listed in the config
/etc/hyperi-agent/agent.yaml: ok, 1 sources, plus a heartbeat every 300s
```

Windows takes the MSI from the [latest release](https://github.com/hyperi-io/hyperi-agent/releases), and macOS its own `install.sh`. Both are in [install](docs/install.md).

## Configuration

One YAML file, as in the quick start. A key the agent doesn't know is an error naming the file and the key.

Leave `sources` out and the agent picks a default for the OS. On Linux that's the auth and audit logs, the system log and the package logs. On Windows it's the Event Log selection for the host's roles, and on macOS the unified log, or the macOS endpoint integration's spool where that is installed. Root or the agent's account alone may write a config or credential file, and nobody else may read a credential. Windows also trusts SYSTEM, Administrators and TrustedInstaller.

A config change applies on a reload: `systemctl reload hyperi-agent` (`rc-service hyperi-agent reload` on Alpine), `sudo launchctl kill SIGHUP system/io.hyperi.agent` on macOS, `sc.exe control HyperIAgent paramchange` on Windows. `tap.enabled`, `pipeline.cpu_cap_percent` and the connection and interval of the agent's own metrics wait for a restart. So do metrics turned on again after a reload turned them off. A config the agent rejects leaves it running on the one it has.

The keys most sites touch are in [configuration](docs/configuration.md). Every key, with its type and default, is in the [config reference](docs/reference/agent-config.md), generated from [the schema](schema/agent-config.schema.json).

## Privacy

The agent sends records only to the destinations its config names, and nothing to HyperI. With a `routes` sink, when a TLS check of a route fails and no route is `verified`, it looks the name up over DNS over HTTPS (Cloudflare, Quad9 and Google by default) to spot a hijack or a captive portal. `dns.fallback: []` turns that off, as [delivery](docs/delivery.md#routes-and-dns) explains. On Windows the optional update task fetches the release feed from downloads.hyperi.io ([install](docs/install.md)).

## Documentation

Start with [install](docs/install.md) and [configuration](docs/configuration.md). The [architecture](docs/architecture.md) page shows how a line reaches the receiver, with the detail in [delivery](docs/delivery.md), [OTLP](docs/otlp.md), [one-way UDP](docs/one-way-udp.md), [collection](docs/collection.md) and [security](docs/security.md). Read [filters](docs/filters.md) for CEL rules and scrubbing, [metrics](docs/metrics.md) for what the agent measures and [managed config](docs/managed-config.md) for Group Policy and Jamf. Read [checks](docs/checks.md) for the host's TLS settings and [your own checks](docs/site-checks.md) for any others. What the hot paths cost is in [performance](docs/performance.md). Contributors start at [working on the code](CONTRIBUTING.md#context).

`hyperi-agent validate --explain` prints what a config will run, and why. `hyperi-agent tap` prints the records the running agent queues to send, as JSON lines.

## Help and contributing

- Open an issue at <https://github.com/hyperi-io/hyperi-agent/issues>.
- To contribute, read [CONTRIBUTING.md](CONTRIBUTING.md).

Apache-2.0. See [LICENSE](LICENSE).

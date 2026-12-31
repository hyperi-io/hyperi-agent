# Default collection

With no `sources` in the config, the agent picks what to read from the host and its [`profiles`](profiles.md). Service discovery adds the services it finds on top ([services.md](services.md)).

- Linux: the auth log, auditd's log, the package manager logs and the journal, with more of the journal at each level.
- Windows: the Event Log selection for the level, plus a list per service found and `ForwardedEvents`.
- macOS: both streams of the macOS endpoint integration's spool where its install marker is found, else the unified log through `log stream`.

A journal read takes every boot the journal holds. It turns journald's `Suppressed N messages` and `Missed N kernel messages`, and the kernel's `audit_lost` total, into gap records sent ahead of the entry that reported them.

On Linux each level holds the one below, and with none named the agent starts at `medium`.

- `low`: the `auth` source reads `auth.log` or `secure`, else the journal's auth and authpriv entries. The `audit` source reads `/var/log/audit/audit.log`, where auditd writes, including the keyed rules edge-integration-linux installs. The `packages` source reads `dpkg.log`, `dnf.rpm.log`, `yum.log` or zypper's `history`, whichever the host has. The `system` source reads the journal at warning and above.
- `medium`: the `system` source reads the journal at notice and above, and the kernel's lines on a program that crashed or a USB device put in. With no journal it reads `/var/log/syslog` or `/var/log/messages`.
- `high`: the `system` source reads the journal down to info.

RHEL and its rebuilds keep auth entries, such as systemd-logind's sessions, out of `secure`, so `auth-journal` reads those from the journal. Once nothing has written the auth log for 24 hours, the journal is read in its place from a minute before the log's last line until the log is written again. A log that old at the first start is left as history. That source is `auth-journal` beside `auth.log` and `auth-journal-secure` beside `secure`.

A log that is a pipe or has a second hard link counts as missing, but the agent keeps trying auditd's.

From the journal, `system` leaves out the auth facilities, which `auth` reads, the agent's lines, and audit records where auditd's log can be read.

On a host edge-integration-linux set up, set its `hyperi_audit_forward: false` so its rsyslog forwarder stops and each record reaches the receiver once. auditd keeps its rules, and the agent ships `audit.log` and the journal.

## macOS

Where the macOS endpoint integration's marker, `/var/db/hyperi-audit/installed.sha`, exists or the agent isn't allowed to look, the agent reads the integration's spool:

- `audit` reads the Endpoint Security events the integration's rules match, each keyed by its rule, such as `T1548.003_sudo`, and the integration's `hyperi_canary`, `hyperi_audit_gap` and `hyperi_audit_restart` markers.
- `syslog` reads the unified log records its predicate picks, keyed `syslog`, or `hyperi_syslog_loss` where `log` reported records lost.

Each source reads a spool segment once a later one exists or its minute has passed. It skips `.last` and `raw.fifo`. It writes the integration's cursor file, `/var/db/hyperi-audit/cursor/hyperi-agent.<stream>`, with the newest segment it has stored that has a later one after it. The forwarder deletes no segment past that one.

The integration's spool cap still deletes the oldest segments when the spool is full. A deleted segment the agent had listed or part read is a gap record. So are the records it deleted while the agent was stopped, with their number, the last segment and the first where it is known. The number can be too high by the part of a segment the agent had read.

After the clock steps back the writer can append to the newest segment, which is why the cursor file never names it. The agent reads the new lines from where it stopped.

Set the integration's `outputs` to `hyperi-agent` in its config file, the `io.hyperi.audit` managed preferences, or Ansible's `hyperi_audit_outputs: [hyperi-agent]`. Then restart its forwarder to read the change: `sudo launchctl kickstart -k system/io.hyperi.audit.forwarder`. The forwarder then sends nothing, and the agent sends each record at least once. The spool is root's alone, so run `sudo hyperi-agent validate --explain` to see this selection.

## macOS without the integration

The `syslog` source runs `log stream`. Every level reads SSH and console sign-ins, sudo, account changes, installs, screen locks, passwords and privacy requests that were turned down, and what Gatekeeper or XProtect stopped. `high` adds every privacy request and what an MDM does. The predicates are in [the event rules](../rules/README.md). Each record has `time`, `host` and `key`, and the integration's other fields where the log has them: `process`, `pid`, `uid`, `subsystem`, `category`, `level` and `message`.

After a restart `log show` reads from a second before the last record stored and skips what was sent. The 50 ms before that record can go out twice, or 30 seconds in a boot's first 3 minutes. macOS keeps sshd's sign-in lines in memory alone, so one from while the agent was stopped can be lost. A `lossEvent` sends a gap record ahead of it. When the live stream reports one, or more than 8 MB of it waits to be sent, the agent reads on through `log show` from the last record sent. A `unified_log` source's `predicate` replaces the default.

macOS's `log stream` leaves records out for the first seconds after a boot and reports no loss. So for a Mac's first 3 minutes the agent reads through `log show` every 10 seconds, then opens the stream.

Both sources drop the records of a root process named `hyperi-agent`, the agent's TLS checks, which log through securityd.

## Windows levels and services

The MSI installs one query list per level, each holding the level below, and one per service: Active Directory, AD FS, DNS Server, File Server, IIS, NPS, OpenSSH, RD Gateway, Routing and Remote Access and SQL Server. A service's list is read where the host has it or `profiles` names it. A host with no Sysmon log also gets `hyperi-wef-no-sysmon-<level>.xml`, with the events that stand in for Sysmon's. Each channel but Security, System and Application is optional: one the host lacks or loses is looked for every 60 seconds.

Each level reads `ForwardedEvents`, so a Windows Event Collector sends what other hosts forward, with the origin in `host.name` and the collector in `host.via`. To send fewer, select `ForwardedEvents` in each level's list.

Once you change what a list selects, the agent sends the [known noise](filters.md#known-noise) of all of them. A list that is gone, that the Event Log rejects or that others can change is replaced by the built-in one, with a warning.

The lists are written from [rules/collect/windows.json](../rules/README.md), which edge-integration-windows builds its WEF subscriptions from too. Windows ships CAPI2, DriverFrameworks-UserMode, LSA and TaskScheduler Operational off, and that repo's WEF client GPO turns the first three on. The MSI enables all four. A full uninstall disables those it enabled.

Where the agent runs, keep edge-integration-windows' audit policy GPO and Sysmon but keep its WEF client GPO off so each record arrives once. Put those hosts in a group with a Deny "Apply group policy" entry on the WEF client GPO, in GPMC under Delegation, Advanced.

CAPI2/Operational, SMBClient/Operational and IIS-Configuration/Operational grant read to Administrators alone, and a domain controller has no local Event Log Readers group for Security. So the MSI adds a read entry for the agent's own account to each, and puts the original back on uninstall. IIS-Configuration/Operational is off on a fresh IIS host, so its config change events arrive only once a site turns it on with `wevtutil sl Microsoft-IIS-Configuration/Operational /e:true`.

## The load budget

`collection.budget.eps` sets a budget for the default selection, measured over 5 minutes. Over it for 10 minutes, the level steps down one, never below `low`. It steps back up after an hour under half the budget, never above `medium`. A level `profiles` names never steps. Forwarded events don't count.

Each step resumes every channel from its last position and is logged with its reason. A channel the higher level adds catches up from where it last stopped.

The heartbeat's `collection` field has the level, whether it's pinned, the budget, the measured rate, the 10 busiest streams and the last step.

## Windows log files

File tail keys Windows files by a hash of their first 1024 bytes, so a file under 1024 bytes, not counting padding, isn't read until it grows past that. On Linux the same goes for a file on a network mount such as NFS or CIFS.

On a local disk the agent lets go of a file when another program opens it, as Windows PowerShell 5.1's `Add-Content` does, and reads on from the same place. While another program keeps the file open for writing, an `Add-Content` straight after one of its writes can still fail. On a network share Windows can't ask the agent to let go, so `Add-Content` fails there until 5 minutes pass with no new line. In both cases append with `Out-File -Append -Encoding utf8`.

## Container hosts

`discover.services: all` reads the logs Docker and Kubernetes write on the host. `discover.containers: true` adds those inside containers and system pods. A service you name in `discover.services` needs no switch. Output a runtime sends to the journal (Podman, Docker's `journald` driver) is read with the journal either way. Application pod logs, events and container metrics stay with the cluster's tooling.

- Docker: the daemon's journal, and each container's json-file log under the `data-root` that dockerd's `--data-root` or `/etc/docker/daemon.json` names, or the snap's own daemon.json for `docker-snap`. On Windows Server, its events and the same logs, once the agent [may read them](services.md#docker-on-windows). Each container record has `container_id`, plus `container` and `image` from the container's `config.v2.json`.
- Kubernetes node: the kubelet, containerd, CRI-O, etcd, k3s and RKE2 logs, and the kube-proxy, CNI, CoreDNS, ingress and control-plane pod logs. Each record has `namespace`, `pod` and `container` from its path.
- Control plane: the API server audit log, from `--audit-log-path` in the kube-apiserver manifest, or `audit-log-path` in the `kube-apiserver-arg` of k3s and RKE2. RKE2's default, `server/logs/audit.log`, is read.

Rootless Docker isn't read, because its files belong to the user and fail the trust check. Docker Desktop on macOS and Windows keeps its containers inside its VM. Docker events aren't read on Linux: the socket they need is as good as root.

With metrics on, a container host's metrics leave out pod and CSI volumes and the interfaces made per container, so containers coming and going add no series ([metrics.md](metrics.md)).

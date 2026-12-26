# Default collection

With no `sources` in the config, the agent picks what to read from the host. Service discovery adds the services it finds on top ([services.md](services.md)).

- Linux: the auth log and auditd's log at every level, then the rest of the system log and the package manager logs from `medium`.
- Windows: the Event Log selection for the `collection` level, plus an overlay per detected role.
- macOS: both streams of the macOS endpoint integration's spool where its install marker is found, else the unified log through `log stream`. The level changes nothing.

A journal read takes every boot the journal holds, so entries from before a restart are sent. It turns journald's `Suppressed N messages` and `Missed N kernel messages`, and the kernel's `audit_lost` total, into gap records sent ahead of the entry that reported them.

On Linux each `collection.level` holds the one below, and `auto` starts at `medium`.

- `low`: the `auth` source reads `auth.log` or `secure`, else the journal's auth and authpriv entries. At any level, a log that is a pipe or has a second hard link counts as missing, as the agent reads neither. RHEL and its rebuilds keep auth entries, such as systemd-logind's sessions, out of `secure`, so `auth-journal` reads those from the journal. Once nothing has written the auth log for 24 hours, as when its syslog daemon is removed, the journal is read in its place from a minute before the log's last line until the log is written again. A log that old at the first start is left as history, and the journal is read from that start. That source is `auth-journal` beside `auth.log` and `auth-journal-secure` beside `secure`. The `audit` source reads `/var/log/audit/audit.log`, where auditd writes, including the keyed rules edge-integration-linux installs.
- `medium`: the `system` source reads the journal at notice and above, else `/var/log/syslog` or `/var/log/messages`. The `packages` source reads `dpkg.log`, `dnf.rpm.log`, `yum.log` or zypper's `history`, whichever the host has.
- `high`: the `system` source reads the journal down to info.

The defaults drop what another source already sends or nobody reads. The first two hold where `system` reads the journal, not a log file:

- `system` leaves out the auth and authpriv facilities, which `auth` reads, and the agent's lines.
- Where auditd's log is read, `system` leaves out the journal's copy of the kernel's audit records.

[Known noise](filters.md#known-noise) is left out of the Windows and macOS selections too.

On a host edge-integration-linux set up, set its `hyperi_audit_forward: false` so its rsyslog forwarder stops and each record reaches the receiver once. auditd keeps its rules, and the agent ships `audit.log` and the journal.

## macOS

Where the macOS endpoint integration's marker, `/var/db/hyperi-audit/installed.sha`, exists or the agent isn't allowed to look, the agent reads the integration's spool:

- `audit` reads the Endpoint Security events the integration's rules match, each keyed by its rule, such as `T1548.003_sudo`, and the integration's `hyperi_canary`, `hyperi_audit_gap` and `hyperi_audit_restart` markers.
- `syslog` reads the unified log records its predicate picks, keyed `syslog`, or `hyperi_syslog_loss` where `log` reported records lost.

Each source reads a spool segment once a later one exists or its minute has passed. It skips `.last` and `raw.fifo`. It writes the integration's cursor file, `/var/db/hyperi-audit/cursor/hyperi-agent.<stream>`, with the newest segment it has stored that has a later one after it. The forwarder deletes no segment past that one.

The integration's spool cap still deletes the oldest segments when the spool is full. A deleted segment the agent had listed or part read is a gap record. So are the records it deleted while the agent was stopped, with their number, the last segment and the first where it is known. The number can be too high by the part of a segment the agent had read.

The integration never names a segment below an earlier one, so a clock step leaves the order alone. After a step back the writer can append to the newest segment, which is why the cursor file never names it. The agent reads the new lines from where it stopped.

Set the integration's `outputs` to `hyperi-agent` in its config file, the `io.hyperi.audit` managed preferences, or Ansible's `hyperi_audit_outputs: [hyperi-agent]`. Then restart its forwarder, which reads its settings when it starts: `sudo launchctl kickstart -k system/io.hyperi.audit.forwarder`. It sends nothing from then on, so the agent is the one sender, at least once. The spool is root's alone, so run `sudo hyperi-agent validate --explain` to see this selection.

## macOS without the integration

The `syslog` source runs `log stream` with the integration's predicate. It matches sshd, sudo, su, login and loginwindow, the authorization and directory services, screen sharing, syspolicyd and XProtect. It matches system extensions, installers and software update, the MDM client, TCC, the kernel, managed client and securityd. Each record has `time`, `host` and `key`, and the integration's other fields where the log has them: `process`, `pid`, `uid`, `subsystem`, `category`, `level` and `message`.

After a restart `log show` reads from a second before the last record stored and skips what was sent. The exception is the 50 ms before that record, which can go out twice. A `lossEvent` sends a gap record ahead of it. When the live stream reports one, or more than 8 MB of it waits to be sent, the agent reads on through `log show` from the last record sent. A `unified_log` source's `predicate` replaces the default.

macOS's `log stream` leaves records out for the first seconds after a boot and reports no loss. So for a Mac's first 3 minutes the agent reads through `log show` every 10 seconds, then opens the stream. A record can take 10 seconds longer to arrive in that time.

Both sources drop the records of a root process named `hyperi-agent`, the agent's TLS checks, which log through securityd.

## Windows levels, overlays and the load budget

The MSI installs one query list per level: `low`, `medium` and `high`, each holding the level below. An overlay adds the rules for a role the host has: `dc` on a domain controller, `webserver` where IIS is installed, and `sql` where a SQL Server instance is. They're merged into one, and every channel but Security, System and Application is optional.

You can edit a list, and the agent then reads what yours selects with no [known noise](filters.md#known-noise) left out. A list that doesn't parse, or that others can change, is replaced whole by the one built into the agent, with a warning that names the file. With no level file there is no default Event Log source.

The lists are written from [rules/collect/windows.json](../rules/README.md), which edge-integration-windows builds its WEF subscriptions from too. Windows ships CAPI2, DriverFrameworks-UserMode, LSA and TaskScheduler Operational off, and that repo's WEF client GPO turns the first three on. The MSI enables all four and a full uninstall disables the ones it enabled.

Where the agent runs, keep edge-integration-windows' audit policy GPO and Sysmon, and keep its WEF client GPO off those hosts so each record reaches the receiver once. Put those hosts in a group and give that group a Deny "Apply group policy" entry on the WEF client GPO, in GPMC under Delegation, Advanced.

CAPI2/Operational, SMBClient/Operational and IIS-Configuration/Operational grant read to Administrators alone, and a domain controller has no local Event Log Readers group for Security. So the MSI adds a read entry for the agent's own account to each, and puts the original back on uninstall. IIS-Configuration/Operational is off on a fresh IIS host, so its config change events arrive only once a site turns it on with `wevtutil sl Microsoft-IIS-Configuration/Operational /e:true`.

`collection.budget.eps` sets a budget for the default selection, measured over 5 minutes. Over it for 10 minutes, an `auto` level steps down one level, never below `low`. It steps back up after an hour under half the budget, never above `medium`. A pinned level (`collection.level: low`, `medium` or `high`) never steps.

Each step resumes every channel from its last position and is logged with its reason. A channel the higher level adds catches up from where it last stopped, and the two hold times damp a catch-up that goes back over budget. macOS reads the same sources at every level, so there the budget only reports.

The heartbeat's `collection` field has the level, whether it's pinned, the budget, the measured rate, the 10 busiest streams and the last step.

## Windows log files

File tail keys Windows files by a hash of their first 1024 bytes, so a file under 1024 bytes, not counting padding, isn't read until it grows past that. On Linux the same goes for a file on a network mount such as NFS or CIFS.

On a local disk the agent lets go of a file when another program opens it, as Windows PowerShell 5.1's `Add-Content` does, and reads on from the same place. While another program keeps the file open for writing, an `Add-Content` straight after one of its writes can still fail. On a network share Windows can't ask the agent to let go, so `Add-Content` fails there until 5 minutes pass with no new line. In both cases append with `Out-File -Append -Encoding utf8`.

## Container hosts

Docker hosts and Kubernetes nodes are read only when `discover.services` names them or is `all`. The agent covers what the host itself holds. Application pod logs, labels, events and the cluster-wide view stay with the cluster's own tooling, such as Rancher.

- Docker: the daemon's journal, and each container's json-file log under the `data-root` that dockerd's `--data-root` or `/etc/docker/daemon.json` names, or the snap's own daemon.json for `docker-snap`. Each container record has `container_id`, plus `container` and `image` from the container's `config.v2.json`.
- Kubernetes node: the kubelet, containerd, CRI-O, etcd, k3s and RKE2 logs, and the kube-proxy, CNI, CoreDNS, ingress and control-plane pod logs. Each record has `namespace`, `pod` and `container` from its path.
- Control plane: the API server audit log, from `--audit-log-path` in the kube-apiserver manifest, or `audit-log-path` in the `kube-apiserver-arg` of k3s and RKE2. RKE2's default, `server/logs/audit.log`, is read too.

Rootless Docker isn't read, because its files belong to the user and fail the trust check. Docker Desktop on macOS and Windows keeps its containers inside its VM. Docker events aren't read either: they need the docker socket, and access to it is as good as root.

With metrics on, a container host's host metrics leave out pod and CSI volumes and the interfaces Docker and the Kubernetes CNIs make per container. So containers coming and going add no series. Per-container metrics stay with the cluster's tooling, as its logs do. The defaults and how to change them are in [metrics.md](metrics.md).

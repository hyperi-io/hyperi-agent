# hyperi-agent

Collects a host's logs and ships them over HTTPS. One binary for Windows, Linux and macOS, built in that order.

> **Agents are a last resort.** Nobody running IT infrastructure wants yet another agent on every host. So we collect in this order, and drop to the next only where the one before cannot reach:
>
> 1. Agentless: what the platform already sends, set up centrally. Windows Event Forwarding, syslog.
> 2. Platform-native, opinionated and automated: the platform's own logging, configured and deployed by us. Sysmon and the Windows audit policy (edge-integration-windows), auditd and rsyslog (edge-integration-linux).
> 3. An agent, for what neither reaches: hosts outside a domain, log files, and channels WEF cannot carry, such as DNS server analytic logging. Ours is hyperi-agent. Third-party agents a site already runs, such as Elastic Beats, are taken natively too.

It reads what a host already logs: Windows Event Log channels and log files first. It never changes what the host logs. Sysmon, audit policy and auditd rules come from [edge-integration-windows](https://github.com/hyperi-io/edge-integration-windows) and [edge-integration-linux](https://github.com/hyperi-io/edge-integration-linux).

It posts JSON batches to an HTTP intake. EdgeStream Hub and dfe-receiver both take them, and nothing in the agent is tied to either.

It opens no listening port.

## Status

Early. The workspace builds and the binary prints its version. The pipeline, the Event Log source, the Windows service and the MSI are being built.

## Build

```bash
cargo build --release
cargo nextest run
```

`hyperi-ci check` runs the same quality and test gates CI does.

## Licence

Apache-2.0. See [LICENSE](LICENSE).

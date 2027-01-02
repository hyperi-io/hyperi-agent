# Profiles

A profile is a name for what a host should collect. The agent and the [Linux, Windows and macOS endpoint integrations](endpoint-alignment.md) take the same names so `web` asks for the same thing on nginx as on IIS.

```yaml
profiles: [high, web, tls-check]
leave_out: [iis]
```

That host collects at `high`, reads the web servers the agent has a definition for (less IIS) and checks its TLS settings. The names are in [the reference](reference/profiles.md).

With neither set, the agent starts at `medium`. On Windows it also reads the Event Log list of each service it finds (except OpenSSH and RD Gateway, which need naming - `jump` names both). A service's own logs are read only where `profiles` picks it or `discover.services` is `all`. Metrics and the TLS check look at each service they know unless `leave_out` names it. Name `file-server` where an image build or `dism` put the role in, as Windows notes that only once Server Manager or `Get-WindowsFeature` has run.

## Three kinds

- A level says how much detail - `low`, `medium` or `high`. Each has everything in the one below.
- An overlay says what the host is for (`web`, `dns` or `developer`) or turns an option on (`tls-check`). One for a kind of service stands for every service of that kind.
- A service is one program, such as `nginx` or `mssql`, or the `id` of a [definition of your own](services.md).

## They add up

- The order doesn't matter and naming one twice changes nothing.
- Of two levels the higher counts. So a tool that joins its groups' lists can ask for `low` everywhere and `high` on the web servers. A policy's list replaces the file's and isn't added to it.
- No profile takes away what another collects. `leave_out` takes off an overlay or a service however it was turned on.
- A name in both lists is left out. A name that isn't a profile is an error. `leave_out` takes no level. To go lower, take the higher one out of `profiles`.
- A level you name stays put. With none named, the [load budget](collection.md#the-load-budget) may step it.

## What each level shows and costs

You can see [what each profile shows](reference/coverage.md) for every event by OS, with where it is read and the everyday work that looks the same.

A level costs what it reads and the agent's CPU and memory follow the number of lines ([performance](performance.md)). `low` reads the Linux journal at warning and above and `high` reads nearly all of it. These are one day's lines on five of our servers.

| Server | `low` reads | All lines |
|---|---:|---:|
| Kubernetes node | 2,126 | 24,801 |
| Docker host | 149 | 6,063 |
| Hypervisor | 109 | 61,347 |
| Storage server | 79 | 1,744 |
| Small server, a few services | 6 | 9,817 |

One graphics driver wrote 36,050 of the hypervisor's lines. auditd's records come on top and [edge-integration-linux](https://github.com/hyperi-io/edge-integration-linux/blob/main/docs/performance.md) has what each level of its rules writes and costs.

## What a name does

- A level sizes the [default collection](collection.md). The agent reads what the host logs. Past `sudo` what a person ran shows only where auditd's rules, Sysmon, Windows' audit policy or the macOS endpoint integration records it.
- A service adds its Event Log list on Windows where there is one and its logs where the agent has a [definition](services.md) of it. The logs it has inside containers wait for `discover.containers: true`.
- `tls-check` turns on the [TLS check](checks.md).
- A name with nothing for this OS is fine and `validate --explain` lists it. One inventory group can then hold hosts of several OSes.

The endpoint integrations set the host's audit rules and use `developer`, `connections`, `dns-lookups` and `compliance`. With `developer` on Windows the agent reads event 4663, which Windows writes for a file with an audit entry. It takes each read of such a file, and a change to the hosts file, the administrators' SSH keys or the PowerShell start-up files of every account.

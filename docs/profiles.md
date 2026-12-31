# Profiles

A profile is a name for what a host should collect. The agent and the [Linux, Windows and macOS endpoint integrations](endpoint-alignment.md) take the same names, so `web` asks for the same thing on nginx as on IIS.

```yaml
profiles: [high, web, tls-check]
leave_out: [iis]
```

That host collects at `high`, reads every web server it has but IIS and checks its TLS settings. The names are in [the reference](reference/profiles.md).

With neither set, the agent starts at `medium`. On Windows it also reads the Event Log list of each service it finds, but for OpenSSH and RD Gateway, which need naming (`jump` names both). A service's log files are read only where `profiles` or `discover.services` picks it. Name `file-server` where an image build or `dism` put the role in, as Windows notes that only once Server Manager or `Get-WindowsFeature` has run.

## Three kinds

- A level says how much detail: `low`, `medium` or `high`. Each has everything in the one below.
- An overlay says what the host is for, such as `web`, `dns` or `developer`, or turns an option on, such as `tls-check`. One for a kind of service stands for every service of that kind.
- A service is one program, such as `nginx` or `mssql`.

## They add up

- The order doesn't matter, and naming one twice changes nothing.
- Of two levels the higher counts. So a tool that joins its groups' lists can ask for `low` everywhere and `high` on the web servers. A policy's list replaces the file's and isn't added to it.
- No profile takes away what another collects. `leave_out` does: it takes off an overlay or a service, however it was turned on. `discover.exclude` stops a service's log files and leaves its Event Log list.
- A name in both lists is left out. A name that isn't a profile is an error. `leave_out` takes no level: to go lower, take the higher one out of `profiles`.
- A level you name stays put. With none named, the [load budget](collection.md#the-load-budget) may step it.

## What a name does

- A level sizes the [default collection](collection.md). The agent reads what the host logs, so what a person ran shows only where auditd's rules, Sysmon, Windows' audit policy or the macOS endpoint integration records it.
- A service adds its Event Log list on Windows where there is one, and its log files where the agent has a [definition](services.md) of it. The logs it has inside containers wait for `discover.containers: true`, unless `discover.services` names their definition: `etcd-pods`, `falco-pods`, `docker-snap`, or else the service.
- `tls-check` turns on the [TLS check](checks.md).
- A name with nothing for this OS is fine, and `validate --explain` lists it. One inventory group can then hold hosts of several OSes.

`developer`, `connections`, `dns-lookups` and `compliance` are for the endpoint integrations, which set the host's audit rules. The agent adds one thing to them: with `developer` on Windows it reads opened files that have an audit entry (4663).

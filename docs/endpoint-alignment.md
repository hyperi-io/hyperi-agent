# Endpoint alignment

hyperi-agent and the endpoint integrations for Linux, Windows and macOS grew up apart, some over years and each with a different team. Each had its own names for the same setting, its own list of what to collect and its own way to test. The Endpoint alignment reworks each a little so that they match.

## What is the same

- [Profiles](profiles.md): the levels, overlays and services, and what each is there to show.
- Settings and words: one name for one thing, in config files, Ansible, installers and docs.
- Event rules: what to collect, the known noise to leave out and the [ATT&CK labels](attack-labels.md).
- The [TLS check](checks.md): the profiles it compares with, and the record it sends.
- Ansible: the same inventory, variables and rollout.

## How it stays that way

hyperi-agent holds the master of each list. Each integration keeps a copy pinned to a commit, and a weekly pull request brings in what changed. CI checks the copy against its hash and the repo against the copy. Each repo works by itself: an install fetches nothing from here.

## What stays different

The integrations set up what the OS has: auditd and rsyslog, Sysmon and Windows Event Forwarding, Endpoint Security and the unified log. The agent is a program of its own that reads those and more. So the same profile can collect more in one than in another.

## Coming from an older version

No old name still works.

| Before | Now |
|---|---|
| `collection.level: high` | `profiles: [high]` |
| `collection.level: auto` | leave the level out |
| `collection.overlays.add: [dc]` | `profiles: [ad-ds]` |
| `collection.overlays.add: [webserver]` | `profiles: [iis]` |
| `collection.overlays.add: [sql]` | `profiles: [mssql]` |
| `collection.overlays.remove: [dc]` | `leave_out: [ad-ds]` |
| `checks.tls.enabled: true` | `profiles: [tls-check]` |
| `outputs=hyperi-agent`, in the macOS integration | `forward=false` |

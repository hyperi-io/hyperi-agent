# ATT&CK labels

With `attack_labels: true`, the agent adds the [MITRE ATT&CK](https://attack.mitre.org/) techniques an event is relevant to. It is off by default, and off the record is unchanged. A label isn't a detection: every command run through `sudo` on Linux has one.

```yaml
attack_labels: true
```

```json
{
  "event": { "SYSLOG_IDENTIFIER": "sudo", "MESSAGE": "alice : USER=root ; COMMAND=/bin/ls" },
  "threat": {
    "framework": "MITRE ATT&CK",
    "technique": {
      "id": ["T1548"],
      "name": ["Abuse Elevation Control Mechanism"],
      "subtechnique": { "id": ["T1548.003"], "name": ["Sudo and Sudo Caching"] }
    },
    "tactic": { "id": ["TA0004"], "name": ["Privilege Escalation"] }
  }
}
```

The fields are ECS's. An id is in its list once, its name is at the same place in the list beside it, and an event has at most 16 ids, not counting the parents added for its sub-techniques. The OTLP sink sends each list as one attribute, joined by commas.

## What is labelled

The built-in rules are in [rules/labels/](../rules/README.md):

- The Linux audit log, by file or journal: the rule's key, by the ids it starts with, such as `-k T1059.004_shell`, or as one of edge-integration-linux's, such as `-k root_tmp`. A rule of your own with one of those keys gets the same label. An event whose rule has two keys gets both labels. Only the `SYSCALL` record is labelled.
- The Linux journal and any syslog file: the program and what it said. The rules cover logins, `sudo`, `su`, `pkexec`, accounts, groups, passwords, crontabs and unverified kernel modules.
- The Windows Event Log: the channel, provider and event id.
- Sysmon's own events, forwarded ones included: `technique_id=` in the rule's name.
- The macOS endpoint integration: the ids its rule's key starts with, and the keys in its labels file.

The integration's labels file is `/Library/Application Support/HyperI/audit/labels.json`. The agent reads it at start and at a reload, and only where root owns it and every folder above and nobody else can write to them. Where it is missing, broken or not safe to trust, the agent logs that and labels a Mac's audit events from the ids in their keys alone. A technique the agent's ATT&CK data doesn't have is left out.

A rule holds an id alone. The names and tactics come from [attack.json](../attack/README.md), made from MITRE's release. An id MITRE has replaced is sent as its replacement, so old audit rules keep working. The start record has the ATT&CK version as `attack_version`.

Anyone who can write to a log can write a line that earns a label, so don't treat one as proof of who did what.

## Your own rules

A [filter](filters.md) with the action `label` adds techniques, on a source or in the top-level `filters`, which every source runs. A sink takes none.

```yaml
attack_labels: true
filters:
  - expression: event.SYSLOG_IDENTIFIER == "doas"
    action: label
    techniques: [T1548]
  - expression: source.name == "vpn" && event.message.contains("tunnel up")
    action: label
    techniques: [T1133]
```

- Yours come before the built-in ones, so they are kept where an event passes the limit of 16.
- An id that isn't in ATT&CK stops the config loading. One that MITRE retired with no replacement loads with a warning and labels nothing.
- A label rule does nothing while `attack_labels` is off, and the log says so for the config's rules and each service definition's.
- Every rule reads every record a source reads, so each one costs about what a filter rule does. The agent's own records, such as heartbeats, get no label.
- Labels test the record as its source emits it, before any mask. A `keep` rule can't take away what they read, and a `drop` rule or the sink's `filters` can test `threat`, as in `has(threat.technique) && "T1548" in threat.technique.id`.

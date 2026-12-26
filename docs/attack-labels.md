# ATT&CK labels

With `attack_labels: true`, the agent adds the [MITRE ATT&CK](https://attack.mitre.org/) techniques an event is relevant to. It is off by default, and off the record is unchanged. A label isn't a detection: every `sudo` command has one.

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

The fields are ECS's. An id is in its list once, its name is at the same place in the list beside it, and an event has at most 16 techniques with the parents of the sub-techniques among them. The OTLP sink sends each list as one attribute, joined by commas.

## What is labelled

- The Linux audit log, by file or journal: the rule's key when it starts with an id, such as `-k T1059.004_shell`, or when it is one of edge-integration-linux's keys in [audit-keys.csv](../labels/audit-keys.csv), such as `-k root_tmp`. A rule of your own with one of those keys gets the same label. Only the `SYSCALL` record is labelled.
- The Linux journal, `auth.log` and `secure`: the program and what it said. [linux-events.csv](../labels/linux-events.csv) covers logins, `sudo`, accounts, groups, passwords and crontabs.
- The Windows Event Log: the channel, provider and event id, in [windows-events.csv](../labels/windows-events.csv).
- Sysmon: `technique_id=` in the rule's name.
- The macOS endpoint integration: the rule's key, such as `T1059.002_applescript`.

A rule holds an id alone. The names and tactics come from [attack.json](../attack/README.md), made from MITRE's release. An id MITRE has replaced is sent as its replacement, so old audit rules keep working. The start record has the ATT&CK version as `attack_version`.

Anyone who can write to a log can write a line that earns a label, so don't treat one as proof of who did what.

## Your own rules

`attack_rules` adds to the built-in ones. Each is a [CEL](filters.md) expression and the techniques its matches get.

```yaml
attack_labels: true
attack_rules:
  - expression: event.SYSLOG_IDENTIFIER == "doas"
    techniques: [T1548]
  - expression: source.name == "vpn" && event.message.contains("tunnel up")
    techniques: [T1133]
```

- An id that isn't in ATT&CK stops the config loading. One that MITRE retired with no replacement loads with a warning and labels nothing.
- Every rule reads every record a source reads, so each one costs about what a filter rule does. The agent's own records, such as heartbeats, get no label.
- Labels are added at the source, before its filters. A `keep` rule can't take away what they read, and a `drop` rule or the sink's `filters` can test `threat`, as in `has(threat.technique) && "T1548" in threat.technique.id`.

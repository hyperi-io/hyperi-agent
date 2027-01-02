# Endpoint alignment

hyperi-agent and the endpoint integrations for Linux, Windows and macOS grew up apart, some over years and each with a different team. Each had its own names for the same setting and its own list of what to collect. The Endpoint alignment reworks each a little so that they match.

## What is the same

- [Profiles](profiles.md): the levels, overlays and services, and what each is there to show.
- Event rules: what to collect, the known noise to leave out and the [ATT&CK labels](attack-labels.md).
- The [TLS check](checks.md): the profiles it compares with and the record it sends.
- Ansible: the same inventory groups, playbook steps and removal rules in each [collection](../ansible/README.md).
- Settings and words: each setting has one name in the integrations and the Ansible roles, and each thing one word in the docs.

## Settings and words

`leave_out` is `hyperi_leave_out` in Ansible and `-LeaveOut` in the Windows integration's PowerShell. A setting for one Ansible role has the role's name in front, such as `hyperi_agent_profiles`. A switch is `true` or `false`. In `agent.yaml` `tls_check_profile` is `checks.tls.profile`, `containers` is `discover.containers` and the receiver is under `sink`. CI in each repo fails on another name, type or default and on an old name.

<!-- settings: written by scripts/settings.py -->
<details>
<summary>Every shared setting</summary>

| Setting | Default | What it does | OS |
|---|---|---|---|
| `profiles` | `[]` | A level, overlays and services, which add up | all |
| `leave_out` | `[]` | Overlays and services to leave off | all |
| `receiver_address` | empty | Where records go | all |
| `attack_labels` | `false` | Adds ATT&CK labels | all |
| `noise_filter` | `true` | Leaves known noise out | Windows, macOS |
| `noise_filter_except` | `[]` | Ids of known noise to send all the same | Windows, macOS |
| `tls_check_profile` | `cnsa2` | What `tls-check` compares with | all |
| `containers` | `false` | Collects from inside containers too | Linux, Windows |
| `forward` | `true` | `false` where hyperi-agent on the host sends in its place | all |
| `receiver_transport` | `tcp` | How an integration sends to the receiver | Linux, macOS |
| `receiver_url` | empty | The receiver's address for `https` | macOS |
| `receiver_auth_file` | empty | The file with the `https` auth header | macOS |
| `receiver_body` | empty | The format of an `https` body | macOS |
| `receiver_port_audit` | `12201` | The port for audit records | Linux, macOS |
| `receiver_port_syslog` | `12205` | The port for system logs | Linux, macOS |
| `receiver_tls_ca_file` | empty | The CA the receiver's certificate comes from | Linux, macOS |
| `receiver_tls_client_cert_file` | empty | The host's certificate, for a receiver that asks for one | Linux |
| `receiver_tls_client_key_file` | empty | The key of that certificate | Linux |
| `receiver_tls_server_name` | empty | The name the certificate has to have. Empty, the address | Linux |
| `receiver_tls_verify` | `true` | `false`, or `relp-tls` with no client files, checks none | Linux |
| `state` | `present` | `absent` takes the product off the host | all |
| `uninstall` | `false` | What `state: absent` is in a script | all |
| `purge` | `false` | Takes the unsent records off as well | all |
| `arrival_check` | empty | A task file run last, to check that events arrived | all |

</details>

| Say | Not |
|---|---|
| ATT&CK labels | MITRE tag, MITRE label, ATT&CK tag |
| TLS check | TLS compliance, CNSA check |
| noise filter | junk filter |
| profile | use case profile, use-case profile |

<!-- /settings -->

## How it stays that way

hyperi-agent holds the master of each list. Each integration keeps a copy pinned to a commit. Once a week it looks for a newer release and opens a pull request with what changed. CI checks each copy against its hash. Each repo works by itself: an install fetches nothing from here.

## What stays different

The integrations set up what the OS has: auditd and rsyslog, Sysmon and Windows Event Forwarding, Endpoint Security and the unified log. The agent is a program of its own that reads those and more. So the same profile can collect more in one than in another.

## Coming from an older version

No old name still works. On Windows `dns` and `dhcp` still load, as the overlays. Put everything in one `profiles` list, such as `[high, iis, tls-check]`.

| Before | Now |
|---|---|
| `collection.level: high` | `profiles: [high]` |
| `collection.level: auto` | leave the level out |
| `collection.overlays.add: [dc]` | `profiles: [ad-ds]` |
| `collection.overlays.add: [webserver]` | `profiles: [iis]` |
| `collection.overlays.add: [sql]` | `profiles: [mssql]` |
| `collection.overlays.remove: [dc]` | `leave_out: [ad-ds]` |
| `checks.tls.enabled: true` | `profiles: [tls-check]` |
| `discover.services: [nginx]` | `profiles: [nginx]` |
| `discover.exclude: [nginx]` | `leave_out: [nginx]` |
| services `httpd`, `slapd`, `crio` | `apache`, `openldap`, `cri-o` |
| Windows services `dns`, `dhcp` | `dns-server`, `dhcp-server` |
| Windows services `adfs`, `adcs` | `ad-fs`, `ad-cs` |
| `hyperi_audit_forward: false`, in the Linux integration | `hyperi_forward: false` |
| `outputs=hyperi-agent`, in the macOS integration | `forward=false` |

A service in `profiles` has its log files read where the agent has a definition of it, which `collection.overlays` never did. Its container logs need `discover.containers: true`.

Rename the id in `discover.overrides` too. A renamed service's sources and datasets take the new name, such as `apache-access` and `apache.access`, so update your receiver's routes. No position is stored under the new name. Lines written while the agent was stopped for the upgrade can be missed.

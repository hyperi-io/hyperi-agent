# hyperi.agent

An Ansible collection that deploys [hyperi-agent](https://github.com/hyperi-io/hyperi-agent) on Linux, Windows and macOS. It installs the agent, writes its config, runs the service and checks that the receiver answers.

## Install

Each release has the collection as a tarball. Pin it in `collections/requirements.yml`:

```yaml
collections:
  - name: https://github.com/hyperi-io/hyperi-agent/releases/download/v<version>/hyperi-agent-<version>-ansible.tar.gz
    type: url
```

```bash
ansible-galaxy collection install -r collections/requirements.yml
```

It needs ansible-core 2.16 or later and brings `ansible.windows` with it.

## Deploy

1. Put each host in the group `linux`, `windows` or `macos`, and set where the events go:

   ```yaml
   # inventories/production/group_vars/all.yml
   hyperi_receiver_address: receiver.example.com
   ```

2. See what would change:

   ```bash
   ansible-playbook -i inventories/production hyperi.agent.fleet --check
   ```

3. Run it without `--check`.

Read [Deploying to a fleet](shared/fleet.md) for groups and their profiles, upgrades and removal. In a play of your own, use the role `hyperi.agent.hyperi_agent`.

## Hosts

- Linux: SSH, Python and sudo. The agent comes from HyperI's signed apt, dnf, zypper or apk repo, or from the tarball where rpm is older than 4.16 or the package manager is another.
- Windows: SSH, WinRM or PSRP, as an administrator. Over SSH, set `ansible_shell_type` to `cmd`, or to `powershell` where that's the default shell.
- macOS 13 or later on Apple silicon: SSH and sudo, with no Python. A source in a folder macOS protects, such as Documents, needs Full Disk Access. Ansible can't grant that, so a profile from the MDM or a user has to.

## Settings

Only `hyperi_receiver_address` is needed, or a `sink` in `hyperi_agent_config`. `hyperi_agent_config` takes any key of the agent's [config](https://github.com/hyperi-io/hyperi-agent/blob/main/docs/configuration.md) but `profiles` and `leave_out`, which have settings of their own.

| Setting | Default | What it does |
|---|---|---|
| `hyperi_receiver_address` | empty | Where events go, a host name or an https URL |
| `hyperi_agent_config` | `{}` | The agent's config, which wins over the other settings |
| `hyperi_agent_version` | empty | 0.6.6 or later, or empty for the newest at first install |
| `hyperi_agent_state` | `present` | `absent` removes the agent |
| `hyperi_agent_purge` | `false` | With `absent`, removes unsent records too |
| `hyperi_agent_service_state` | empty | `started`, `stopped` or empty: started unless you stopped it |
| `hyperi_agent_profiles` | `[]` | Replaces the profiles of the host's groups, unless empty |
| `hyperi_agent_own_services` | `{}` | Your own services for profiles to name, as `{shop: [linux]}` |
| `hyperi_agent_os` | the host's group | The OS of a host in no OS group, named by `-e hyperi_hosts` |
| `hyperi_agent_downloads` | HyperI's downloads | A mirror of them |
| `hyperi_agent_arrival_check` | empty | Your task file that fails when no events arrived |
| `hyperi_agent_show_config` | `false` | Shows config and secrets in `--diff` on Linux and macOS |

The endpoint integrations' roles take these too, so set each once:

| Setting | Default | What it does |
|---|---|---|
| `hyperi_attack_labels` | `false` | Adds the MITRE ATT&CK techniques an event is relevant to |
| `hyperi_containers` | `false` | Also reads services' logs inside containers |
| `hyperi_forward` | `true` | `false` on an integration the agent sends for |
| `hyperi_leave_out` | `[]` | Overlays and services to leave out, never a level |
| `hyperi_noise_filter` | `true` | Leaves known noise out on Windows and macOS |
| `hyperi_noise_filter_except` | `[]` | The ids of the known noise to send all the same |
| `hyperi_tls_check_profile` | `cnsa2` | What `tls-check` compares the host's TLS with |

Keep a token out of the inventory as plain text. Put it in a file on the host or encrypt it with `ansible-vault`.

## Removal

`hyperi_agent_state: absent` takes off the program, service, account, config, logs and state, and HyperI's package repo with its key. Everything in the config folder goes, your own files included. A second run changes nothing.

- Records the agent may not have sent stay and the play says where. A file sink's output goes unless its name has `.ndjson` in it. Only an administrator can read them. `hyperi_agent_purge: true` removes them.
- Windows keeps the profile folder of the agent's account in use until a restart. Run the play again after one to remove it.
- On a Mac, a file sink's records in `/Library/Logs/HyperI` stay.
- A `state_dir` outside the agent's own folders stays. On Linux so do a unit drop-in or mask you made, and an account you made for the agent, unless its comment is `HyperI Agent`.

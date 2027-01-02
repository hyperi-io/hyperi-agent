# Deploying to a fleet

hyperi-agent and the Linux, Windows and macOS endpoint integrations each have an Ansible collection and all four work this way. One inventory serves them all.

## Groups

Put each host in one OS group, `linux`, `windows` or `macos`, and in a group for each job it does. [`inventory/`](inventory) is a whole example.

```yaml
# inventories/production/hosts.yml
all:
  children:
    linux: {hosts: {web01: , ns01: }}
    windows: {hosts: {iis01: }}
    webservers: {hosts: {web01: , iis01: }}
    nameservers: {hosts: {ns01: }}
```

```yaml
# inventories/production/group_vars/all.yml
hyperi_receiver_address: receiver.example.com
hyperi_profiles_all: [low]
# inventories/production/group_vars/webservers.yml
hyperi_profiles_webservers: [web, high]
# inventories/production/group_vars/nameservers.yml
hyperi_profiles_nameservers: [dns]
# inventories/production/group_vars/windows.yml, for hosts reached over SSH
ansible_shell_type: cmd
```

Keep `group_vars` in the inventory's folder. Ansible doesn't read one beside your playbooks when the play comes from a collection.

ansible-core after 2.16 can't reach RHEL 7 and 8, Amazon Linux 2 or Ubuntu 18.04. After 2.19 it can't reach Ubuntu 20.04. Put those hosts in `linux_legacy` in place of `linux`. Run them with ansible-core 2.16 and `-e hyperi_hosts=linux_legacy`. Run the rest with their own groups, such as `-e hyperi_hosts=linux`, or `linux:windows:macos` for hyperi-agent's play.

## Profiles

A profile names what a host collects: a level (`low`, `medium`, `high`), a kind of host such as `web`, or one service such as `nginx`.

- A host gets the profiles of every group it's in, and the highest level of those. `web01` above gets `high` and `web`.
- The variable is `hyperi_profiles_` and the group's name, with anything but letters, digits and `_` turned to `_`. `hyperi_profiles_host` in `host_vars` adds to one host.
- `hyperi_leave_out` takes a profile or a service off, whichever group brings it. Set it in one place, as Ansible keeps only one group's value. It takes no level.
- `<role>_profiles`, such as `hyperi_agent_profiles`, replaces the lot. Use it to take one host below the rest.

The play prints each host's profiles. It stops before it changes any host when a variable names no group of the host, a list isn't a list or a name isn't a profile.

## A run

```bash
ansible-playbook -i inventories/production hyperi.agent.fleet
```

It checks every host's settings and finds who answers. Then it deploys to one host, 10% of them, half and the rest. Where a new config doesn't work, hyperi-agent's play puts the old one back. Each integration's page says what its own does. A host that fails stops the run at its batch. One that stops answering during its deploy stops the run before the next batch.

A host that doesn't answer holds up nobody. The run names it and exits non-zero.

- `--check` says what would change, on all the hosts at once. The Linux integration's stops on a host that has no auditd or rsyslog yet. `--diff` shows the config's change on Linux, and hyperi-agent's on macOS too. hyperi-agent needs `hyperi_agent_show_config: true` for that, as its config can hold secrets.
- `-e hyperi_hosts=canary` picks the hosts, by any Ansible pattern. An integration's play needs its own OS too, such as `'linux:&canary'`. The Windows one also runs on its collectors and Group Policy hosts, whatever the pattern. Ansible doesn't take it from the inventory.
- `-e hyperi_max_fail_percentage=5` lets the run go on while no more than 5% of a batch fail, and no more than 5% of the hosts so far failed or stopped answering. The first host still stops it. Ansible ignores this one in the inventory.
- On a schedule, a run puts drift right. Never have two runs on one host at a time.

## Upgrades

With no version set, a host gets the newest hyperi-agent at its first install and later runs don't upgrade it. On Linux the distro's own updates still do. To upgrade, set `hyperi_agent_version` for the `canary` group. Once those hosts are fine, set it for all of them.

The integrations have no version setting, so run the `canary` group first. Each run takes the distro's latest packages on Linux, the latest Sysmon by default on Windows, and the version of the collection on macOS.

## The agent beside an integration

Set `hyperi_forward: false`, so the agent alone sends. Run the integration's play first, then the agent's, each with its own command, as a play that ends with an error stops the plays after it. Windows forwards by Group Policy, so take the host out of that policy too. While `hyperi_forward` is `true`, the agent's play stops on a host that has an integration set to send, as every event would arrive twice. On Windows it knows one by its Sysmon, so check a host that forwards without Sysmon yourself. Once it's `false`, the play goes on and says that the integration's own play has to have run with it too.

## Removal

1. Set `<role>_state: absent` for the hosts, such as `hyperi_agent_state: absent`.
2. Run the play.
3. Read what each host says. Where a Windows host has to restart first, run the play on it again afterwards.
4. Take the hosts out of the inventory.

A host taken out of the inventory first keeps what it has.

The removal takes the program, service, account, config, state and logs, and puts back what the install changed. The Windows integration's takes Sysmon off even where another tool installed it, unless `hyperi_windows_sysmon` is `false`. It leaves records that may not have been sent and says where they are and how many files. Move any file of your own out of the agent's folders first. `<role>_purge: true` takes those too, but not a file sink's output in `/Library/Logs/HyperI` on a Mac, a `state_dir` outside the agent's own folders or Sysmon's own event log. After the Linux integration, a purge takes `/var/log/audit` only where the role installed the audit package. A locked kernel keeps the audit rules until a reboot.

## Laptops

Ansible can't reach a laptop that's asleep or away. Use the MDM (Jamf, Intune or Configuration Manager), or `ansible-pull` on a timer, with the same profile names.

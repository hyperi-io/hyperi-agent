# Supported Linux distros

<!-- Written by scripts/distros.py from installer/linux/distros.yaml, never edited here. -->

CI installs, upgrades and removes the packages on each version here, on each release and on each change to how they are made. It uses the container images [distros.yaml](../installer/linux/distros.yaml) names, with one or two of the rebuilds standing for RHEL. The binary is static and the same on every distro, and each has an x86_64 and an arm64 package.

| Distro | Versions |
|---|---|
| Ubuntu | 26.04, 24.04, 22.04, 20.04, 18.04 |
| Debian | 13, 12 |
| RHEL, Rocky Linux, AlmaLinux and Oracle Linux | 10, 9, 8, 7 |
| SUSE Linux Enterprise Server | 16.1, 16.0, 15 SP7 |
| openSUSE Leap | 16.1, 15.6 |
| Amazon Linux | 2027 (preview), 2023, 2 |
| Azure Linux | 4 |
| Alpine Linux | 3.24 |

A container shares its host's kernel, so these tests cover each distro's service manager and tools and not its kernel.

## Older systemd

The agent runs with fewer of its unit's limits where systemd is too old to know them. The package writes the difference to `/usr/lib/systemd/system/hyperi-agent.service.d/old-systemd.conf`.

- Before systemd 239 (Ubuntu 18.04), the unit denies the system call groups for mounts, modules, clocks, swap and debugging. Later versions allow only the calls a service needs.
- Before systemd 231 (RHEL 7, Amazon Linux 2), the unit limits no system calls.
- Before systemd 235 (RHEL 7, Amazon Linux 2), the capability to read every log is on `/usr/bin/hyperi-agent` itself, so only root and the `hyperi-agent` group can run it. The service can write outside `/usr`, `/boot` and `/etc` wherever its user can.

After an OS upgrade from one of these, run `apt-get install --reinstall hyperi-agent` or `dnf reinstall hyperi-agent`, so the unit gets the limits its new systemd knows. `install.sh` does the same where it installed the tarball.

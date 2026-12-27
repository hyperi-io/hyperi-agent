# Supported Linux distros

<!-- Written by scripts/distros.py from installer/linux/distros.yaml, never edited here. -->

CI installs, upgrades and removes the packages on every image here, on each release and on each change to how they are made. The binary is static and the same on every distro, and each has an x86_64 and an arm64 package.

| Distro | Version | Tested on |
|---|---|---|
| Ubuntu | 26.04 | `ubuntu:26.04` |
| Ubuntu | 24.04 | `ubuntu:24.04` |
| Ubuntu | 22.04 | `ubuntu:22.04` |
| Ubuntu | 20.04 | `ubuntu:20.04` |
| Ubuntu | 18.04 | `ubuntu:18.04` |
| Debian | 13 | `debian:13` |
| Debian | 12 | `debian:12` |
| Red Hat Enterprise Linux, Rocky Linux, AlmaLinux and Oracle Linux | 10 | `rockylinux/rockylinux:10` (x86_64, aarch64) |
| Red Hat Enterprise Linux, Rocky Linux, AlmaLinux and Oracle Linux | 9 | `rockylinux/rockylinux:9`, `almalinux:9` |
| Red Hat Enterprise Linux, Rocky Linux, AlmaLinux and Oracle Linux | 8 | `almalinux:8` |
| Red Hat Enterprise Linux, Rocky Linux, AlmaLinux and Oracle Linux | 7 | `oraclelinux:7` |
| SUSE Linux Enterprise Server | 16.1 | `registry.suse.com/bci/bci-base:16.1` |
| SUSE Linux Enterprise Server | 16.0 | `registry.suse.com/bci/bci-base:16.0` |
| SUSE Linux Enterprise Server | 15 SP7 | `registry.suse.com/bci/bci-base:15.7` |
| openSUSE Leap | 16.1 | `opensuse/leap:16.1` |
| openSUSE Leap | 15.6 | `opensuse/leap:15.6` |
| Amazon Linux | 2027 (preview) | `amazonlinux:2027` |
| Amazon Linux | 2023 | `amazonlinux:2023` |
| Amazon Linux | 2 | `amazonlinux:2` |
| Azure Linux | 4 | `mcr.microsoft.com/azurelinux/core:4` |
| Alpine Linux | 3.24 | `alpine:3.24` |

A container shares its host's kernel, so these tests cover each distro's service manager and tools and not its kernel.

## Older systemd

The agent runs with fewer of its unit's limits where systemd is too old to know them. The package writes the difference to `/usr/lib/systemd/system/hyperi-agent.service.d/old-systemd.conf`.

- Before systemd 239 (Ubuntu 18.04, RHEL 7, Amazon Linux 2), the unit denies the system call groups for mounts, modules, clocks, swap and debugging. Later versions allow only the calls a service needs.
- Before systemd 235 (RHEL 7, Amazon Linux 2), the capability to read every log is on `/usr/bin/hyperi-agent` itself, so only root and the `hyperi-agent` group can run it. The service can write outside `/usr`, `/boot` and `/etc` wherever its user can.

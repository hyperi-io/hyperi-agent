<!-- Written from docs/data/coverage.json and rules/ by scripts/coverage_page.py. Don't edit it here. -->

# What each profile shows

Each row is one thing that happens on a host. It names the [profiles](../profiles.md) that show it (any one is enough unless the limits say otherwise) and where the agent reads it. Most of these events are somebody doing their job, and the everyday cause says what that work is.

- The agent reads what the host records and sets no audit rules. What a row reads from auditd, Sysmon, Endpoint Security or the file check needs the [endpoint integration](../endpoint-alignment.md) for that OS. On Linux and Windows, rules of your own that record the same also do.
- Windows writes most Security events only once auditing for them is on. Some roles need [auditing of their own](../windows-logs.md). Run `validate --explain` as an administrator to see the audit settings that are off on a host. It can't see AD FS's setting or the audit entry a file or a directory object needs. Those rows say so.
- On a Windows host whose Sysmon log is missing or off, Windows' own program starts (4688) stand in from `medium`. They have a program's arguments only with the policy "Include command line in process creation events" on.
- "Each service" is each one the endpoint integration's rules list a path or a tool for.
- An ATT&CK id is a technique the event is relevant to. It doesn't mean an attack was found.
- The three endpoint integrations share this list. A row means the same thing on each.

## Linux

<details>
<summary>The 94 things a Linux host can show</summary>

| What happens | Profile | Read from | Everyday cause | ATT&CK | Limits |
|---|---|---|---|---|---|
| Somebody signs in to the host, with the account | `low` | auth log<br>auditd | Every working day | T1078 | - |
| A sign-in is rejected, with the account and the address | `low` | auth log<br>auditd | Typing mistakes, an old saved password, internet scanners | T1110 | - |
| An account is made, removed, enabled or given a new password by an administrator | `low` | auth log<br>auditd | Staff joining and leaving | T1136, T1098, T1531 | - |
| An account joins or leaves a group that gives administrator rights | `low` | auth log<br>auditd | Staff changing roles | T1098.007 | - |
| The rules for who can run commands as root change | `low` | auditd | An administrator's setup script | T1548.003 | - |
| A key that lets somebody sign in over SSH is added | `low` | auditd | Setting up a machine | T1098.004 | - |
| A module that decides who gets in is added or changed: PAM, an LSA package, a credential provider | `low` | auditd | Package updates, a new sign-in product | T1556 | - |
| The host's own password store is read by something that isn't part of signing in | `low` | auditd | Backups | T1003 | - |
| A signed-in person runs a command as an administrator | `medium` | auth log<br>auditd | Administrators at work, automation that signs in as one | T1059, T1548 | - |
| Every program a person starts, with its arguments | `developer`, `high`, `jump` | auditd | All of it | T1059 | - |
| A service's own account starts a shell | `low` | auditd | Monitoring that runs each check through a shell, mail filters | T1059.004 | - |
| A service's own account starts any program | each service | auditd | Helpers a service starts by itself, listed for each service | T1059, T1505.003 | - |
| A program runs from a temporary, shared or download folder | `low` | auditd | Installers, test runs | T1059 | - |
| A program with a system tool's name runs from somewhere else | `developer`, `high`, `jump` | auditd | A toolchain's own curl or git | T1036.005 | - |
| A tunnel program is started | `low` | auditd | Remote support, a developer showing work | T1572 | - |
| bash itself opens a network connection | `medium` | auditd | A script that waits for a port | T1059.004, T1095 | - |
| A program a person started connects out, with the address | `high`, `connections` | auditd | All day, every day | T1071 | - |
| Any program connects out, with the address | `connections` | auditd | All day, every day | T1071 | - |
| A service, scheduled task, launch item or start-up entry is added, for the host or for one person | `low` | auditd | Installs and updates | T1543.002, T1053.003, T1547, T1037 | - |
| The start-up file of root's shell or of every account's is changed | `low` | auditd | Installers and configuration management | T1546.004 | - |
| A person's own shell start-up file is changed | `high`, `developer` | auditd | Dotfile tools, installers | T1546.004 | - |
| A package manager is told to run something of its own at each update | `low` | auditd | A few administration tools | T1546.016 | - |
| A library is set to load into every program | `low` | auditd | Rare. A memory allocator or a tracing tool | T1574.006 | - |
| A kernel module or driver is loaded or removed | `low` | auditd | Start-up, hardware plugged in | T1547.006 | - |
| A program is loaded into the kernel with bpf | `low` | auditd | Container networking, tracing tools | T1014 | - |
| A file in the host's own configuration changes, such as its name, mounts or name service | `low` | auditd | Package updates, administrators | T1542.003, T1565 | - |
| One of the SSH programs is replaced | `low` | auditd | Package updates | T1554 | - |
| A program or library in a system folder is added or changed | `low` | auditd | Updates, software installed by hand | T1554, T1036.005 | A library, or a program in /usr/local/sbin, written over in place doesn't show. Nor does one in a folder below the system's own. An update shows where the package manager is a Python script: yum, and dnf before version 5 |
| The date of a program in a system folder is set back | `low` | auditd | Updates and archives that keep their own dates | T1070.006 | `touch` shows, and so does an update by yum or by dnf before version 5. A program that sets the date alone shows at `high`, for a person |
| The file that overrides DNS names is changed | `low` | auditd | Developers, VPN clients | T1565.001 | - |
| A certificate authority is added to those the host trusts | `low` | auditd | A company's own authority, a debugging proxy | T1553.004 | - |
| A file is made to run as its owner, whoever starts it | `low` | auditd | Package installs | T1548.001, T1548 | - |
| A person deletes a file or changes its owner, mode or date | `high`, `compliance` | auditd | Every person working on files | T1070.004, T1070.006, T1222.002 | - |
| A command deletes a whole home folder | `developer`, `high`, `jump`, `compliance` | auditd | Clearing out old projects | T1485 | - |
| What the host records is changed or turned off | `low` | auditd | A new version of these rules | T1685 | - |
| A log or a sign-in record is cleared, deleted or edited | `low` | auditd | Log rotation | T1685.006 | - |
| Antivirus, AppArmor, SELinux, Gatekeeper or a system protection is turned off | `low` | auditd | Troubleshooting | T1685 | - |
| The clock is set by hand | `low` | auditd | A virtual machine catching up | - | - |
| The program that records these events is stopped or removed | `low` | auditd | An update of it | T1685 | - |
| A person runs a program that takes root's rights by itself | `low` | auditd | passwd, ping, mount | T1548.001 | - |
| One program attaches to another or writes its memory | `low` | auditd | Debuggers | T1055 | - |
| A program takes data or open files out of another's memory | `low` | auditd | Debuggers, crash reporters | T1003 | - |
| A program makes itself root in a namespace of its own | `low` | auditd | Rootless containers, browsers | T1611 | - |
| A program opens a raw or packet socket | `low` | auditd | ping, DHCP and LLDP daemons, keepalived | T1040, T1205.002 | - |
| A program makes an io_uring ring, whose calls no system call rule sees | `low` | auditd | Some databases | - | - |
| A program is held in memory with no file behind it | `low` | auditd | Browsers, some runtimes | T1620 | - |
| A program uses the kernel's crypto socket | `low` | auditd | Rare on a server | T1068 | - |
| A program turns on TLS inside the kernel | `low` | auditd | The site's own web server | T1068 | - |
| A kernel setting is changed while the host runs | `low` | auditd | Tuning scripts, Kubernetes | T1611 | - |
| A 32-bit program changes the host's configuration | `low` | auditd | Rare | - | - |
| A device that is a whole disk is made by hand | `low` | auditd | Partitioning tools | T1006, T1611 | - |
| A process in a container mounts, enters a namespace or makes a device | `low` | auditd | A privileged container doing its job | T1611 | - |
| A program connects to a container runtime's socket | `low` | auditd | Traefik, cAdvisor, kubelet | T1610, T1611 | - |
| A container runtime's programs or configuration change | `low` | auditd | Package updates | T1554 | - |
| A container starts with full rights over the host | `low` | auditd | Monitoring and storage agents | T1610 | - |
| A Kubernetes node's configuration, or a pod it starts by itself, changes | `container` | auditd | Cluster upgrades | T1610 | - |
| A person runs a container tool, with its arguments: host folders and full rights show there | `low` | auditd | Anybody who works with containers | T1609, T1610 | - |
| A program other than its own tool reads a cloud, cluster or registry login file | `low` | auditd | aws and gcloud, which run on Python and can't be told apart | T1552.001 | - |
| A login file is copied by a command | `developer`, `high`, `jump` | auditd | Backups, moving to a new machine | T1552.001 | By the command, or by the read when a program other than the file's own tool opens it |
| A service's configuration or zones change | each service | auditd | Deployments | - | - |
| A service's program or one of its modules is replaced | each service | auditd | Package updates | T1554, T1505.003 | - |
| A person runs a service's administration tool | each service | auditd | Its administrators | - | - |
| A service's keys or secrets are read by another program | each service | auditd | Certificate renewal, backups | T1552 | - |
| A virtual machine is stopped, or its backups lose their protection, by command | `hypervisor` | auditd | Maintenance | T1489, T1490 | - |
| A database is set to run commands on its host or runs one | `database` | auditd | A few old jobs | T1505.001, T1059 | - |
| One program opens several services' login files | `developer`, `build` | auditd | Backups, secret scanners run on purpose | T1552.001 | - |
| A search tool or secret scanner is run over a home folder | `developer`, `high`, `jump` | auditd | Secret scanners run on purpose | T1552.001 | - |
| A package install starts a shell, a downloader or a runtime | `developer`, `high`, `jump` | auditd | Any package with an install step | T1195.001 | - |
| A runtime that just arrived runs from a temporary or hidden folder | `developer`, `high`, `jump` | auditd | Installers, test runs | T1105 | - |
| An AI coding agent is started with its approvals off | `developer`, `high`, `jump` | auditd | Developers who work that way | T1059 | - |
| A hook, tool list or editor task is written that an AI agent or editor runs by itself | `developer`, `build` | auditd | Saving settings, cloning a project that has them | T1546 | - |
| An editor or AI agent starts a downloader | `developer`, `high`, `jump` | auditd | Editors updating themselves | T1105 | - |
| An editor extension is installed or updated | `developer` | auditd | Every install and update | T1176.002 | - |
| A development server starts a shell | `developer`, `high`, `jump` | auditd | Build scripts | T1059 | - |
| A tool is asked to print a login it holds | `developer`, `high`, `jump` | auditd | Every git push over HTTPS | T1555 | - |
| A git push replaces what was there | `developer`, `high`, `jump` | auditd | Tidying a branch | T1565.001 | - |
| A self-hosted build runner is set up | `developer`, `high`, `jump` | auditd | Setting up a runner | T1543 | - |
| Settings, denied file opens and tools run that the DISA STIGs and CIS name and no level has | `compliance` | auditd | Permissions tools, failed opens | - | - |
| A remote support tool is started | `medium`, `developer`, `jump` | auditd | Help desks and suppliers who look after a system | T1219 | - |
| A file sync or cloud copy tool is started | `developer`, `high`, `jump` | auditd | Backups and staff moving their own files | T1567.002 | - |
| Shadow copies or backups are deleted by command | `developer`, `high`, `jump` | auditd | Backup software making room | T1490 | - |
| Software is installed or removed | `medium` | package manager log<br>auditd | Updates and software deployment | - | The agent reads the package manager's log at `low` too |
| The host's firewall is turned off or stopped | `low` | auditd | Fault finding, seldom | T1686 | - |
| A rule is added to the host's firewall | `low` | auditd | Installers and updates | T1686 | - |
| Somebody signs in over the network, with the account and the address | `low` | auth log<br>auditd | Every working day and each connection to a file server | T1021.004 | - |
| SSH is started with a tunnel back to this host | `low` | auditd | Developers and support staff | T1572 | - |
| A git hook's file is made | `developer`, `high`, `jump` | auditd | Hook managers and clones (which copy the samples) | T1546 | By the command that writes it. One a program makes by itself doesn't show |
| git is told to take its hooks from another folder | `developer`, `high`, `jump`, `build` | auditd | Hook managers such as husky | T1546 | - |
| A command fetches a script and runs it in one go | `developer`, `high`, `jump` | auditd | Install instructions from many projects' own pages | T1204.004 | - |
| Somebody signs in over a VPN, with the account and the address | `vpn` | logs of openvpn | Staff away from the office | T1133 | - |
| The host's TLS settings, compared with a profile | `tls-check` | the agent's own check | At start and once an hour | - | Of services, Apache, nginx and PostgreSQL |
| The host starts, stops or is told to restart | `low` | auditd | Updates | T1529 | - |
| Tools that list accounts, networks, shares or security products are run | `developer`, `high`, `jump` | auditd | Administrators and monitoring | T1033, T1082, T1049, T1046, T1135, T1518.001 | - |
| Files are packed or split by a command | `developer`, `high`, `jump` | auditd | Backups and builds | T1560 | - |

</details>

## Windows

<details>
<summary>The 107 things a Windows host can show</summary>

| What happens | Profile | Read from | Everyday cause | ATT&CK | Limits |
|---|---|---|---|---|---|
| Somebody signs in to the host, with the account | `medium` | Security 4624 | Every working day | T1078 | - |
| A sign-in is rejected, with the account and the address | `low` | Security 4625 | Typing mistakes, an old saved password, internet scanners | T1110 | - |
| A remote desktop or screen sharing session starts or ends | `low` | TerminalServices-LocalSessionManager/Operational 21, 22, 23, 24, 25<br>TerminalServices-RemoteConnectionManager/Operational 1149 | Support staff and administrators | T1021.001 | - |
| An account is locked out | `low` | Security 4740 | Somebody forgets a password, a service has an old one | T1110 | - |
| An account is made, removed, enabled or given a new password by an administrator | `low` | Security 4720, 4722, 4724, 4726 | Staff joining and leaving | T1136, T1098, T1531, T1036.010, T1134.005 | - |
| An account joins or leaves a group that gives administrator rights | `low` | Security 4728, 4729, 4732, 4733, 4756, 4757 | Staff changing roles | T1098.007 | - |
| A key that lets somebody sign in over SSH is added | `low` | Sysmon | Setting up a machine | T1098.004 | A file that is made or replaced shows. The administrators' key file edited in place shows in `developer` alone (Security 4663), with an audit entry on it. An account's own doesn't |
| A module that decides who gets in is added or changed: PAM, an LSA package, a credential provider | `low` | Sysmon | Package updates, a new sign-in product | T1556 | - |
| The host's own password store is read by something that isn't part of signing in | `low` | Sysmon | Backups | T1003 | - |
| A signed-in person runs a command as an administrator | `medium` | Sysmon<br>Security 4688 (no Sysmon) | Administrators at work, automation that signs in as one | T1059 | - |
| Every program a person starts, with its arguments | `medium` | Sysmon<br>Security 4688 (no Sysmon) | All of it | T1059 | - |
| A service's own account starts a shell | `low` | Sysmon | Monitoring that runs each check through a shell, mail filters | T1059.001, T1059.003 | Every start of a shell shows, so a search has to pick the service's account |
| A service's own account starts any program | `medium` | Sysmon<br>Security 4688 (no Sysmon) | Helpers a service starts by itself, listed for each service | T1059, T1505.003 | - |
| A program runs from a temporary, shared or download folder | `low` | Sysmon | Installers, test runs | T1059 | - |
| A program with a system tool's name runs from somewhere else | `low` | Sysmon | A toolchain's own curl or git | T1036.005 | - |
| The text of a PowerShell script that ran | `jump`, `high` | PowerShell/Operational 4104 | Every administrator script | T1059.001 | Needs PowerShell script block logging turned on |
| A script PowerShell itself marks as suspicious | `low` | PowerShell/Operational 4104 | A few administrator scripts | T1059.001 | The first part of a long script. `high` has the rest |
| A tunnel program is started | `low` | Sysmon | Remote support, a developer showing work | T1572 | - |
| A program a person started connects out, with the address | `connections`, `high` | Sysmon | All day, every day | T1071 | - |
| Any program looks a name up, with the name | `dns-lookups` | Sysmon | All day, every day | T1071.004 | - |
| Any program connects out, with the address | `connections`, `high` | Sysmon | All day, every day | T1071 | - |
| A service, scheduled task, launch item or start-up entry is added, for the host or for one person | `low` | System 106, 7045<br>Security 4697, 4698<br>TaskScheduler/Operational 106<br>Sysmon | Installs and updates | T1543.003, T1053.005, T1547.001 | - |
| The start-up file of root's shell or of every account's is changed | `low` | Sysmon | Installers and configuration management | T1546.013 | A file that is made or replaced shows. One edited in place shows in `developer` alone (Security 4663), with an audit entry on it |
| A person's own shell start-up file is changed | `low` | Sysmon | Dotfile tools, installers | T1546.013 | A file that is made or replaced shows. One edited in place doesn't |
| A WMI consumer is registered that runs something by itself | `low` | WMI-Activity/Operational 5861<br>Sysmon | Some management products | T1546.003 | - |
| A library is set to load into every program | `low` | Sysmon | Rare. A memory allocator or a tracing tool | T1546.010 | - |
| A kernel module or driver is loaded or removed | `low` | Sysmon | Start-up, hardware plugged in | T1543.003 | - |
| One of the SSH programs is replaced | `low` | Sysmon | Package updates | T1554 | - |
| A program or library in a system folder is added or changed | `low` | Sysmon | Updates, software installed by hand | T1554, T1036.005 | A copy shows. A program moved there from the same drive, renamed, linked or changed in place doesn't |
| The date of a program in a system folder is set back | `low` | Sysmon | Updates and archives that keep their own dates | T1070.006 | The created time alone |
| The file that overrides DNS names is changed | `low` | Sysmon | Developers, VPN clients | T1565.001 | A file that is made or replaced shows. One edited in place shows in `developer` alone (Security 4663), with an audit entry on it |
| A certificate authority is added to those the host trusts | `low` | Sysmon | A company's own authority, a debugging proxy | T1553.004 | - |
| A command deletes a whole home folder | `low` | Sysmon | Clearing out old projects | T1485 | - |
| What the host records is changed or turned off | `low` | Security 4715, 4719, 4912 | A new version of these rules | T1685 | - |
| A log or a sign-in record is cleared, deleted or edited | `low` | Security 1102<br>System 104 | Log rotation | T1685.005 | Clearing shows. A deleted log file shows from `medium`, with Sysmon |
| Antivirus, AppArmor, SELinux, Gatekeeper or a system protection is turned off | `low` | Windows Defender/Operational 5001, 5010, 5012<br>System 1 | Troubleshooting | T1685 | - |
| A virus scanner is told to skip a folder | `low` | Sysmon<br>Windows Defender/Operational 5007 (no Sysmon)<br>Windows Defender/Operational 5007 (from `medium`) | Database and build folders | T1685 | - |
| The host's own virus scanner names a file it found | `low` | Windows Defender/Operational 1006, 1007, 1008, 1009, 1116, 1117, 1118, 1119<br>System 1116, 1117, 1118, 1119 | Test files, false alarms | - | - |
| The clock is set by hand | `low` | Security 4616 | A virtual machine catching up | - | - |
| The program that records these events is stopped or removed | `low` | Security 1100<br>System 1<br>Sysmon | An update of it | T1685 | - |
| The mark that a file came from the internet is taken off | `medium` | Sysmon | Some installers | T1553.005 | - |
| One program attaches to another or writes its memory | `low` | Sysmon | Debuggers | T1055 | Only a program that asks for rights to write, or starts a thread in another |
| A program takes data or open files out of another's memory | `high` | Sysmon | Debuggers, crash reporters | T1003 | - |
| A person runs a container tool, with its arguments: host folders and full rights show there | `medium` | Sysmon<br>Security 4688 (no Sysmon) | Anybody who works with containers | T1609, T1610 | - |
| A program other than its own tool reads a cloud, cluster or registry login file | `developer` | Security 4663 | aws and gcloud, which run on Python and can't be told apart | T1552.001 | Needs an audit entry on each file |
| A login file is copied by a command | `low` | Sysmon | Backups, moving to a new machine | T1552.001 | By command alone, not from Explorer or a PowerShell cmdlet |
| A program that isn't the browser or the keychain reads their logins | `developer` | Security 4663 | Backups | T1555.003, T1555.004 | Needs an audit entry on each file |
| A tool exports the host's own login store | `low` | Security 5376<br>Sysmon | Moving to a new machine | T1555 | - |
| A service's configuration or zones change | `iis`, `dns-server` | Microsoft-IIS-Configuration/Operational 29<br>DNSServer/Audit | Deployments | T1505.004 | Each shows its own service alone. IIS needs its configuration log turned on |
| A service's program or one of its modules is replaced | `low` | Sysmon | Package updates | T1554, T1505.003 | - |
| A virtual machine is stopped, or its backups lose their protection, by command | `hypervisor` | Sysmon | Maintenance | T1489, T1490 | - |
| An account asks a domain controller for the domain's password data | `ad-ds` | Security 4662 | Other domain controllers, directory sync | T1003.006 | Needs an audit entry on the domain root. Other extended rights show too |
| An object in the directory is changed, made or moved | `ad-ds` | Security 4741, 4742, 4743, 5136, 5137, 5138, 5139, 5141 | Staff changes | T1484 | Needs an audit entry on the object |
| A service ticket is asked for with old encryption, or rejected | `ad-ds` | Security 4769 | Old devices | T1558.003 | Old encryption here is RC4 |
| A database is set to run commands on its host or runs one | `mssql` | Application 15457 | A few old jobs | T1505.001, T1059 | Shows the setting change, not a command run once it's on |
| One program opens several services' login files | `developer` | Security 4663 | Backups, secret scanners run on purpose | T1552.001 | Needs an audit entry on each file |
| A search tool or secret scanner is run over a home folder | `medium` | Sysmon<br>Security 4688 (no Sysmon) | Secret scanners run on purpose | T1552.001 | - |
| A package install starts a shell, a downloader or a runtime | `developer`, `medium` | Sysmon<br>Security 4688 (no Sysmon) | Any package with an install step | T1195.001 | With no Sysmon it shows from `medium` |
| A runtime that just arrived runs from a temporary or hidden folder | `medium` | Sysmon<br>Security 4688 (no Sysmon) | Installers, test runs | T1105 | - |
| An AI coding agent is started with its approvals off | `medium` | Sysmon<br>Security 4688 (no Sysmon) | Developers who work that way | T1059 | - |
| A hook, tool list or editor task is written that an AI agent or editor runs by itself | `low` | Sysmon | Saving settings, cloning a project that has them | T1546 | - |
| An editor or AI agent starts a downloader | `developer`, `medium` | Sysmon<br>Security 4688 (no Sysmon) | Editors updating themselves | T1105 | With no Sysmon it shows from `medium` |
| An editor extension is installed or updated | `developer` | Sysmon | Every install and update | T1176.002 | - |
| A development server starts a shell | `developer`, `medium` | Sysmon<br>Security 4688 (no Sysmon) | Build scripts | T1059 | With no Sysmon it shows from `medium` |
| A tool is asked to print a login it holds | `medium` | Sysmon<br>Security 4688 (no Sysmon) | Every git push over HTTPS | T1555 | - |
| A git push replaces what was there | `medium` | Sysmon<br>Security 4688 (no Sysmon) | Tidying a branch | T1565.001 | - |
| A self-hosted build runner is set up | `low` | System 7045<br>Security 4697 | Setting up a runner | T1543 | One that is installed as a service. One started by hand isn't told from any other program |
| A file is added that Python runs at every start | `low` | Sysmon | One for each Python environment made | T1546.018 | - |
| Settings, denied file opens and tools run that the DISA STIGs and CIS name and no level has | `compliance` | Not in the agent | Permissions tools, failed opens | - | - |
| A remote support tool is started | `low` | Sysmon | Help desks and suppliers who look after a system | T1219 | - |
| A file sync or cloud copy tool is started | `low` | Sysmon | Backups and staff moving their own files | T1567.002 | - |
| A browser is started so another program can drive it | `low` | Sysmon | Web tests and AI browser tools, all day on a developer's machine | T1539 | - |
| A library with no good signature is loaded from an odd folder or a share | `low` | Sysmon | In-house software and some plug-ins | T1574.001 | - |
| The host's own policy blocks a program, script or driver | `low` | AppLocker/EXE and DLL 8004<br>AppLocker/MSI and Script 8007, 8029, 8036, 8040<br>AppLocker/Packaged app-Execution 8022, 8027<br>AppLocker/Packaged app-Deployment 8025<br>CodeIntegrity/Operational 3004, 3033, 3077<br>Windows Defender/Operational 1121 | A new policy being tried out | - | - |
| Shadow copies or backups are deleted by command | `low` | Sysmon | Backup software making room | T1490 | - |
| A named pipe is made with the name a known attack tool uses | `low` | Sysmon | Security tests | T1021.002, T1559, T1570 | - |
| A program looks up a tunnel or paste site | `low` | Sysmon | Developers sharing a local page or a snippet | T1102, T1572 | - |
| An administrator's share is opened over the network | `file`, `medium` | Security 5140 | Software deployment, backups and administrators | T1021.002 | ADMIN$ and drives C to F. `high` and `file` show the other drives' too |
| A remote PowerShell session is opened, on this host or from it | `medium` | WinRM/Operational 6, 91 | Administrators and configuration management | T1021.006 | - |
| Software is installed or removed | `medium` | Application 1033, 1034 | Updates and software deployment | - | What Windows Installer (MSI) installs or removes alone |
| A domain controller rejects a sign-in, over NTLM or Kerberos | `ad-ds` | Security 4768, 4771, 4776 | Old saved passwords | T1110 | - |
| A client that can't sign its file traffic connects | `file` | SMBServer/Audit 3021 | Old printers and scanners | T1557.001 | Needs AuditClientDoesNotSupportSigning turned on |
| A certificate template is changed | `low` | Security 4899, 4900 | Certificate administrators, seldom | T1649 | - |
| A certificate server issues a certificate, with the account that asked | `medium` | Security 4887 | Every enrolment and renewal | T1649 | - |
| A certificate at sign-in has no firm tie to its account, or names another | `ad-ds` | System 39, 40, 41 | Smart card and Wi-Fi certificates of an older kind | T1649 | - |
| The host's firewall is turned off or stopped | `low` | Windows Firewall With Advanced Security/Firewall 2002, 2003, 2082, 2083<br>Security 5025 | Fault finding, seldom | T1686 | `low` shows it turned off, `medium` a rule added, as installers add rules all day |
| A rule is added to the host's firewall | `medium` | Windows Firewall With Advanced Security/Firewall 2004, 2097 | Installers and updates | T1686 | The noise filter drops the block rules Windows adds for its own apps |
| A program runs that the host's policy would block once it's enforced | `medium` | AppLocker/EXE and DLL 8003<br>AppLocker/MSI and Script 8006, 8028, 8039<br>AppLocker/Packaged app-Execution 8021<br>AppLocker/Packaged app-Deployment 8024<br>CodeIntegrity/Operational 3034, 3076<br>Windows Defender/Operational 1122 | A new policy being tried out | - | - |
| Somebody signs in over the network, with the account and the address | `high`, `jump` | Security 4624 | Every working day and each connection to a file server | T1078, T1021 | - |
| A program in a temporary or roaming folder connects out, or any does on an odd port | `low` | Sysmon | Updaters and tools installed for one person | T1071, T1571 | - |
| SSH is started with a tunnel back to this host | `medium` | Sysmon<br>Security 4688 (no Sysmon) | Developers and support staff | T1572 | - |
| A git hook's file is made | `developer` | Sysmon | Hook managers and clones (which copy the samples) | T1546 | - |
| git is told to take its hooks from another folder | `medium` | Sysmon<br>Security 4688 (no Sysmon) | Hook managers such as husky | T1546 | - |
| A web app fails a ViewState check, throws an error nobody handled or crashes | `iis` | Application 1309, 1316<br>System 5002, 5009, 5011 | Bugs and scanners on the internet | T1190 | - |
| A command fetches a script and runs it in one go | `low` | Sysmon | Install instructions from many projects' own pages | T1204.004 | - |
| A program reads a disk past its files | `ad-ds`, `high` | Sysmon | Backup and disk tools | T1006 | - |
| A shared folder is opened over the network, with the account and the address | `file`, `high` | Security 5140 | Everybody who uses a file server | T1021.002, T1135 | Not IPC$, SYSVOL or NETLOGON. An administrator's share has its own row |
| A copy of the directory's database is made | `ad-ds` | Application 216, 325, 327 | Backups of a domain controller | T1003.003 | - |
| A trust with another domain is made, changed or removed | `low` | Security 4706, 4707, 4716, 4865, 4866, 4867 | Mergers and moves, seldom | T1484.002 | - |
| Somebody signs in over a VPN, with the account and the address | `vpn` | System 20250, 20274<br>Security 6272, 6278 | Staff away from the office | T1133 | - |
| The host's TLS settings, compared with a profile | `tls-check` | the agent's own check | At start and once an hour | - | - |
| The host starts, stops or is told to restart | `medium` | System 12, 13, 1074 | Updates | T1529 | - |
| Tools that list accounts, networks, shares or security products are run | `medium` | Sysmon<br>Security 4688 (no Sysmon) | Administrators and monitoring | T1033, T1082, T1049, T1046, T1135, T1518.001 | - |
| Files are packed or split by a command | `medium` | Sysmon<br>Security 4688 (no Sysmon) | Backups and builds | T1560 | - |
| A USB device is connected | `low` | DriverFrameworks-UserMode/Operational 2004 | Phones and drives | T1200 | A device that loads a user-mode driver alone. Needs the log on, which the MSI does |
| Windows' background transfer service fetches a file for a program | `high` | Bits-Client/Operational 3, 59, 60 | Updaters | T1197 | - |
| A scheduled task or launch item is removed | `low` | Security 4699<br>TaskScheduler/Operational 141<br>System 141 | Updaters that tidy up after themselves | T1070.009 | - |

</details>

## macOS

<details>
<summary>The 68 things a macOS host can show</summary>

| What happens | Profile | Read from | Everyday cause | ATT&CK | Limits |
|---|---|---|---|---|---|
| Somebody signs in to the host, with the account | `low` | unified log<br>unified log (no integration)<br>Endpoint Security | Every working day | T1078 | - |
| A sign-in is rejected, with the account and the address | `low` | unified log<br>unified log (no integration)<br>Endpoint Security | Typing mistakes, an old saved password, internet scanners | T1110 | - |
| A remote desktop or screen sharing session starts or ends | `low` | unified log<br>Endpoint Security | Support staff and administrators | T1021.005 | - |
| An account is made, removed, enabled or given a new password by an administrator | `low` | unified log (no integration)<br>Endpoint Security | Staff joining and leaving | T1136, T1098, T1531 | Without the integration, enabling one doesn't show |
| An account joins or leaves a group that gives administrator rights | `low` | unified log (no integration)<br>Endpoint Security | Staff changing roles | T1098.007 | Without the integration, it names neither the account nor who did it |
| The rules for who can run commands as root change | `low` | file check | An administrator's setup script | T1548.003 | Found by a check every 5 minutes, without who did it. `high` records a new or replaced file as it happens |
| A key that lets somebody sign in over SSH is added | `low` | file check | Setting up a machine | T1098.004 | Found by a check every 5 minutes, without who did it. `high` records a new or replaced file as it happens |
| A module that decides who gets in is added or changed: PAM, an LSA package, a credential provider | `low` | file check | Package updates, a new sign-in product | T1556 | Changes to /etc/pam.d, found by a check every 5 minutes, without who did it. `high` records a new or replaced file as it happens. A changed module or sign-in plug-in doesn't show |
| A signed-in person runs a command as an administrator | `medium` | Endpoint Security | Administrators at work, automation that signs in as one | T1059 | - |
| Every program a person starts, with its arguments | `developer`, `high` | Endpoint Security | All of it | T1059 | - |
| A program runs from a temporary, shared or download folder | `low` | Endpoint Security | Installers, test runs | T1059 | - |
| A program with a system tool's name runs from somewhere else | `developer`, `high` | Endpoint Security | A toolchain's own curl or git | T1036.005 | - |
| A tunnel program is started | `low` | Endpoint Security | Remote support, a developer showing work | T1572 | - |
| A service, scheduled task, launch item or start-up entry is added, for the host or for one person | `low` | Endpoint Security | Installs and updates | T1543.001, T1543.004, T1547.015 | - |
| The start-up file of root's shell or of every account's is changed | `high` | Endpoint Security | Installers and configuration management | T1546.004 | A file that is made or replaced shows. A line added to one in place doesn't |
| A person's own shell start-up file is changed | `high` | Endpoint Security | Dotfile tools, installers | T1546.004 | A file that is made or replaced shows. A line added to one in place doesn't |
| A kernel module or driver is loaded or removed | `low` | Endpoint Security | Start-up, hardware plugged in | T1547.006 | - |
| A program or library in a system folder is added or changed | `low` | file check | Updates, software installed by hand | T1554, T1036.005 | Programs in /usr/local/bin and the helper tools folder, found by a check every 5 minutes, without who did it |
| The date of a program in a system folder is set back | `low` | file check | Updates and archives that keep their own dates | T1070.006 | Found by a check every 5 minutes, without who did it |
| The file that overrides DNS names is changed | `high` | Endpoint Security | Developers, VPN clients | T1565.001 | A file that is made or replaced shows. A line added to one in place doesn't |
| A certificate authority is added to those the host trusts | `low` | Endpoint Security | A company's own authority, a debugging proxy | T1553.004 | By command. A change made in the Mac's own settings hasn't been tried |
| A file is made to run as its owner, whoever starts it | `medium` | Endpoint Security | Package installs | T1548.001 | - |
| A command deletes a whole home folder | `developer`, `high` | Endpoint Security | Clearing out old projects | T1485 | - |
| What the host records is changed or turned off | `high` | Endpoint Security | A new version of these rules | T1685 | A file that is made or replaced shows. A line added to one in place doesn't |
| A log or a sign-in record is cleared, deleted or edited | `low` | Endpoint Security | Log rotation | T1685.006 | One that is deleted shows, and one a program cuts short. One emptied by a shell or edited in place doesn't |
| Antivirus, AppArmor, SELinux, Gatekeeper or a system protection is turned off | `low` | Endpoint Security | Troubleshooting | T1685 | By command, or when a person overrides Gatekeeper for an app |
| The host's own virus scanner names a file it found | `low` | unified log<br>Endpoint Security | Test files, false alarms | - | - |
| The clock is set by hand | `low` | Endpoint Security | A virtual machine catching up | - | - |
| The program that records these events is stopped or removed | `low` | Endpoint Security | An update of it | T1685 | - |
| The mark that a file came from the internet is taken off | `low` | Endpoint Security | Some installers | T1553.001 | - |
| An app is given Full Disk Access, the screen, the camera or accessibility | `low` | Endpoint Security | A new meeting app, terminal or editor | T1548.006 | From macOS 15.4 |
| The Mac's own store of privacy grants is moved or edited | `high` | Endpoint Security | None known | T1548.006 | A file that is made or replaced shows. A line added to one in place doesn't |
| One program attaches to another or writes its memory | `low` | Endpoint Security | Debuggers | T1055 | - |
| A kernel setting is changed while the host runs | `medium` | Endpoint Security | Tuning scripts, Kubernetes | T1685 | - |
| A person runs a container tool, with its arguments: host folders and full rights show there | `developer`, `high` | Endpoint Security | Anybody who works with containers | T1609, T1610 | - |
| A login file is copied by a command | `low` | Endpoint Security | Backups, moving to a new machine | T1552.001 | - |
| A tool exports the host's own login store | `low` | Endpoint Security | Moving to a new machine | T1555 | - |
| A search tool or secret scanner is run over a home folder | `developer`, `high` | Endpoint Security | Secret scanners run on purpose | T1552.001 | - |
| A package install starts a shell, a downloader or a runtime | `developer`, `high` | Endpoint Security | Any package with an install step | T1195.001 | - |
| A runtime that just arrived runs from a temporary or hidden folder | `developer`, `high` | Endpoint Security | Installers, test runs | T1105 | - |
| An AI coding agent is started with its approvals off | `developer`, `high` | Endpoint Security | Developers who work that way | T1059 | - |
| A hook, tool list or editor task is written that an AI agent or editor runs by itself | `low` | file check | Saving settings, cloning a project that has them | T1546 | Found by a check every 5 minutes, without who did it. `high` records a new or replaced file as it happens. Below `high`, only an AI agent's settings in a home folder |
| An editor or AI agent starts a downloader | `developer`, `high` | Endpoint Security | Editors updating themselves | T1105 | - |
| An editor extension is installed or updated | `high` | Endpoint Security | Every install and update | T1176.002 | - |
| A development server starts a shell | `developer`, `high` | Endpoint Security | Build scripts | T1059 | - |
| A tool is asked to print a login it holds | `developer`, `high` | Endpoint Security | Every git push over HTTPS | T1555 | - |
| A git push replaces what was there | `developer`, `high` | Endpoint Security | Tidying a branch | T1565.001 | - |
| A self-hosted build runner is set up | `developer`, `high` | Endpoint Security | Setting up a runner | T1543 | - |
| A file is added that Python runs at every start | `high` | Endpoint Security | One for each Python environment made | T1546.018 | - |
| A remote support tool is started | `developer`, `high` | Endpoint Security | Help desks and suppliers who look after a system | T1219 | - |
| A file sync or cloud copy tool is started | `developer`, `high` | Endpoint Security | Backups and staff moving their own files | T1567.002 | - |
| A browser is started so another program can drive it | `low` | Endpoint Security | Web tests and AI browser tools, all day on a developer's machine | T1539 | - |
| Shadow copies or backups are deleted by command | `low` | Endpoint Security | Backup software making room | T1490 | By the tmutil command |
| Software is installed or removed | `low` | file check<br>install history (no integration) | Updates and software deployment | - | Installs alone, and not an app dragged into Applications |
| The host's firewall is turned off or stopped | `low` | Endpoint Security | Fault finding, seldom | T1686 | By command. A change made in the Mac's own settings hasn't been tried |
| A rule is added to the host's firewall | `low` | Endpoint Security | Installers and updates | T1686 | By command. A change made in the Mac's own settings hasn't been tried |
| Somebody signs in over the network, with the account and the address | `low` | unified log<br>Endpoint Security | Every working day and each connection to a file server | T1078, T1021 | - |
| SSH is started with a tunnel back to this host | `low` | Endpoint Security | Developers and support staff | T1572 | - |
| A git hook's file is made | `high` | Endpoint Security | Hook managers and clones (which copy the samples) | T1546 | - |
| git is told to take its hooks from another folder | `developer`, `high` | Endpoint Security | Hook managers such as husky | T1546 | - |
| A command fetches a script and runs it in one go | `low` | Endpoint Security | Install instructions from many projects' own pages | T1204.004 | - |
| A script asks a person for a password, or tests one | `low` | Endpoint Security | Administrator tools with a dialog | T1056.002 | - |
| A shell is started by launchd | `low` | Endpoint Security | Helpers of many products | T1059.004, T1543 | - |
| The host's TLS settings, compared with a profile | `tls-check` | the agent's own check | At start and once an hour | - | - |
| The host starts, stops or is told to restart | `low` | Endpoint Security | Updates | T1529 | By the shutdown command. A restart from the Apple menu hasn't been tried |
| Tools that list accounts, networks, shares or security products are run | `developer`, `high` | Endpoint Security | Administrators and monitoring | T1033, T1082, T1049, T1046, T1135, T1518.001 | - |
| Files are packed or split by a command | `developer`, `high` | Endpoint Security | Backups and builds | T1560 | - |
| A scheduled task or launch item is removed | `low` | Endpoint Security | Updaters that tidy up after themselves | T1070.009 | - |

</details>

## What the standards ask for

The controls that want one of these events. A control asks for more than the event (how long to keep it, who reviews it) and that part is yours. The `compliance` profile is for what the STIGs and CIS name and no level has. The endpoint integrations set it up.

| Control | Events |
|---|---|
| CIS Benchmarks | Settings, denied file opens and tools run that the DISA STIGs and CIS name and no level has |
| Australian ISM 0582 (Windows) | Somebody signs in to the host, with the account<br>Every program a person starts, with its arguments |
| Australian ISM 1566 | Every program a person starts, with its arguments |
| Australian ISM 1976 (macOS) | Somebody signs in to the host, with the account<br>Every program a person starts, with its arguments |
| Australian ISM 1977 (Linux) | Somebody signs in to the host, with the account<br>Every program a person starts, with its arguments |
| NIS2, Regulation 2024/2690 3.2.3(e) | A signed-in person runs a command as an administrator<br>Every program a person starts, with its arguments |
| PCI DSS 10.2.1.2 | A signed-in person runs a command as an administrator |
| PCI DSS 10.2.1.4 | A sign-in is rejected, with the account and the address |
| PCI DSS 10.2.1.5 | An account is made, removed, enabled or given a new password by an administrator<br>An account joins or leaves a group that gives administrator rights |
| PCI DSS 10.2.1.6 | What the host records is changed or turned off |
| PCI DSS 10.3.4 | A log or a sign-in record is cleared, deleted or edited |
| DISA STIG | Settings, denied file opens and tools run that the DISA STIGs and CIS name and no level has |

# Installing hyperi-agent

Each platform installs from a package or tarball, runs the agent as a service, and starts it once a config is in place. The Linux packages are signed, and the tarballs are checked against a signed list of checksums. The Windows MSI and the macOS binaries aren't code-signed.

Each release's MSI, deb, rpm, apk, tarballs, SBOMs and policy templates are attached to its [GitHub release](https://github.com/hyperi-io/hyperi-agent/releases) under versioned names, such as `hyperi-agent_<version>_amd64.deb`. GitHub shows each file's SHA-256 beside it.

## Windows

Windows builds run on Windows 10 and Windows Server 2016 or later, the floor of Rust's Windows target. Everything the MSI and the update task run uses the Windows PowerShell 5.1 those versions ship, so nothing extra is installed.

Put the config at `C:\ProgramData\HyperI\Agent\agent.yaml` and install the MSI:

```powershell
msiexec /i hyperi-agent-<version>.msi /qn /norestart
```

An install never restarts Windows. One that exits 3010 finishes at the next restart. A program that held the agent's files open is the usual cause.

Opening the MSI shows the licence, an accept box and an Install button, and `/qn` shows no window. The MSI starts the service when a config, `ENDPOINT` or a policy sink is there at install. Otherwise start it once the config is in place, or it starts at the next boot.

Opened from a browser download, the unsigned MSI gets a SmartScreen warning: More info, then Run anyway. Check it first with `Get-FileHash hyperi-agent-<version>.msi` against the SHA-256 the release page shows.

With no config there, `ENDPOINT=<https URL>` writes one that ships the default Event Log selection to that intake, and `TOKENFILE=<absolute path>` adds a bearer token read from that file. A repair ignores both:

```powershell
msiexec /i hyperi-agent-<version>.msi /qn /norestart ENDPOINT=https://intake.example/ingest TOKENFILE=C:\ProgramData\Site\token.txt
```

- The token goes in by file alone, as MSI properties land in the install log.
- The file must be readable by SYSTEM, Administrators, TrustedInstaller and `NT SERVICE\HyperIAgent` alone, in folders only those accounts can change.
- The account doesn't exist until the service is installed, and `icacls` can't grant one Windows doesn't know. The commands below set the rights by its SID, before the install.
- An install never replaces an existing config, so a later `ENDPOINT` is ignored.
- The install fails with a message in the log when the drive holding `C:\ProgramData\HyperI\Agent\state` has less than 200 MB free beyond the program files.

```powershell
$acl = New-Object Security.AccessControl.FileSecurity
$acl.SetSecurityDescriptorSddlForm('O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;S-1-5-80-3245711374-147322624-2467462954-752962561-3779156915)')
Set-Acl C:\ProgramData\Site\token.txt $acl
```

The service runs under the account `NT SERVICE\HyperIAgent`. It logs to `C:\ProgramData\HyperI\Agent\state\agent.log`, 10 MB plus 2 rotated files.

A newer MSI upgrades in place and keeps the config and state. Installing an older MSI over a newer one needs `ALLOWDOWNGRADE=1`. It replaces the program too, and keeps the config and state.

## Windows updates

`ADDLOCAL=Agent,UpdateTask` adds a daily task that installs a newer release from HyperI's feed, with the key the MSI was built with. `UPDATEFEED` and `UPDATEKEY=<base64 RSA modulus>` point it at a site's own feed. Set them on an install or upgrade, or as an administrator, as a repair ignores them. It installs a release only when:

- `feed.json` carries a valid signature from a pinned key
- `feed.json` names the MSI's channel
- `feed.json` has not expired
- the MSI matches the SHA-384 in `feed.json`

The task reads its feed and keys from `update-settings.json` beside it at every run. An upgrade can replace the package's default key and keep a site's `UPDATEFEED` and `UPDATEKEY`.

It stages each release across hosts (`UPDATERING=0` goes first) and puts the previous one back if the new one fails within 15 minutes. To go back it fetches the installed release from a `v<version>` folder beside the feed's own, with that release's `feed.json`, signature and MSI. A site feed without that folder has no rollback, and event 41 says so. Trouble the agent had before the update isn't held against the new release, but three crashes still roll it back. A stopped agent isn't watched. A rollback restores positions from the default state folder alone, not from a `state_dir` the config sets.

## Linux

Put the config at `/etc/hyperi-agent/agent.yaml`, writable by root alone, then run `install.sh`. It adds HyperI's signed apt, dnf, zypper or apk repo for the distro and installs from it:

```bash
curl -fsSLO https://downloads.hyperi.io/hyperi-agent/linux/latest/install.sh
sudo sh install.sh
```

The package starts the service when the config is there at install, else start it once you place one. `install.sh` then waits up to a minute for the first records to be delivered and says whether they were, though not on Alpine, where syslog has its log. It exits 1 when the service should be up and isn't. Each build is a static binary needing no system libraries. [Supported distros](supported-distros.md) lists where CI tests it.

- Where no package fits, or rpm is older than 4.16 (RHEL 7 and 8, Amazon Linux 2, SLES 15), `install.sh` installs the tarball after checking it against the release's signed `SHA384SUMS`.
- Upgrade with the distro's package manager, or run `install.sh` again. Both keep the config and state. An upgrade restarts a running service and leaves one you stopped, disabled or masked as it is.
- For a host whose audit trail matters, put `audit=1` on the kernel's command line. Without it the kernel can lose most audit events while auditd is stalled, and its own count of lost events stays at 0. `validate --explain` and the agent's log name a host booted without it.
- A first install, from a deb, an rpm or the tarball, stops when the filesystem holding `/var/lib/hyperi-agent` has under 200 MB free. apk runs its scripts after it unpacks, so Alpine isn't checked.

Every Linux install runs it as the `hyperi-agent` user, which reads every log through `CAP_DAC_READ_SEARCH`. Under systemd it can write nothing but `/var/lib/hyperi-agent`, `/var/log/hyperi-agent` and a private `/tmp` that goes when the service stops. Its limits are fewer on [older systemd](supported-distros.md#older-systemd). OpenRC sets the user and capability and confines no writes. systemd restarts it if it fails or stops answering its watchdog, and OpenRC's `supervise-daemon` if it dies. It logs to the journal, or to syslog under OpenRC.

## macOS

macOS builds run on Apple silicon Macs with macOS 13 or later. Put the config at `/Library/Application Support/HyperI/Agent/agent.yaml`, writable by root alone, then run `install.sh`:

```bash
curl -fsSLO https://downloads.hyperi.io/hyperi-agent/macos/latest/install.sh
sudo sh install.sh
```

It checks the tarball against the signed `SHA384SUMS` with the system's LibreSSL. The program is in `/Library/Application Support/HyperI/Agent/bin`, which root alone can write, with a link at `/usr/local/bin/hyperi-agent`. The daemon starts once a config or managed profile is there, and `install.sh` waits for its first delivery as on Linux. Running a newer `install.sh` upgrades it.

Releases ship no macOS pkg. An MDM deploys the agent by running `install.sh` as a root script ([fleet installs](#fleet-installs)).

A LaunchDaemon runs it as root, as macOS has no capability that reads every log without it. launchd restarts it whenever it stops, and it logs to `/Library/Logs/HyperI/agent.log`, 10 MB plus 2 rotated files.

On a Mac with the macOS endpoint integration, the agent reads the integration's spool. Set the integration's `forward` to `false` and restart its forwarder. Where its `io.hyperi.audit` managed preferences set `forward`, change it there, as they win over its config file. It then sends nothing and deletes no segment the agent hasn't stored, bar what its spool cap drops ([default collection](collection.md#macos)).

## Uninstall

An uninstall leaves the host as it was before the install. The program, service, account, config, state, log files and repo entry go, and each setting the install changed goes back to its old value. What the agent logged to the journal, syslog or Event Log stays there.

| Installed with | Uninstall | Unsent records too |
|---|---|---|
| The MSI | `msiexec /x <the MSI> /qn /norestart /l*v remove.log` | Add `PURGE=1` |
| `install.sh`, a package or the tarball | `sudo sh install.sh --uninstall` | Add `--purge` |

Files in the agent's folders that may hold the only copy of a record stay, for an administrator alone. Those are the disk queue, `rejects.ndjson` and a `file` sink's `.ndjson` output, or on Linux anything in `/var/log/hyperi-agent`. The uninstall names them, on Windows in the `/l*v` log. A reinstall sends the queue.

- On Windows, Add or Remove Programs does the same. `msiexec` needs the MSI of the version installed. To remove records after an uninstall, delete `C:\ProgramData\HyperI\Agent`.
- Windows keeps the service account's profile, `C:\Windows\ServiceProfiles\HyperIAgent`, in use until it restarts, so the uninstall leaves it. After a restart, remove it as an administrator with `Get-CimInstance Win32_UserProfile | Where-Object LocalPath -like '*\ServiceProfiles\HyperIAgent' | Remove-CimInstance`.
- For a package, download [install.sh](https://downloads.hyperi.io/hyperi-agent/linux/latest/install.sh) first. When the package manager fails, it stops with everything else in place.
- `apt remove`, `dnf remove` and `apk del` keep the config, state and account, so a reinstall resumes where it stopped. `apt purge` removes those, unsent records too, and leaves the repo entry.
- A `state_dir` outside the agent's own folders stays, and so does a profile an MDM or Group Policy put there.
- An upgrade or a downgrade keeps the config and state.

## Fleet installs

A fleet installs the agent with the tool that already manages its hosts, and sets its config by policy ([managed config](managed-config.md)). With no agent.yaml, the MSI starts the service only when policy already sets `sink.type`, and on macOS launchd starts it once the profile arrives.

- Intune: add the MSI as a line-of-business app, or as a Win32 app with the install command `msiexec /i hyperi-agent-<version>.msi /qn /norestart`. For the settings, import the ADMX and ADML under Configuration, Import ADMX, and set them in an Imported Administrative templates profile.
- Configuration Manager: an application with a Windows Installer deployment type made from the MSI.
- Group Policy: assign the MSI to computers under Computer Configuration, Policies, Software Settings, Software installation, from a share the computer accounts can read. The ADMX settings go in the same GPO or another. A newer release's package set to upgrade the older one replaces it in place, as every release shares the UpgradeCode `D3784F5C-C9C3-4CE5-96CE-A0133A0CD0CC`.
- Jamf, Intune for Mac or another MDM: push a configuration profile made from the Jamf schema. Where the macOS endpoint integration runs too, set `forward` to `false` in its `io.hyperi.audit` managed preferences and restart its forwarder. Then run `install.sh` as a root script.
- Ansible: each release has a collection that deploys the agent to Linux, Windows and macOS hosts by group, and takes it off again. Follow the steps in [its README](../ansible/README.md).
- Linux, from cloud-init, a base image or a playbook of yours: add the repo and install the `hyperi-agent` package. The repo key is the one `install.sh` has built in. Where the fleet tool can, carry the key in your own config rather than fetch it at install. The packaging key's fingerprint is `C08F3236AF2116E9AE2B9485A4930B5339C05336`.

```bash
# Debian and Ubuntu
install -d -m 0755 /etc/apt/keyrings
curl -fsSL https://downloads.hyperi.io/keys/hyperi-packages.asc -o /etc/apt/keyrings/hyperi-packages.asc
chmod 0644 /etc/apt/keyrings/hyperi-packages.asc
echo "deb [signed-by=/etc/apt/keyrings/hyperi-packages.asc] https://downloads.hyperi.io/hyperi-agent/apt stable main" >/etc/apt/sources.list.d/hyperi-agent.list
apt-get update && apt-get install -y hyperi-agent
```

```ini
# RHEL, Fedora and SUSE (rpm 4.16 or later): /etc/yum.repos.d/hyperi-agent.repo, or /etc/zypp/repos.d/ with type=rpm-md
[hyperi-agent]
name=hyperi-agent
baseurl=https://downloads.hyperi.io/hyperi-agent/rpm/release/$basearch
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=https://downloads.hyperi.io/keys/hyperi-packages.asc
```

```bash
# Alpine
wget -qO /etc/apk/keys/hyperi-agent.rsa.pub https://downloads.hyperi.io/keys/hyperi-agent.rsa.pub
echo https://downloads.hyperi.io/hyperi-agent/apk/release >>/etc/apk/repositories
apk add --update-cache hyperi-agent
```

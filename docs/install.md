# Installing hyperi-agent

Each platform installs from a signed package or tarball, runs the agent as a service, and starts it once a config is in place.

## Windows

Windows builds run on Windows 10 and Windows Server 2016 or later, the floor of Rust's Windows target. Everything the MSI and the update task run uses the Windows PowerShell 5.1 those versions ship, so nothing extra is installed.

Put the config at `C:\ProgramData\HyperI\Agent\agent.yaml` and install the MSI:

```powershell
msiexec /i hyperi-agent-<version>.msi /qn
```

Opening the MSI shows the licence, an accept box and an Install button, and `/qn` shows no window. The service starts once that config exists.

With no config there, `ENDPOINT=<https URL>` writes one that ships the default Event Log selection to that intake, and `TOKENFILE=<absolute path>` adds a bearer token read from that file:

```powershell
msiexec /i hyperi-agent-<version>.msi /qn ENDPOINT=https://intake.example/ingest TOKENFILE=C:\ProgramData\Site\token.txt
```

- The token goes in by file alone, as MSI properties land in the install log.
- The file must be readable by SYSTEM, Administrators and `NT SERVICE\HyperIAgent` alone, in folders only they can change.
- The account doesn't exist until the service is installed, so grant it by SID before the install: `icacls <file> /grant *S-1-5-80-3245711374-147322624-2467462954-752962561-3779156915:R`.
- An install never replaces an existing config, so a later `ENDPOINT` is ignored.
- The install fails with a message in the log when the drive holding `C:\ProgramData\HyperI\Agent\state` has less than 200 MB free beyond the program files.

The service runs under the account `NT SERVICE\HyperIAgent`. It logs to `C:\ProgramData\HyperI\Agent\state\agent.log`, 10 MB plus 2 rotated files.

A newer MSI upgrades in place and keeps the config and state. Any other older MSI needs `ALLOWDOWNGRADE=1`.

`ADDLOCAL=Agent,UpdateTask UPDATEKEY=<base64 RSA modulus>` adds a daily task that installs a newer release when `feed.json`:

- carries a valid signature from that key,
- names the MSI's channel,
- has not expired,
- and the MSI matches its SHA-256.

The task reads its feed and keys from `update-settings.json` beside it at every run, so an upgrade can replace the package's default key while a site's own `UPDATEFEED` and `UPDATEKEY` are kept. It stages each release across hosts (`UPDATERING=0` goes first) and puts the previous one back if the new one fails within 15 minutes.

## Linux

Put the config at `/etc/hyperi-agent/agent.yaml`, writable by root alone, then run `install.sh`. It adds HyperI's signed apt, dnf, zypper or apk repo for the distro and installs from it:

```bash
sudo sh install.sh
```

The package starts the service when the config is there at install, else start it once you place one. Each build is a static binary needing no system libraries.

- Where no package fits, or rpm is older than 4.16 (EL8, SLES 15), `install.sh` installs the tarball after checking it against the release's signed `SHA256SUMS`.
- Removing the package keeps the config, the state and the user.
- A first deb or rpm install, and any tarball install, stops when the filesystem holding `/var/lib/hyperi-agent` has under 200 MB free. apk runs its scripts after it unpacks, so Alpine isn't checked.

The deb, rpm and apk run it as the `hyperi-agent` user, which reads every log through `CAP_DAC_READ_SEARCH`. Under systemd it can write nothing but `/var/lib/hyperi-agent` and `/var/log/hyperi-agent`. OpenRC sets the user and capability and confines no writes. systemd restarts it if it stops answering its watchdog, and OpenRC's `supervise-daemon` if it dies. It logs to the journal, or to syslog under OpenRC.

## macOS

Put the config at `/Library/Application Support/HyperI/Agent/agent.yaml`, writable by root alone, then run the installer from the release's macOS folder:

```bash
sudo sh install.sh
```

It checks the tarball against the signed `SHA256SUMS` with the system's LibreSSL. The daemon starts once a config or managed profile is there. `install.sh --uninstall` keeps the config and state.

Releases ship no macOS pkg. A signed, notarised pkg for deployment through Jamf or another MDM needs a HyperI support agreement.

A LaunchDaemon runs it as root, as macOS has no capability that reads every log without it. launchd restarts it whenever it stops, and it logs to `/Library/Logs/HyperI/agent.log`, 10 MB plus 2 rotated files.

On a Mac with edge-integration-macos, the agent reads the integration's spool. Set the integration's `outputs` to `hyperi-agent`, in its config file, its `io.hyperi.audit` managed preferences or Ansible's `hyperi_audit_outputs: [hyperi-agent]`, so its forwarder sends nothing and deletes no segment the agent hasn't stored ([default collection](collection.md#macos)).

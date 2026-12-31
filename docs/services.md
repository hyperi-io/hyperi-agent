# Adding a service

Service discovery reads its catalogue from YAML definitions. The built-in ones ship inside the binary, and a site adds its own the same way, with no code. A definition answers three questions: is the service installed, where is its config, and which logs does it write.

The agent reads a site's definitions from:

- `services.d/*.yaml` beside the agent's config: `/etc/hyperi-agent/services.d/` on Linux, `C:\ProgramData\HyperI\Agent\services.d\` on Windows.
- Any path or glob listed under `discover.definitions` in the config.

A definition decides which files the agent reads, and on Linux the agent can read every log on the host. So each one is held to the config's own trust check: one an ordinary user can change stops the config load, naming the file. A service's own config files are held to the same check, except that the Linux accounts a definition lists under `config_owners` may own them too. Name only the account the service runs as. A group of the same name as the account may write to them, where it's the account's main group. A definition with the same `id` and `os` as a built-in replaces it. For each service found that way, `validate --explain` names the file.

Discovery runs on Linux and Windows. macOS has no catalogue, so `discover.services` finds nothing there. Discovery is off until `profiles` or `discover.services` selects something. `all` takes in a site's definitions too. Logs from inside containers (`cri` and `docker-json` fields) wait for `discover.containers: true`, unless `discover.services` names the definition. The agent logs each log it finds and can't read. The heartbeat's `discover` source counts them and has the last one, and `validate --explain` lists them all. A MySQL setting changed with `SET PERSIST` isn't read.

## Writing one

A service with fixed log paths:

```yaml
id: acme-billing
name: ACME billing
os: linux
installed:
  - unit: acme-billing.service
logs:
  - part: app
    file: /opt/acme/billing/logs/*.log
    multiline: { start: '^\d{4}-\d{2}-\d{2} ' }
  - part: service
    journal: true
```

- `installed`: any one check that holds. `file`, `dir`, `unit` and, on Windows, `service`, `registry_key` and `registry_value`.
- Each part becomes a source named `<id>-<part>`, here `acme-billing-app` and `acme-billing-service`. The name stays the same across restarts, so the source picks up from its stored position. A copy's log is `<id>-<instance>-<part>`. Where two logs would still get one name, one of them gets a number.
- `journal: true` reads the service's systemd units from the journal. Where the [`system` source](collection.md) runs, it reads them all, at any priority, and each goes out once under this name. What `system` leaves to the `auth` and `audit` sources stays with them. Where finding the services takes over 30 seconds, `system` starts without their rules, so a `mask` that must always hold goes in the top-level [`filters`](filters.md). An entry the journal has no unit for, such as one from a program that ended at once, stays under `system`.
- `include`, `exclude` and `multiline` work as they do on a `file` source, and `fields` takes what a file source's `format` takes.

When the service's own config says where it logs, read it from there, so a moved log is still found:

```yaml
id: acme-proxy
name: ACME proxy
os: linux
installed:
  - unit: acme-proxy.service
config:
  - unit_arg: { unit: acme-proxy.service, flag: --config }
  - file: /etc/acme-proxy/proxy.conf
format: keyvalue
logs:
  - part: access
    each: { setting: access_log }
    rules:
      - { match: "off", skip: true }
      - { match: stderr, journal: true }
      - { match: "/*", file: "{value}" }
      - { skip: "is not an absolute path" }
```

- `config`: the first lookup that resolves wins. `unit_arg` reads a flag from the unit's `ExecStart`, and `unit_env` a variable its `Environment` sets. `file` takes a fixed path, and `optional_file` one the service may not have, which then holds nothing so each value takes its default. `optional_files` reads several of those as one config. On Windows `registry` reads a path from a registry value, and `registry_key` names the key that `registry` selectors read.
- `format` picks the parser: `keyvalue` (`name = value` lines), `ini` (`[section]` files), `nginx` (block configs), `apache` (httpd's directives and includes), `lighttpd`, `xml`, `json`, `ldif` or `yaml`. `none` parses nothing.
- `each` reads every value of a setting, and `rules` map each value to a file, the journal, or a skip with a reason. With `split`, each item of a list is a value of its own. The first matching rule wins, and a rule with no `match` catches the rest. A rule's `extension` is added to a file name that has no `.`.
- A `host` value reads the host's name: `name` whole, or `short` up to its first `.`, as MySQL names its default logs.

On Windows the same keys read the registry. The built-in DHCP Server definition reads its log folder from a registry value, with a default:

```yaml
id: dhcp
name: DHCP Server
os: windows
installed:
  - service: DHCPServer
config:
  - registry_key: 'SYSTEM\CurrentControlSet\Services\DHCPServer\Parameters'
values:
  dir: { registry: DhcpLogFilePath, default: '%SystemRoot%\System32\dhcp', expand_env: true }
logs:
  - part: audit
    when: [{ registry_dword: ActivityLogFlag, not: 0 }]
    file: ['{dir}\DhcpSrvLog-*.log', '{dir}\DhcpV6SrvLog-*.log']
    include: ['^\d+,']
```

A `registry` value can name its own `registry_key`, under `HKLM` or, when it starts with `HKU\`, under `HKEY_USERS`.

## IIS

Windows opens IIS's config and site logs to SYSTEM and Administrators alone, and the agent runs as neither. With `iis` in `discover.services`, a default install reads the HTTP.sys error log and warns about the rest. To read the site logs, set `IISACCESS=1` on an install or upgrade of the MSI once IIS is there. It gives the agent's account read access to IIS's config and the log folders that config names, upgrades keep it and an uninstall takes it back.

On a host where the agent is installed already, the script beside it does the same from an administrator's PowerShell:

```powershell
$agent = "$env:ProgramFiles\HyperI\Agent"
$sid = 'S-1-5-80-3245711374-147322624-2467462954-752962561-3779156915'
powershell -ExecutionPolicy Bypass -File "$agent\Set-IisAccess.ps1" -Grant -Sid $sid
```

Or grant it by hand:

```powershell
$agent = 'NT SERVICE\HyperIAgent'
$config = "$env:SystemRoot\System32\inetsrv\config"
icacls $config /grant "${agent}:(RX)"
icacls "$config\applicationHost.config" /grant "${agent}:(R)"
icacls "$env:SystemDrive\inetpub\logs\LogFiles" /grant "${agent}:(OI)(CI)(RX)" /T
```

- By hand, run the last command on each folder the sites log to. The script takes them from IIS's config.
- A log folder on a network share, at the top of a drive or reached through a link gets no access from the script. Neither does one that doesn't exist yet, so run the script again once a site logs to a new folder.
- A site added later needs no new grant, because its folder takes the rights of the one above.
- The agent finds the logs at its next look, within 5 minutes by default (`discover.rescan_secs`).

`validate --explain` runs with your rights, not the service's. Look for a log the service can't open in `agent.log`.

## Auditing a server role

Some Windows roles write their security events only once their own auditing is on. The agent warns at start and in `validate --explain` where one it reads is off. Run `validate --explain` as an administrator, as the service can't read SQL Server's setting.

- AD CS: `certutil -setreg CA\AuditFilter 127`, then restart CertSvc. The Certification Services audit subcategory has to be on too.
- SQL Server: set login auditing to failed logins or to both in the server's properties, then restart it.
- IIS: the MSI turns the configuration log on. Where IIS came later, run `wevtutil sl Microsoft-IIS-Configuration/Operational /e:true`.
- AD FS keeps the setting in its own database, so the agent can't check it. Run `Set-AdfsProperties -LogLevel ((Get-AdfsProperties).LogLevel + 'SuccessAudits', 'FailureAudits')` and turn on the Application Generated audit subcategory.

## SQL Server

SQL Server opens its startup settings in the registry and its log folder to administrators and its own accounts, so the agent finds neither. Failed logins and setting changes are in the Application log, which it reads without this, and so are the records of an audit set to write there. To read each instance's `ERRORLOG` as well, put `mssql` in `discover.services` and give the agent's account read access from an administrator's PowerShell. It opens the log's whole folder, so check first that a log you moved shares its folder with nothing else:

```powershell
$agent = 'NT SERVICE\HyperIAgent'
$root = 'HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server'
$ids = (Get-Item "$root\Instance Names\SQL").GetValueNames() | ForEach-Object { Get-ItemPropertyValue "$root\Instance Names\SQL" $_ }
foreach ($id in $ids) {
    $key = "$root\$id\MSSQLServer\Parameters"
    $acl = Get-Acl $key
    $acl.AddAccessRule([Security.AccessControl.RegistryAccessRule]::new($agent, 'ReadKey', 'Allow'))
    Set-Acl $key $acl
    $log = (Get-Item $key).GetValueNames() -match '^SQLArg\d+$' | ForEach-Object { Get-ItemPropertyValue $key $_ } | Where-Object { $_ -clike '-e*' } | Select-Object -First 1
    if (-not $log) { "${id}: its settings name no error log"; continue }
    icacls (Split-Path ([Environment]::ExpandEnvironmentVariables($log.Substring(2)))) /grant "${agent}:(OI)(CI)(RX)" /T
}
```

The log SQL Server starts at its next restart takes the access from its folder.

## Docker on Windows

Docker opens the folder it makes, `%ProgramData%\docker`, to SYSTEM and Administrators alone. With `docker` in `discover.services` the agent reads the daemon's events from the Application log and warns about the rest. To read the container logs as well, give its account read access.

- Beside each log Docker keeps the container's settings, with the passwords in its environment variables. This opens those to the agent's account too.
- The agent reads the daemon's settings from `daemon.json` alone. Where the Docker service is started with `--data-root` or `--config-file`, move the settings to `%ProgramData%\docker\config\daemon.json` first.

From an administrator's PowerShell:

```powershell
$agent = 'NT SERVICE\HyperIAgent'
$docker = "$env:ProgramData\docker"
$settings = "$docker\config\daemon.json"
$root = if (Test-Path $settings) { (Get-Content -Raw $settings | ConvertFrom-Json).'data-root' }
if (-not $root) { $root = $docker }
foreach ($folder in $docker, "$docker\config", $root) {
    if (Test-Path $folder) { icacls $folder /grant "${agent}:(RX)" }
}
if (Test-Path $settings) { icacls $settings /grant "${agent}:(R)" }
icacls "$root\containers" /grant "${agent}:(OI)(CI)(RX)" /T
```

- It follows `data-root` in `daemon.json`. Run it again when you add or replace that file. A new container needs no new grant.
- The agent rejects a `daemon.json` that ordinary users can change.
- Pod logs on a Windows node and containers run by containerd alone aren't read.

## Network Policy Server

NPS writes no accounting file until its log folder is set. That setting is in `%SystemRoot%\System32\ias\ias.xml`, and Windows closes that folder to the agent because the file holds your RADIUS clients' shared secrets. So the agent reads the default folder, `%SystemRoot%\System32\LogFiles`, and warns that it doesn't know what the file sets. For any other folder, name it in the agent's config and leave NPS's file closed:

```yaml
discover:
  services: [nps]
  overrides:
    nps:
      paths: ['D:\npslogs\IN*.log']
      dataset: nps.accounting
```

## Profiles

`dataset` on a log part names the kind of log it is, for a receiver to route on ([routing tags](routing-tags.md)). Left out, it is `custom.file`. Logs under one part have the same one. An Event Log part takes none, as its records have the channel's own name.

A log part can offer named sets of filter rules in `profiles`, and the definition names the one used by default in `default_profile`. `discover.overrides.<id>.profile` picks another, and an unknown name is a config error that lists the ones the service has. `discover.overrides.<id>.filters` replaces whichever set applies.

The built-in DNS Server definition reads `LogLevel`, `LogFilePath` and `EnableLogFileRollover` from the DNS service's registry parameters. It reads nothing while `LogLevel` is 0, and reads `LogFilePath*` when rollover is on, as the server then adds a timestamp to the name. A path changed with `Set-DnsServerDiagnostics` or DNS Manager takes effect at once but leaves `LogFilePath` in the registry as it was. After moving the log, set that value to the new path too. The log's date order comes from the short date format of the LocalSystem profile (`sShortDate`), and an unreadable one is read month first with a warning. Its profiles:

- `targeted`, the default: the client's query and the answer to the client. The server's own upstream queries and the answers it gets are dropped. Each record keeps `dns.type`, `dns.op_code`, `dns.question.name` and `dns.question.type`, `dns.response_code`, `network.transport` and the client's `source.ip` or `destination.ip`.
- `standard`: the answer to the client alone, one record per lookup.
- `full`: every packet.

Dropping loopback clients or reverse (`in-addr.arpa`) lookups is not a profile, because either can hide an attacker's reconnaissance. A site that wants it adds the rule under `filters`.

To check a definition:

```bash
hyperi-agent validate --config /etc/hyperi-agent/agent.yaml --explain
```

Each service found prints with the sources it runs and why. Each one passed over prints the step that failed: not installed, a folder or registry key the agent can't look in, no config found, or a log rejected and the reason. While the agent can't tell whether a service is installed, where its config is or whether that names a log, it keeps reading the logs it already found. A definition that doesn't parse stops the config load, naming the file and the key.

Every key of a definition, with its type, is in the [service definition reference](reference/service-definition.md). `hyperi-agent services show <id>` prints one to start from: the built-in, or your own where you replaced it. `--os` picks one where Linux and Windows both have it.

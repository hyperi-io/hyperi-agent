# What Windows has to log

The agent reads what Windows writes. It warns at start and in `validate --explain` where a host writes too little or keeps it too briefly.

## What the MSI turns on

The MSI enables DriverFrameworks-UserMode, LSA, TaskScheduler and IIS-Configuration Operational, which Windows ships off. A full uninstall disables those it enabled.

SMBClient/Operational, SMBServer/Audit and IIS-Configuration/Operational grant read to Administrators alone, and a domain controller has no local Event Log Readers group for Security. So the MSI adds a read entry for the agent's account to each and takes it off on uninstall.

## Auditing a server role

Some Windows roles write their security events only once their own auditing is on. The agent warns at start and in `validate --explain` where one it reads is off. Run `validate --explain` as an administrator, as the service can't read SQL Server's setting.

- AD CS: `certutil -setreg CA\AuditFilter 127`, then restart CertSvc. The Certification Services audit subcategory has to be on too.
- SQL Server: set login auditing to failed logins or to both in the server's properties, then restart it.
- IIS: the MSI turns the configuration log on. Where IIS came later, run `wevtutil sl Microsoft-IIS-Configuration/Operational /e:true`.
- AD FS keeps the setting in its own database, so the agent can't check it. Run `Set-AdfsProperties -LogLevel ((Get-AdfsProperties).LogLevel + 'SuccessAudits', 'FailureAudits')` and turn on the Application Generated audit subcategory.

## How far back a log goes

Windows writes over the oldest events of a full log. An agent that is stopped for longer than the log goes back loses the rest.

The agent names each log it reads that goes back less than a day, with the command that makes it large enough, up to 4 GB:

```powershell
wevtutil sl Security /ms:209715200
```

Group Policy's `Specify the maximum log file size (KB)` does the same for a fleet.

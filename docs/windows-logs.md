# What Windows has to log

The agent warns at start and in `validate --explain` where a server role's auditing is off or a log keeps events too briefly. Audit subcategories that are off show in `validate --explain` alone, run as an administrator.

## What the MSI turns on

The MSI enables DriverFrameworks-UserMode, LSA, TaskScheduler and IIS-Configuration Operational, which Windows ships off. A full uninstall disables those it enabled.

SMBClient/Operational, SMBServer/Audit and IIS-Configuration/Operational grant read to Administrators alone. A domain controller has no local Event Log Readers group for Security. So the MSI adds a read entry for the agent's account to each of these logs and takes it off on uninstall.

## Auditing a server role

Some Windows roles write their security events only once their own auditing is on. The agent checks AD CS, IIS and SQL Server. The service can't read SQL Server's setting, so run `validate --explain` as an administrator for that one.

- AD CS: `certutil -setreg CA\AuditFilter 127`, then restart CertSvc. The Certification Services audit subcategory has to be on too.
- SQL Server: set login auditing to failed logins or to both in the server's properties, then restart it.
- IIS: the MSI turns the configuration log on and lets the agent read it. Where IIS came after the agent, run `powershell -ExecutionPolicy Bypass -File "$env:ProgramFiles\HyperI\Agent\Set-ChannelAccess.ps1" -Grant` from an administrator's PowerShell, then `Restart-Service HyperIAgent`.
- AD FS keeps the setting in its own database, so the agent can't check it. On the farm's primary server run `Set-AdfsProperties -LogLevel ((Get-AdfsProperties).LogLevel + 'SuccessAudits', 'FailureAudits')`. On every AD FS server turn on the Application Generated audit subcategory and give the service account the "Generate security audits" right.

## How far back a log goes

Windows writes over the oldest events of a full log. An agent stopped for longer than the log goes back loses the events written over.

The agent names each full log it reads that goes back less than a day. Under 4 GiB it also gives the command that makes the log larger, for an administrator's prompt:

```powershell
wevtutil sl Security /ms:209715200
```

Across a fleet, Group Policy's `Specify the maximum log file size (KB)` does this for Application, Security, Setup and System. Set any other log with the command.

## When Defender stops logging

On some hosts Defender's log takes no event after Defender updates its platform. It still finds and removes files, and `Get-MpThreatDetection` lists them, but none of that reaches the log the agent reads. The agent warns once such a log has been silent for an hour since the update, and the heartbeat has the warning as the source's `last_error`. Restart the host, as Windows doesn't let an administrator restart Defender's service.

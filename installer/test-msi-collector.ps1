# Project:   hyperi-agent
# File:      installer/test-msi-collector.ps1
# Purpose:   The installed agent reads what a Windows Event Collector takes from a host
# Language:  PowerShell
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED
#
# test-msi.ps1 runs it, with its own helpers and settings in scope.
# The host subscribes to itself with the low list the MSI installs, and the events are the arrival test's.

# Forwarding reads the Security log as NETWORK SERVICE, which Windows leaves out of the readers.
$readers = 'S-1-5-32-573'
$sender = 'S-1-5-20'
if (-not (Get-LocalGroupMember -SID $readers | Where-Object { $_.SID.Value -eq $sender })) {
    Add-LocalGroupMember -SID $readers -Member $sender
}
Enable-PSRemoting -SkipNetworkProfileCheck -Force | Out-Null
& wecutil.exe qc /q:true | Out-Null
Check ($LASTEXITCODE -eq 0) 'the collector service is set up'
# WinRM and the collector run in separate processes, and both need this URL.
# https://learn.microsoft.com/en-us/troubleshoot/windows-server/admin-development/events-not-forwarded-by-windows-server-collector
$url = 'http://+:5985/wsman/'
& netsh.exe http delete urlacl "url=$url" | Out-Null
& netsh.exe http add urlacl "url=$url" 'sddl=D:(A;;GX;;;S-1-5-80-569256582-2953403351-2909559716-1301513147-412116970)(A;;GX;;;S-1-5-80-4059739203-877974739-1245631912-527174227-2996563517)' | Out-Null
Check ($LASTEXITCODE -eq 0) 'the collector service shares the URL of WinRM'
Restart-Service WinRM, Wecsvc -Force

# A local administrator signs in over the network with full rights only under this setting.
$policy = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
New-ItemProperty $policy LocalAccountTokenFilterPolicy -Value 1 -PropertyType DWord -Force | Out-Null
& net.exe user $user $password /add | Out-Null
Check ($LASTEXITCODE -eq 0) 'the collector has an account to sign in with'
Add-LocalGroupMember -SID 'S-1-5-32-544' -Member $user
# Windows logs a new task in Security only under this audit setting.
& auditpol.exe /set '/subcategory:{0CCE9227-69AE-11D9-BED3-505054503030}' /success:enable | Out-Null
Check ($LASTEXITCODE -eq 0) 'Security shows a new task'

Remove-Item -LiteralPath $Out -ErrorAction SilentlyContinue
Write-SiteConfig
Msiexec 'i' $First 'install-collector.log'
WaitFor { (Test-Path $Out) -and (Get-Item $Out).Length -gt 0 } 60 'the agent runs on a collector'

# Push delivery needs a domain, so the collector pulls. Pulling uses port 80 unless it's named.
# With RenderedText, Windows' forwarding stops more often, as it calls some of its own XML invalid.
$id = 'hyperi-test'
$subscription = Join-Path $env:TEMP 'hyperi-test-subscription.xml'
@"
<Subscription xmlns="http://schemas.microsoft.com/2006/03/windows/events/subscription">
<SubscriptionId>$id</SubscriptionId>
<SubscriptionType>CollectorInitiated</SubscriptionType>
<Enabled>true</Enabled>
<Uri>http://schemas.microsoft.com/wbem/wsman/1/windows/EventLog</Uri>
<ConfigurationMode>Custom</ConfigurationMode>
<Delivery Mode="Pull"><Batching><MaxItems>1</MaxItems><MaxLatencyTime>1000</MaxLatencyTime></Batching></Delivery>
<Query><![CDATA[$(Get-Content -Raw (Join-Path $Data 'hyperi-wef-low.xml'))]]></Query>
<ReadExistingEvents>false</ReadExistingEvents>
<TransportName>HTTP</TransportName>
<TransportPort>5985</TransportPort>
<ContentFormat>Events</ContentFormat>
<Locale Language="en-US"/>
<LogFile>ForwardedEvents</LogFile>
<CredentialsType>Default</CredentialsType>
<EventSources><EventSource Enabled="true"><Address>$env:COMPUTERNAME</Address></EventSource></EventSources>
</Subscription>
"@ | Set-Content -Encoding utf8 $subscription
& wecutil.exe cs $subscription "/cun:$env:COMPUTERNAME\$user" "/cup:$password"
Check ($LASTEXITCODE -eq 0) 'the installed low list makes a subscription'
function SourceState { (& wecutil.exe gr $id) -join ' ' }
# Windows tries a subscription that stopped again after 5 minutes and sends what it missed then.
function RetryWhenStopped {
    $state = SourceState
    if ($state -match 'RunTimeStatus: (Trying|Inactive)\s+LastError: (?!0\b)') {
        Write-Host "forwarding stopped, and is asked to go on: $state"
        & wecutil.exe rs $id | Out-Null
        Start-Sleep -Seconds 5
    }
}
try {
    WaitFor { RetryWhenStopped; ([regex]::Matches((SourceState), 'RunTimeStatus: Active')).Count -eq 2 } 90 'the host forwards to the collector'
} catch {
    Write-Host (SourceState)
    throw
}

$arrival = Get-Content -Raw (Join-Path $PSScriptRoot '..\tests\arrival\cases.json') | ConvertFrom-Json
$cases = @($arrival.cases | Where-Object { $_.os.windows -and $_.os.windows.by -eq 'low' })
Check ($cases.Count -ge 4) "the arrival test has events for a Windows host at low (found $($cases.Count))"

# What the agent sent with a marker: the host's own records, or those that came through the collector.
function Sent([string] $marker, [bool] $isForwarded) {
    # The last line can be half written.
    @(Select-String -LiteralPath $Out -SimpleMatch -Pattern $marker |
            ForEach-Object { try { $_.Line | ConvertFrom-Json } catch { Write-Verbose 'not whole yet' } } |
            Where-Object { [bool]$_.host.via -eq $isForwarded })
}
function CountOf($case, [string] $marker, [bool] $isForwarded) {
    $on = $case.os.windows
    @(Sent $marker $isForwarded | Where-Object { $_.event.system.channel -eq $on.log -and $on.ids -contains $_.event.system.event_id }).Count
}
# How often the collector's own log has it. Windows can forward an event again after a stop.
function CollectedOf($case, [string] $marker) {
    $on = $case.os.windows
    @(Get-WinEvent -LogName ForwardedEvents -ErrorAction SilentlyContinue |
            Where-Object { $_.LogName -eq $on.log -and $on.ids -contains $_.Id -and $_.ToXml().Contains($marker) }).Count
}
# The records from the collector that don't match the host's own.
function OddOf([string] $marker) {
    $direct = @{}
    foreach ($record in @(Sent $marker $false)) { $direct[$record.id] = $record }
    @(Sent $marker $true | Where-Object {
            $same = $direct[$_.id]
            -not $same -or $_._tags.hyperi.dataset -ne $same._tags.hyperi.dataset -or $_.host.id -or
            $_.host.name -ne $_.event.system.computer -or $_.host.via -ne [Net.Dns]::GetHostName()
        })
}
function MakeEvents([string] $marker) {
    foreach ($step in 'do', 'undo') {
        foreach ($case in $cases) {
            $command = $case.os.windows.$step
            if ($command) { & ([scriptblock]::Create($command.Replace('{marker}', $marker))) | Out-Null }
        }
    }
}
function CheckEvents([string] $marker) {
    try {
        foreach ($case in $cases) {
            WaitFor { RetryWhenStopped; (CountOf $case $marker $true) -and (CountOf $case $marker $false) } 90 "$($case.id) came from the host and through the collector"
            WaitFor { (CountOf $case $marker $true) -eq (CollectedOf $case $marker) } 30 "$($case.id) was sent as often as the collector has it"
        }
        WaitFor { (OddOf $marker).Count -eq 0 } 30 "each forwarded record has the id and dataset of the host's own and names the collector"
    } catch {
        Write-Host (SourceState)
        foreach ($case in $cases) { Write-Host "$($case.id): sent $(CountOf $case $marker $true), and the collector has $(CollectedOf $case $marker)" }
        OddOf $marker | ForEach-Object { Write-Host "odd: $($_ | ConvertTo-Json -Compress -Depth 5)" }
        throw
    }
}
$markers = 1..2 | ForEach-Object { 'run' + [guid]::NewGuid().ToString('N').Substring(0, 8) }
MakeEvents $markers[0]
CheckEvents $markers[0]
# The agent goes on from where it was in the collector's log, and sends nothing of it twice.
Stop-Service $Service
MakeEvents $markers[1]
WaitFor { RetryWhenStopped; -not @($cases | Where-Object { -not (CollectedOf $_ $markers[1]) }) } 90 'the collector has every event before the agent starts'
Start-Service $Service
CheckEvents $markers[1]
CheckEvents $markers[0]

& wecutil.exe ds $id
Check ($LASTEXITCODE -eq 0) 'the subscription is gone'
Remove-Item -LiteralPath $subscription
Remove-ItemProperty $policy LocalAccountTokenFilterPolicy
& net.exe user $user /delete | Out-Null
Msiexec 'x' $First 'uninstall-collector.log'

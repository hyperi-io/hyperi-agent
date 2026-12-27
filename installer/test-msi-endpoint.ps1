# Project:   hyperi-agent
# File:      installer/test-msi-endpoint.ps1
# Purpose:   The config ENDPOINT writes, and installs with no config or a bad one
# Language:  PowerShell
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED
#
# test-msi.ps1 runs it, with its own helpers and settings in scope.

# ENDPOINT and TOKENFILE write a config when there is none, and the service ships with it. The
# intake is a listener on loopback, which the agent accepts over plain http.
$Config = Join-Path $Data 'agent.yaml'
Remove-Item -LiteralPath $Config
# What a user could leave there before the first install, and the agent refuses.
[IO.File]::WriteAllText($Config, 'sink: {}')
& icacls.exe $Config /setowner '*S-1-5-32-545' | Out-Null
$modulus = [Convert]::ToBase64String((New-Object Security.Cryptography.RSACryptoServiceProvider(3072)).ExportParameters($false).Modulus)
$tokenDir = Join-Path $env:SystemDrive 'hyperi-agent-token'
$tokenFile = Join-Path $tokenDir 'token.txt'
$token = [guid]::NewGuid().ToString('N')
New-Item -ItemType Directory -Force $tokenDir | Out-Null
[IO.File]::WriteAllText($tokenFile, $token)
# Readable by SYSTEM, Administrators and the agent's account alone, as the agent's check asks.
foreach ($item in $tokenDir, $tokenFile) {
    & icacls.exe $item /setowner '*S-1-5-32-544' | Out-Null
    & icacls.exe $item /inheritance:r /grant:r '*S-1-5-18:F' '*S-1-5-32-544:F' "*${ServiceSid}:RX" | Out-Null
}
$port = 18000 + (Get-Random -Maximum 1000)
$intake = "http://127.0.0.1:$port/ingest"
$listener = New-Object Net.HttpListener
$listener.Prefixes.Add("http://127.0.0.1:$port/")
$listener.Start()

# IIS opens its config and logs to administrators alone, and IISACCESS=1 lets the agent's account in.
$iisConfig = Join-Path $env:SystemRoot 'System32\inetsrv\config'
$iisHost = Join-Path $iisConfig 'applicationHost.config'
if (-not (Test-Path -LiteralPath $iisHost)) {
    Enable-WindowsOptionalFeature -Online -FeatureName IIS-WebServer -All -NoRestart | Out-Null
}
$iisLogs = Join-Path $env:SystemDrive 'inetpub\logs\LogFiles'
New-Item -ItemType Directory -Force $iisLogs | Out-Null
function IisEntries {
    $given = @($iisConfig, $iisHost, $iisLogs | Where-Object {
            (Get-Acl -LiteralPath $_).GetAccessRules($true, $false, [Security.Principal.SecurityIdentifier]) |
                Where-Object { $_.IdentityReference.Value -eq $ServiceSid }
        })
    return $given.Count
}
Check ((IisEntries) -eq 0) 'the agent has no access to IIS before the install'

Msiexec 'i' $First 'install-endpoint.log' @("ENDPOINT=$intake", "TOKENFILE=`"$tokenFile`"", 'IISACCESS=1')
Check ((IisEntries) -eq 3) "IISACCESS=1 lets the agent read IIS's config folder, its config and its logs (found $(IisEntries) of 3)"
Check (Test-Path $Config) 'ENDPOINT wrote a config'
$aside = @(Get-ChildItem $Data -Filter 'agent.yaml.*.untrusted')
Check ($aside.Count -eq 1) "the config a user owned was set aside (found $($aside.Count))"
$written = Get-Content -Raw $Config
Check ($written.Contains("url: '$intake'") -and $written.Contains("token_file: '$tokenFile'")) "the config names the intake and the token file: $written"
Check (-not $written.Contains($token)) 'the config does not hold the token'
$owner = (Get-Acl $Config).GetOwner([Security.Principal.SecurityIdentifier]).Value
Check ($owner -eq 'S-1-5-18') "SYSTEM owns the written config (found $owner)"
WaitFor { (Get-Service $Service).Status -eq 'Running' } 60 'the service runs on the written config'
& net.exe user $user $password /add | Out-Null
& net.exe user $user /delete | Out-Null
$request = $listener.GetContextAsync()
if (-not $request.Wait(90000)) {
    Get-Content (Join-Path $Data 'state\agent.log') -Tail 20 -ErrorAction SilentlyContinue
    throw 'FAILED: the service posted to the intake within 90 s'
}
$auth = $request.Result.Request.Headers['Authorization']
$request.Result.Response.StatusCode = 200
$request.Result.Response.Close()
Check ($auth -eq "Bearer $token") 'the service posted to the intake with the token from TOKENFILE'

$before = (Get-FileHash -LiteralPath $Config).Hash
Msiexec 'i' $Second 'upgrade-endpoint.log' @('ENDPOINT=https://other.example/ingest')
Check ((Get-FileHash -LiteralPath $Config).Hash -eq $before) 'an upgrade with ENDPOINT kept the config'
WaitFor { (Get-Service $Service).Status -eq 'Running' } 60 'the service runs after that upgrade'
Check ((IisEntries) -eq 3) "an upgrade without IISACCESS keeps the access (found $(IisEntries) of 3)"
Msiexec 'x' $Second 'uninstall-endpoint.log'
Check ((IisEntries) -eq 0) "the uninstall takes the access back (found $(IisEntries))"
Check (Test-Path $Config) 'the uninstall left the written config'

# ENDPOINT alone writes a config with no credentials, which the agent's own check accepts. The
# update task goes in beside the agent in one install.
Remove-Item -LiteralPath $Config
Msiexec 'i' $First 'install-endpoint-only.log' @('ADDLOCAL=Agent,UpdateTask', "UPDATEKEY=$modulus", "ENDPOINT=$intake")
Check ([bool](Get-ScheduledTask -TaskPath '\HyperI\' -TaskName 'Agent update' -ErrorAction SilentlyContinue)) 'one install registers the update task with the agent'
Check ((IisEntries) -eq 0) 'an install without IISACCESS gives no access to IIS'
Check (-not (Get-Content -Raw $Config).Contains('auth:')) 'ENDPOINT alone writes no credentials'
$ErrorActionPreference = 'Continue'
& $Bin validate --config $Config 2>&1 | ForEach-Object { Write-Host "validate: $_" }
$validated = $LASTEXITCODE
$ErrorActionPreference = 'Stop'
Check ($validated -eq 0) 'hyperi-agent validate accepts the written config'
WaitFor { (Get-Service $Service).Status -eq 'Running' } 60 'the service runs with ENDPOINT alone'
Msiexec 'x' $First 'uninstall-endpoint-only.log'
Check (-not (Get-ScheduledTask -TaskPath '\HyperI\' -TaskName 'Agent update' -ErrorAction SilentlyContinue)) 'the uninstall removed the update task'
$listener.Stop()

# An endpoint the agent would refuse fails the install and leaves no config behind.
Remove-Item -LiteralPath $Config
$p = Invoke-Bounded msiexec.exe @('/i', "`"$First`"", '/qn', '/l*v', 'install-bad-endpoint.log', 'ADDLOCAL=Agent,UpdateTask', "UPDATEKEY=$modulus", 'IISACCESS=1', 'ENDPOINT=http://intake.example/ingest') 600 'msiexec /i (install-bad-endpoint.log)'
Check ($p.ExitCode -eq 1603) "a plain http ENDPOINT fails the install (exit $($p.ExitCode))"
Check (-not (Test-Path $Config)) 'the failed install wrote no config'
Check (Select-String -Path 'install-bad-endpoint.log' -SimpleMatch -Pattern 'granted read on' -Quiet) 'the failed install had let the agent read IIS'
Check ((IisEntries) -eq 0) "the failed install took that access back (found $(IisEntries))"
Check (-not (Get-Service $Service -ErrorAction SilentlyContinue)) 'the failed install left no service'
Check (-not (Get-ScheduledTask -TaskPath '\HyperI\' -TaskName 'Agent update' -ErrorAction SilentlyContinue)) 'the failed install left no update task'
$members = Get-LocalGroupMember -SID $EventLogReaders | ForEach-Object { $_.SID.Value }
Check (-not ($members -contains $ServiceSid)) 'the failed install left Event Log Readers'
foreach ($name in $Channels) { Check ((ChannelAccess $name) -eq $OriginalAccess[$name]) "the failed install restored the access on $name" }
foreach ($name in $ShippedOff) { Check ((ChannelOn $name) -eq $OriginalOn[$name]) "the failed install left $name as it was" }

# With neither a config nor ENDPOINT, the install succeeds and the service waits for a config.
Msiexec 'i' $First 'install-no-config.log'
Check (-not (Test-Path $Config)) 'an install without ENDPOINT writes no config'
Check ((Get-Service $Service).Status -eq 'Stopped') 'the service waits for a config'
Msiexec 'fa' $First 'repair-endpoint.log' @('ENDPOINT=https://elsewhere.example/ingest')
Check (-not (Test-Path $Config)) 'a repair with ENDPOINT writes no config'

# A handle through a share belongs to the kernel, which Windows Installer can't close, so this
# uninstall needs a restart. It must say so with 3010, and 1641 means Windows is going down.
$share = '\\localhost\' + $Bin.Replace(':', '$')
$held = [IO.File]::Open($share, 'Open', 'Read', 'Read')
try {
    $p = Invoke-Bounded msiexec.exe @('/x', "`"$First`"", '/qn', '/l*v', 'uninstall-no-config.log') 600 'msiexec /x (uninstall-no-config.log)'
}
finally { $held.Dispose() }
Check ($p.ExitCode -eq 3010) "an uninstall with the exe held asks for a restart and does not start one (exit $($p.ExitCode))"
Check (Select-String -Path 'uninstall-no-config.log' -SimpleMatch -Pattern 'ActionStart(Name=WaitForExe' -Quiet) 'and it waited for the exe first'
Check (-not (Test-Path $EventSourceKey)) 'the uninstall removes the Application log source'
Remove-Item -LiteralPath $tokenDir -Recurse -Force

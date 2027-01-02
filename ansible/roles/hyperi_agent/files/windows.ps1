# Project:   hyperi-agent
# File:      ansible/roles/hyperi_agent/files/windows.ps1
# Purpose:   Reads, installs, configures and removes the agent on Windows, for tasks/windows.yml
# Language:  PowerShell
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED

<#
.SYNOPSIS
Does one step of the role, in Windows PowerShell 5.1, and returns what it found in $Ansible.Result.

.PARAMETER Action
read       what the host has. Changes nothing.
install    installs or moves the MSI, checked against its signed feed.json.
configure  puts a config the agent accepts in place, runs the service and verifies it. A failure puts
           the old config back.
putback    undoes an install or a config whose later step failed, but for the version.
finish     ends a run that worked.
remove     takes the agent off. With Check it only says what would go.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [ValidateSet('read', 'install', 'configure', 'putback', 'finish', 'remove')] [string] $Action,
    [Parameter(Mandatory)] [string] $Folder,
    [string] $Mark = '',
    [string] $Downloads = '',
    [string] $Version = '',
    [string] $Config = '',
    [string] $Sha1 = '',
    [string] $ServiceState = '',
    # Ansible's booleans arrive as True and False.
    [string] $Held = 'False',
    # What the host had when the run began: whether the service ran or someone had stopped it, and how it starts.
    [string] $Ran = 'False',
    [string] $Stopped = 'False',
    [string] $StartMode = '',
    [string] $Fresh = 'False',
    [string] $Receivers = '',
    # What the config says, or the agent's own defaults.
    [string] $LogLevel = 'info',
    [int] $FailingSecs = 300,
    [int] $MaxWaitSecs = 0,
    [string] $Purge = 'False',
    # What installer/Remove-AgentData.ps1 holds.
    [string] $Remover = '',
    [string] $Check = 'False'
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$Service = 'HyperIAgent'
$ServiceSid = 'S-1-5-80-3245711374-147322624-2467462954-752962561-3779156915'
$ProgramFolder = Join-Path $env:ProgramW6432 'HyperI\Agent'
$Program = Join-Path $ProgramFolder 'hyperi-agent.exe'
$State = Join-Path $Folder 'state'
$ConfigFile = Join-Path $Folder 'agent.yaml'
$NewFile = Join-Path $Folder '.agent.yaml.new'
$OldFile = Join-Path $Folder '.agent.yaml.old'
# There from the first change of a run to its end, so one cut short shows. Start-Run says what is in it.
# Only an administrator can write here, and any user can make $Folder before the first install.
$Marker = 'HKLM:\SOFTWARE\HyperI\AgentDeploy'
# SYSTEM, Administrators and TrustedInstaller.
$Admins = 'S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
# The copy the agent keeps of the last config it started on, and starts on when it has no other.
$LastGood = Join-Path $State 'last-good-config.yaml'
# Where in the agent's log this run began.
$Log = @{ Start = 0 }
# The modulus of HyperI's update key, installer/update-key.txt, which signs feed.json.
$UpdateKey = 'o3NlI7vxhYq1r7vtNgrYNRgBmCZ303Sjgy4QCLrn8Yv0iWmnshhTJ+ijRWZigyD1cTwzbCTPi+zeAQeL4XynbmsK4ZVCjxN8tmkOYL9QBGAceUpi2tq5c/AdfPb2xezdYO7t5aXH9EQ9ZOg0+On/oPib2dIXIi/06IIz/zn9Wk35wAkrE2/WgLmRjKn4qDq0K7AdqZXDKhGGynNcV8KLTm0NysUw6xZfTpkr4rsJvY6tI6yYVES2/gUaVnDCpmlqsEBP3WBD2REhO92RgTaGzFQrmHDc0ch2BRjLUMtDkY87+HORCe06Yy9jATpNsqBs3nD+4Z/H3qzLqy+j/T+l1hmghlfVm2I73D4PsLNhyW/FEY6/zKosdSudd/FmxNZJiNJWD7EjnFoJaEFkiZd1WB1XA7xa0fIoXYyV3SeKzuXtojAxFpQs5YbBxevpXqQn3cOMl8EdOBPFVLDWn/gWt4VeuuFhYrALgb2jAd1F1CmhrfGUieJnYzPjqg2W6GDMOt2Ju10bXjaVeNpfds1lPixBI0ZKfPYqk3oD30SLx7i/iVf/B6deB1fvuTM4oT/ijHHQfhagJp2ab3LYA89afdwkp21Z4JIAzGmJah8kTDiFTIRRA86Xc3JHUB7BmG6Wm815wu2b/0KklVl2Hyql5Wn/dCmtyhd+ZYJ0fIkqomE='

$Ansible.Changed = $false

function Invoke-Program([string[]] $Arguments) {
    # 'Stop' would throw on the first line of stderr, before the exit code is known.
    $ErrorActionPreference = 'Continue'
    # As strings, or 5.1 wraps each line of stderr in a PowerShell error with its place in this script.
    $said = (@(& $Program @Arguments 2>&1 | ForEach-Object { "$_" }) -join "`n").Trim()
    return @{ Code = $LASTEXITCODE; Said = $said }
}

function Get-Version {
    if (-not (Test-Path -LiteralPath $Program)) { return '' }
    $run = Invoke-Program '--version'
    if ($run.Code) { throw "$Program --version exited $($run.Code): $($run.Said)" }
    return ($run.Said -split '\s+')[-1]
}

function Get-Sha1([string] $Path) {
    try {
        return (Get-FileHash -LiteralPath $Path -Algorithm SHA1).Hash.ToLowerInvariant()
    } catch {
        return ''
    }
}

# The hash of a config the agent accepts the owner of, and '' for any other.
function Get-ConfigHash {
    $found = Get-Item -LiteralPath $ConfigFile -Force -ErrorAction SilentlyContinue
    if (-not $found -or $found.PSIsContainer -or $found.Attributes -band [IO.FileAttributes]::ReparsePoint) { return '' }
    $owner = (Get-Acl -LiteralPath $ConfigFile).GetOwner([Security.Principal.SecurityIdentifier]).Value
    if ($owner -notin ($Admins + $ServiceSid)) { return '' }
    return Get-Sha1 $ConfigFile
}

function Get-AgentService { Get-CimInstance -ClassName Win32_Service -Filter "Name='$Service'" }

function Get-ProductCode {
    foreach ($key in Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall') {
        try { $name = $key.GetValue('DisplayName') } catch { continue }
        if ($name -eq 'HyperI Agent' -and $key.PSChildName -like '{*}') { return $key.PSChildName }
    }
    return ''
}

# Runs msiexec, and returns whether Windows has to restart to finish.
function Invoke-Msi([string[]] $Arguments) {
    $log = Join-Path $Ansible.Tmpdir 'msi.log'
    for ($try = 1; ; $try++) {
        $run = Start-Process msiexec.exe -ArgumentList ($Arguments + "/qn /norestart /l*v `"$log`"") -Wait -PassThru
        # 1618: another install is running.
        if ($run.ExitCode -ne 1618 -or $try -ge 20) { break }
        Start-Sleep -Seconds 15
    }
    # 1605: the product is gone already.
    if ($run.ExitCode -notin 0, 1605, 1641, 3010) {
        $why = Get-Content -LiteralPath $log -ErrorAction SilentlyContinue | Where-Object { $_ -match 'error \d|Return value 3' } | Select-Object -Last 8
        throw "msiexec exited $($run.ExitCode). $($why -join ' | ')"
    }
    return $run.ExitCode -in 1641, 3010
}

function Test-Signature([byte[]] $Data, [byte[]] $Signature) {
    $rsa = New-Object Security.Cryptography.RSACryptoServiceProvider
    try {
        $key = New-Object Security.Cryptography.RSAParameters
        $key.Modulus = [Convert]::FromBase64String($UpdateKey)
        $key.Exponent = [byte[]](1, 0, 1)
        $rsa.ImportParameters($key)
        return $rsa.VerifyData($Data, 'SHA384', $Signature)
    } finally {
        $rsa.Dispose()
    }
}

# What the run that made the marker noted as `$Name`.
function Get-Noted([string] $Name) {
    $key = Get-Item -LiteralPath $Marker -ErrorAction SilentlyContinue
    if ($key) { return [string] $key.GetValue($Name) }
    return ''
}

# Stops where somebody else could turn what this does to the folder on another one.
function Assert-Folder {
    foreach ($path in (Split-Path $Folder), $Folder) {
        $item = Get-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
        if (-not $item) { continue }
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "$path is a link. Remove it, and run the role again." }
        $owner = (Get-Acl -LiteralPath $path).GetOwner([Security.Principal.SecurityIdentifier])
        if ($owner.Value -in $Admins) { continue }
        $name = try { $owner.Translate([Security.Principal.NTAccount]).Value } catch { $owner.Value }
        throw "$path belongs to $name and not to Windows or its administrators. Look at what is in it, remove it, and run the role again."
    }
}

# Waits for the script of a run whose connection was cut, which goes on until its config works or is undone.
function Wait-LastRun {
    for ($try = 1; $id = Get-Noted 'process'; $try++) {
        $last = Get-Process -Id $id -ErrorAction SilentlyContinue
        # Windows gives a number out again.
        if (-not $last -or [string] $last.StartTime.ToFileTimeUtc() -ne (Get-Noted 'began')) { return }
        if ($try -ge 150) { throw "Another run has been changing this host for 5 minutes, as process $id." }
        Start-Sleep -Seconds 2
    }
}

# Undoes what a run that was cut short left, then notes that this one is changing the host.
function Start-Run {
    # A first install makes the folder.
    if (-not (Test-Path -LiteralPath $Folder)) { return }
    if (Test-Path -LiteralPath $Marker) {
        [void] (Restore-Config)
        $Ansible.Changed = $true
    }
    $notes = @{
        had = Test-Path -LiteralPath $ConfigFile
        due = $Action -eq 'install'
        stopped = $Stopped
        ran = $Ran
        mode = $StartMode
        wrote = $Sha1
        process = $PID
        began = (Get-Process -Id $PID).StartTime.ToFileTimeUtc()
    }
    [void] (New-Item -Path $Marker -Force)
    foreach ($name in $notes.Keys) { Set-ItemProperty -LiteralPath $Marker -Name $name -Value ([string] $notes[$name]) }
}

function Complete-Run {
    if (Test-Path -LiteralPath $Folder) { foreach ($file in $NewFile, $OldFile) { [IO.File]::Delete($file) } }
    if (Test-Path -LiteralPath $Marker) { Remove-Item -LiteralPath $Marker -Force }
}

function Install-Agent {
    Start-Run
    $base = $Downloads.TrimEnd('/') + '/windows/' + $(if ($Version) { "v$Version" } else { 'latest' })
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $feedFile = Join-Path $Ansible.Tmpdir 'feed.json'
    foreach ($name in 'feed.json', 'feed.json.sig') {
        Invoke-WebRequest -Uri "$base/$name" -OutFile (Join-Path $Ansible.Tmpdir $name) -UseBasicParsing
    }
    $bytes = [IO.File]::ReadAllBytes($feedFile)
    if (-not (Test-Signature $bytes ([Convert]::FromBase64String([IO.File]::ReadAllText("$feedFile.sig").Trim())))) {
        throw "$base/feed.json has no good signature from HyperI's update key"
    }
    $feed = [Text.Encoding]::UTF8.GetString($bytes) | ConvertFrom-Json
    if ($Version -and $feed.version -ne $Version) { throw "$base/feed.json is for $($feed.version), not $Version" }
    if (-not $Version) {
        # As installer/Update-HyperIAgent.ps1 does. The feed of a version that was asked for stays as it was made.
        if ($feed.channel -ne 'release') { throw "$base/feed.json is for the $($feed.channel) channel" }
        $expires = [DateTimeOffset]::Parse([string] $feed.expires, [Globalization.CultureInfo]::InvariantCulture)
        if ($expires -le [DateTimeOffset]::UtcNow) { throw "$base/feed.json expired at $($feed.expires)" }
        if ($feed.hold) { throw "HyperI has put $($feed.version) on hold: $($feed.hold). Set hyperi_agent_version to install another." }
    }
    if ($feed.msi -notmatch '^[A-Za-z0-9._-]+\.msi$') { throw "$base/feed.json names $($feed.msi), which is no MSI" }
    $msi = Join-Path $Ansible.Tmpdir $feed.msi
    Invoke-WebRequest -Uri "$base/$($feed.msi)" -OutFile $msi -UseBasicParsing
    # Held open, so nothing can change it between the check and the install.
    $lock = [IO.File]::Open($msi, 'Open', 'Read', 'Read')
    try {
        if ((Get-FileHash -InputStream $lock -Algorithm SHA384).Hash -ne $feed.sha384) {
            throw "$($feed.msi) doesn't match its signed checksum"
        }
        $arguments = @("/i `"$msi`"")
        if ($Version) { $arguments += 'ALLOWDOWNGRADE=1' }
        # Without it Windows Installer puts nothing back of a version that is installed, its service included.
        if ((Get-ProductCode) -and (Get-Version) -eq $feed.version) { $arguments += 'REINSTALL=ALL' }
        $restart = Invoke-Msi $arguments
    } finally {
        $lock.Dispose()
    }
    $Ansible.Changed = $true
    $Ansible.Result = @{ version = Get-Version; restart = $restart }
}

function Stop-Agent {
    $now = Get-Service -Name $Service
    # Windows can't stop a service that is still starting.
    if ($now.Status -eq 'StartPending') { try { $now.WaitForStatus('Running', '00:00:30') } catch { Write-Verbose $_ } }
    Stop-Service -Name $Service -Force
}

# Sets how the service starts, and leaves it alone for no mode.
function Set-StartMode([string] $Mode) {
    if (-not $Mode -or (Get-AgentService).StartMode -eq $Mode) { return }
    $names = @{ Auto = 'Automatic'; Manual = 'Manual'; Disabled = 'Disabled' }
    Set-Service -Name $Service -StartupType $names[$Mode]
    $Ansible.Changed = $true
}

# Starts, restarts or stops the service, and returns whether it started.
function Set-AgentService([bool] $Restart) {
    $asked = @{ stopped = 'Disabled'; started = 'Auto' }[$ServiceState]
    Set-StartMode $(if ($asked) { $asked } else { $StartMode })
    $now = Get-AgentService
    if ($Held -eq 'True') {
        # An upgrade starts one that was stopped. One the site disabled goes on until it's stopped.
        if ($now.State -ne 'Stopped' -and ($Stopped -eq 'True' -or $ServiceState -eq 'stopped')) {
            Stop-Agent
            $Ansible.Changed = $true
        }
        return $false
    }
    if ($now.State -eq 'Running' -and -not $Restart) { return $false }
    if ($now.State -ne 'Stopped') { Stop-Agent }
    Start-Service -Name $Service
    $Ansible.Changed = $true
    return $true
}

function Write-Config {
    # .NET calls, as module logging would put a cmdlet's arguments, and so the config, in an event log.
    [IO.File]::Delete($NewFile)
    [IO.File]::WriteAllBytes($NewFile, (New-Object Text.UTF8Encoding $false).GetBytes($Config))
    # The agent refuses a config another account owns.
    $owner = New-Object Security.AccessControl.FileSecurity
    $owner.SetOwner((New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544'))
    [IO.File]::SetAccessControl($NewFile, $owner)
    $run = Invoke-Program 'validate', '--config', $NewFile
    if ($run.Code) { throw "The agent rejects the new config: $($run.Said)" }
    if (Test-Path -LiteralPath $ConfigFile) {
        # Start-Run has put back what a run cut short left, so one that is here is nobody's.
        [IO.File]::Delete($OldFile)
        [IO.File]::Move($ConfigFile, $OldFile)
    }
    [IO.File]::Move($NewFile, $ConfigFile)
    $Ansible.Changed = $true
}

function Set-Config {
    try {
        Start-Run
        if ($Held -ne 'True') { Test-Receiver }
        # The agent says what it delivered only after a start, so a config written here always gets one.
        $write = (Get-ConfigHash) -ne $Sha1
        if ($write) { Write-Config }
        $size = Get-LogSize
        $started = Set-AgentService ($write -or (Get-Sha1 $LastGood) -ne $Sha1)
        if ($started) { $Log.Start = $size }
        $is = Get-Version
        if ($Version -and $is -ne $Version) { throw "hyperi-agent is $is and not $Version" }
        $note = if ($Held -ne 'True') {
            Test-Agent ($started -or $Fresh -eq 'True')
        } elseif ($Ran -eq 'True' -and $ServiceState -ne 'stopped' -and (Get-AgentService).State -ne 'Running') {
            'The agent ran though its service is disabled. The upgrade stopped it, and nothing starts it again.'
        }
        $Ansible.Result = @{ note = $note }
    } catch {
        $why = $_.Exception.Message
        $after = Restore-Config
        $Ansible.Result = @{ restored = $true }
        throw "$why $after"
    }
}

function Get-LogSize {
    $file = Get-Item -LiteralPath (Join-Path $State 'agent.log') -ErrorAction SilentlyContinue
    if ($file) { $file.Length } else { 0 }
}

# The agent's log since this run started it, a line each, and no more than its last 1 MB.
function Get-LogLine {
    $file = Join-Path $State 'agent.log'
    if (-not (Test-Path -LiteralPath $file)) { return @() }
    $stream = [IO.File]::Open($file, 'Open', 'Read', 'ReadWrite, Delete')
    try {
        # A log rotated since is smaller than it was.
        $from = if ($stream.Length -ge $Log.Start) { $Log.Start } else { 0 }
        [void] $stream.Seek([Math]::Max($from, $stream.Length - 1MB), 'Begin')
        $text = (New-Object IO.StreamReader $stream).ReadToEnd()
    } finally {
        $stream.Dispose()
    }
    return @($text -split '\r?\n')
}

# Whether the agent has delivered since it last started: yes, no, or quiet for a log with no start in it.
function Get-Delivery {
    $said = 'quiet'
    foreach ($line in Get-LogLine) {
        if ($line -match 'agent starting') { $said = 'no' }
        if ($line -match 'the first records since the start are delivered') { $said = 'yes' }
    }
    return $said
}

# The last delivery the agent says failed.
function Get-Reason {
    Get-LogLine | Where-Object { $_ -match "start record not delivered|refuses the agent's start record|the sink has been failing" } | Select-Object -Last 1
}

# The last failed delivery of the start record, for a log that doesn't say when one worked. The agent
# tries a refused one again only after 5 minutes.
function Get-StillFailing {
    $from = Get-Ago 40
    Get-LogLine | Where-Object {
        $_ -match "refuses the agent's start record" -or
        ($_ -match 'start record not delivered' -and $_ -match '\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d' -and [string]::CompareOrdinal($Matches[0], $from) -ge 0)
    } | Select-Object -Last 1
}

# The time `$Seconds` ago as the agent's log has it.
function Get-Ago([int] $Seconds) {
    [datetime]::UtcNow.AddSeconds(-$Seconds).ToString("yyyy-MM-dd'T'HH:mm:ss", [Globalization.CultureInfo]::InvariantCulture)
}

# What the agent says while its receiver is down, and repeats every sink_failing_secs, and nothing once that works again.
function Get-Failing {
    $from = Get-Ago ($FailingSecs + 30)
    $last = ''
    foreach ($line in Get-LogLine) {
        if ($line -match 'agent starting|the first records since the start are delivered|the sink works again') { $last = '' }
        if ($line -match 'the sink has been failing' -and
            $line -match '\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d' -and [string]::CompareOrdinal($Matches[0], $from) -ge 0) {
            $last = $line
        }
    }
    return $last
}

# Throws unless one of the receivers takes a connection.
function Test-Receiver {
    $asked = @($Receivers -split ' ' | Where-Object { $_ })
    foreach ($receiver in $asked) {
        $name, $port = $receiver -split ','
        try { $addresses = [Net.Dns]::GetHostAddresses($name) } catch { continue }
        foreach ($address in $addresses) {
            # Without its family, .NET Framework makes a client for IPv4 alone.
            $client = New-Object Net.Sockets.TcpClient $address.AddressFamily
            try {
                if ($client.ConnectAsync($address, [int] $port).Wait(10000)) { return }
            } catch {
                Write-Verbose $_.Exception.Message
            } finally {
                $client.Dispose()
            }
        }
    }
    if ($asked) { throw "None of the receiver's addresses answers from this host: $($asked.Replace(',', ':') -join ', ')." }
}

# Throws unless the agent started on this config and its deliveries work. Returns what it couldn't check.
function Test-Agent([bool] $Started) {
    for ($try = 1; (Get-Sha1 $LastGood) -ne $Sha1; $try++) {
        if ($try -ge 15) { throw "The agent didn't start on this config within 30 s. $State\agent.log says why." }
        Start-Sleep -Seconds 2
    }
    # At these levels the agent logs a delivery that failed and none that worked.
    $terse = $LogLevel -match '^(warn|error|off)'
    # A try every 2 s.
    $tries = 30 + [Math]::Floor($MaxWaitSecs / 2)
    $note = ''
    for ($try = 1; $Started; $try++) {
        $delivery = Get-Delivery
        if ($delivery -eq 'yes') { break }
        if ($delivery -eq 'no' -and $try -ge $tries) { throw "The agent delivered nothing in $($tries * 2) s. $(Get-Reason)" }
        if ($delivery -eq 'quiet' -and $try -ge $(if ($terse) { $tries } else { 5 })) {
            $why = Get-StillFailing
            if ($why) { throw "The agent delivered nothing in $($try * 2) s. $why" }
            $note = "The agent's log doesn't say whether its deliveries work, so this run doesn't know."
            break
        }
        Start-Sleep -Seconds 2
    }
    for ($try = 1; ; $try++) {
        $failing = Get-Failing
        if (-not $failing) { break }
        if ($terse) {
            $note = "The agent's log said that deliveries fail, and at this level it doesn't say when they work again: $failing."
            break
        }
        if ($try -ge 5) { throw "The agent can't deliver: $failing" }
        Start-Sleep -Seconds 10
    }
    $now = Get-AgentService
    if ($now.State -ne 'Running') { throw "The service is $($now.State), and it ran before. $State\agent.log says why." }
    return $note
}

# Undoes what the run that made the marker did to the config and the service, and returns how that went.
function Restore-Config {
    $said = 'The config was not changed.'
    $run = ''
    # One that differs was there before that run wrote its own, or someone has changed it since.
    $here = Test-Path -LiteralPath $ConfigFile
    if (-not $here -or (Get-Sha1 $ConfigFile) -eq (Get-Noted 'wrote')) {
        if (Test-Path -LiteralPath $OldFile) {
            [IO.File]::Delete($ConfigFile)
            [IO.File]::Move($OldFile, $ConfigFile)
            $said = 'The config is back as it was.'
            $run = 'restart'
        } elseif ($here -and (Get-Noted 'had') -eq 'False') {
            [IO.File]::Delete($ConfigFile)
            $said = 'The first config is gone again.'
            $run = 'stop'
            # The copy of that config, which the agent would start on.
            [IO.File]::Delete($LastGood)
        }
    }
    # One that ran with no config file has its config from Group Policy.
    $ran = (Get-Noted 'ran') -eq 'True'
    try {
        if ((Test-Path -LiteralPath $Marker) -and (Get-AgentService)) {
            $stay = (Get-Noted 'stopped') -eq 'True'
            if ($stay -or $run) { Stop-Agent }
            if (-not $stay -and ($ran -or (Test-Path -LiteralPath $ConfigFile))) {
                # A service that is disabled can't start, and one can have been running when it was.
                if ((Get-AgentService).StartMode -eq 'Disabled') { Set-StartMode 'Manual' }
                Start-Service -Name $Service
            }
            Set-StartMode (Get-Noted 'mode')
        }
    } catch {
        $said += " The service isn't as it was: $($_.Exception.Message)"
    }
    if ($run -eq 'stop' -and -not $ran) {
        $policy = Join-Path $State 'last-good-policy.json'
        if (Test-Path -LiteralPath $policy) { [IO.File]::Delete($policy) }
    }
    Complete-Run
    return $said
}

# Notes `$Path`, and deletes it unless this is a check. A link goes and what it leads to stays.
function Remove-Found([string] $Path) {
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    if (-not $item) { return }
    [void] $Took.Add($Path)
    if ($Check -eq 'True') { return }
    if ($item.PSProvider.Name -eq 'Registry') {
        Remove-Item -LiteralPath $Path -Recurse -Force
    } elseif (-not $item.PSIsContainer) {
        Remove-Item -LiteralPath $Path -Force
    } else {
        [IO.Directory]::Delete($Path, -not ($item.Attributes -band [IO.FileAttributes]::ReparsePoint))
    }
}

# Windows PowerShell takes the name of a missing folder as a filter, and searches the one above it.
function Get-Below([string] $Path) {
    if (Test-Path -LiteralPath $Path) { Get-ChildItem -LiteralPath $Path -Recurse -Force -ErrorAction SilentlyContinue }
}

# The files the uninstall keeps without a purge, as they may hold the only copy of a record.
function Get-Record {
    @(Get-Below $Folder |
        Where-Object { -not $_.PSIsContainer -and $_.Length -and ($_.Extension -eq '.q' -or $_.Name -like '*.ndjson*') })
}

# Removes the folders above the agent's that hold nothing else.
function Remove-EmptyParent {
    foreach ($path in (Split-Path $ProgramFolder), (Split-Path $Folder), 'HKLM:\SOFTWARE\HyperI') {
        $item = Get-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
        if (-not $item) { continue }
        $empty = if ($item.PSProvider.Name -eq 'Registry') { $item.SubKeyCount + $item.ValueCount -eq 0 } else { -not (Get-ChildItem -LiteralPath $path -Force) }
        if ($empty) { Remove-Found $path }
    }
    # The update task's folder, which stays when Windows removes the task.
    $tasks = New-Object -ComObject Schedule.Service
    $tasks.Connect()
    try { $own = $tasks.GetFolder('\HyperI') } catch { return }
    if ($own.GetTasks(1).Count + $own.GetFolders(0).Count -eq 0) { $tasks.GetFolder('\').DeleteFolder('HyperI', 0) }
}

# Runs installer/Remove-AgentData.ps1, and returns what it couldn't remove.
function Remove-Data {
    $script = Join-Path $Ansible.Tmpdir 'Remove-AgentData.ps1'
    [IO.File]::WriteAllText($script, $Remover)
    $given = '-Data', $Folder, '-Sid', $ServiceSid, '-Purge', $(if ($Purge -eq 'True') { '1' } else { '0' })
    $said = @(& "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $script @given)
    if ($LASTEXITCODE) { throw "Remove-AgentData.ps1 exited ${LASTEXITCODE}: $($said -join ' ')" }
    $said | Where-Object { $_ -match ' was not removed: | is a link$| still lets the service account in: ' }
}

# Once the service has run, Windows keeps its account's profile loaded until a restart.
function Remove-AccountProfile {
    $account = Get-CimInstance Win32_UserProfile -Filter "SID='$ServiceSid'"
    if (-not $account) { return }
    if ($account.Loaded) {
        if ($Check -ne 'True') { "$($account.LocalPath) stays until Windows restarts. Run the role again after a restart to remove it." }
        return
    }
    [void] $Took.Add($account.LocalPath)
    if ($Check -ne 'True') { Remove-CimInstance $account }
}

function Remove-Agent {
    $restart = $false
    $left = @()
    $code = Get-ProductCode
    if ($code) {
        [void] $Took.Add('HyperI Agent')
        if ($Check -ne 'True') { $restart = Invoke-Msi @("/x $code") }
    }
    if ($Check -ne 'True' -and (Get-Service -Name $Service -ErrorAction SilentlyContinue)) {
        Stop-Agent
        & "$env:SystemRoot\System32\sc.exe" delete $Service | Out-Null
        # 1060: it is gone already. 1072: it goes once whatever has it open lets go.
        if ($LASTEXITCODE -eq 0) {
            [void] $Took.Add("the service $Service")
        } elseif ($LASTEXITCODE -notin 1060, 1072) {
            $left += "The service $Service was not removed: sc.exe exited $LASTEXITCODE."
        }
    }
    Remove-Found $ProgramFolder
    Remove-Found "HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application\$Service"
    # The MSI leaves its values here. Windows still holds the key of a service that goes at the next restart.
    if ($Check -eq 'True' -or -not (Get-Service -Name $Service -ErrorAction SilentlyContinue)) {
        Remove-Found "HKLM:\SYSTEM\CurrentControlSet\Services\$Service"
    } else {
        $restart = $true
    }
    # What the uninstall put back it deletes from here.
    $notes = 'HKLM:\SOFTWARE\HyperI\Agent'
    $unrestored = @(Get-Below $notes | Where-Object { $_.ValueCount } | ForEach-Object { $_.GetValueNames() })
    if ($unrestored -and $Check -ne 'True') {
        $left += "The access Windows had on $($unrestored -join ', ') wasn't put back. $notes has the original values."
    } else {
        Remove-Found $notes
    }

    # An older MSI leaves the config and state, so the script in the newest does that part.
    $records = Get-Record
    $files = @(Get-Below $Folder | Where-Object { -not $_.PSIsContainer })
    if ((Test-Path -LiteralPath $Folder) -and ($Purge -eq 'True' -or $files.Count -gt $records.Count -or -not $records.Count)) {
        [void] $Took.Add($Folder)
        if ($Check -ne 'True') { $left += @(Remove-Data) }
    }
    Remove-Found $Marker
    $left += @(Remove-AccountProfile)
    if ($Took.Count -and $Check -ne 'True') { Remove-EmptyParent }
    $Ansible.Changed = $Took.Count -gt 0
    $unsent = @(if ($Purge -ne 'True') { $records })
    $Ansible.Result = @{
        took = @($Took)
        restart = $restart
        left = @($left)
        files = $unsent.Count
        bytes = [long] ($unsent | Measure-Object -Property Length -Sum).Sum
        folders = @($unsent | ForEach-Object { $_.DirectoryName } | Select-Object -Unique)
    }
}

function Read-HostState {
    $me = New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $me.IsInRole((New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544'))) {
        throw 'The user Ansible connects as has to be an administrator of this host.'
    }
    $now = Get-AgentService
    $forwards = Get-Item -LiteralPath 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager' -ErrorAction SilentlyContinue
    $cut = Test-Path -LiteralPath $Marker
    # An agent that can't run is installed again, or removed.
    $version = try { Get-Version } catch { '' }
    $mode = Get-Noted 'mode'
    $Ansible.Result = @{
        version = $version
        present = Test-Path -LiteralPath $Program
        cut = $cut
        cut_stopped = (Get-Noted 'stopped') -eq 'True'
        cut_due = (Get-Noted 'due') -eq 'True'
        loads = Get-Sha1 $LastGood
        service = [string] $now.State
        start_mode = [string] $(if ($mode) { $mode } else { $now.StartMode })
        exit_code = [long] $now.ExitCode
        has_config = [bool] (Test-Path -LiteralPath $ConfigFile)
        config = Get-ConfigHash
        # Sysmon alone sends nothing.
        beside = (Test-Path -LiteralPath $Mark) -and $forwards -and @($forwards.GetValueNames() | Where-Object { $forwards.GetValue($_) }).Count -gt 0
    }
}

# Ansible opens this folder to its own user alone, and Windows Installer reads the MSI as SYSTEM.
if ($Action -in 'install', 'remove') {
    $access = Get-Acl -LiteralPath $Ansible.Tmpdir
    $system = New-Object Security.Principal.SecurityIdentifier 'S-1-5-18'
    $access.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule $system, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow'))
    Set-Acl -LiteralPath $Ansible.Tmpdir -AclObject $access
}
$Took = New-Object Collections.ArrayList
Assert-Folder
switch ($Action) {
    'read' {
        Wait-LastRun
        Read-HostState
    }
    'install' { Install-Agent }
    'configure' { Set-Config }
    'putback' { $Ansible.Result = @{ said = Restore-Config }; $Ansible.Changed = $true }
    'finish' { Complete-Run }
    'remove' { Remove-Agent }
}

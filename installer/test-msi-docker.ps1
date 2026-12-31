# Project:   hyperi-agent
# File:      installer/test-msi-docker.ps1
# Purpose:   The installed agent reads Docker's container logs once its account may
# Language:  PowerShell
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED
#
# test-msi.ps1 runs it, with its own helpers and settings in scope.

if (-not (Get-Service docker -ErrorAction SilentlyContinue)) {
    # GitHub's Windows Server images have Docker, so there it's a fault.
    if ($env:RUNNER_ENVIRONMENT -eq 'github-hosted') { throw 'FAILED: the runner has no Docker' }
    Write-Host 'no Docker on this host, so nothing is tested'
    return
}

# The runner image makes this folder itself and lets any user add files to it, which the agent
# refuses. Docker makes its own closed to all but administrators.
$docker = Join-Path $env:ProgramData 'docker'
$setAside = 'docker-' + [guid]::NewGuid().ToString('N')
function Stop-Docker {
    Stop-Service docker -Force
    WaitFor { -not (Get-Process dockerd -ErrorAction SilentlyContinue) } 60 'Docker stopped'
}
Stop-Docker
Rename-Item -LiteralPath $docker $setAside
try {
    # Docker makes its folder, then its data moves, so the grant has to follow daemon.json.
    Start-Service docker
    Stop-Docker
    $settings = "$docker\config\daemon.json"
    $moved = Join-Path $env:ProgramData ('hyperi-root-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Force (Split-Path $settings) | Out-Null
    [IO.File]::WriteAllText($settings, (@{ 'data-root' = $moved } | ConvertTo-Json))

    $Config = Join-Path $Data 'agent.yaml'
    Remove-Item -LiteralPath $Out -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Force $Data | Out-Null
    @"
sink:
  type: file
  path: '$Out'
profiles: [docker]
discover:
  containers: true
"@ | Set-Content -Encoding utf8 $Config
    & icacls.exe $Config /setowner '*S-1-5-32-544' | Out-Null

    Msiexec 'i' $First 'install-docker.log'
    WaitFor { (Get-Service $Service).Status -eq 'Running' } 60 'the service runs with docker in profiles'
    # The daemon writes events as it starts, and the agent reads those from its own start on, which
    # comes some time after the service says it runs.
    for ($try = 1; $try -le 4; $try++) {
        Start-Service docker
        try {
            WaitFor { (Test-Path $Out) -and (Select-String -LiteralPath $Out -SimpleMatch -Pattern '"provider":"docker"' -Quiet) } 20 'it read an event of the Docker daemon'
            break
        } catch {
            if ($try -eq 4) { throw }
            Stop-Docker
        }
    }

    # An image runs only on the Windows build it was made for.
    $build = [Environment]::OSVersion.Version.Build
    $tag = switch ($build) { 20348 { 'ltsc2022' } 26100 { 'ltsc2025' } default { throw "FAILED: no image is named here for Windows build $build" } }
    $image = "mcr.microsoft.com/windows/nanoserver:$tag"
    # docker.exe writes to stderr as it works, which 'Stop' would throw on.
    function Docker([string[]] $arguments) {
        $ErrorActionPreference = 'Continue'
        $said = & docker.exe @arguments 2>&1 | ForEach-Object { "$_" }
        if ($LASTEXITCODE -ne 0) { throw "docker $($arguments[0]) exited ${LASTEXITCODE}: $said" }
        $said
    }
    for ($try = 1; ; $try++) {
        try { Docker 'pull', '--quiet', $image | Out-Null; break } catch {
            if ($try -ge 3) { throw }
            Write-Host "pull $try failed: $_"
            Start-Sleep -Seconds 10
        }
    }
    # The agent reads a file once it holds 1,024 bytes.
    function StartTicking([string] $name, [string] $tick) {
        $loop = "for /L %i in (1,1,600) do @(echo $tick %i & ping -n 2 127.0.0.1 >nul)"
        $id = @(Docker 'run', '-d', '--name', $name, $image, 'cmd', '/c', $loop)[-1]
        $log = "$moved\containers\$id\$id-json.log"
        WaitFor { (Test-Path -LiteralPath $log) -and (Get-Item -LiteralPath $log).Length -gt 2048 } 90 "$name has a log to read"
        $id
    }
    function Sent([string] $text) { Select-String -LiteralPath $Out -SimpleMatch -Pattern $text -Quiet }

    $name = 'hyperi-test'
    $tick = 'hyperi tick'
    $id = @(StartTicking $name $tick)[-1]
    # New files are looked for every 10 seconds.
    Start-Sleep -Seconds 15
    Check (-not (Sent $tick)) 'the container log is closed to the agent before the grant'

    # The grant docs/services.md gives.
    Stop-Service $Service
    $agent = $Account
    $root = if (Test-Path $settings) { (Get-Content -Raw $settings | ConvertFrom-Json).'data-root' }
    if (-not $root) { $root = $docker }
    foreach ($folder in $docker, "$docker\config", $root) {
        if (Test-Path $folder) { icacls $folder /grant "${agent}:(RX)" }
    }
    if (Test-Path $settings) { icacls $settings /grant "${agent}:(R)" }
    icacls "$root\containers" /grant "${agent}:(OI)(CI)(RX)" /T
    Start-Service $Service
    try {
        WaitFor { Sent $tick } 90 'it read the container log after the grant'
    } catch {
        Get-Content (Join-Path $Data 'state\agent.log') -Tail 30 -ErrorAction SilentlyContinue
        throw
    }
    $line = (Select-String -LiteralPath $Out -SimpleMatch -Pattern $tick | Select-Object -First 1).Line
    foreach ($want in "`"container_id`":`"$id`"", "`"container`":`"$name`"", "`"image`":`"$image`"") {
        Check ($line.Contains($want)) "a container record has $want"
    }

    # A container made after the grant takes the access from the folder above.
    $null = StartTicking 'hyperi-later' 'hyperi later'
    WaitFor { Sent 'hyperi later' } 60 'it read the log of a container made after the grant'

    Docker 'rm', '-f', $name, 'hyperi-later' | Out-Null
    Msiexec 'x' $First 'uninstall-docker.log'
} finally {
    # The host's own images and containers come back, whatever failed above.
    Stop-Docker
    if (Test-Path -LiteralPath $docker) { Rename-Item -LiteralPath $docker ('hyperi-test-' + $setAside) }
    Rename-Item -LiteralPath (Join-Path $env:ProgramData $setAside) 'docker'
    Start-Service docker
}

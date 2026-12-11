param(
    [Parameter(Mandatory = $true)]
    [string]$PublicHost,
    [switch]$NoStart,
    [switch]$SkipAcl
)

$ErrorActionPreference = "Stop"

$PublicHost = $PublicHost.Trim()
if ([string]::IsNullOrWhiteSpace($PublicHost)) {
    throw "PublicHost cannot be empty or whitespace."
}

$RepoDir = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$ServiceDir = Join-Path $HOME "services\mcp-auth-proxy"
$ConfDir = if ($env:MCP_PROXY_CONF) { $env:MCP_PROXY_CONF } else { Join-Path $HOME ".config\mcp-auth-proxy" }

New-Item -ItemType Directory -Force -Path $ServiceDir | Out-Null
New-Item -ItemType Directory -Force -Path $ConfDir | Out-Null
$CurrentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name

if (-not $SkipAcl) {
    & icacls $ConfDir /inheritance:r /grant:r "${CurrentUser}:(OI)(CI)F" | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to tighten ACL on ${ConfDir} (icacls exit code $LASTEXITCODE). Re-run with -SkipAcl to bypass."
    }
    if (Get-ChildItem -Force -Path $ConfDir -ErrorAction SilentlyContinue | Select-Object -First 1) {
        & icacls "$ConfDir\*" /reset /T | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "Failed to reset inherited ACLs under ${ConfDir} (icacls exit code $LASTEXITCODE). Re-run with -SkipAcl to bypass."
        }
    }
}

if (-not $NoStart) {
    foreach ($name in @("McpAuthProxy", "DesktopCommanderBridge")) {
        if (Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue) {
            Stop-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
        }
    }
    # Clean up only launcher/service processes under $ServiceDir and their descendant
    # workers, never unrelated Desktop Commander sessions or our own ancestor tree.
    $escapedSvc = [Regex]::Escape($ServiceDir)
    $allProcs = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)
    $byPid = @{}
    foreach ($p in $allProcs) { $byPid[[int]$p.ProcessId] = $p }
    $protected = New-Object 'System.Collections.Generic.HashSet[int]'
    $cur = [int]$PID
    while ($cur -gt 0 -and $protected.Add($cur)) {
        if ($byPid.ContainsKey($cur)) { $cur = [int]$byPid[$cur].ParentProcessId } else { break }
    }
    $roots = @(
        $allProcs | Where-Object {
            -not $protected.Contains([int]$_.ProcessId) -and
            $_.Name -in @("pythonw.exe", "python.exe", "powershell.exe", "wscript.exe") -and
            $_.CommandLine -match "$escapedSvc\\(run-service\.pyw|bridge\.py|server\.py|start-(bridge|proxy)\.ps1|run-hidden\.vbs)"
        }
    )
    $toKill = New-Object 'System.Collections.Generic.HashSet[int]'
    $queue = New-Object 'System.Collections.Generic.Queue[int]'
    foreach ($r in $roots) {
        if ($toKill.Add([int]$r.ProcessId)) { $queue.Enqueue([int]$r.ProcessId) }
    }
    while ($queue.Count -gt 0) {
        $parentId = $queue.Dequeue()
        foreach ($child in $allProcs) {
            $cid = [int]$child.ProcessId
            if ([int]$child.ParentProcessId -eq $parentId -and -not $protected.Contains($cid) -and $toKill.Add($cid)) {
                $queue.Enqueue($cid)
            }
        }
    }
    foreach ($killPid in $toKill) {
        Stop-Process -Id $killPid -Force -ErrorAction SilentlyContinue
    }
    Start-Sleep -Seconds 2
}

Copy-Item -Force (Join-Path $RepoDir "src\bridge.py") (Join-Path $ServiceDir "bridge.py")
Copy-Item -Force (Join-Path $RepoDir "src\server.py") (Join-Path $ServiceDir "server.py")
Copy-Item -Force (Join-Path $PSScriptRoot "run-service.pyw") (Join-Path $ServiceDir "run-service.pyw")
Copy-Item -Force (Join-Path $PSScriptRoot "start-bridge.ps1") (Join-Path $ServiceDir "start-bridge.ps1")
Copy-Item -Force (Join-Path $PSScriptRoot "start-proxy.ps1") (Join-Path $ServiceDir "start-proxy.ps1")
[System.IO.File]::WriteAllText((Join-Path $ConfDir "public_host"), $PublicHost, [System.Text.UTF8Encoding]::new($false))

$LegacyVbs = Join-Path $ServiceDir "run-hidden.vbs"
if (Test-Path $LegacyVbs) {
    Remove-Item -Force $LegacyVbs -ErrorAction SilentlyContinue
}

function Resolve-PythonwExe {
    $pyLauncher = Get-Command py -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($pyLauncher) {
        $resolved = (& $pyLauncher.Source -3 -c "import os, sys; print(os.path.join(os.path.dirname(sys.executable), 'pythonw.exe'))" 2>$null | Select-Object -First 1)
        if ($resolved) {
            $trimmed = $resolved.Trim()
            if (($trimmed -notlike "*\WindowsApps\*") -and (Test-Path $trimmed)) {
                return $trimmed
            }
        }
    }
    $pyBin = Get-Command python -All -CommandType Application -ErrorAction SilentlyContinue |
        Where-Object { $_.Source -notlike "*\WindowsApps\*" } |
        Select-Object -First 1
    if ($pyBin) {
        $candidate = Join-Path (Split-Path -Parent $pyBin.Source) "pythonw.exe"
        if (Test-Path $candidate) {
            return $candidate
        }
    }
    return $null
}

$Pythonw = Resolve-PythonwExe
$CurrentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
$Trigger = New-ScheduledTaskTrigger -AtLogOn -User $CurrentUser
$Settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)

if ($Pythonw) {
    $Launcher = Join-Path $ServiceDir "run-service.pyw"
    $BridgeAction = New-ScheduledTaskAction -Execute $Pythonw -Argument "`"$Launcher`" bridge"
    $ProxyAction = New-ScheduledTaskAction -Execute $Pythonw -Argument "`"$Launcher`" proxy"
} else {
    $Pwsh = (Get-Command powershell.exe).Source
    $BridgeAction = New-ScheduledTaskAction -Execute $Pwsh -Argument "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$ServiceDir\start-bridge.ps1`""
    $ProxyAction = New-ScheduledTaskAction -Execute $Pwsh -Argument "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$ServiceDir\start-proxy.ps1`""
}

Register-ScheduledTask -TaskName "DesktopCommanderBridge" -Action $BridgeAction -Trigger $Trigger -Settings $Settings -Force | Out-Null
Register-ScheduledTask -TaskName "McpAuthProxy" -Action $ProxyAction -Trigger $Trigger -Settings $Settings -Force | Out-Null

if (-not $NoStart) {
    Start-ScheduledTask -TaskName "DesktopCommanderBridge"
    Start-Sleep -Seconds 2
    Start-ScheduledTask -TaskName "McpAuthProxy"

    $healthy = $false
    for ($i = 0; $i -lt 20; $i++) {
        try {
            $b = Invoke-WebRequest -Uri "http://127.0.0.1:8010/healthz" -UseBasicParsing -TimeoutSec 2
            $p = Invoke-WebRequest -Uri "http://127.0.0.1:8020/healthz" -UseBasicParsing -TimeoutSec 2
            if ($b.StatusCode -eq 200 -and $p.StatusCode -eq 200) {
                $healthy = $true
                break
            }
        } catch {
            Start-Sleep -Milliseconds 500
        }
    }
    if (-not $healthy) {
        Write-Warning "Services were started but health checks did not pass within 10s. Check $ConfDir\bridge.log and $ConfDir\proxy.log."
    }
}

Write-Host "Installed Scheduled Tasks$(if (-not $NoStart) { ' and started' }):"
Write-Host "  - DesktopCommanderBridge (127.0.0.1:8010)"
Write-Host "  - McpAuthProxy (127.0.0.1:8020, MCP_PUBLIC_HOST=$PublicHost)"
Write-Host "Launcher: $(if ($Pythonw) { $Pythonw } else { 'powershell.exe' })"
Write-Host "Proxy log: $ConfDir\proxy.log"

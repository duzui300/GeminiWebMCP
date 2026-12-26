$ErrorActionPreference = "Stop"

$ServiceDir = Join-Path $HOME "services\mcp-auth-proxy"
$ConfDir = if ($env:MCP_PROXY_CONF) { $env:MCP_PROXY_CONF } else { Join-Path $HOME ".config\mcp-auth-proxy" }

foreach ($name in @("McpAdminGui", "McpAuthProxy", "DesktopCommanderBridge")) {
    if (Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue) {
        Stop-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $name -Confirm:$false
        Write-Host "Removed scheduled task: $name"
    }
}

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
        $_.CommandLine -match "$escapedSvc\\(run-service\.pyw|bridge\.py|server\.py|admin\.py|start-(bridge|proxy|admin)\.ps1|run-hidden\.vbs)"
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

Write-Host "Preserved configuration and secrets in $ConfDir (including env and mcp_servers.json)."

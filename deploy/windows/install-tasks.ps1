<#
.SYNOPSIS
Install or upgrade GeminiWebMCP Windows Scheduled Tasks (bridge, proxy, and local admin GUI).

.DESCRIPTION
Copies the full GeminiWebMCP runtime and Windows launchers into %USERPROFILE%\services\mcp-auth-proxy,
hardens ACLs on the configuration directory and secret/env files using SID-based icacls, preserves
existing mcp_servers.json and custom overrides in <conf-dir>\env, and registers logon Scheduled Tasks
for DesktopCommanderBridge, McpAuthProxy, and McpAdminGui.

.PARAMETER PublicHost
Public HTTPS hostname (without http:// or https:// scheme), e.g. my-pc.tailnet-name.ts.net. Required unless -Help is specified.

.PARAMETER ConfDir
Config directory (default: $env:MCP_PROXY_CONF or %USERPROFILE%\.config\mcp-auth-proxy).

.PARAMETER BridgePort
Bridge localhost port (1-65535; default: 8010 or existing env value). Also updates MCP_UPSTREAM_PORT.

.PARAMETER ProxyPort
Proxy localhost port (1-65535; default: 8020 or existing env value).

.PARAMETER AdminPort
Admin GUI localhost port (1-65535; default: 8030 or existing env value).

.PARAMETER ChildCmd
Custom stdio MCP command (sets MCP_CHILD_CMD in <conf-dir>\env).

.PARAMETER NoStart
Install files and register Scheduled Tasks without stopping/starting services.

.PARAMETER SkipAcl
Skip icacls permission tightening on the config directory and secret/env files.

.PARAMETER Help
Show usage information and exit with code 0 without making any changes.

.EXAMPLE
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\deploy\windows\install-tasks.ps1 -PublicHost my-pc.tailnet-name.ts.net
#>
param(
    [string]$PublicHost,
    [string]$ConfDir,
    [string]$BridgePort,
    [string]$ProxyPort,
    [string]$AdminPort,
    [string]$ChildCmd,
    [switch]$NoStart,
    [switch]$SkipAcl,
    [switch]$Help
)

$ErrorActionPreference = "Stop"

function Show-Usage {
    Write-Host @"
Usage: .\deploy\windows\install-tasks.ps1 -PublicHost <host> [options]

Install or upgrade GeminiWebMCP Windows Scheduled Tasks (bridge, proxy, and local admin GUI).
Preserves existing <conf-dir>\mcp_servers.json and merges custom overrides in <conf-dir>\env.

Options:
  -PublicHost <host>     Public HTTPS hostname without scheme (required unless -Help)
  -ConfDir <path>        Config directory (default: %USERPROFILE%\.config\mcp-auth-proxy)
  -BridgePort <port>     Bridge localhost port 1-65535 (default: 8010, or existing env value)
  -ProxyPort <port>      Proxy localhost port 1-65535 (default: 8020, or existing env value)
  -AdminPort <port>      Admin GUI localhost port 1-65535 (default: 8030, or existing env value)
  -ChildCmd <cmd>        Custom stdio MCP command (sets MCP_CHILD_CMD in env)
  -NoStart               Install files and Scheduled Tasks without starting services
  -SkipAcl               Skip icacls ACL tightening on config dir and secret/env files
  -Help                  Show this help message and exit 0

Example:
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\deploy\windows\install-tasks.ps1 -PublicHost my-pc.tailnet-name.ts.net
"@
}

if ($Help) {
    Show-Usage
    exit 0
}

if ([string]::IsNullOrWhiteSpace($PublicHost)) {
    Show-Usage
    throw "PublicHost is required and cannot be empty or whitespace."
}
$PublicHost = $PublicHost.Trim()
if ($PublicHost -match '^(?i)https?://') {
    throw "PublicHost must be a hostname without http:// or https:// scheme (got '$PublicHost')."
}
if ($PublicHost -match '[\s/]') {
    throw "PublicHost must not contain whitespace or '/' (got '$PublicHost')."
}

function Assert-ValidPort {
    param(
        [string]$Label,
        [string]$Value
    )
    if ([string]::IsNullOrEmpty($Value)) { return }
    if ($Value -notmatch '^\d+$') {
        throw "$Label must be an integer between 1 and 65535 (got '$Value')."
    }
    $num = [int]$Value
    if ($num -lt 1 -or $num -gt 65535) {
        throw "$Label must be an integer between 1 and 65535 (got '$Value')."
    }
}

Assert-ValidPort -Label "-BridgePort" -Value $BridgePort
Assert-ValidPort -Label "-ProxyPort" -Value $ProxyPort
Assert-ValidPort -Label "-AdminPort" -Value $AdminPort

function Normalize-ConfDirPath {
    param([string]$Path)
    $p = $Path.Trim()
    if ($p -match '[\r\n]') {
        throw "-ConfDir must not contain newline characters."
    }
    if ($p -eq '~') {
        $p = $HOME
    } elseif ($p.StartsWith('~/') -or $p.StartsWith('~\')) {
        $p = Join-Path $HOME $p.Substring(2)
    }
    if (-not [System.IO.Path]::IsPathRooted($p)) {
        $p = Join-Path $ExecutionContext.SessionState.Path.CurrentFileSystemLocation.ProviderPath $p
    }
    $full = [System.IO.Path]::GetFullPath($p)
    $root = [System.IO.Path]::GetPathRoot($full)
    if ($full.Length -gt $root.Length) {
        $full = $full.TrimEnd([char[]]@('\', '/'))
    }
    return $full
}

$RepoDir = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$ServiceDir = Join-Path $HOME "services\mcp-auth-proxy"
$DefaultConfDir = Join-Path $HOME ".config\mcp-auth-proxy"
if (-not [string]::IsNullOrWhiteSpace($ConfDir)) {
    $ConfDir = Normalize-ConfDirPath -Path $ConfDir
} elseif (-not [string]::IsNullOrWhiteSpace($env:MCP_PROXY_CONF)) {
    $ConfDir = Normalize-ConfDirPath -Path $env:MCP_PROXY_CONF
} else {
    $ConfDir = Normalize-ConfDirPath -Path $DefaultConfDir
}
$EnvFile = Join-Path $ConfDir "env"
$RegistryFile = Join-Path $ConfDir "mcp_servers.json"
$ChildCmdSet = $PSBoundParameters.ContainsKey("ChildCmd")

function Read-EnvFileMap {
    param([string]$Path)
    $map = @{}
    if (-not (Test-Path $Path)) { return $map }
    foreach ($raw in Get-Content -Path $Path -Encoding UTF8) {
        $line = $raw.Trim()
        if ([string]::IsNullOrEmpty($line) -or $line.StartsWith("#")) { continue }
        if ($line.StartsWith("export ")) { $line = $line.Substring(7).TrimStart() }
        $idx = $line.IndexOf("=")
        if ($idx -le 0) { continue }
        $k = $line.Substring(0, $idx).Trim()
        $v = $line.Substring($idx + 1).Trim()
        if ($v.Length -ge 2 -and (($v.StartsWith('"') -and $v.EndsWith('"')) -or ($v.StartsWith("'") -and $v.EndsWith("'")))) {
            $q = $v[0]
            $v = $v.Substring(1, $v.Length - 2)
            if ($q -eq '"') {
                $v = [Regex]::Replace($v, '\\(["\\])', '$1')
            }
        }
        if ($k) { $map[$k] = $v }
    }
    return $map
}

function Format-EnvValue {
    param([string]$Value)
    if ([string]::IsNullOrEmpty($Value) -or ($Value -match '[\s#"''\\$]')) {
        $escaped = $Value.Replace('\', '\\').Replace('"', '\"')
        return '"' + $escaped + '"'
    }
    return $Value
}

function Merge-EnvFile {
    param(
        [string]$Path,
        [hashtable]$Updates
    )
    $existingLines = @()
    if (Test-Path $Path) {
        $existingLines = @(Get-Content -Path $Path -Encoding UTF8)
    }
    $seen = New-Object 'System.Collections.Generic.HashSet[string]'
    $outLines = New-Object 'System.Collections.Generic.List[string]'
    foreach ($raw in $existingLines) {
        $trimmed = $raw.Trim()
        if ([string]::IsNullOrEmpty($trimmed) -or $trimmed.StartsWith("#")) {
            $outLines.Add($raw)
            continue
        }
        $candidate = if ($trimmed.StartsWith("export ")) { $trimmed.Substring(7).TrimStart() } else { $trimmed }
        $idx = $candidate.IndexOf("=")
        if ($idx -gt 0) {
            $k = $candidate.Substring(0, $idx).Trim()
            if ($Updates.ContainsKey($k)) {
                if ($seen.Add($k)) {
                    $outLines.Add("$k=$(Format-EnvValue $Updates[$k])")
                }
                continue
            }
        }
        $outLines.Add($raw)
    }
    if ($existingLines.Count -eq 0) {
        $outLines.Add("# GeminiWebMCP service environment overrides (managed safely across upgrades)")
    }
    foreach ($k in ($Updates.Keys | Sort-Object)) {
        if ($seen.Add($k)) {
            $outLines.Add("$k=$(Format-EnvValue $Updates[$k])")
        }
    }
    $content = ($outLines -join "`n") + "`n"
    [System.IO.File]::WriteAllText($Path, $content, [System.Text.UTF8Encoding]::new($false))
}

function Test-Python39Plus {
    param([string]$ExePath, [string[]]$PrefixArgs = @())
    if (-not $ExePath -or -not (Test-Path $ExePath)) { return $false }
    try {
        & $ExePath @PrefixArgs -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 9) else 1)" 2>$null | Out-Null
        return ($LASTEXITCODE -eq 0)
    } catch {
        return $false
    }
}

function Resolve-PythonwExe {
    $pyLauncher = Get-Command py -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($pyLauncher) {
        $resolved = (& $pyLauncher.Source -3 -c "import os, sys; raise SystemExit(0 if sys.version_info >= (3, 9) else 1)" 2>$null)
        if ($LASTEXITCODE -eq 0) {
            $pywPath = (& $pyLauncher.Source -3 -c "import os, sys; print(os.path.join(os.path.dirname(sys.executable), 'pythonw.exe'))" 2>$null | Select-Object -First 1)
            if ($pywPath) {
                $trimmed = $pywPath.Trim()
                if (($trimmed -notlike "*\WindowsApps\*") -and (Test-Path $trimmed)) {
                    return $trimmed
                }
            }
        }
    }
    $pyBins = @(
        Get-Command python -All -CommandType Application -ErrorAction SilentlyContinue |
            Where-Object { $_.Source -notlike "*\WindowsApps\*" }
    )
    foreach ($pyBin in $pyBins) {
        if (Test-Python39Plus -ExePath $pyBin.Source) {
            $candidate = Join-Path (Split-Path -Parent $pyBin.Source) "pythonw.exe"
            if (Test-Path $candidate) {
                return $candidate
            }
        }
    }
    return $null
}

function Resolve-PythonExe {
    $pyLauncher = Get-Command py -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($pyLauncher -and (Test-Python39Plus -ExePath $pyLauncher.Source -PrefixArgs @("-3"))) {
        $resolved = (& $pyLauncher.Source -3 -c "import sys; print(sys.executable)" 2>$null | Select-Object -First 1)
        if ($resolved -and (Test-Path $resolved.Trim())) {
            return $resolved.Trim()
        }
    }
    $pyBins = @(
        Get-Command python -All -CommandType Application -ErrorAction SilentlyContinue |
            Where-Object { $_.Source -notlike "*\WindowsApps\*" }
    )
    foreach ($pyBin in $pyBins) {
        if (Test-Python39Plus -ExePath $pyBin.Source) {
            return $pyBin.Source
        }
    }
    return $null
}

function Test-IsNodeCommand {
    param([string]$Cmd)
    if ([string]::IsNullOrWhiteSpace($Cmd)) { return $false }
    $base = [System.IO.Path]::GetFileName($Cmd.Trim().Trim('"', "'")).ToLowerInvariant()
    return ($base -in @("node", "node.exe", "npx", "npx.cmd", "npm", "npm.cmd"))
}

function Sync-SrcTree {
    param(
        [Parameter(Mandatory = $true)]
        [string]$SourceDir,
        [Parameter(Mandatory = $true)]
        [string]$DestinationDir,
        [string[]]$PreserveFiles = @()
    )
    $srcRoot = [System.IO.Path]::GetFullPath($SourceDir).TrimEnd('\', '/')
    $dstRoot = [System.IO.Path]::GetFullPath($DestinationDir).TrimEnd('\', '/')
    if (-not (Test-Path -LiteralPath $srcRoot -PathType Container)) {
        throw "Source directory not found: $srcRoot"
    }
    New-Item -ItemType Directory -Force -Path $dstRoot | Out-Null

    $preserveSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($pf in $PreserveFiles) {
        [void]$preserveSet.Add($pf)
    }

    $desiredDirs = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $desiredFiles = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

    $srcItems = @(Get-ChildItem -LiteralPath $srcRoot -Recurse -Force -ErrorAction Stop)
    foreach ($item in $srcItems) {
        if (-not $item) { continue }
        $rel = $item.FullName.Substring($srcRoot.Length).TrimStart('\', '/')
        $parts = $rel -split '[\\/]'
        if ($parts -contains '__pycache__') { continue }
        if ($item.PSIsContainer) {
            [void]$desiredDirs.Add($rel)
        } else {
            if ($item.Extension -in @('.pyc', '.pyo')) { continue }
            [void]$desiredFiles.Add($rel)
        }
    }

    $dstItems = @(Get-ChildItem -LiteralPath $dstRoot -Recurse -Force -ErrorAction SilentlyContinue)
    foreach ($item in ($dstItems | Where-Object { $_ -and -not $_.PSIsContainer })) {
        $rel = $item.FullName.Substring($dstRoot.Length).TrimStart('\', '/')
        if ($preserveSet.Contains($rel)) { continue }
        $parts = $rel -split '[\\/]'
        if (($parts -contains '__pycache__') -or ($item.Extension -in @('.pyc', '.pyo')) -or (-not $desiredFiles.Contains($rel))) {
            Remove-Item -LiteralPath $item.FullName -Force -ErrorAction Stop
        }
    }
    foreach ($item in ($dstItems | Where-Object { $_ -and $_.PSIsContainer } | Sort-Object { $_.FullName.Length } -Descending)) {
        $rel = $item.FullName.Substring($dstRoot.Length).TrimStart('\', '/')
        $parts = $rel -split '[\\/]'
        if (($parts -contains '__pycache__') -or (-not $desiredDirs.Contains($rel))) {
            if (Test-Path -LiteralPath $item.FullName) {
                Remove-Item -LiteralPath $item.FullName -Recurse -Force -ErrorAction Stop
            }
        }
    }

    foreach ($relDir in ($desiredDirs | Sort-Object)) {
        $targetDir = Join-Path $dstRoot $relDir
        if (-not (Test-Path -LiteralPath $targetDir -PathType Container)) {
            New-Item -ItemType Directory -Force -Path $targetDir | Out-Null
        }
    }
    foreach ($relFile in ($desiredFiles | Sort-Object)) {
        $srcFile = Join-Path $srcRoot $relFile
        $dstFile = Join-Path $dstRoot $relFile
        $dstParent = Split-Path -Parent $dstFile
        if (-not (Test-Path -LiteralPath $dstParent -PathType Container)) {
            New-Item -ItemType Directory -Force -Path $dstParent | Out-Null
        }
        Copy-Item -LiteralPath $srcFile -Destination $dstFile -Force
    }
}

# 1. Verify Python 3.9+
$PythonExe = Resolve-PythonExe
if (-not $PythonExe) {
    throw "Python 3.9+ not found in PATH or via 'py -3' (Microsoft Store WindowsApps stub is skipped). Install Python 3.9+ first."
}
$Pythonw = Resolve-PythonwExe

# 2. Verify Node.js 20+ and npx when MCP_CHILD_CMD is unset (and not skipped by mcp_servers.json)
$ExistingEnv = Read-EnvFileMap -Path $EnvFile
$EffectiveChildCmd = if ($ChildCmdSet) {
    $ChildCmd.Trim()
} elseif (-not [string]::IsNullOrWhiteSpace($env:MCP_CHILD_CMD)) {
    $env:MCP_CHILD_CMD.Trim()
} elseif ($ExistingEnv.ContainsKey("MCP_CHILD_CMD")) {
    $ExistingEnv["MCP_CHILD_CMD"].Trim()
} else {
    ""
}

$NodeRequirement = "require"
if (-not [string]::IsNullOrWhiteSpace($EffectiveChildCmd)) {
    $firstToken = ($EffectiveChildCmd -split '\s+')[0]
    if (-not (Test-IsNodeCommand $firstToken)) {
        $NodeRequirement = "skip"
    }
} elseif (Test-Path $RegistryFile) {
    $NodeRequirement = "warn_registry"
    try {
        $regObj = Get-Content -Path $RegistryFile -Raw -Encoding UTF8 | ConvertFrom-Json
        if ($regObj -and $regObj.servers) {
            $serverProps = @($regObj.servers.PSObject.Properties)
            $enabled = @()
            foreach ($sp in $serverProps) {
                $spec = $sp.Value
                $isEnabled = $true
                if ($null -ne $spec.enabled) { $isEnabled = [bool]$spec.enabled }
                if ($isEnabled) { $enabled += $spec }
            }
            if ($enabled.Count -gt 0) {
                $anyNode = $false
                foreach ($s in $enabled) {
                    if (Test-IsNodeCommand ([string]$s.command)) { $anyNode = $true; break }
                }
                if (-not $anyNode) {
                    $NodeRequirement = "skip"
                }
            }
        }
    } catch {
        $NodeRequirement = "warn_registry"
    }
}

if ($NodeRequirement -eq "require" -or $NodeRequirement -eq "warn_registry") {
    $nodeCmd = Get-Command node -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    $npxCmd = Get-Command npx -ErrorAction SilentlyContinue | Select-Object -First 1
    $nodeOk = $false
    $nodeMsg = "Node.js 20+ and npx were not found in PATH."
    if ($nodeCmd -and $npxCmd) {
        $nodeVer = (& $nodeCmd.Source -v 2>$null | Select-Object -First 1)
        if ($nodeVer -and $nodeVer.Trim() -match '^v(\d+)') {
            $major = [int]$Matches[1]
            if ($major -ge 20) {
                $nodeOk = $true
            } else {
                $nodeMsg = "Node.js 20+ is required for Desktop Commander (found $($nodeVer.Trim()))."
            }
        }
    }
    if (-not $nodeOk) {
        if ($NodeRequirement -eq "warn_registry") {
            Write-Warning "$nodeMsg Continuing because $RegistryFile exists."
        } else {
            throw "$nodeMsg Install Node.js 20+, or pass -ChildCmd (or set MCP_CHILD_CMD) for a non-Node MCP server."
        }
    }
}

# 3. Create directories and tighten ACLs using SID-based icacls
New-Item -ItemType Directory -Force -Path $ServiceDir | Out-Null
New-Item -ItemType Directory -Force -Path $ConfDir | Out-Null
$CurrentIdentity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
$CurrentUser = $CurrentIdentity.Name
$CurrentUserSid = $CurrentIdentity.User.Value

function Protect-ConfAcl {
    param(
        [string]$TargetDir,
        [string]$UserSid
    )
    & icacls $TargetDir /inheritance:r /grant:r "*${UserSid}:(OI)(CI)F" | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to tighten ACL on ${TargetDir} (icacls exit code $LASTEXITCODE). Re-run with -SkipAcl to bypass."
    }
    if (Get-ChildItem -Force -Path $TargetDir -ErrorAction SilentlyContinue | Select-Object -First 1) {
        & icacls "$TargetDir\*" /reset /T | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "Failed to reset inherited ACLs under ${TargetDir} (icacls exit code $LASTEXITCODE). Re-run with -SkipAcl to bypass."
        }
    }
    $secretFiles = @("env", "public_host", "owner_code", "bridge_token", "master_bearer", "cookie_secret", "store.json", "mcp_servers.json")
    foreach ($sf in $secretFiles) {
        $sfPath = Join-Path $TargetDir $sf
        if (Test-Path -LiteralPath $sfPath -PathType Leaf) {
            & icacls $sfPath /inheritance:r /grant:r "*${UserSid}:F" | Out-Null
            if ($LASTEXITCODE -ne 0) {
                throw "Failed to tighten ACL on ${sfPath} (icacls exit code $LASTEXITCODE). Re-run with -SkipAcl to bypass."
            }
        }
    }
}

if (-not $SkipAcl) {
    Protect-ConfAcl -TargetDir $ConfDir -UserSid $CurrentUserSid
}

# 4. Stop existing tasks and clean up service processes before upgrading
if (-not $NoStart) {
    foreach ($name in @("McpAdminGui", "McpAuthProxy", "DesktopCommanderBridge")) {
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
    Start-Sleep -Seconds 2
}

# 5. Copy runtime files and launchers
Sync-SrcTree -SourceDir (Join-Path $RepoDir "src") -DestinationDir $ServiceDir -PreserveFiles @("run-service.pyw", "start-bridge.ps1", "start-proxy.ps1", "start-admin.ps1")

Copy-Item -Force (Join-Path $PSScriptRoot "run-service.pyw") (Join-Path $ServiceDir "run-service.pyw")
Copy-Item -Force (Join-Path $PSScriptRoot "start-bridge.ps1") (Join-Path $ServiceDir "start-bridge.ps1")
Copy-Item -Force (Join-Path $PSScriptRoot "start-proxy.ps1") (Join-Path $ServiceDir "start-proxy.ps1")
Copy-Item -Force (Join-Path $PSScriptRoot "start-admin.ps1") (Join-Path $ServiceDir "start-admin.ps1")

if (Test-Path $RegistryFile) {
    Write-Host "Preserving existing multi-MCP registry: $RegistryFile"
}

# Preserve public_host fallback and merge custom key-value overrides in $ConfDir\env
[System.IO.File]::WriteAllText((Join-Path $ConfDir "public_host"), $PublicHost, [System.Text.UTF8Encoding]::new($false))
$EnvUpdates = @{
    "MCP_PUBLIC_HOST" = $PublicHost
    "MCP_PROXY_CONF"  = $ConfDir
}
if (-not [string]::IsNullOrEmpty($BridgePort)) {
    $EnvUpdates["MCP_BRIDGE_PORT"] = $BridgePort
    $EnvUpdates["MCP_UPSTREAM_PORT"] = $BridgePort
}
if (-not [string]::IsNullOrEmpty($ProxyPort)) {
    $EnvUpdates["MCP_PROXY_PORT"] = $ProxyPort
}
if (-not [string]::IsNullOrEmpty($AdminPort)) {
    $EnvUpdates["MCP_ADMIN_PORT"] = $AdminPort
}
if ($ChildCmdSet) {
    $EnvUpdates["MCP_CHILD_CMD"] = $ChildCmd
} elseif (-not [string]::IsNullOrWhiteSpace($env:MCP_CHILD_CMD)) {
    $EnvUpdates["MCP_CHILD_CMD"] = $env:MCP_CHILD_CMD.Trim()
}
Merge-EnvFile -Path $EnvFile -Updates $EnvUpdates
if (-not $SkipAcl) {
    Protect-ConfAcl -TargetDir $ConfDir -UserSid $CurrentUserSid
}
$MergedEnv = Read-EnvFileMap -Path $EnvFile
$EffBridgePort = if ($MergedEnv["MCP_BRIDGE_PORT"]) { $MergedEnv["MCP_BRIDGE_PORT"] } else { "8010" }
$EffProxyPort = if ($MergedEnv["MCP_PROXY_PORT"]) { $MergedEnv["MCP_PROXY_PORT"] } else { "8020" }
$EffAdminPort = if ($MergedEnv["MCP_ADMIN_PORT"]) { $MergedEnv["MCP_ADMIN_PORT"] } else { "8030" }

$LegacyVbs = Join-Path $ServiceDir "run-hidden.vbs"
if (Test-Path $LegacyVbs) {
    Remove-Item -Force $LegacyVbs -ErrorAction SilentlyContinue
}

# 6. Register Scheduled Tasks
$Trigger = New-ScheduledTaskTrigger -AtLogOn -User $CurrentUser
$Settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)

if ($Pythonw) {
    $Launcher = Join-Path $ServiceDir "run-service.pyw"
    $BridgeAction = New-ScheduledTaskAction -Execute $Pythonw -Argument "`"$Launcher`" bridge --env `"MCP_PROXY_CONF=$ConfDir`""
    $ProxyAction = New-ScheduledTaskAction -Execute $Pythonw -Argument "`"$Launcher`" proxy --env `"MCP_PROXY_CONF=$ConfDir`""
    $AdminAction = New-ScheduledTaskAction -Execute $Pythonw -Argument "`"$Launcher`" admin --env `"MCP_PROXY_CONF=$ConfDir`""
} else {
    $Pwsh = (Get-Command powershell.exe).Source
    $BridgeAction = New-ScheduledTaskAction -Execute $Pwsh -Argument "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$ServiceDir\start-bridge.ps1`" -ConfDir `"$ConfDir`""
    $ProxyAction = New-ScheduledTaskAction -Execute $Pwsh -Argument "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$ServiceDir\start-proxy.ps1`" -ConfDir `"$ConfDir`""
    $AdminAction = New-ScheduledTaskAction -Execute $Pwsh -Argument "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$ServiceDir\start-admin.ps1`" -ConfDir `"$ConfDir`""
}

Register-ScheduledTask -TaskName "DesktopCommanderBridge" -Action $BridgeAction -Trigger $Trigger -Settings $Settings -Force | Out-Null
Register-ScheduledTask -TaskName "McpAuthProxy" -Action $ProxyAction -Trigger $Trigger -Settings $Settings -Force | Out-Null
Register-ScheduledTask -TaskName "McpAdminGui" -Action $AdminAction -Trigger $Trigger -Settings $Settings -Force | Out-Null

# 7. Start tasks and verify health endpoints
if (-not $NoStart) {
    Start-ScheduledTask -TaskName "DesktopCommanderBridge"
    Start-Sleep -Seconds 2
    Start-ScheduledTask -TaskName "McpAuthProxy"
    Start-ScheduledTask -TaskName "McpAdminGui"

    $healthy = $false
    for ($i = 0; $i -lt 20; $i++) {
        try {
            $b = Invoke-WebRequest -Uri "http://127.0.0.1:${EffBridgePort}/healthz" -UseBasicParsing -TimeoutSec 2
            $p = Invoke-WebRequest -Uri "http://127.0.0.1:${EffProxyPort}/healthz" -UseBasicParsing -TimeoutSec 2
            $a = Invoke-WebRequest -Uri "http://127.0.0.1:${EffAdminPort}/api/auth/session" -UseBasicParsing -TimeoutSec 2
            if ($b.StatusCode -eq 200 -and $p.StatusCode -eq 200 -and $a.StatusCode -eq 200) {
                $healthy = $true
                break
            }
        } catch {
            Start-Sleep -Milliseconds 500
        }
    }
    if (-not $healthy) {
        Write-Warning "Services were started but health checks did not pass within 10s. Check $ConfDir\bridge.log, $ConfDir\proxy.log, and $ConfDir\admin.log."
    }
}

Write-Host "Installed Scheduled Tasks$(if (-not $NoStart) { ' and started' }):"
Write-Host "  - DesktopCommanderBridge (127.0.0.1:${EffBridgePort})"
Write-Host "  - McpAuthProxy           (127.0.0.1:${EffProxyPort}, MCP_PUBLIC_HOST=$PublicHost)"
Write-Host "  - McpAdminGui            (http://127.0.0.1:${EffAdminPort})"
Write-Host "Launcher: $(if ($Pythonw) { $Pythonw } else { 'powershell.exe' })"
Write-Host "Config & env: $EnvFile"
Write-Host "Proxy log: $ConfDir\proxy.log"

$PublicHostDisplay = if (-not [string]::IsNullOrWhiteSpace($PublicHost)) { $PublicHost } else { "<your-tailscale-host>" }
$OwnerCodeFile = Join-Path $ConfDir "owner_code"
$RegistryScript = Join-Path $ServiceDir "registry.py"
$NormConfDir = [System.IO.Path]::GetFullPath($ConfDir).TrimEnd([char[]]@('\', '/'))
$NormDefaultConfDir = [System.IO.Path]::GetFullPath($DefaultConfDir).TrimEnd([char[]]@('\', '/'))
$SnippetsConfArg = if (-not $NormConfDir.Equals($NormDefaultConfDir, [System.StringComparison]::OrdinalIgnoreCase)) {
    " --conf-dir `"$ConfDir`""
} else {
    ""
}
Write-Host ""
Write-Host "Next Steps:"
Write-Host "  1. Expose the proxy over HTTPS with Tailscale Funnel:"
Write-Host "       tailscale funnel --bg ${EffProxyPort}"
Write-Host "  2. Connect your MCP client to the public endpoint:"
Write-Host "       https://${PublicHostDisplay}/mcp"
Write-Host "  3. Open the local Admin GUI to manage servers and OAuth:"
Write-Host "       http://127.0.0.1:${EffAdminPort}"
Write-Host "     Sign in using the owner_code stored in: $OwnerCodeFile"
Write-Host "  4. Generate ready-to-paste client configs and smoke tests:"
Write-Host "       & `"$PythonExe`" `"$RegistryScript`" snippets${SnippetsConfArg}"

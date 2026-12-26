param(
    [string]$ConfDir
)

$ErrorActionPreference = "Stop"
# Expose Desktop Commander MCP on localhost only (127.0.0.1:8010) via the
# bounded-pool bridge (slot 0 warm, scales up on demand to MCP_CHILD_POOL_SIZE).
if ([string]::IsNullOrWhiteSpace($ConfDir)) {
    $ConfDir = if ($env:MCP_PROXY_CONF) { $env:MCP_PROXY_CONF } else { Join-Path $HOME ".config\mcp-auth-proxy" }
}
New-Item -ItemType Directory -Force -Path $ConfDir | Out-Null

# Load <MCP_PROXY_CONF>\env without overriding explicit process environment variables
$EnvFile = Join-Path $ConfDir "env"
if (Test-Path $EnvFile) {
    foreach ($raw in Get-Content -Path $EnvFile -Encoding UTF8) {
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
            if ($q -eq '"') { $v = [Regex]::Replace($v, '\\(["\\])', '$1') }
        }
        if ($k -and -not (Test-Path "Env:$k")) {
            Set-Item -Path "Env:$k" -Value $v
        }
    }
}

$env:PYTHONUNBUFFERED = "1"
$env:PYTHONUTF8 = "1"
$env:MCP_PROXY_CONF = $ConfDir
if (-not $env:MCP_BRIDGE_HOST) { $env:MCP_BRIDGE_HOST = "127.0.0.1" }
if (-not $env:MCP_BRIDGE_PORT) { $env:MCP_BRIDGE_PORT = "8010" }
if (-not $env:MCP_CHILD_POOL_SIZE) { $env:MCP_CHILD_POOL_SIZE = "8" }
if (-not $env:MCP_CHILD_IDLE_TTL) { $env:MCP_CHILD_IDLE_TTL = "300" }

$BridgePy = Join-Path $PSScriptRoot "bridge.py"
$LogFile = Join-Path $ConfDir "bridge.log"
if (-not $env:MCP_LOG_FILE) { $env:MCP_LOG_FILE = $LogFile }

# Prefer py launcher; resolve real python.exe (3.9+) so there is no py.exe hop and
# AssignProcessToJobObject runs well before bridge.py spawns desktop-commander.
$PyExe = $null
$CmdArgs = '"' + $BridgePy + '"'
$PyLauncher = Get-Command py -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
if ($PyLauncher) {
    & $PyLauncher.Source -3 -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 9) else 1)" 2>$null | Out-Null
    if ($LASTEXITCODE -eq 0) {
        $ResolvedPy = (& $PyLauncher.Source -3 -c "import sys; print(sys.executable)" 2>$null | Select-Object -First 1)
        if ($ResolvedPy -and (Test-Path $ResolvedPy.Trim())) {
            $PyExe = $ResolvedPy.Trim()
        } else {
            $PyExe = $PyLauncher.Source
            $CmdArgs = '-3 "' + $BridgePy + '"'
        }
    }
}
if (-not $PyExe) {
    $PyBins = @(
        Get-Command python -All -CommandType Application -ErrorAction SilentlyContinue |
            Where-Object { $_.Source -notlike "*\WindowsApps\*" }
    )
    foreach ($PyBin in $PyBins) {
        & $PyBin.Source -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 9) else 1)" 2>$null | Out-Null
        if ($LASTEXITCODE -eq 0) {
            $PyExe = $PyBin.Source
            break
        }
    }
}
if (-not $PyExe) {
    [Console]::Error.WriteLine("Python 3.9+ not found (Microsoft Store stub in WindowsApps was skipped).")
    exit 1
}

# Verify Node 20+ / npx only when MCP_CHILD_CMD is unset and mcp_servers.json is absent
$RegistryFile = Join-Path $ConfDir "mcp_servers.json"
if ([string]::IsNullOrWhiteSpace($env:MCP_CHILD_CMD) -and -not (Test-Path $RegistryFile)) {
    $nodeCmd = Get-Command node -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    $npxCmd = Get-Command npx -ErrorAction SilentlyContinue | Select-Object -First 1
    $nodeOk = $false
    if ($nodeCmd -and $npxCmd) {
        $nodeVer = (& $nodeCmd.Source -v 2>$null | Select-Object -First 1)
        if ($nodeVer -and $nodeVer.Trim() -match '^v(\d+)' -and [int]$Matches[1] -ge 20) {
            $nodeOk = $true
        }
    }
    if (-not $nodeOk) {
        [Console]::Error.WriteLine("Node.js 20+ and npx are required when MCP_CHILD_CMD and mcp_servers.json are unset.")
        exit 1
    }
}

# Bind the Python process tree to a Win32 Job Object with KILL_ON_JOB_CLOSE
# using CREATE_SUSPENDED | CREATE_NO_WINDOW so AssignProcessToJobObject runs
# before the child executes a single instruction (no startup race, fail-closed).
if (-not ("McpJobObjectV2" -as [type])) {
    Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;

public static class McpJobObjectV2 {
    [StructLayout(LayoutKind.Sequential)]
    public struct JOBOBJECT_BASIC_LIMIT_INFORMATION {
        public Int64 PerProcessUserTimeLimit;
        public Int64 PerJobUserTimeLimit;
        public UInt32 LimitFlags;
        public UIntPtr MinimumWorkingSetSize;
        public UIntPtr MaximumWorkingSetSize;
        public UInt32 ActiveProcessLimit;
        public UIntPtr Affinity;
        public UInt32 PriorityClass;
        public UInt32 SchedulingClass;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct IO_COUNTERS {
        public UInt64 ReadOperationCount;
        public UInt64 WriteOperationCount;
        public UInt64 OtherOperationCount;
        public UInt64 ReadTransferCount;
        public UInt64 WriteTransferCount;
        public UInt64 OtherTransferCount;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION {
        public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation;
        public IO_COUNTERS IoInfo;
        public UIntPtr ProcessMemoryLimit;
        public UIntPtr JobMemoryLimit;
        public UIntPtr PeakProcessMemoryUsed;
        public UIntPtr PeakJobMemoryUsed;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct STARTUPINFO {
        public UInt32 cb;
        public string lpReserved;
        public string lpDesktop;
        public string lpTitle;
        public UInt32 dwX;
        public UInt32 dwY;
        public UInt32 dwXSize;
        public UInt32 dwYSize;
        public UInt32 dwXCountChars;
        public UInt32 dwYCountChars;
        public UInt32 dwFillAttribute;
        public UInt32 dwFlags;
        public UInt16 wShowWindow;
        public UInt16 cbReserved2;
        public IntPtr lpReserved2;
        public IntPtr hStdInput;
        public IntPtr hStdOutput;
        public IntPtr hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct PROCESS_INFORMATION {
        public IntPtr hProcess;
        public IntPtr hThread;
        public UInt32 dwProcessId;
        public UInt32 dwThreadId;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern IntPtr CreateJobObject(IntPtr lpJobAttributes, string lpName);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool SetInformationJobObject(IntPtr hJob, int infoType, ref JOBOBJECT_EXTENDED_LIMIT_INFORMATION lpJobObjectInfo, uint cbJobObjectInfoLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool AssignProcessToJobObject(IntPtr hJob, IntPtr hProcess);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern bool CreateProcess(
        string lpApplicationName,
        System.Text.StringBuilder lpCommandLine,
        IntPtr lpProcessAttributes,
        IntPtr lpThreadAttributes,
        bool bInheritHandles,
        UInt32 dwCreationFlags,
        IntPtr lpEnvironment,
        string lpCurrentDirectory,
        ref STARTUPINFO lpStartupInfo,
        out PROCESS_INFORMATION lpProcessInformation);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern UInt32 ResumeThread(IntPtr hThread);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern UInt32 WaitForSingleObject(IntPtr hHandle, UInt32 dwMilliseconds);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool GetExitCodeProcess(IntPtr hProcess, out UInt32 lpExitCode);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool TerminateProcess(IntPtr hProcess, UInt32 uExitCode);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool CloseHandle(IntPtr hObject);

    public static int RunInJob(string commandLine) {
        IntPtr job = CreateJobObject(IntPtr.Zero, null);
        if (job == IntPtr.Zero) throw new InvalidOperationException("CreateJobObject failed: " + Marshal.GetLastWin32Error());
        var info = new JOBOBJECT_EXTENDED_LIMIT_INFORMATION();
        info.BasicLimitInformation.LimitFlags = 0x00002000; // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        uint len = (uint)Marshal.SizeOf(typeof(JOBOBJECT_EXTENDED_LIMIT_INFORMATION));
        if (!SetInformationJobObject(job, 9, ref info, len)) {
            int err = Marshal.GetLastWin32Error();
            CloseHandle(job);
            throw new InvalidOperationException("SetInformationJobObject failed: " + err);
        }

        var si = new STARTUPINFO();
        si.cb = (uint)Marshal.SizeOf(typeof(STARTUPINFO));
        PROCESS_INFORMATION pi;
        var cmdBuf = new System.Text.StringBuilder(commandLine);
        const UInt32 CREATE_SUSPENDED = 0x00000004;
        const UInt32 CREATE_NO_WINDOW = 0x08000000;
        if (!CreateProcess(null, cmdBuf, IntPtr.Zero, IntPtr.Zero, false, CREATE_SUSPENDED | CREATE_NO_WINDOW, IntPtr.Zero, null, ref si, out pi)) {
            int err = Marshal.GetLastWin32Error();
            CloseHandle(job);
            throw new InvalidOperationException("CreateProcess failed: " + err);
        }
        try {
            if (!AssignProcessToJobObject(job, pi.hProcess)) {
                int err = Marshal.GetLastWin32Error();
                TerminateProcess(pi.hProcess, 1);
                throw new InvalidOperationException("AssignProcessToJobObject failed: " + err);
            }
            if (ResumeThread(pi.hThread) == 0xFFFFFFFF) {
                int err = Marshal.GetLastWin32Error();
                TerminateProcess(pi.hProcess, 1);
                throw new InvalidOperationException("ResumeThread failed: " + err);
            }
            WaitForSingleObject(pi.hProcess, 0xFFFFFFFF);
            UInt32 exitCode = 1;
            if (!GetExitCodeProcess(pi.hProcess, out exitCode)) return 1;
            return unchecked((int)exitCode);
        } finally {
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            CloseHandle(job);
        }
    }
}
"@
}

$FullCmdLine = '"' + $PyExe + '" ' + $CmdArgs
exit ([McpJobObjectV2]::RunInJob($FullCmdLine))

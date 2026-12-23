param(
    [switch]$SkipComponentBuild,
    [switch]$Force,
    [string]$Python,
    # 'Fastest' cuts archive time roughly in half at the cost of a larger zip;
    # pass -ZipCompressionLevel Optimal for the smallest artifact.
    [ValidateSet('Optimal', 'Fastest')]
    [string]$ZipCompressionLevel = 'Fastest'
)

$ErrorActionPreference = 'Stop'
# 关闭 PowerShell 进度条：Remove-Item 递归删除大目录时会绘制
# "已删除 x/y 的文件 [a MB/b GB (c MB/秒)]" 的进度条，长行在窄终端里会折行，
# 把结尾的 ] 挤到下一行，看起来像脚本多输出了一行。静默后日志只剩阶段行。
$ProgressPreference = 'SilentlyContinue'

# Keep Windows PowerShell 5.1 and native build tools on the same UTF-8 channel.
$utf8 = [System.Text.UTF8Encoding]::new($false)
[Console]::InputEncoding = $utf8
[Console]::OutputEncoding = $utf8
$OutputEncoding = $utf8

function Add-ProcessJvmOptions([string]$Name, [string[]]$Options) {
    $existing = [Environment]::GetEnvironmentVariable($Name, 'Process')
    $parts = @()
    if (-not [string]::IsNullOrWhiteSpace($existing)) { $parts += $existing.Trim() }
    foreach ($option in $Options) {
        if ($existing -notlike "*$option*") { $parts += $option }
    }
    [Environment]::SetEnvironmentVariable($Name, ($parts -join ' '), 'Process')
}

Add-ProcessJvmOptions 'MAVEN_OPTS' @(
    '-Dfile.encoding=UTF-8',
    '-Dsun.stdout.encoding=UTF-8',
    '-Dsun.stderr.encoding=UTF-8'
)

# 确保 Electron 及打包工具依赖走国内官方同步镜像，避免 GitHub 504 超时并保持完整哈希校验
if (-not $env:ELECTRON_MIRROR) {
    $env:ELECTRON_MIRROR = 'https://npmmirror.com/mirrors/electron/'
}
if (-not $env:ELECTRON_BUILDER_BINARIES_MIRROR) {
    $env:ELECTRON_BUILDER_BINARIES_MIRROR = 'https://npmmirror.com/mirrors/electron-builder-binaries/'
}

$workspace = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$backend = Join-Path $workspace 'security-toolbox-server'
$frontend = Join-Path $workspace 'security-toolbox-web'
$aiRuntime = Join-Path $workspace 'ai-runtime'
$releaseRoot = Join-Path $frontend 'desktop-release'
$maven = (Get-Command mvn -ErrorAction Stop).Source
$npmCommand = Get-Command npm.cmd -ErrorAction SilentlyContinue
if (-not $npmCommand) { $npmCommand = Get-Command npm -ErrorAction Stop }
$staging = $null
$resolvedReleaseRoot = $null
$releaseSucceeded = $false

# Build date/time record: keeps an auditable timestamp of this packaging run and
# writes it into the packaged app so each release artifact is traceable.
$releaseStartedAt = Get-Date
Write-Host ("Release run started at {0}." -f $releaseStartedAt.ToString('yyyy-MM-dd HH:mm:ss')) -ForegroundColor DarkGray

# 读取指定进程的当前工作目录（CWD），用于识别“可执行文件不在 release 目录、但工作目录锁住 release 目录”的进程
# （例如旧版桌面端通过 pg_ctl 启动的 cmd.exe 托管 PostgreSQL 包装进程）。
function Get-ProcessCurrentDirectory([int]$processId) {
    if ([IntPtr]::Size -ne 8) { return $null }
    if (-not ('ReleaseProcessCwdProbe' -as [type])) {
        Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;

public static class ReleaseProcessCwdProbe {
    [StructLayout(LayoutKind.Sequential)]
    struct PROCESS_BASIC_INFORMATION {
        public IntPtr Reserved1;
        public IntPtr PebBaseAddress;
        public IntPtr Reserved2_0;
        public IntPtr Reserved2_1;
        public IntPtr UniqueProcessId;
        public IntPtr Reserved3;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, int dwProcessId);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool CloseHandle(IntPtr hObject);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool ReadProcessMemory(IntPtr hProcess, IntPtr lpBaseAddress, byte[] lpBuffer, int dwSize, out IntPtr lpNumberOfBytesRead);
    [DllImport("ntdll.dll")]
    static extern int NtQueryInformationProcess(IntPtr processHandle, int processInformationClass, ref PROCESS_BASIC_INFORMATION processInformation, int processInformationLength, out int returnLength);

    public static string GetCwd(int pid) {
        IntPtr handle = OpenProcess(0x0410, false, pid);
        if (handle == IntPtr.Zero) return null;
        try {
            var pbi = new PROCESS_BASIC_INFORMATION();
            int returnedLength;
            if (NtQueryInformationProcess(handle, 0, ref pbi, Marshal.SizeOf(pbi), out returnedLength) != 0) return null;
            if (pbi.PebBaseAddress == IntPtr.Zero) return null;
            byte[] ptrBuf = new byte[8];
            IntPtr bytesRead;
            if (!ReadProcessMemory(handle, IntPtr.Add(pbi.PebBaseAddress, 0x20), ptrBuf, 8, out bytesRead)) return null;
            IntPtr procParams = new IntPtr(BitConverter.ToInt64(ptrBuf, 0));
            if (procParams == IntPtr.Zero) return null;
            byte[] usBuf = new byte[16];
            if (!ReadProcessMemory(handle, IntPtr.Add(procParams, 0x38), usBuf, 16, out bytesRead)) return null;
            ushort strLen = BitConverter.ToUInt16(usBuf, 0);
            IntPtr strPtr = new IntPtr(BitConverter.ToInt64(usBuf, 8));
            if (strLen == 0 || strPtr == IntPtr.Zero) return null;
            byte[] strBuf = new byte[strLen];
            if (!ReadProcessMemory(handle, strPtr, strBuf, strLen, out bytesRead)) return null;
            return System.Text.Encoding.Unicode.GetString(strBuf);
        } catch {
            return null;
        } finally {
            CloseHandle(handle);
        }
    }
}
"@
    }
    try {
        return ConvertTo-NormalizedPath ([ReleaseProcessCwdProbe]::GetCwd($processId))
    } catch {
        return $null
    }
}

function Test-PathUnderDirectory([string]$candidatePath, [string]$directoryPath) {
    if (-not $candidatePath -or -not $directoryPath) { return $false }
    $normalizedCandidate = ConvertTo-NormalizedPath $candidatePath
    $normalizedDir = ConvertTo-NormalizedPath $directoryPath
    if (-not $normalizedCandidate -or -not $normalizedDir) { return $false }
    return $normalizedCandidate.Equals($normalizedDir, [StringComparison]::OrdinalIgnoreCase) -or
        $normalizedCandidate.StartsWith($normalizedDir + '\', [StringComparison]::OrdinalIgnoreCase)
}

function Write-LockingDirectoryProcessDiagnostics([string]$targetPath) {
    if (-not (Get-Command Get-CimInstance -ErrorAction SilentlyContinue)) { return }
    $normalizedTarget = ConvertTo-NormalizedPath $targetPath
    if (-not $normalizedTarget) { return }
    $holders = @()
    foreach ($proc in (Get-CimInstance Win32_Process -Property ProcessId, Name, ExecutablePath, CommandLine -ErrorAction SilentlyContinue)) {
        $cwd = Get-ProcessCurrentDirectory ([int]$proc.ProcessId)
        if (Test-PathUnderDirectory $cwd $normalizedTarget) {
            $holders += [PSCustomObject]@{
                ProcessId   = [int]$proc.ProcessId
                Name        = [string]$proc.Name
                Cwd         = $cwd
                CommandLine = [string]$proc.CommandLine
            }
        }
    }
    if ($holders.Count -gt 0) {
        Write-Host "Processes holding a working-directory handle under '$normalizedTarget':" -ForegroundColor Yellow
        foreach ($holder in $holders) {
            Write-Host ("  PID {0} ({1}) CWD={2}" -f $holder.ProcessId, $holder.Name, $holder.Cwd) -ForegroundColor Yellow
            if ($holder.CommandLine) {
                Write-Host ("    CMD: {0}" -f $holder.CommandLine) -ForegroundColor DarkYellow
            }
        }
    }
}

# Windows Defender / 杀软偶尔会在刚写出的工具有限锁文件几秒（尤其 fscan 这类会被扫描的工具）。
# 对这类共享冲突做短暂重试，避免打包的"原子替换"阶段因瞬态文件锁而失败。
function Move-ItemRetry {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Destination,
        [int]$Attempts = 8,
        [int]$DelayMs = 500
    )
    for ($attempt = 1; $attempt -le $Attempts; $attempt++) {
        try {
            Move-Item -LiteralPath $Path -Destination $Destination -ErrorAction Stop
            return
        } catch {
            $sharing = ($_ -is [System.IO.IOException]) -or ($_.Exception -is [System.IO.IOException]) -or $_.Exception.Message -match 'being used by another process'
            if (-not $sharing -or $attempt -eq $Attempts) {
                if ($sharing) {
                    Write-LockingDirectoryProcessDiagnostics $Path
                }
                throw
            }
            Start-Sleep -Milliseconds $DelayMs
        }
    }
}

function Remove-ItemRetryable([string]$Path, [int]$Max = 8, [int]$DelayMs = 500) {
    for ($attempt = 1; $attempt -le $Max; $attempt++) {
        try {
            Remove-Item -LiteralPath $Path -Recurse -Force -ErrorAction Stop
            return
        } catch {
            $sharing = ($_ -is [System.IO.IOException]) -or ($_.Exception -is [System.IO.IOException]) -or $_.Exception.Message -match 'being used by another process'
            if (-not $sharing -or $attempt -eq $Max) { throw }
            Start-Sleep -Milliseconds $DelayMs
        }
    }
}

# ---------------------------------------------------------------------------
# 进程清理工具：在 mvn clean 前停掉一切占用本项目后端 jar 的进程。
# 这些函数定义在模块顶层，确保“后端构建阶段”之前即可调用（原先它们只在内层
# Electron 打包阶段才定义，导致 mvn clean 删除被占用 jar 时来不及先停进程）。
# ---------------------------------------------------------------------------

function ConvertTo-NormalizedPath([string]$value) {
    if ([string]::IsNullOrWhiteSpace($value)) { return $null }
    try {
        return [IO.Path]::GetFullPath($value.Trim().Trim('"')).TrimEnd('\')
    } catch {
        return $null
    }
}

function Test-WindowsProcessAlive([int]$processId) {
    return $null -ne (Get-CimInstance Win32_Process -Filter "ProcessId = $processId" -ErrorAction SilentlyContinue)
}

function Test-ToolboxServerJarProcess($process, [string]$projectRoot, [string]$releaseDirectory, [string[]]$knownJarPaths) {
    $executableName = [IO.Path]::GetFileName([string]$process.ExecutablePath)
    if ($executableName -notin @('java.exe', 'javaw.exe')) { return $false }
    $commandLine = [string]$process.CommandLine
    if ([string]::IsNullOrWhiteSpace($commandLine)) { return $false }
    $normalizedCommandLine = $commandLine.Replace('/', '\')
    $serverProjectRoot = (ConvertTo-NormalizedPath (Join-Path $projectRoot 'security-toolbox-server')).TrimEnd('\')
    foreach ($knownJarPath in $knownJarPaths) {
        if ($knownJarPath -and $normalizedCommandLine.IndexOf($knownJarPath.Replace('/', '\'), [StringComparison]::OrdinalIgnoreCase) -ge 0) {
            return $true
        }
    }

    $jarMatches = [regex]::Matches(
        $normalizedCommandLine,
        '(?i)"([^"\r\n]*security-toolbox-server[^"\r\n]*\.jar)"|(?<!\S)([^\s"\r\n]*security-toolbox-server[^\s"\r\n]*\.jar)(?!\S)'
    )
    foreach ($jarMatch in $jarMatches) {
        $jarPath = if ($jarMatch.Groups[1].Success) { $jarMatch.Groups[1].Value } else { $jarMatch.Groups[2].Value }
        if (-not [IO.Path]::IsPathRooted($jarPath)) {
            $workingDirectory = ConvertTo-NormalizedPath ([string]$process.WorkingDirectory)
            if (-not $workingDirectory) { continue }
            $jarPath = Join-Path $workingDirectory $jarPath
        }
        $normalizedJarPath = ConvertTo-NormalizedPath $jarPath
        if (-not $normalizedJarPath) { continue }
        $jarName = [IO.Path]::GetFileName($normalizedJarPath)
        $underProject = $normalizedJarPath.StartsWith($serverProjectRoot + '\', [StringComparison]::OrdinalIgnoreCase)
        $underRelease = $normalizedJarPath.StartsWith($releaseDirectory + '\', [StringComparison]::OrdinalIgnoreCase)
        if ($jarName -like 'security-toolbox-server*.jar' -and ($underProject -or $underRelease)) {
            return $true
        }
    }
    return $false
}

function Stop-ProcessTreeAndVerify([int]$processId, [string]$description) {
    $attempts = 0
    $taskkillOutput = @()
    do {
        $attempts++
        $previousErrorActionPreference = $ErrorActionPreference
        try {
            # A matching process can exit between CIM discovery and taskkill.
            # Capture that diagnostic and decide from the follow-up liveness check.
            $ErrorActionPreference = 'Continue'
            $taskkillOutput = @(& taskkill.exe /PID $processId /T /F 2>&1 | ForEach-Object { [string]$_ })
        } finally {
            $ErrorActionPreference = $previousErrorActionPreference
        }
        $deadline = [DateTime]::UtcNow.AddSeconds(3)
        do {
            if (-not (Test-WindowsProcessAlive $processId)) { break }
            Start-Sleep -Milliseconds 100
        } while ([DateTime]::UtcNow -lt $deadline)
    } while ((Test-WindowsProcessAlive $processId) -and $attempts -lt 2)

    $stillAlive = Test-WindowsProcessAlive $processId
    $output = ($taskkillOutput -join ' ').Trim()
    $context = "description=$description; pid=$processId; attempts=$attempts; alive=$stillAlive"
    if ($output) { $context += "; taskkill=$output" }
    if ($stillAlive) {
        throw "Unable to stop $description (PID $processId). $context"
    }
    Write-Host "Stopped $description (PID $processId); taskkill attempts: $attempts" -ForegroundColor DarkGray
}

# 结束所有仍占用本项目后端 jar 的 Java 进程，以及仍在运行的前一版桌面应用
# （桌面应用若存活，会把后端从 project target jar 重新拉起来，导致 mvn clean 时 jar 又被锁）。
function Stop-ServerJarAndReleaseProcesses {
    if (-not (Get-Command Get-CimInstance -ErrorAction SilentlyContinue)) { return }

    $projectRoot = (ConvertTo-NormalizedPath $workspace).TrimEnd('\')
    if (-not $projectRoot) { return }
    $releaseDirectoryRoot = ConvertTo-NormalizedPath $releaseRoot
    # 当前会话尚未生成新 staging 时，release 目录就是既有输出根。
    $releaseDirectory = if ($resolvedReleaseRoot) {
        (ConvertTo-NormalizedPath $resolvedReleaseRoot).TrimEnd('\')
    } elseif ($releaseDirectoryRoot) {
        $releaseDirectoryRoot
    } else {
        ''
    }
    $serverProjectRoot = Join-Path $projectRoot 'security-toolbox-server'
    $knownServerJarPaths = @(
        Get-ChildItem -LiteralPath (Join-Path $serverProjectRoot 'target') -Filter 'security-toolbox-server*.jar' -File -ErrorAction SilentlyContinue
        if ($releaseDirectory) {
            Get-ChildItem -LiteralPath (Join-Path $releaseDirectory 'win-unpacked\resources\server') -Filter 'security-toolbox-server*.jar' -File -ErrorAction SilentlyContinue
        }
    ) | ForEach-Object { ConvertTo-NormalizedPath $_.FullName }

    Write-Host 'Stopping running backend / desktop processes that could lock the server jar...' -ForegroundColor Cyan
    $runningProcesses = @(Get-CimInstance Win32_Process -Property ProcessId, ExecutablePath, CommandLine)

    # 1) 结束占用本项目 server jar 的 Java 进程（含 desktop 从 project 源码 jar 拉起的后端）。
    $runningProcesses | Where-Object {
        Test-ToolboxServerJarProcess $_ $projectRoot $releaseDirectory $knownServerJarPaths
    } | Sort-Object ProcessId -Unique | ForEach-Object {
        Stop-ProcessTreeAndVerify ([int]$_.ProcessId) 'security-toolbox-server Java process'
    }

    # 2) 结束仍在运行的桌面封装进程（Electron 外壳/AI runtime），避免它把后端再拉起来。
    #    重新读取进程表，因为上一趟可能只杀掉了其子 java。
    $remainingRelease = @(Get-CimInstance Win32_Process -Property ProcessId, ExecutablePath, CommandLine)
    $remainingRelease | Where-Object {
        $exePath = ConvertTo-NormalizedPath ([string]$_.ExecutablePath)
        $exePath -and $exePath.StartsWith($releaseDirectoryRoot + '\', [StringComparison]::OrdinalIgnoreCase)
    } | Sort-Object ProcessId -Unique | ForEach-Object {
        if (Test-WindowsProcessAlive ([int]$_.ProcessId)) {
            Stop-ProcessTreeAndVerify ([int]$_.ProcessId) 'desktop release process'
        }
    }

    # 3) 清理工作目录仍停留在 desktop-release 内的托管 PostgreSQL 包装进程（cmd.exe / postgres.exe）。
    #    历史版本通过 pg_ctl 启动时未指定 cwd，导致 cmd.exe 持有 win-unpacked 目录句柄而阻塞换目录。
    if ($releaseDirectoryRoot) {
        $afterRelease = @(Get-CimInstance Win32_Process -Property ProcessId, Name, ExecutablePath, CommandLine -ErrorAction SilentlyContinue)
        foreach ($proc in $afterRelease) {
            $procId = [int]$proc.ProcessId
            if ($procId -eq $PID) { continue }
            $cmdLine = [string]$proc.CommandLine
            if ([string]::IsNullOrWhiteSpace($cmdLine)) { continue }
            if ($cmdLine -notmatch '(?i)postgres\.exe' -or $cmdLine -notmatch '(?i)security-toolbox-desktop[\\/]postgresql-cluster') {
                continue
            }
            $cwd = Get-ProcessCurrentDirectory $procId
            if (-not (Test-PathUnderDirectory $cwd $releaseDirectoryRoot)) { continue }

            # 优先使用 pg_ctl stop -m fast 优雅停止集群，避免下次启动触发崩溃恢复。
            $pgMatch = [regex]::Match($cmdLine, '(?i)"([^"\r\n]*postgres\.exe)"|(?<!\S)([^\s"\r\n]*postgres\.exe)(?!\S)')
            $dataMatch = [regex]::Match($cmdLine, '(?i)-D\s+"([^"\r\n]+)"|-D\s+([^\s"\r\n]+)')
            if ($pgMatch.Success -and $dataMatch.Success) {
                $pgExe = if ($pgMatch.Groups[1].Success) { $pgMatch.Groups[1].Value } else { $pgMatch.Groups[2].Value }
                $pgDataDir = if ($dataMatch.Groups[1].Success) { $dataMatch.Groups[1].Value } else { $dataMatch.Groups[2].Value }
                $pgCtl = Join-Path (Split-Path -Parent (ConvertTo-NormalizedPath $pgExe)) 'pg_ctl.exe'
                if (Test-Path -LiteralPath $pgCtl -PathType Leaf) {
                    Write-Host "Stopping managed desktop PostgreSQL holding release directory (PID $procId)..." -ForegroundColor Cyan
                    $prevEap = $ErrorActionPreference
                    try {
                        $ErrorActionPreference = 'Continue'
                        & $pgCtl -D (ConvertTo-NormalizedPath $pgDataDir) stop -m fast 2>&1 | Out-Null
                    } finally {
                        $ErrorActionPreference = $prevEap
                    }
                    $deadline = [DateTime]::UtcNow.AddSeconds(10)
                    while ((Test-WindowsProcessAlive $procId) -and [DateTime]::UtcNow -lt $deadline) {
                        Start-Sleep -Milliseconds 150
                    }
                }
            }
            if (Test-WindowsProcessAlive $procId) {
                Stop-ProcessTreeAndVerify $procId 'managed desktop PostgreSQL wrapper holding release directory'
            } else {
                Write-Host "Gracefully stopped managed desktop PostgreSQL wrapper (PID $procId)." -ForegroundColor DarkGray
            }
        }
    }

    Start-Sleep -Milliseconds 500
}

# Helper to find the newest LastWriteTimeUtc among files/directories
function Get-NewestFileTimeUtc([string[]]$Paths, [string[]]$ExcludePatterns = @()) {
    $newest = [DateTime]::MinValue
    foreach ($path in $Paths) {
        if (-not (Test-Path -LiteralPath $path)) { continue }
        if (Test-Path -LiteralPath $path -PathType Leaf) {
            $item = Get-Item -LiteralPath $path
            if ($item.LastWriteTimeUtc -gt $newest) { $newest = $item.LastWriteTimeUtc }
        } else {
            $files = Get-ChildItem -LiteralPath $path -Recurse -File -ErrorAction SilentlyContinue
            foreach ($file in $files) {
                $skip = $false
                foreach ($pattern in $ExcludePatterns) {
                    if ($file.FullName -like "*$pattern*") { $skip = $true; break }
                }
                if (-not $skip -and $file.LastWriteTimeUtc -gt $newest) {
                    $newest = $file.LastWriteTimeUtc
                }
            }
        }
    }
    return $newest
}

# 精确检测 target/classes 里是否存在“孤儿” .class —— 即不能被当前任一 .java 源派生出来的
# 已编译输出。派生关系：一个 X.java 对应顶层类 X，以及 X$<内部/匿名类> 这组 .class。
# 只要存在无法匹配到任何当前源的 .class，则说明有被删除源文件残留的旧 class，需要 clean 重建。
# 该方法对单个/内部/匿名/枚举类都成立，无数量阈值、无误报、无漏检。
function Test-StaleBackendClasses([string]$BackendDir) {
    $classesRoot = Join-Path $BackendDir 'target\classes'
    $javaRoot = Join-Path $BackendDir 'src\main\java'
    if (-not (Test-Path -LiteralPath $classesRoot -PathType Container)) { return $false }
    if (-not (Test-Path -LiteralPath $javaRoot -PathType Container)) { return $false }

    # 0) 兜底——读取 Maven 上次编译记录的源码清单 inputFiles.lst。只要上次参与编译的一个
    #    .java 现在已不存在于源码树，就说明发生了“源文件删除/改名”，增量构建无法自行清理，
    #    必须强制 clean 重建。这是对数量/前缀判据之外更硬、无漏检的判定。
    $inputList = Join-Path $BackendDir (
        'target\maven-status\maven-compiler-plugin\compile\default-compile\inputFiles.lst'
    )
    if (Test-Path -LiteralPath $inputList -PathType Leaf) {
        foreach ($prevSourcePath in (Get-Content -LiteralPath $inputList -ErrorAction SilentlyContinue)) {
            $prevSourcePath = $prevSourcePath.Trim()
            if ([string]::IsNullOrWhiteSpace($prevSourcePath)) { continue }
            if ($prevSourcePath.EndsWith('.java', [System.StringComparison]::OrdinalIgnoreCase) -and
                -not (Test-Path -LiteralPath $prevSourcePath -PathType Leaf)) {
                # 上次编译过、现在却找不到的源文件 → 一定有删除残留
                return $true
            }
        }
    }

    # 1) 收集所有当前 .java 对应的“外层类相对路径”（去掉 .java 后缀、统一成反斜杠）。
    $prefixes = [System.Collections.Generic.List[string]]::new()
    Get-ChildItem -LiteralPath $javaRoot -Recurse -Filter *.java -File |
        ForEach-Object {
            $rel = $_.FullName.Substring($javaRoot.Length).TrimStart('\', '/')
            if ($rel.EndsWith('.java', [System.StringComparison]::OrdinalIgnoreCase)) {
                $prefixes.Add($rel.Substring(0, $rel.Length - 5).Replace('/', '\'))
            }
        }
    if ($prefixes.Count -eq 0) { return $false }

    # 2) 对每个 .class：若 相对路径(去 .class，统一反斜杠) 恰好等于某前缀(顶层类)，
    #    或以 “前缀 + '$'” 开头(内部/匿名类)，则视为当前源可派生；否则就是孤儿(被删源的残留)。
    $stale = $false
    Get-ChildItem -LiteralPath $classesRoot -Recurse -Filter *.class -File |
        ForEach-Object {
            $relNoExt = $_.FullName.Substring($classesRoot.Length).TrimStart('\', '/')
            $relNoExt = $relNoExt.Substring(0, $relNoExt.Length - 6).Replace('/', '\')
            $derived = $false
            foreach ($p in $prefixes) {
                if ($relNoExt -eq $p -or $relNoExt.StartsWith($p + '$')) {
                    $derived = $true
                    break
                }
            }
            if (-not $derived) { $stale = $true }
        }
    return $stale
}

# 生成“源码树签名”：对目录下所有排除项之外的文件，按 相对路径|长度|最后修改时间 排序拼接。
# 只要任一文件被新增/删除/改名/内容(大小)变化/时间变化，签名必然改变。这是前端/AI 这类
# 没有构建清单产物判断“源被删除”的兜底：旧签名(上次成功构建)与当前签名不一致，就重建。
function Get-SourceSignature([string]$Root, [string[]]$ExcludePatterns) {
    $lines = [System.Collections.Generic.List[string]]::new()
    Get-ChildItem -LiteralPath $Root -Recurse -File -ErrorAction SilentlyContinue |
        Where-Object {
            $skip = $false
            foreach ($pat in $ExcludePatterns) {
                if ($_.FullName -like "*$pat*") { $skip = $true; break }
            }
            -not $skip
        } |
        ForEach-Object {
            $rel = $_.FullName.Substring($Root.Length).TrimStart('\', '/').Replace('/', '\')
            $lines.Add(('{0}|{1}|{2}' -f $rel, $_.Length, $_.LastWriteTimeUtc.Ticks))
        }
    $lines.Sort()
    return ($lines -join "`n")
}

# 判断某产物是否需要根据源码状态重建：清单缺失 or 签名与上次成功构建记录的清单不一致。
# manifest 文件自身在 ExcludePatterns 里，避免被计入签名造成自循环。
function Test-ProduceNeedsRebuild(
    [string]$Root,
    [string]$ManifestPath,
    [string[]]$ExcludePatterns
) {
    if (-not (Test-Path -LiteralPath $ManifestPath -PathType Leaf)) { return $true }
    $last = Get-Content -LiteralPath $ManifestPath -Raw -ErrorAction SilentlyContinue
    if ([string]::IsNullOrWhiteSpace($last)) { return $true }
    return $last -ne (Get-SourceSignature $Root $ExcludePatterns)
}

# 在成功构建后写入/更新源码清单，供下一次增量判断使用。
function Write-SourceManifest([string]$Root, [string]$ManifestPath, [string[]]$ExcludePatterns) {
    $signature = Get-SourceSignature $Root $ExcludePatterns
    [IO.File]::WriteAllText($ManifestPath, $signature, [Text.UTF8Encoding]::new($false))
}

# Per-stage timing: each stage logs its own duration as it finishes, and a
# summary table with the total is printed at the end of a successful run.
$stageTimings = [System.Collections.Generic.List[pscustomobject]]::new()
$totalStopwatch = [System.Diagnostics.Stopwatch]::StartNew()

function Format-StageDuration([TimeSpan]$Duration) {
    if ($Duration.TotalMinutes -ge 1) {
        return ('{0}m {1:D2}s' -f [int]$Duration.TotalMinutes, $Duration.Seconds)
    }
    return ('{0:N1}s' -f $Duration.TotalSeconds)
}

function Start-Stage {
    return [System.Diagnostics.Stopwatch]::StartNew()
}

function Stop-Stage([string]$Name, [System.Diagnostics.Stopwatch]$Watch) {
    $Watch.Stop()
    $stageTimings.Add([pscustomobject]@{ Stage = $Name; Elapsed = $Watch.Elapsed })
    Write-Host ("{0} took {1}." -f $Name, (Format-StageDuration $Watch.Elapsed)) -ForegroundColor DarkGray
}

# 记录本次打包的开始/结束时间、总耗时与各阶段耗时，追加写入 JSONL 便于审计与对比。
function Write-ReleaseTimingRecord([bool]$Succeeded) {
    try {
        $logDir = Join-Path $workspace '.run\logs'
        New-Item -ItemType Directory -Force -Path $logDir | Out-Null
        $finishedAt = Get-Date
        $stages = @()
        if ($null -ne $stageTimings) {
            $stages = @($stageTimings | ForEach-Object {
                [ordered]@{ stage = [string]$_.Stage; seconds = [math]::Round($_.Elapsed.TotalSeconds, 1) }
            })
        }
        $record = [ordered]@{
            startedAt  = $releaseStartedAt.ToString('yyyy-MM-dd HH:mm:ss.fff zzz')
            finishedAt = $finishedAt.ToString('yyyy-MM-dd HH:mm:ss.fff zzz')
            elapsedSec = [math]::Round(($finishedAt - $releaseStartedAt).TotalSeconds, 1)
            succeeded  = $Succeeded
            stages     = $stages
        }
        $line = ($record | ConvertTo-Json -Depth 6 -Compress)
        Add-Content -LiteralPath (Join-Path $logDir 'package-desktop-release-timing.jsonl') -Value $line -Encoding UTF8
    } catch {
        Write-Host ("[WARN] 写入打包时间记录失败: {0}" -f $_.Exception.Message) -ForegroundColor Yellow
    }
}

if (-not $SkipComponentBuild) {
    # 1. AI Runtime delta check
    $aiBuiltExe = Join-Path $aiRuntime 'dist\security-toolbox-ai-runtime\security-toolbox-ai-runtime.exe'
    # Watch entire ai-runtime tree (covers app/**/*.py, spec, requirements, etc.) excluding build artefacts
    # 和构建产物自身(.manifest 用于记录上次成功构建的源码签名，必须排除以免自循环)。
    $aiExcludes = @('__pycache__', '.pytest_cache', 'build', 'dist', '.venv', 'venv', '.git',
        'tests/__pycache__', '.toolbox-build-manifest.json')
    $aiManifest = Join-Path $aiRuntime '.toolbox-build-manifest.json'
    $needAiBuild = $Force -or (-not (Test-Path -LiteralPath $aiBuiltExe -PathType Leaf)) `
        -or (Test-ProduceNeedsRebuild $aiRuntime $aiManifest $aiExcludes)

    $stageWatch = Start-Stage
    if ($needAiBuild) {
        Write-Host 'Building and validating local AI Runtime...' -ForegroundColor Cyan
        $aiBuildArguments = @{ SkipInstall = $true }
        if ($Python) { $aiBuildArguments.Python = $Python }
        & (Join-Path $aiRuntime 'build-windows.ps1') @aiBuildArguments
        if ($LASTEXITCODE -ne 0) { throw 'AI Runtime build failed.' }
        if (-not (Test-Path -LiteralPath $aiBuiltExe -PathType Leaf)) { throw 'AI Runtime executable was not produced.' }
        Write-SourceManifest $aiRuntime $aiManifest $aiExcludes
        Stop-Stage 'AI Runtime build' $stageWatch
    } else {
        Write-Host 'AI Runtime is up-to-date (reusing existing binary).' -ForegroundColor Green
        Stop-Stage 'AI Runtime build (cached)' $stageWatch
    }

    # 2. Spring Boot backend delta check - watch entire module excluding build output
    $backendJar = Join-Path $backend 'target\security-toolbox-server-1.0.0.jar'
    $backendSources = @((Join-Path $backend '.'))
    $needBackendBuild = $Force -or (-not (Test-Path -LiteralPath $backendJar -PathType Leaf))
    if (-not $needBackendBuild) {
        $backendJarTime = (Get-Item -LiteralPath $backendJar).LastWriteTimeUtc
        $backendSourceNewest = Get-NewestFileTimeUtc $backendSources @('target', '.git', '.idea', '.mvn/wrapper')
        if ($backendSourceNewest -gt $backendJarTime) {
            $needBackendBuild = $true
        }
        # 判断 target/classes 里是否有“孤儿 .class”（源文件被删除后残留的旧编译输出）。
        # 若存在，说明增量构建已把已删代码打进过 jar，必须 clean 重建。
        if (-not $needBackendBuild) {
            # Maven 增量打包在源文件被删除后，target/classes 仍会残留旧 .class（会把已删代码打进包）。
            # 不能用“class 数 > 源数×倍数”这种启发式（一个 .java 会生成顶层/内部/匿名多个 .class，
            # 这里 224 个源对应 392 个 class，必然误报）。改为精确判断：只要 target/classes 里存在
            # 一个不能由当前任一 .java 派生出来的 .class，就视为有删除残留，强制 clean 重建。
            if (Test-StaleBackendClasses $backend) {
                Write-Host 'Backend class output looks stale (orphaned classes from deleted sources), forcing clean build...' -ForegroundColor Yellow
                $needBackendBuild = $true
                $Force = $true
            }
        }
    }

    $stageWatch = Start-Stage
    if ($needBackendBuild) {
        # mvn clean 需要删除/重写 target 下的 jar。若运行中的后端或桌面应用占用了该文件，
        # clean 会直接失败（Windows 无法删除被占用文件）。这里在构建前先停掉相关进程。
        Stop-ServerJarAndReleaseProcesses
        Write-Host 'Building Spring Boot engine...' -ForegroundColor Cyan
        # Always use clean for correctness; -DskipTests keeps it fast (~8-12s vs 20s+ with tests)
        & $maven -B -ntp clean package -DskipTests -f (Join-Path $backend 'pom.xml')
        if ($LASTEXITCODE -ne 0) { throw 'Backend build failed.' }
        if (-not (Test-Path -LiteralPath $backendJar -PathType Leaf)) {
            throw 'Backend JAR was not produced by the build.'
        }
        Stop-Stage 'Spring Boot backend build' $stageWatch
    } else {
        Write-Host 'Spring Boot engine is up-to-date (reusing existing JAR).' -ForegroundColor Green
        Stop-Stage 'Spring Boot backend build (cached)' $stageWatch
    }
}
Push-Location $frontend
try {
    # 3. Vue renderer frontend delta check - watch entire web tree excluding build artefacts and deps
    $frontendDistIndex = Join-Path $frontend 'dist\index.html'
    $frontendExcludes = @('dist', 'node_modules', 'desktop-release', '.git', 'target', '.next', '.toolbox-build-manifest.json')
    $frontendManifest = Join-Path $frontend '.toolbox-build-manifest.json'
    $needFrontendBuild = $Force -or (-not (Test-Path -LiteralPath $frontendDistIndex -PathType Leaf))
    if (-not $needFrontendBuild) {
        # Verify that the existing dist is a desktop build (base './'), not a web build (base '/').
        # A web build contains href="/assets or src="/assets which fails under file:// in Electron (blank window).
        try {
            $indexContent = [IO.File]::ReadAllText($frontendDistIndex, [Text.Encoding]::UTF8)
            $isDesktopBase = $indexContent -match 'src="\./assets/' -or $indexContent -match 'href="\./assets/'
            $isWebBase = $indexContent -match 'src="/assets/' -or $indexContent -match 'href="/assets/'
            if ($isWebBase -and -not $isDesktopBase) {
                Write-Host 'Existing dist is a web build (base "/"), forcing desktop rebuild...' -ForegroundColor Yellow
                $needFrontendBuild = $true
            }
        } catch {
            $needFrontendBuild = $true
        }
    }
    if (-not $needFrontendBuild) {
        if (Test-ProduceNeedsRebuild $frontend $frontendManifest $frontendExcludes) {
            $needFrontendBuild = $true
        }
    }
    # The manifest records the sources of the last build; it cannot prove that the
    # dist on disk came from that build. A manual 'vite build' (web base), an
    # interrupted build or another process rewriting dist/ leaves them out of sync
    # while the gate above still reports "up to date". Require dist/index.html to
    # be newer than both the manifest and every renderer source.
    if (-not $needFrontendBuild) {
        $distWriteTime = (Get-Item -LiteralPath $frontendDistIndex).LastWriteTimeUtc
        if ((Test-Path -LiteralPath $frontendManifest -PathType Leaf) -and
            (Get-Item -LiteralPath $frontendManifest).LastWriteTimeUtc -gt $distWriteTime) {
            Write-Host 'Existing dist predates the build manifest, forcing desktop rebuild...' -ForegroundColor Yellow
            $needFrontendBuild = $true
        } elseif ((Get-NewestFileTimeUtc @($frontend) $frontendExcludes) -gt $distWriteTime) {
            Write-Host 'Existing dist is older than the newest renderer source, forcing desktop rebuild...' -ForegroundColor Yellow
            $needFrontendBuild = $true
        }
    }

    $stageWatch = Start-Stage
    if ($needFrontendBuild) {
        Write-Host 'Building Vue renderer (desktop mode)...' -ForegroundColor Cyan
        & $npmCommand.Source run build:desktop
        if ($LASTEXITCODE -ne 0) { throw 'Frontend build failed.' }
        Write-SourceManifest $frontend $frontendManifest $frontendExcludes
        Stop-Stage 'Vue renderer build' $stageWatch
    } else {
        Write-Host 'Vue renderer is up-to-date (reusing existing dist).' -ForegroundColor Green
        Stop-Stage 'Vue renderer build (cached)' $stageWatch
    }

    # Stage inside the release directory so electron-builder writes the
    # unpacked app exactly where it will ship, instead of building in %TEMP%
    # and copying the whole tree a second time.
    New-Item -ItemType Directory -Path $releaseRoot -Force | Out-Null
    $resolvedReleaseRoot = (Resolve-Path -LiteralPath $releaseRoot).Path.TrimEnd('\')
    if (-not $resolvedReleaseRoot.StartsWith($workspace, [StringComparison]::OrdinalIgnoreCase)) {
        throw "Release directory is outside the workspace: $resolvedReleaseRoot"
    }
    $staging = Join-Path $resolvedReleaseRoot ('.next-' + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $staging -Force | Out-Null

    $stageWatch = Start-Stage
    Write-Host 'Packaging Electron unpacked application...' -ForegroundColor Cyan
    & $npmCommand.Source exec -- electron-builder --dir "--config.directories.output=$staging"
    if ($LASTEXITCODE -ne 0) { throw 'Electron packaging failed.' }
    # electron-builder drops its debug log next to win-unpacked; it is not a release artifact.
    Remove-Item -LiteralPath (Join-Path $staging 'builder-debug.yml') -Force -ErrorAction SilentlyContinue

    $source = Join-Path $staging 'win-unpacked'
    $packagedExe = Get-ChildItem -LiteralPath $source -Filter '*.exe' -File | Sort-Object Length -Descending | Select-Object -First 1
    if (-not $packagedExe -or $packagedExe.Length -lt 100MB) {
        throw 'Packaged executable was not created.'
    }
    $packagedServer = Join-Path $source 'resources\server\security-toolbox-server.jar'
    $packagedAiRuntime = Join-Path $source 'resources\ai-runtime\security-toolbox-ai-runtime.exe'
    if (-not (Test-Path -LiteralPath $packagedServer -PathType Leaf)) {
        throw 'Backend JAR is missing from the unpacked application.'
    }
    if (-not (Test-Path -LiteralPath $packagedAiRuntime -PathType Leaf)) {
        throw 'AI Runtime is missing from the unpacked application.'
    }
    Stop-Stage 'Electron packaging' $stageWatch

    # The packaged renderer must be the dist validated above. A stale or foreign
    # app.asar ships a UI that was never built from the current sources. The entry
    # bundle name is only recorded in dist/index.html inside the archive, so read
    # the header to find that file and then compare the two names.
    $stageWatch = Start-Stage
    $asarPath = Join-Path $source 'resources\app.asar'
    if (-not (Test-Path -LiteralPath $asarPath -PathType Leaf)) { throw 'app.asar was not produced.' }
    $distEntryMatch = [regex]::Match(
        [IO.File]::ReadAllText($frontendDistIndex, [Text.Encoding]::UTF8),
        'src="([^"]*assets/index-[^"]+\.js)"'
    )
    if (-not $distEntryMatch.Success) { throw 'Unable to read the entry bundle from dist/index.html.' }
    $distEntry = $distEntryMatch.Groups[1].Value
    $asarBytes = [IO.File]::ReadAllBytes($asarPath)
    $asarHeaderLength = [BitConverter]::ToUInt32($asarBytes, 12)
    $asarHeaderJson = [Text.Encoding]::UTF8.GetString($asarBytes, 16, $asarHeaderLength)
    $asarHeader = $asarHeaderJson | ConvertFrom-Json
    $packagedIndex = $asarHeader.files.'dist'.files.'index.html'
    if ($null -eq $packagedIndex) { throw 'Packaged app.asar has no dist/index.html.' }
    $packagedIndexText = [Text.Encoding]::UTF8.GetString(
        $asarBytes,
        16 + $asarHeaderLength + [int]$packagedIndex.offset,
        [int]$packagedIndex.size
    )
    $asarEntryMatch = [regex]::Match($packagedIndexText, 'src="([^"]*assets/index-[^"]+\.js)"')
    if (-not $asarEntryMatch.Success) { throw 'Packaged index.html has no entry bundle; app.asar looks broken.' }
    if ($asarEntryMatch.Groups[1].Value -ne $distEntry) {
        throw ('Packaged renderer does not match dist. dist={0} asar={1}' -f $distEntry, $asarEntryMatch.Groups[1].Value)
    }
    Stop-Stage 'Verify packaged renderer matches dist' $stageWatch

    # Stop any process still running from the previous release directory so its
    # files can be replaced before the swap. (Helper functions are defined at module
    # scope and were already invoked before the backend build; this pass also ensures
    # a process that started during packaging is stopped.)
    $stageWatch = Start-Stage
    Stop-ServerJarAndReleaseProcesses
    Stop-Stage 'Stop running release processes' $stageWatch

    $unpackedStaging = Join-Path $staging 'win-unpacked'

    # Preserve portable tools installed beside the previous executable.
    $previousTools = Get-ChildItem -Directory -LiteralPath $resolvedReleaseRoot | Where-Object {
        $_.FullName -ne $staging -and (Test-Path -LiteralPath (Join-Path $_.FullName 'tools'))
    } | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if ($previousTools) {
        $stageWatch = Start-Stage
        $toolsSource = Join-Path $previousTools.FullName 'tools'
        $toolsTarget = Join-Path $unpackedStaging 'tools'
        # robocopy's multi-threaded copy is several times faster than Copy-Item
        # for the many small files under tools; /XD skips transient state dirs.
        & robocopy.exe $toolsSource $toolsTarget /E /MT:16 /NFL /NDL /NJH /NJS /NP /R:2 /W:1 `
            /XD (Join-Path $toolsSource '.downloads') (Join-Path $toolsSource '.staging') | Out-Null
        if ($LASTEXITCODE -ge 8) { throw "Failed to preserve portable tools (robocopy exit code $LASTEXITCODE)." }
        $global:LASTEXITCODE = 0
        Stop-Stage 'Preserve portable tools' $stageWatch
    }

    $packageJsonPath = Join-Path $frontend 'package.json'
    $packageVersion = ([IO.File]::ReadAllText($packageJsonPath, [Text.Encoding]::UTF8) | ConvertFrom-Json).version
    $portableArchiveName = "xiezhi-$packageVersion-portable.zip"
    $portableArchive = Join-Path $staging $portableArchiveName

    # Ship the multi-size .ico next to the executable as a real file. The
    # shell cannot read icons from inside app.asar, so both the window icon
    # path and any AppUserModelId IconUri need this unpacked copy. Nothing is
    # written to the registry here: the build machine's HKCU has no bearing on
    # the machine where the archive is finally extracted.
    $stageWatch = Start-Stage
    $iconSource = Join-Path $frontend 'build\icon.ico'
    if (-not (Test-Path -LiteralPath $iconSource -PathType Leaf)) { throw 'build/icon.ico is missing.' }
    $taskbarIcon = Join-Path $unpackedStaging 'xiezhi-icon.ico'
    Copy-Item -LiteralPath $iconSource -Destination $taskbarIcon -Force
    Write-Host "Bundled taskbar icon: $taskbarIcon" -ForegroundColor DarkGray
    Stop-Stage 'Bundle taskbar icon' $stageWatch

    # Write an auditable build date/time record into the packaged app and beside it.
    $buildInfoFile = Join-Path $unpackedStaging 'BUILD_INFO.txt'
    $buildInfoContent = @(
        "Xiezhi Security Toolbox",
        "version=$packageVersion",
        ("packagedAt=" + $releaseStartedAt.ToString('yyyy-MM-dd HH:mm:ss zzz')),
        ("completedAt=" + (Get-Date).ToString('yyyy-MM-dd HH:mm:ss zzz')),
        "script=scripts/package-desktop-release.ps1"
    ) -join "`n"
    [IO.File]::WriteAllText($buildInfoFile, $buildInfoContent, [Text.UTF8Encoding]::new($false))
    $releaseBuildInfo = Join-Path $staging 'BUILD_INFO.txt'
    [IO.File]::WriteAllText($releaseBuildInfo, $buildInfoContent + "`n", [Text.UTF8Encoding]::new($false))

    $stageWatch = Start-Stage
    Write-Host "Creating portable archive ($ZipCompressionLevel compression)..." -ForegroundColor Cyan
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [IO.Compression.ZipFile]::CreateFromDirectory(
        $unpackedStaging,
        $portableArchive,
        [IO.Compression.CompressionLevel]::$ZipCompressionLevel,
        $false
    )
    $portableArchiveFile = Get-Item -LiteralPath $portableArchive
    if ($portableArchiveFile.Length -lt 100MB) {
        throw 'Portable archive was not created.'
    }
    Stop-Stage 'Portable archive (zip)' $stageWatch

    # Release files are immutable during a run, so each path is hashed once and
    # the verification and SHA256SUMS passes share the cached digests.
    $script:sha256Cache = @{}
    function Get-FileSha256([string]$path) {
        $key = [IO.Path]::GetFullPath($path)
        if ($script:sha256Cache.ContainsKey($key)) { return $script:sha256Cache[$key] }
        $sha256 = [Security.Cryptography.SHA256]::Create()
        try {
            $stream = [IO.File]::OpenRead($path)
            try {
                $buffered = [IO.BufferedStream]::new($stream, 4MB)
                try {
                    $hash = ([BitConverter]::ToString($sha256.ComputeHash($buffered)) -replace '-', '').ToLowerInvariant()
                } finally {
                    $buffered.Dispose()
                }
            } finally {
                $stream.Dispose()
            }
        } finally {
            $sha256.Dispose()
        }
        $script:sha256Cache[$key] = $hash
        return $hash
    }

    # Verify the packaged backend JAR is byte-identical to the freshly built JAR.
    $stageWatch = Start-Stage
    $sourceBackendJar = Join-Path $backend 'target\security-toolbox-server-1.0.0.jar'
    $packagedJar = Join-Path $unpackedStaging 'resources\server\security-toolbox-server.jar'
    if (-not (Test-Path -LiteralPath $packagedJar -PathType Leaf)) { throw 'Packaged backend JAR is missing.' }
    if (-not (Test-Path -LiteralPath $sourceBackendJar -PathType Leaf)) { throw 'Source backend JAR is missing.' }
    if ((Get-FileSha256 $packagedJar) -ne (Get-FileSha256 $sourceBackendJar)) {
        throw 'Packaged backend JAR does not match the freshly built JAR.'
    }

    # Verify every packaged AI runtime file matches the freshly built onedir copy.
    $aiSourceDir = Join-Path $aiRuntime 'dist\security-toolbox-ai-runtime'
    $aiPackagedDir = Join-Path $unpackedStaging 'resources\ai-runtime'
    if (-not (Test-Path -LiteralPath $aiSourceDir -PathType Container)) { throw 'Source AI runtime directory is missing.' }
    if (-not (Test-Path -LiteralPath $aiPackagedDir -PathType Container)) { throw 'Packaged AI runtime directory is missing.' }
    foreach ($aiSourceFile in (Get-ChildItem -LiteralPath $aiSourceDir -Recurse -File)) {
        $aiRelative = $aiSourceFile.FullName.Substring($aiSourceDir.Length).TrimStart('\').Replace('\','/')
        $aiPackagedFile = Join-Path $aiPackagedDir $aiRelative.Replace('/','\')
        if (-not (Test-Path -LiteralPath $aiPackagedFile -PathType Leaf)) {
            throw 'Packaged AI runtime is missing file: ' + $aiRelative
        }
        if ((Get-FileSha256 $aiSourceFile.FullName) -ne (Get-FileSha256 $aiPackagedFile)) {
            throw 'Packaged AI runtime file mismatch: ' + $aiRelative
        }
    }
    Stop-Stage 'Verify packaged artifacts (SHA256)' $stageWatch

    $stageWatch = Start-Stage
    $checksumEntries = @(
        @{ Path = $portableArchive; Name = $portableArchiveName },
        @{ Path = (Join-Path $unpackedStaging $packagedExe.Name); Name = ('win-unpacked/' + $packagedExe.Name) },
        @{ Path = (Join-Path $unpackedStaging 'resources\app.asar'); Name = 'win-unpacked/resources/app.asar' },
        @{ Path = $packagedJar; Name = 'win-unpacked/resources/server/security-toolbox-server.jar' }
    )
    # Hash every file inside the packaged AI runtime so the full onedir is covered.
    $checksumEntries += Get-ChildItem -LiteralPath $aiPackagedDir -Recurse -File | ForEach-Object {
        $aiRelative = $_.FullName.Substring($aiPackagedDir.Length).TrimStart('\').Replace('\','/')
        @{ Path = $_.FullName; Name = ('win-unpacked/resources/ai-runtime/' + $aiRelative) }
    }
    $checksumLines = foreach ($entry in $checksumEntries) {
        if (-not (Test-Path -LiteralPath $entry.Path -PathType Leaf)) {
            throw "Release checksum target is missing: $($entry.Name)"
        }
        "$(Get-FileSha256 $entry.Path)  $($entry.Name)"
    }
    [IO.File]::WriteAllLines((Join-Path $staging 'SHA256SUMS.txt'), $checksumLines, [Text.UTF8Encoding]::new($false))
    Stop-Stage 'Write SHA256SUMS' $stageWatch

    $stageWatch = Start-Stage
    Write-Host 'Swapping desktop release with rollback...' -ForegroundColor Cyan
    # 上一次被中途打断的换汇编残留下的 .previous-* 备份，先清理，避免把陈旧目录一起带进备份。
    Get-ChildItem -Force -LiteralPath $resolvedReleaseRoot | Where-Object {
        $_.Name -like '.previous-*'
    } | ForEach-Object { Remove-ItemRetryable -Path $_.FullName }
    $backupDir = Join-Path $resolvedReleaseRoot ('.previous-' + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $backupDir -Force | Out-Null
    Get-ChildItem -Force -LiteralPath $resolvedReleaseRoot | Where-Object { $_.FullName -ne $staging -and $_.FullName -ne $backupDir } | ForEach-Object {
        $candidate = $_.FullName
        if (-not $candidate.StartsWith($resolvedReleaseRoot + '\', [StringComparison]::OrdinalIgnoreCase)) {
            throw "Refusing to move path outside release directory: $candidate"
        }
        Move-ItemRetry -Path $candidate -Destination $backupDir
    }

    try {
        Get-ChildItem -Force -LiteralPath $staging | ForEach-Object {
            Move-ItemRetry -Path $_.FullName -Destination $resolvedReleaseRoot
        }
        Remove-Item -LiteralPath $staging -Force
    } catch {
        Get-ChildItem -Force -LiteralPath $backupDir | ForEach-Object {
            Move-ItemRetry -Path $_.FullName -Destination $resolvedReleaseRoot
        }
        throw
    }

    Remove-ItemRetryable -Path $backupDir
    Stop-Stage 'Swap release with rollback' $stageWatch

    $totalStopwatch.Stop()
    $releaseFinishedAt = Get-Date
    Write-Host ''
    Write-Host 'Release timing summary:' -ForegroundColor Cyan
    foreach ($timing in $stageTimings) {
        Write-Host ('  {0,-36} {1,10}' -f $timing.Stage, (Format-StageDuration $timing.Elapsed))
    }
    Write-Host ('  {0,-36} {1,10}' -f 'Total', (Format-StageDuration $totalStopwatch.Elapsed)) -ForegroundColor Cyan
    Write-Host ''
    Write-Host ('  {0,-22} {1}' -f 'Started at', $releaseStartedAt.ToString('yyyy-MM-dd HH:mm:ss')) -ForegroundColor Cyan
    Write-Host ('  {0,-22} {1}' -f 'Finished at', $releaseFinishedAt.ToString('yyyy-MM-dd HH:mm:ss')) -ForegroundColor Cyan
    Write-Host ('  {0,-22} {1}' -f 'Elapsed', (Format-StageDuration ($releaseFinishedAt - $releaseStartedAt))) -ForegroundColor Cyan
    Write-Host ''

    Write-Host "Desktop unpacked release ready: $(Join-Path $resolvedReleaseRoot ('win-unpacked\' + $packagedExe.Name))" -ForegroundColor Green
    Write-Host "Desktop portable archive ready: $(Join-Path $resolvedReleaseRoot $portableArchiveName)" -ForegroundColor Green
    Write-Host "Release checksums ready: $(Join-Path $resolvedReleaseRoot 'SHA256SUMS.txt')" -ForegroundColor Green
    $releaseSucceeded = $true
    Write-ReleaseTimingRecord $true
} finally {
    # A failed run leaves the staging tree behind; only ever remove the GUID
    # directory this run created inside the validated release root.
    if ($staging -and $resolvedReleaseRoot -and
        $staging.StartsWith($resolvedReleaseRoot + '\', [StringComparison]::OrdinalIgnoreCase) -and
        (Test-Path -LiteralPath $staging)) {
        Remove-Item -LiteralPath $staging -Recurse -Force -ErrorAction SilentlyContinue
    }
    if (-not $releaseSucceeded) {
        $abortedAt = Get-Date
        Write-Host ("Release run aborted at {0} after {1}." -f $abortedAt.ToString('yyyy-MM-dd HH:mm:ss'), (Format-StageDuration ($abortedAt - $releaseStartedAt))) -ForegroundColor Yellow
        Write-ReleaseTimingRecord $false
    }
    Pop-Location
}

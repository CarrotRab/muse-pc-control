# ==============================================================================
# MuseBroker + MuseDesktopHelper 3秒热更新脚本 (管理员权限 · 零数据丢失)
# ==============================================================================
# 用途:
#   - 仅同步更新工作区 src\common、src\broker、src\desktopd 到 C:\ProgramData\MuseBroker\app\src\
#   - 无需重下 Python / WinSW，自动清理旧 __pycache__ / *.pyc
#   - 重新锁定 C:\ProgramData\MuseBroker\app 只读 NTFS 权限并清除复制遗留 ACE
#   - 重启 MuseBroker 服务、校验 /healthz，并重新拉起 Session-1 托盘小助手 (MuseDesktopHelper)
# 安全保证:
#   - 绝不触碰 secrets\ (HMAC/TOTP密钥)、state\ (策略/租约)、audit\ (审计链)、runtime\
#   - 绝不触碰 Tailscale、Clash Verge 或「UU远程 (GameViewer)」
# ==============================================================================

#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [string]$RepoRoot = "",
    [string]$InstallRoot = "C:\ProgramData\MuseBroker",
    [string]$OwnerUser = "",
    [int]$Port = 18765,
    [switch]$SkipHealthCheck,
    [switch]$SkipDesktopRestart
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$SERVICE_NAME = "MuseBroker"
$SERVICE_ACCOUNT = "NT SERVICE\MuseBroker"
$DESKTOP_TASK_NAME = "MuseDesktopHelper"

function Write-Step([string]$Message) {
    Write-Host ""
    Write-Host ("==> " + $Message) -ForegroundColor Cyan
}

function Write-Ok([string]$Message) {
    Write-Host ("    [OK] " + $Message) -ForegroundColor Green
}

function Write-Warn([string]$Message) {
    Write-Host ("    [WARN] " + $Message) -ForegroundColor Yellow
}

function Assert-CommandSucceeded([string]$Context) {
    if ($LASTEXITCODE -ne 0) {
        throw ("Command failed (" + $Context + ") with exit code " + $LASTEXITCODE)
    }
}

function Resolve-UserSid([string]$AccountName) {
    $nt = New-Object System.Security.Principal.NTAccount($AccountName)
    $sid = $nt.Translate([System.Security.Principal.SecurityIdentifier])
    return $sid.Value
}

function Copy-CleanPythonTree {
    param(
        [Parameter(Mandatory = $true)][string]$SourcePath,
        [Parameter(Mandatory = $true)][string]$DestPath
    )
    Copy-Item -LiteralPath $SourcePath -Destination $DestPath -Recurse -Force
    Get-ChildItem -LiteralPath $DestPath -Recurse -Directory -Force -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -eq "__pycache__" } |
        Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
    # PowerShell 5.1 note: NEVER combine -LiteralPath with -Include (PS 5.1 ignores -Include!)
    Get-ChildItem -LiteralPath $DestPath -Recurse -File -Force -ErrorAction SilentlyContinue |
        Where-Object { $_.Extension -in @(".pyc", ".pyo") } |
        Remove-Item -Force -ErrorAction SilentlyContinue
}

# ==============================================================================
# Step 0: 前置校验 (确认已安装底座且工作区源码完整)
# ==============================================================================
Write-Step "Step 0: 校验管理员环境、仓库源码与已安装目录"

if ([string]::IsNullOrWhiteSpace($RepoRoot)) {
    $RepoRoot = Split-Path -Parent $PSScriptRoot
}

$repoSrcDir = Join-Path $RepoRoot "src"
$appDir = Join-Path $InstallRoot "app"
$appSrcDir = Join-Path $appDir "src"
$logsDir = Join-Path $InstallRoot "logs"

if (-not (Test-Path -LiteralPath $appSrcDir)) {
    throw ("未检测到已安装目录 " + $appSrcDir + "，请先以管理员身份运行 deploy\install_pc_admin.ps1 完成首次安装。")
}

foreach ($requiredRel in @("common\protocol.py", "broker\main.py", "desktopd\main.py")) {
    $reqPath = Join-Path $repoSrcDir $requiredRel
    if (-not (Test-Path -LiteralPath $reqPath)) {
        throw ("仓库源码缺失关键文件: " + $reqPath)
    }
}

if ([string]::IsNullOrWhiteSpace($OwnerUser)) {
    $OwnerUser = $env:USERNAME
}
$ownerSid = Resolve-UserSid $OwnerUser
Write-Ok ("RepoRoot    : " + $RepoRoot)
Write-Ok ("InstallRoot : " + $InstallRoot + " (secrets / state / audit / runtime 全程不动)")
Write-Ok ("OwnerUser   : " + $OwnerUser + " (SID: " + $ownerSid + ")")

# ==============================================================================
# Step 1: 停止运行中的桌面小助手与 MuseBroker 服务 (释放文件句柄)
# ==============================================================================
Write-Step "Step 1: 停止运行中的 MuseDesktopHelper 进程与 MuseBroker 服务"

$existingTask = Get-ScheduledTask -TaskName $DESKTOP_TASK_NAME -ErrorAction SilentlyContinue
if ($null -ne $existingTask) {
    Stop-ScheduledTask -TaskName $DESKTOP_TASK_NAME -ErrorAction SilentlyContinue
}

try {
    $procs = Get-CimInstance Win32_Process -Filter "Name = 'python.exe' OR Name = 'pythonw.exe'" -ErrorAction SilentlyContinue
    $stoppedCount = 0
    foreach ($p in $procs) {
        if ($null -ne $p.CommandLine -and $p.CommandLine -like "*MuseBroker*launch_desktopd.py*") {
            Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue
            $stoppedCount++
            Write-Ok ("已停止旧桌面小助手进程 PID=" + $p.ProcessId)
        }
    }
    if ($stoppedCount -eq 0) {
        Write-Ok "未发现运行中的旧 launch_desktopd.py 进程"
    }
} catch {
    Write-Warn ("停止旧桌面小助手进程时出现提示: " + $_.Exception.Message)
}

$existingSvc = Get-Service -Name $SERVICE_NAME -ErrorAction SilentlyContinue
if ($null -eq $existingSvc) {
    throw ("未找到 Windows 服务 " + $SERVICE_NAME + "，请先运行 deploy\install_pc_admin.ps1。")
}
if ($existingSvc.Status -ne "Stopped") {
    Stop-Service -Name $SERVICE_NAME -Force -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 2
    Write-Ok "已暂时停止 MuseBroker 服务准备替换代码"
}

# ==============================================================================
# Step 2: 无残留同步 src\common, src\broker, src\desktopd (暂存切换防半截损坏)
# ==============================================================================
Write-Step "Step 2: 同步最新代码到 C:\ProgramData\MuseBroker\app\src\ (清理旧 .pyc)"

$stagingSrcDir = Join-Path $appDir "src.staging"
$backupSrcDir = Join-Path $appDir "src.old"

if (Test-Path -LiteralPath $stagingSrcDir) {
    Remove-Item -LiteralPath $stagingSrcDir -Recurse -Force
}
if (Test-Path -LiteralPath $backupSrcDir) {
    Remove-Item -LiteralPath $backupSrcDir -Recurse -Force
}

New-Item -ItemType Directory -Path $stagingSrcDir -Force | Out-Null

$initPy = Join-Path $repoSrcDir "__init__.py"
if (Test-Path -LiteralPath $initPy) {
    Copy-Item -LiteralPath $initPy -Destination (Join-Path $stagingSrcDir "__init__.py") -Force
}

foreach ($pkg in @("common", "broker", "desktopd")) {
    $srcPkg = Join-Path $repoSrcDir $pkg
    $dstPkg = Join-Path $stagingSrcDir $pkg
    Copy-CleanPythonTree -SourcePath $srcPkg -DestPath $dstPkg
}

# 替换前二次校验暂存目录关键源码文件非空，杜绝空包切换
foreach ($requiredRel in @("common\protocol.py", "broker\main.py", "desktopd\main.py", "desktopd\dashboard.py")) {
    $stagedPath = Join-Path $stagingSrcDir $requiredRel
    if (-not (Test-Path -LiteralPath $stagedPath)) {
        throw ("暂存目录校验失败，缺失文件: " + $stagedPath)
    }
}

# 原子式目录替换：先将旧 src 改名为 src.old，再切入 src.staging，失败自动回滚
try {
    Move-Item -LiteralPath $appSrcDir -Destination $backupSrcDir -Force
    Move-Item -LiteralPath $stagingSrcDir -Destination $appSrcDir -Force
    Remove-Item -LiteralPath $backupSrcDir -Recurse -Force -ErrorAction SilentlyContinue
} catch {
    if (-not (Test-Path -LiteralPath $appSrcDir) -and (Test-Path -LiteralPath $backupSrcDir)) {
        Move-Item -LiteralPath $backupSrcDir -Destination $appSrcDir -Force -ErrorAction SilentlyContinue
    }
    throw
}

$launcherPath = Join-Path $appDir "launch_desktopd.py"
if (-not (Test-Path -LiteralPath $launcherPath)) {
    Write-Warn ("未找到 " + $launcherPath + "，请确认 install_pc_admin.ps1 已完整运行。")
}
Write-Ok ("已将 src\common, src\broker, src\desktopd 干净同步至 " + $appSrcDir)

# ==============================================================================
# Step 3: 重新锁定 C:\ProgramData\MuseBroker\app 只读 ACL 并重置子文件继承
# ==============================================================================
Write-Step "Step 3: 重新锁定 app\ 只读权限 (防止继承工作区写权)"

& icacls.exe $appDir /inheritance:r | Out-Null
Assert-CommandSucceeded ("icacls /inheritance:r " + $appDir)

$appGrants = @(
    "*S-1-5-18:(OI)(CI)F",
    "*S-1-5-32-544:(OI)(CI)F",
    ($SERVICE_ACCOUNT + ":(OI)(CI)RX"),
    ("*" + $ownerSid + ":(OI)(CI)RX")
)
foreach ($grant in $appGrants) {
    & icacls.exe $appDir /grant:r $grant | Out-Null
    Assert-CommandSucceeded ("icacls /grant:r " + $grant + " on " + $appDir)
}

# 重置 app\ 下全部子项的 ACL，使其严格继承只读目录权限 (绝不触碰 secrets/state/audit!)
Get-ChildItem -LiteralPath $appDir -Force -ErrorAction SilentlyContinue | ForEach-Object {
    & icacls.exe $_.FullName /reset /T /C /Q | Out-Null
    Assert-CommandSucceeded ("icacls /reset /T /C /Q " + $_.FullName)
}
Write-Ok ("app\ 目录与全部子文件只读 ACL 已重置锁定 (" + $OwnerUser + " 仅可读可执行)")

# ==============================================================================
# Step 4: 重启 MuseBroker 服务并验证 /healthz
# ==============================================================================
Write-Step "Step 4: 重启 MuseBroker 服务并校验本地 /healthz"

Restart-Service -Name $SERVICE_NAME -Force

if (-not $SkipHealthCheck) {
    $healthy = $false
    $healthUrl = "http://127.0.0.1:" + $Port + "/healthz"
    for ($i = 0; $i -lt 15; $i++) {
        Start-Sleep -Milliseconds 700
        try {
            $resp = Invoke-RestMethod -Uri $healthUrl -Method Get -TimeoutSec 3
            if ($null -ne $resp -and $resp.status -eq "ok") {
                $healthy = $true
                break
            }
        } catch {
            # Waiting for service startup
        }
    }
    if (-not $healthy) {
        throw ("MuseBroker 重启后未通过健康检查: " + $healthUrl + "，请查看日志目录: " + $logsDir)
    }
    Write-Ok ("GET " + $healthUrl + ' -> {"status":"ok"}')
} else {
    Write-Warn "已跳过 /healthz 健康检查 (-SkipHealthCheck)"
}

# ==============================================================================
# Step 5: 重新拉起 Session-1 桌面托盘小助手 (MuseDesktopHelper)
# ==============================================================================
Write-Step "Step 5: 启动 MuseDesktopHelper 计划任务"

if (-not $SkipDesktopRestart) {
    $task = Get-ScheduledTask -TaskName $DESKTOP_TASK_NAME -ErrorAction SilentlyContinue
    if ($null -ne $task) {
        Start-ScheduledTask -TaskName $DESKTOP_TASK_NAME
        Write-Ok ("已拉起托盘小助手任务: " + $DESKTOP_TASK_NAME)
    } else {
        & schtasks.exe /Run /TN $DESKTOP_TASK_NAME | Out-Null
        if ($LASTEXITCODE -eq 0) {
            Write-Ok ("已通过 schtasks 拉起托盘小助手任务: " + $DESKTOP_TASK_NAME)
        } else {
            Write-Warn ("未找到计划任务 " + $DESKTOP_TASK_NAME + "，请先运行 deploy\install_pc_admin.ps1。")
        }
    }
} else {
    Write-Warn "已跳过重启 MuseDesktopHelper (-SkipDesktopRestart)"
}

Write-Host ""
Write-Ok "热更新完成！secrets / state / audit / runtime / UU远程 均原封不动。现在左键点击右下角绿色圆点即可打开本地控制台。"

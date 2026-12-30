# ==============================================================================
# MuseBroker + MuseDesktopHelper Windows 11 干净卸载脚本 (管理员权限)
# ==============================================================================
# 安全说明:
#   - 停止并卸载 MuseBroker Windows 服务
#   - 结束并删除 MuseDesktopHelper 登录自启任务
#   - 删除 MuseBroker 专用 Windows 防火墙规则
#   - 默认保留 C:\ProgramData\MuseBroker 下的 secrets/state/audit，仅传入 -PurgeData 才彻底清除
#   - 绝不触碰「UU远程 (GameViewer)」、Clash Verge、Tailscale 或系统 Python
# ==============================================================================

#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [string]$InstallRoot = "C:\ProgramData\MuseBroker",
    [switch]$PurgeData
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$SERVICE_NAME = "MuseBroker"
$DESKTOP_TASK_NAME = "MuseDesktopHelper"
$FW_ALLOW_NAME = "MuseBroker-Tailscale-In"
$FW_BLOCK_NAME = "MuseBroker-NonTailscale-Block"
$FW_BLOCK_IPV6_NAME = "MuseBroker-NonTailscale-Block-IPv6"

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

# Step 1: 停止并删除 MuseDesktopHelper 计划任务与运行中进程
Write-Step "Step 1: 移除 Session-1 桌面小助手任务与进程"

$task = Get-ScheduledTask -TaskName $DESKTOP_TASK_NAME -ErrorAction SilentlyContinue
if ($null -ne $task) {
    Stop-ScheduledTask -TaskName $DESKTOP_TASK_NAME -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $DESKTOP_TASK_NAME -Confirm:$false
    Write-Ok ("已注销计划任务: " + $DESKTOP_TASK_NAME)
} else {
    Write-Ok ("计划任务不存在，无需移除: " + $DESKTOP_TASK_NAME)
}

# 仅精确终止命中 MuseBroker\app\launch_desktopd.py 的进程，绝不误杀其他 Python 进程
try {
    $procs = Get-CimInstance Win32_Process -Filter "Name = 'python.exe' OR Name = 'pythonw.exe'" -ErrorAction SilentlyContinue
    foreach ($p in $procs) {
        if ($null -ne $p.CommandLine -and $p.CommandLine -like "*MuseBroker*launch_desktopd.py*") {
            Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue
            Write-Ok ("已终止 desktopd 进程 PID=" + $p.ProcessId)
        }
    }
} catch {
    Write-Warn ("清理 desktopd 进程时出现提示: " + $_.Exception.Message)
}

# Step 2: 停止并卸载 MuseBroker 服务
Write-Step "Step 2: 停止并卸载 Windows 服务 MuseBroker"

$svc = Get-Service -Name $SERVICE_NAME -ErrorAction SilentlyContinue
$brokerExe = Join-Path (Join-Path $InstallRoot "runtime") ($SERVICE_NAME + ".exe")

if ($null -ne $svc) {
    if ($svc.Status -ne "Stopped") {
        Stop-Service -Name $SERVICE_NAME -Force -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 2
    }
    if (Test-Path -LiteralPath $brokerExe) {
        & $brokerExe uninstall | Out-Null
    }
    if ($null -ne (Get-Service -Name $SERVICE_NAME -ErrorAction SilentlyContinue)) {
        & sc.exe delete $SERVICE_NAME | Out-Null
    }
    Write-Ok ("已卸载服务: " + $SERVICE_NAME)
} else {
    Write-Ok ("服务不存在，无需卸载: " + $SERVICE_NAME)
}

# Step 3: 清理 Windows 防火墙规则
Write-Step "Step 3: 清理 MuseBroker 防火墙规则"

foreach ($ruleName in @($FW_ALLOW_NAME, $FW_BLOCK_NAME, $FW_BLOCK_IPV6_NAME)) {
    $rule = Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue
    if ($null -ne $rule) {
        Remove-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue
        Write-Ok ("已删除防火墙规则: " + $ruleName)
    } else {
        Write-Ok ("防火墙规则不存在: " + $ruleName)
    }
}

# Step 4: 可选清理安装目录
Write-Step ("Step 4: 处理安装目录 " + $InstallRoot)

if ($PurgeData) {
    if (Test-Path -LiteralPath $InstallRoot) {
        Remove-Item -LiteralPath $InstallRoot -Recurse -Force
        Write-Ok ("已彻底删除目录 (含密钥/策略/审计日志): " + $InstallRoot)
    } else {
        Write-Ok ("目录不存在: " + $InstallRoot)
    }
} else {
    if (Test-Path -LiteralPath $InstallRoot) {
        foreach ($sub in @("runtime", "app", "downloads")) {
            $subPath = Join-Path $InstallRoot $sub
            if (Test-Path -LiteralPath $subPath) {
                Remove-Item -LiteralPath $subPath -Recurse -Force
                Write-Ok ("已清理程序目录: " + $subPath)
            }
        }
        Write-Warn ("已保留 secrets / state / audit / logs 在 " + $InstallRoot + "（如需彻底清除请加参数 -PurgeData）")
    }
}

Write-Host ""
Write-Ok "MuseBroker 卸载完成（未改动 UU远程 / Clash Verge / Tailscale）。"

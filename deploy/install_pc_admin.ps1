# ==============================================================================
# MuseBroker + MuseDesktopHelper Windows 11 一键安全安装脚本 (管理员权限)
# ==============================================================================
# 适用系统: Windows 10 / 11 家庭版与专业版 (PowerShell 5.1+ 严格兼容)
# 设计目标:
#   1. 零 OpenSSH Server、零公网端口暴露、不卸载/改动已有远控软件 (如 UU远程 / GameViewer)
#   2. 严格隔离的 Embeddable Python 3.13.9 运行时 (绝不依赖非系统盘可写 Python 目录)
#   3. Plane 1 (MuseBroker): 以虚拟服务账号 NT SERVICE\MuseBroker 运行 + 独占 ACL
#   4. Plane 2 (muse-desktopd): 以登录用户 Session-1 (Medium IL 非提权) 运行
#   5. 生成随机 256-bit HMAC 密钥 + 160-bit TOTP 密钥并输出扫码/手动密钥信息
#   6. 配置 Windows 防火墙仅放行 Tailscale 网段 (100.64.0.0/10 & fd7a:115c:a1e0::/48) 访问 TCP 18765
#   7. 顺手禁用本机多余开启的 Guest 账户、关闭屏保 (传 -KeepLidSleep 可保留原合盖休眠习惯)
# ==============================================================================

#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [string]$RepoRoot = "",
    [string]$InstallRoot = "C:\ProgramData\MuseBroker",
    [string]$OwnerUser = "",
    [string]$BindHost = "0.0.0.0",
    [int]$Port = 18765,
    [string]$LocalPythonZip = "",
    [string]$LocalWinSWExe = "",
    [switch]$SkipPipInstall,
    [switch]$KeepLidSleep,
    [switch]$SkipServiceStart
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# --- 官方发行包与 SHA-256 校验值 (严格固定，防止供应链投毒) ---
$PYTHON_VERSION = "3.13.9"
$PYTHON_ZIP_NAME = "python-3.13.9-embed-amd64.zip"
$PYTHON_ZIP_URL = "https://www.python.org/ftp/python/3.13.9/python-3.13.9-embed-amd64.zip"
$PYTHON_ZIP_SHA256 = "91d828c2da3a029b41699e918674a0cb379c02cf20dab9c501306885f837402a"

$WINSW_VERSION = "v2.12.0"
$WINSW_EXE_NAME = "WinSW-x64.exe"
$WINSW_EXE_URL = "https://github.com/winsw/winsw/releases/download/v2.12.0/WinSW-x64.exe"
$WINSW_EXE_SHA256 = "05b82d46ad331cc16bdc00de5c6332c1ef818df8ceefcd49c726553209b3a0da"

$SERVICE_NAME = "MuseBroker"
$SERVICE_ACCOUNT = "NT SERVICE\MuseBroker"
$DESKTOP_TASK_NAME = "MuseDesktopHelper"
$FW_ALLOW_NAME = "MuseBroker-Tailscale-In"
$FW_BLOCK_NAME = "MuseBroker-NonTailscale-Block"
$FW_BLOCK_IPV6_NAME = "MuseBroker-NonTailscale-Block-IPv6"
$PIPE_NAME = "\\.\pipe\muse-desktop-v1"

$DESKTOPD_PACKAGES = @(
    "Pillow>=10.4.0",
    "mss>=9.0.1",
    "pystray>=0.19.5",
    "comtypes>=1.4.8",
    "uiautomation>=2.0.20",
    "send2trash>=1.8.3",
    "qrcode>=7.4.2"
)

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

function Get-LocalProxyUrl {
    try {
        $client = New-Object System.Net.Sockets.TcpClient
        $async = $client.BeginConnect("127.0.0.1", 7897, $null, $null)
        $connected = $async.AsyncWaitHandle.WaitOne(400, $false)
        if ($connected -and $client.Connected) {
            $client.EndConnect($async)
            $client.Close()
            return "http://127.0.0.1:7897"
        }
        $client.Close()
    } catch {
        # Ignore probe failure; fall back to direct connection.
    }
    return ""
}

function Invoke-VerifiedDownload {
    param(
        [Parameter(Mandatory = $true)][string]$Url,
        [Parameter(Mandatory = $true)][string]$DestPath,
        [Parameter(Mandatory = $true)][string]$ExpectedSha256,
        [string]$LocalOverride = ""
    )

    if (-not [string]::IsNullOrWhiteSpace($LocalOverride)) {
        if (-not (Test-Path -LiteralPath $LocalOverride)) {
            throw ("Local override file not found: " + $LocalOverride)
        }
        Copy-Item -LiteralPath $LocalOverride -Destination $DestPath -Force
    } elseif (-not (Test-Path -LiteralPath $DestPath)) {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        $proxyUrl = Get-LocalProxyUrl
        if (-not [string]::IsNullOrWhiteSpace($proxyUrl)) {
            Write-Host ("    Downloading via local proxy " + $proxyUrl + ": " + $Url)
            Invoke-WebRequest -Uri $Url -OutFile $DestPath -Proxy $proxyUrl -UseBasicParsing
        } else {
            Write-Host ("    Downloading: " + $Url)
            Invoke-WebRequest -Uri $Url -OutFile $DestPath -UseBasicParsing
        }
    }

    $actualHash = (Get-FileHash -LiteralPath $DestPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualHash -ne $ExpectedSha256.ToLowerInvariant()) {
        Remove-Item -LiteralPath $DestPath -Force -ErrorAction SilentlyContinue
        throw ("SHA-256 verification FAILED for " + $DestPath + "! Expected=" + $ExpectedSha256 + ", Actual=" + $actualHash)
    }
    Write-Ok ("SHA-256 verified: " + (Split-Path -Leaf $DestPath) + " (" + $actualHash.Substring(0, 16) + "...)")
}

function Resolve-UserSid([string]$AccountName) {
    $nt = New-Object System.Security.Principal.NTAccount($AccountName)
    $sid = $nt.Translate([System.Security.Principal.SecurityIdentifier])
    return $sid.Value
}

function New-RandomHexSecret([int]$NumBytes) {
    $bytes = New-Object byte[] $NumBytes
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $rng.GetBytes($bytes)
    } finally {
        $rng.Dispose()
    }
    return ([System.BitConverter]::ToString($bytes)).Replace("-", "").ToLowerInvariant()
}

function New-RandomBase32Secret([int]$NumBytes) {
    $bytes = New-Object byte[] $NumBytes
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $rng.GetBytes($bytes)
    } finally {
        $rng.Dispose()
    }
    $alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    $sb = New-Object System.Text.StringBuilder
    $buffer = 0
    $bitsLeft = 0
    foreach ($b in $bytes) {
        $buffer = ($buffer -shl 8) -bor $b
        $bitsLeft += 8
        while ($bitsLeft -ge 5) {
            $bitsLeft -= 5
            $idx = ($buffer -shr $bitsLeft) -band 31
            [void]$sb.Append($alphabet[$idx])
        }
    }
    if ($bitsLeft -gt 0) {
        $idx = ($buffer -shl (5 - $bitsLeft)) -band 31
        [void]$sb.Append($alphabet[$idx])
    }
    return $sb.ToString()
}

function Write-Utf8NoBom([string]$Path, [string]$Text) {
    $enc = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Text, $enc)
}

function Set-DirectoryAclStrict {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string[]]$GrantArgs,
        [switch]$ResetChildren
    )
    & icacls.exe $Path /inheritance:r | Out-Null
    Assert-CommandSucceeded ("icacls /inheritance:r " + $Path)
    foreach ($grant in $GrantArgs) {
        & icacls.exe $Path /grant:r $grant | Out-Null
        Assert-CommandSucceeded ("icacls /grant:r " + $grant + " on " + $Path)
    }
    if ($ResetChildren) {
        Get-ChildItem -LiteralPath $Path -Force -ErrorAction SilentlyContinue | ForEach-Object {
            & icacls.exe $_.FullName /reset /T /C /Q | Out-Null
        }
    }
}

# ==============================================================================
# Step 0: 解析仓库路径与目标账号信息
# ==============================================================================
Write-Step "Step 0: 校验管理员环境、仓库路径与用户 SID"

if ([string]::IsNullOrWhiteSpace($RepoRoot)) {
    $RepoRoot = Split-Path -Parent $PSScriptRoot
}
$srcDir = Join-Path $RepoRoot "src"
if (-not (Test-Path -LiteralPath (Join-Path $srcDir "common\protocol.py"))) {
    throw ("Source code not found under " + $srcDir + ". Please run from the repository deploy\ directory or pass -RepoRoot.")
}

if ([string]::IsNullOrWhiteSpace($OwnerUser)) {
    $OwnerUser = $env:USERNAME
}
$ownerSid = Resolve-UserSid $OwnerUser
$ownerProfile = Join-Path "C:\Users" $OwnerUser
Write-Ok ("RepoRoot     : " + $RepoRoot)
Write-Ok ("InstallRoot  : " + $InstallRoot)
Write-Ok ("OwnerUser    : " + $OwnerUser + " (SID: " + $ownerSid + ")")
Write-Ok ("已有远控保护 : 本脚本不会卸载或修改 GameViewer / UU远程等既有远控软件")

# ==============================================================================
# Step 1: 创建目录结构
# ==============================================================================
Write-Step "Step 1: 创建 C:\ProgramData\MuseBroker 隔离目录树"

$runtimeDir = Join-Path $InstallRoot "runtime"
$desktopSiteDir = Join-Path $runtimeDir "desktopd_site"
$appDir = Join-Path $InstallRoot "app"
$stateDir = Join-Path $InstallRoot "state"
$secretsDir = Join-Path $InstallRoot "secrets"
$auditDir = Join-Path $InstallRoot "audit"
$logsDir = Join-Path $InstallRoot "logs"
$downloadsDir = Join-Path $InstallRoot "downloads"

foreach ($d in @($InstallRoot, $runtimeDir, $desktopSiteDir, $appDir, $stateDir, $secretsDir, $auditDir, $logsDir, $downloadsDir)) {
    if (-not (Test-Path -LiteralPath $d)) {
        New-Item -ItemType Directory -Path $d -Force | Out-Null
    }
}
Write-Ok "目录结构已就绪"

# 如果旧服务正在运行，先安全停止以便覆盖更新二进制与代码
$existingSvc = Get-Service -Name $SERVICE_NAME -ErrorAction SilentlyContinue
if ($null -ne $existingSvc -and $existingSvc.Status -ne "Stopped") {
    Write-Host "    Stopping existing MuseBroker service for idempotent upgrade..."
    Stop-Service -Name $SERVICE_NAME -Force -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 2
}

# ==============================================================================
# Step 2: 下载并校验 Python 3.13.9 Embeddable + WinSW v2.12.0
# ==============================================================================
Write-Step "Step 2: 下载并 SHA-256 校验 Python 3.13.9 Embeddable 与 WinSW v2.12.0"

$pythonZipPath = Join-Path $downloadsDir $PYTHON_ZIP_NAME
$winswDownloadPath = Join-Path $downloadsDir $WINSW_EXE_NAME
$brokerExePath = Join-Path $runtimeDir ($SERVICE_NAME + ".exe")
$runtimePythonExe = Join-Path $runtimeDir "python.exe"
$runtimePythonwExe = Join-Path $runtimeDir "pythonw.exe"

Invoke-VerifiedDownload -Url $PYTHON_ZIP_URL -DestPath $pythonZipPath -ExpectedSha256 $PYTHON_ZIP_SHA256 -LocalOverride $LocalPythonZip
Invoke-VerifiedDownload -Url $WINSW_EXE_URL -DestPath $winswDownloadPath -ExpectedSha256 $WINSW_EXE_SHA256 -LocalOverride $LocalWinSWExe

if (-not (Test-Path -LiteralPath $runtimePythonExe)) {
    Expand-Archive -LiteralPath $pythonZipPath -DestinationPath $runtimeDir -Force
    Write-Ok ("Extracted Embeddable Python " + $PYTHON_VERSION + " -> " + $runtimeDir)
} else {
    Write-Ok ("Embeddable Python already present at " + $runtimePythonExe)
}

Copy-Item -LiteralPath $winswDownloadPath -Destination $brokerExePath -Force
Write-Ok ("Installed WinSW wrapper -> " + $brokerExePath)

# 配置 python313._pth: Broker 零第三方依赖，且不启用 `import site`（彻底阻断加载
# 用户可写的 %APPDATA%\Python\Python313\site-packages，防止同机低权进程提权）
$pthPath = Join-Path $runtimeDir "python313._pth"
$pthLines = @(
    "python313.zip",
    ".",
    $appDir
) -join "`r`n"
Write-Utf8NoBom -Path $pthPath -Text ($pthLines + "`r`n")
Write-Ok ("Configured isolated python313._pth (no user site-packages, no external host Python)")

# 安装 desktopd 所需的精简依赖到独立目录 runtime\desktopd_site\ (Broker 进程不加载此目录)
if (-not $SkipPipInstall) {
    Write-Host "    Installing desktopd runtime dependencies into isolated desktopd_site..."
    $hostPipPython = ""
    $cmdPy = Get-Command python.exe -ErrorAction SilentlyContinue
    if ($null -ne $cmdPy) {
        $hostPipPython = $cmdPy.Source
    } else {
        $cmdPy3 = Get-Command python3.exe -ErrorAction SilentlyContinue
        if ($null -ne $cmdPy3) {
            $hostPipPython = $cmdPy3.Source
        }
    }

    if ([string]::IsNullOrWhiteSpace($hostPipPython)) {
        Write-Warn "未找到可用于 pip --target 的 Python，请手动执行 pip install --target $desktopSiteDir"
    } else {
        $proxyUrl = Get-LocalProxyUrl
        $pipArgs = @(
            "-m", "pip", "install",
            "--upgrade",
            "--only-binary=:all:",
            "--python-version", "3.13",
            "--implementation", "cp",
            "--abi", "cp313",
            "--platform", "win_amd64",
            "--target", $desktopSiteDir
        )
        if (-not [string]::IsNullOrWhiteSpace($proxyUrl)) {
            $pipArgs += @("--proxy", $proxyUrl)
        }
        $pipArgs += $DESKTOPD_PACKAGES

        # 先尝试严格纯二进制 wheel，若纯 Python 包(如 uiautomation/qrcode)需要通用 wheel 再回退标准 --target
        & $hostPipPython @pipArgs
        if ($LASTEXITCODE -ne 0) {
            Write-Warn "Retrying pip --target without strict --platform filter for pure-Python packages..."
            $fallbackArgs = @("-m", "pip", "install", "--upgrade", "--target", $desktopSiteDir)
            if (-not [string]::IsNullOrWhiteSpace($proxyUrl)) {
                $fallbackArgs += @("--proxy", $proxyUrl)
            }
            $fallbackArgs += $DESKTOPD_PACKAGES
            & $hostPipPython @fallbackArgs
            Assert-CommandSucceeded "pip install desktopd packages"
        }
        Write-Ok ("Installed desktopd packages into " + $desktopSiteDir)
    }
} else {
    Write-Warn "Skipped pip install (-SkipPipInstall)"
}

# ==============================================================================
# Step 3: 部署应用代码到 C:\ProgramData\MuseBroker\app\
# ==============================================================================
Write-Step "Step 3: 复制 src\common, src\broker, src\desktopd 到只读应用目录"

$appSrcDir = Join-Path $appDir "src"
if (Test-Path -LiteralPath $appSrcDir) {
    Remove-Item -LiteralPath $appSrcDir -Recurse -Force
}
New-Item -ItemType Directory -Path $appSrcDir -Force | Out-Null

foreach ($item in @("__init__.py", "common", "broker", "desktopd")) {
    $srcItem = Join-Path $srcDir $item
    if (Test-Path -LiteralPath $srcItem) {
        Copy-Item -LiteralPath $srcItem -Destination $appSrcDir -Recurse -Force
    }
}

# 生成桌面小助手启动器：只给 desktopd 注入 isolated desktopd_site，不污染 Broker
$desktopLauncherPath = Join-Path $appDir "launch_desktopd.py"
$launcherCode = @"
import os
import sys

APP_DIR = r"$appDir"
SITE_DIR = r"$desktopSiteDir"
for p in (SITE_DIR, APP_DIR):
    if p not in sys.path:
        sys.path.insert(0, p)

os.environ.setdefault("MUSE_PIPE_NAME", r"$PIPE_NAME")
os.environ.setdefault("MUSE_OWNER_USER", r"$OwnerUser")
os.environ.setdefault("MUSE_WORKSPACE_DIR", r"$RepoRoot")

from src.desktopd.main import main

if __name__ == "__main__":
    raise SystemExit(main())
"@
Write-Utf8NoBom -Path $desktopLauncherPath -Text $launcherCode
Write-Ok ("Deployed code to " + $appSrcDir)

# ==============================================================================
# Step 4: 先锁死 secrets\ ACL，再生成 256-bit HMAC 与 160-bit TOTP 密钥 (零竞态)
# ==============================================================================
Write-Step "Step 4: 先锁定 secrets\ 权限，再初始化本机独占密钥 (broker_hmac.key & totp.key)"

# 消除密钥落地窗口竞态：先仅允许 SYSTEM 与 Administrators 访问 secrets\，绝不让低权用户读到！
Set-DirectoryAclStrict -Path $secretsDir -GrantArgs @(
    "*S-1-5-18:(OI)(CI)F",
    "*S-1-5-32-544:(OI)(CI)F"
)

$hmacPath = Join-Path $secretsDir "broker_hmac.key"
$totpPath = Join-Path $secretsDir "totp.key"
$hmacCreated = $false
$totpCreated = $false

if (-not (Test-Path -LiteralPath $hmacPath)) {
    $hmacSecret = New-RandomHexSecret 32
    Write-Utf8NoBom -Path $hmacPath -Text $hmacSecret
    $hmacCreated = $true
    Write-Ok "已生成全新 256-bit HMAC 密钥"
} else {
    $hmacSecret = (Get-Content -LiteralPath $hmacPath -Raw).Trim()
    Write-Ok "检测到已有 broker_hmac.key，保持不变"
}

if (-not (Test-Path -LiteralPath $totpPath)) {
    $totpSecret = New-RandomBase32Secret 20
    Write-Utf8NoBom -Path $totpPath -Text $totpSecret
    $totpCreated = $true
    Write-Ok "已生成全新 160-bit Base32 TOTP 密钥"
} else {
    $totpSecret = (Get-Content -LiteralPath $totpPath -Raw).Trim()
    Write-Ok "检测到已有 totp.key，保持不变"
}

# ==============================================================================
# Step 5: 写入 WinSW XML 并注册 NT SERVICE\MuseBroker 服务
# ==============================================================================
Write-Step "Step 5: 配置并注册 Windows 服务 MuseBroker (NT SERVICE\MuseBroker)"

$winswXmlPath = Join-Path $runtimeDir ($SERVICE_NAME + ".xml")
$winswXml = @"
<service>
  <id>$SERVICE_NAME</id>
  <name>MuseBroker Security Policy Service</name>
  <description>Zero-trust policy broker and HMAC/TOTP RPC gateway for Meta Muse PC control.</description>
  <executable>$runtimePythonExe</executable>
  <arguments>-s -m src.broker.main</arguments>
  <workingdirectory>$appDir</workingdirectory>
  <serviceaccount>
    <username>$SERVICE_ACCOUNT</username>
    <allowservicelogon>true</allowservicelogon>
  </serviceaccount>
  <env name="MUSE_BROKER_DATA_DIR" value="$InstallRoot" />
  <env name="MUSE_BROKER_HOST" value="$BindHost" />
  <env name="MUSE_BROKER_PORT" value="$Port" />
  <env name="MUSE_PIPE_NAME" value="$PIPE_NAME" />
  <env name="MUSE_OWNER_USER" value="$OwnerUser" />
  <env name="MUSE_OWNER_SID" value="$ownerSid" />
  <env name="MUSE_OWNER_PROFILE" value="$ownerProfile" />
  <env name="MUSE_SERVICE_ACCOUNT" value="$SERVICE_ACCOUNT" />
  <logpath>$logsDir</logpath>
  <log mode="roll-by-size">
    <sizeThreshold>10240</sizeThreshold>
    <keepFiles>5</keepFiles>
  </log>
  <onfailure action="restart" delay="5 sec" />
  <onfailure action="restart" delay="15 sec" />
  <onfailure action="restart" delay="60 sec" />
  <resetfailure>1 hour</resetfailure>
</service>
"@
Write-Utf8NoBom -Path $winswXmlPath -Text $winswXml

if ($null -eq (Get-Service -Name $SERVICE_NAME -ErrorAction SilentlyContinue)) {
    & $brokerExePath install
    Assert-CommandSucceeded "WinSW install MuseBroker"
    Write-Ok "已注册 Windows 服务 MuseBroker"
} else {
    Write-Ok "Windows 服务 MuseBroker 已存在，已刷新配置 XML"
}

# 启用虚拟服务 SID (SERVICE_SID_TYPE_UNRESTRICTED) 确保 NT SERVICE\MuseBroker 可用于 ACL
& sc.exe sidtype $SERVICE_NAME unrestricted | Out-Null
if ($LASTEXITCODE -ne 0) {
    Write-Warn "sc.exe sidtype 返回非零，将继续尝试设置 NTFS ACL"
}

# ==============================================================================
# Step 6: 严格锁定 NTFS ACL (切断日常用户对 runtime / app / secrets / state 的写权)
# ==============================================================================
Write-Step "Step 6: 锁定 C:\ProgramData\MuseBroker 独占 NTFS 权限"

# 根目录：仅 SYSTEM/Administrators 可写；MuseBroker 与日常用户仅可遍历读取
# 注意：icacls 传 SID 必须带前导星号 (*S-1-5-...)，且用通用内置 SID 彻底规避中文系统语言差异
Set-DirectoryAclStrict -Path $InstallRoot -GrantArgs @(
    "*S-1-5-18:(OI)(CI)F",
    "*S-1-5-32-544:(OI)(CI)F",
    ($SERVICE_ACCOUNT + ":RX"),
    ("*" + $ownerSid + ":RX")
)

# runtime 与 app：仅 SYSTEM/Administrators 可写；MuseBroker 与日常用户均只读 RX (封堵提权！)
# 必须加 -ResetChildren，清除 pip 从 %TEMP% 移入 wheel 时残留的非继承旧 ACL
foreach ($roDir in @($runtimeDir, $appDir)) {
    Set-DirectoryAclStrict -Path $roDir -ResetChildren -GrantArgs @(
        "*S-1-5-18:(OI)(CI)F",
        "*S-1-5-32-544:(OI)(CI)F",
        ($SERVICE_ACCOUNT + ":(OI)(CI)RX"),
        ("*" + $ownerSid + ":(OI)(CI)RX")
    )
}

# downloads 目录：仅管理员与 SYSTEM 可访问
Set-DirectoryAclStrict -Path $downloadsDir -GrantArgs @(
    "*S-1-5-18:(OI)(CI)F",
    "*S-1-5-32-544:(OI)(CI)F"
)

# secrets 目录：严格仅 SYSTEM / Administrators / NT SERVICE\MuseBroker 可读 —— 日常用户零访问权！
Set-DirectoryAclStrict -Path $secretsDir -GrantArgs @(
    "*S-1-5-18:(OI)(CI)F",
    "*S-1-5-32-544:(OI)(CI)F",
    ($SERVICE_ACCOUNT + ":(OI)(CI)RX")
)
# 重置 secrets\ 下已有文件的权限使其严格继承新锁定的目录 ACL（防止升级时残留旧 ACE）
Get-ChildItem -LiteralPath $secretsDir -Recurse -Force -ErrorAction SilentlyContinue | ForEach-Object {
    & icacls.exe $_.FullName /reset | Out-Null
    Assert-CommandSucceeded ("icacls /reset " + $_.FullName)
}

# state / audit / logs 目录：MuseBroker 可读写，日常用户仅只读 RX (防策略篡改与删日志！)
foreach ($rwDir in @($stateDir, $auditDir, $logsDir)) {
    Set-DirectoryAclStrict -Path $rwDir -GrantArgs @(
        "*S-1-5-18:(OI)(CI)F",
        "*S-1-5-32-544:(OI)(CI)F",
        ($SERVICE_ACCOUNT + ":(OI)(CI)M"),
        ("*" + $ownerSid + ":(OI)(CI)RX")
    )
}
Write-Ok ("全部目录 NTFS 隔离权限已生效 (secrets 对 " + $OwnerUser + " 零访问)")

# ==============================================================================
# Step 7: 启动 MuseBroker 并验证 /healthz
# ==============================================================================
Write-Step "Step 7: 启动 MuseBroker 服务并验证本地健康检查"

if (-not $SkipServiceStart) {
    Start-Service -Name $SERVICE_NAME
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
        throw ("MuseBroker started but failed health check at " + $healthUrl + ". Inspect logs in " + $logsDir)
    }
    Write-Ok ("GET " + $healthUrl + ' -> {"status":"ok"}')
} else {
    Write-Warn "Skipped starting MuseBroker (-SkipServiceStart)"
}

# ==============================================================================
# Step 8: 配置 Windows 防火墙 (仅允许 Tailscale 100.64.0.0/10 访问 TCP 18765)
# ==============================================================================
Write-Step "Step 8: 配置 Windows 防火墙精确入站白名单与 Tailscale 网卡 Private 属性"

Remove-NetFirewallRule -DisplayName $FW_ALLOW_NAME -ErrorAction SilentlyContinue
Remove-NetFirewallRule -DisplayName $FW_BLOCK_NAME -ErrorAction SilentlyContinue
Remove-NetFirewallRule -DisplayName $FW_BLOCK_IPV6_NAME -ErrorAction SilentlyContinue

# 放行 Tailscale CGNAT IPv4 与 Tailscale IPv6 ULA
New-NetFirewallRule `
    -DisplayName $FW_ALLOW_NAME `
    -Direction Inbound `
    -Action Allow `
    -Protocol TCP `
    -LocalPort $Port `
    -RemoteAddress @("100.64.0.0/10", "fd7a:115c:a1e0::/48") `
    -Profile Any `
    -Enabled True | Out-Null

# 显式阻断所有非 Tailscale 的远端 IPv4 段访问该端口 (Windows 防火墙 Block 优先于 Allow，
# 即使其他程序放行了 python.exe 也绝不会将 18765 暴露到局域网或公网！)
New-NetFirewallRule `
    -DisplayName $FW_BLOCK_NAME `
    -Direction Inbound `
    -Action Block `
    -Protocol TCP `
    -LocalPort $Port `
    -RemoteAddress @("0.0.0.0-100.63.255.255", "100.128.0.0-126.255.255.255", "128.0.0.0-255.255.255.255") `
    -Profile Any `
    -Enabled True | Out-Null

# 显式阻断公网 IPv6 (2000::/3) 与链路本地 IPv6 (fe80::/10) 入站该端口，保留 ::1 与 Tailscale ULA
New-NetFirewallRule `
    -DisplayName $FW_BLOCK_IPV6_NAME `
    -Direction Inbound `
    -Action Block `
    -Protocol TCP `
    -LocalPort $Port `
    -RemoteAddress @("2000::/3", "fe80::/10") `
    -Profile Any `
    -Enabled True | Out-Null

Write-Ok ("已配置防火墙规则: 仅允许 Tailscale (100.64.0.0/10 & fd7a:115c:a1e0::/48) 访问 TCP " + $Port)

# 若本机已安装 Tailscale 虚拟网卡，确保其网络类别为 Private
$tsProfiles = Get-NetConnectionProfile -ErrorAction SilentlyContinue | Where-Object {
    $_.InterfaceAlias -like "*Tailscale*" -or $_.Name -like "*Tailscale*"
}
foreach ($prof in $tsProfiles) {
    if ($prof.NetworkCategory -ne "Private") {
        Set-NetConnectionProfile -InterfaceIndex $prof.InterfaceIndex -NetworkCategory Private -ErrorAction SilentlyContinue
        Write-Ok ("Set Tailscale NIC '" + $prof.InterfaceAlias + "' NetworkCategory -> Private")
    } else {
        Write-Ok ("Tailscale NIC '" + $prof.InterfaceAlias + "' already Private")
    }
}

# ==============================================================================
# Step 9: 注册 Session-1 登录自启任务 MuseDesktopHelper (严格 Medium IL 非提权)
# ==============================================================================
Write-Step "Step 9: 注册 Session-1 交互式桌面小助手登录任务 (Medium IL)"

$desktopExe = $runtimePythonwExe
if (-not (Test-Path -LiteralPath $desktopExe)) {
    $desktopExe = $runtimePythonExe
}

$taskUserId = $env:COMPUTERNAME + "\" + $OwnerUser
$taskAction = New-ScheduledTaskAction -Execute $desktopExe -Argument ('-s "' + $desktopLauncherPath + '"') -WorkingDirectory $appDir
$taskTrigger = New-ScheduledTaskTrigger -AtLogOn -User $taskUserId
$taskPrincipal = New-ScheduledTaskPrincipal -UserId $taskUserId -LogonType Interactive -RunLevel Limited
$taskSettings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -ExecutionTimeLimit ([TimeSpan]::Zero) `
    -RestartCount 3 `
    -RestartInterval (New-TimeSpan -Minutes 1)

Register-ScheduledTask `
    -TaskName $DESKTOP_TASK_NAME `
    -Action $taskAction `
    -Trigger $taskTrigger `
    -Principal $taskPrincipal `
    -Settings $taskSettings `
    -Description "Session-1 interactive tray helper for MuseBroker (Medium IL, non-elevated)." `
    -Force | Out-Null
Write-Ok ("已注册非提权登录自启任务: " + $DESKTOP_TASK_NAME)

# ==============================================================================
# Step 10: 本机安全与电源加固 (禁用 Guest / 关 8 分钟屏保 / 不碰 UU远程)
# ==============================================================================
Write-Step "Step 10: 禁用 Guest 账户并优化 AC 电源与屏保设置"

try {
    $guestUser = Get-LocalUser -Name "Guest" -ErrorAction SilentlyContinue
    if ($null -ne $guestUser -and $guestUser.Enabled) {
        Disable-LocalUser -Name "Guest"
        Write-Ok "已禁用本地 Guest 账户"
    } else {
        Write-Ok "本地 Guest 账户已处于禁用状态"
    }
} catch {
    Write-Warn ("禁用 Guest 账户时遇到异常: " + $_.Exception.Message)
}

# 关闭当前用户桌面屏保 (如以不同管理员身份运行，提示在目标登录账号下同步关闭)
try {
    $desktopReg = "HKCU:\Control Panel\Desktop"
    if (Test-Path $desktopReg) {
        Set-ItemProperty -Path $desktopReg -Name "ScreenSaveActive" -Value "0" -ErrorAction SilentlyContinue
        Write-Ok "已关闭当前会话屏保 (ScreenSaveActive=0)"
    }
} catch {
    Write-Warn ("关闭屏保失败: " + $_.Exception.Message)
}

# 插电不断网、不睡眠；合盖动作使用显式电源 GUID (适配 HP Modern Standby)，传入 -KeepLidSleep 则保留现状
& powercfg.exe /change standby-timeout-ac 0 | Out-Null
if (-not $KeepLidSleep) {
    $subButtonsGuid = "4f971e89-eebd-4455-a8de-9e59040e7347"
    $lidActionGuid = "5ca83367-6e45-459f-a27b-476b1d01c936"
    try {
        & powercfg.exe /setacvalueindex SCHEME_CURRENT $subButtonsGuid $lidActionGuid 0 | Out-Null
        if ($LASTEXITCODE -eq 0) {
            & powercfg.exe /setactive SCHEME_CURRENT | Out-Null
            Write-Ok "已配置插电不睡眠 + 插电合盖不休眠 (传入 -KeepLidSleep 可保持原合盖策略)"
        } else {
            Write-Warn "当前电源方案不支持通过 powercfg 修改合盖动作 (exit=$LASTEXITCODE)，请在控制面板「电源选项 -> 选择关闭盖子的功能」手动将接通电源设为“不采取任何操作”。"
        }
    } catch {
        Write-Warn ("设置插电合盖不休眠失败，请手动在控制面板配置: " + $_.Exception.Message)
    }
} else {
    Write-Ok "已配置插电不睡眠 (已按 -KeepLidSleep 保留原合盖策略)"
}

# ==============================================================================
# Step 11: 一次性打印 TOTP 扫码二维码与 HMAC 密钥 (仅输出到终端，绝不落盘日志)
# ==============================================================================
Write-Step "Step 11: 首次配对凭据 (仅在屏幕显示，请立即保存后清空终端)"

$encodedLabel = [System.Uri]::EscapeDataString("MuseBroker:" + $OwnerUser)
$otpauthUri = "otpauth://totp/" + $encodedLabel + "?secret=" + $totpSecret + "&issuer=MuseBroker&algorithm=SHA1&digits=6&period=30"

Write-Host ""
Write-Host "==================== 1) 手机验证器扫码 (TOTP 动态码) ====================" -ForegroundColor Yellow
Write-Host "请用手机上的「Apple 密码 / Microsoft Authenticator / Google Authenticator / 微信验证器小程序」扫描:"
Write-Host ("URI   : " + $otpauthUri)
Write-Host ("Secret: " + $totpSecret + "  (如不方便扫码，可手动输入此 Base32 密钥)")
Write-Host ""

# 用隔离运行时 + qrcode 渲染终端 ASCII 二维码 (绝不写入磁盘图片)
$qrScript = @"
import sys
sys.path.insert(0, r"$desktopSiteDir")
try:
    import qrcode
    qr = qrcode.QRCode(border=2)
    qr.add_data(sys.argv[1])
    qr.make(fit=True)
    qr.print_ascii(invert=True)
except Exception as e:
    print("[提示] 未渲染终端二维码，请直接使用上方 URI 或 Secret 手动录入: " + str(e))
"@
& $runtimePythonExe -c $qrScript $otpauthUri

Write-Host ""
Write-Host "==================== 2) 云端萝卜仔 HMAC 通信密钥 =======================" -ForegroundColor Yellow
if ($hmacCreated) {
    Write-Host "请将以下密钥粘贴到云端 Muse VM 的 ~/.muse-pc/config.env (chmod 600)，绝勿发到公开群/仓库:"
} else {
    Write-Host "以下为当前生效的 HMAC 密钥 (请确认与云端 ~/.muse-pc/config.env 一致):"
}
Write-Host ("MUSE_PC_SECRET=" + $hmacSecret) -ForegroundColor Magenta
Write-Host ("MUSE_PC_URL=http://<你的电脑Tailscale_IP>:" + $Port)
Write-Host "========================================================================" -ForegroundColor Yellow
Write-Host ""
Write-Ok "安装全部完成！建议现在运行 `Start-ScheduledTask -TaskName MuseDesktopHelper` 立即拉起右下角托盘小助手。"

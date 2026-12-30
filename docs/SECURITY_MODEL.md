# 安全模型与零信任设计说明（Security Model）

本项目遵循**最小权限、职责分离、默认拒绝（Fail-Closed）与可观测可审计**四项原则，确保即便云端大模型遭遇**间接提示词注入（Indirect Prompt Injection）**，也无法在未经主人授权的情况下提权、窃取核心隐私或篡改安全策略。

---

## 1. 核心威胁模型

| 威胁场景 | 风险后果 | 本方案的硬防线 |
|---|---|---|
| **间接提示词注入**（AI 读恶意网页/仓库/截图） | 诱导 AI 读 `.ssh` / 主浏览器 Cookie / 给自己开全盘权限 | Broker 独立权限隔离 + L3 硬黑名单 + TOTP 审批（AI 永无自批权） |
| **同账号策略自篡改** | 若策略与密钥存于登录用户目录下，被注入的代码可直接改写 `policy.json` 或偷走 `totp.key` | Plane 1 运行于独立低权虚拟服务 `NT SERVICE\MuseBroker`，`secrets/` 对日常用户 **零访问权**，`state/`/`audit/`/`app/`/`runtime/` 对日常用户 **仅只读** |
| **非系统盘 Python 提权** | Windows 非系统盘（如 `D:\python`）默认继承 `Authenticated Users: Modify`，若系统服务调用它可被写入 `sitecustomize.py` 提权 | `MuseBroker` 严禁使用宿主 Python；内置官方 **Embeddable Python 3.13.9** 于 `C:\ProgramData\MuseBroker\runtime\`（`icacls /inheritance:r` 锁定），移除 `import site` 并强制 `-s` 启动 |
| **个人 AI CLI 插件沙箱逃逸** | 本机 `~/.codex/config.toml` 或 MCP 可能挂载了主 Chrome、Gmail、Drive、桌面控制等沙箱外插件 | 调度 Codex 强制传 `--ignore-user-config --ignore-rules -c windows.sandbox="elevated" --sandbox workspace-write`；调度 `agy` 强制 `--mode auto --sandbox --disable-slash-commands`（禁用 `--dangerously-skip-permissions`） |
| **后台窗口句柄（HWND）绕过** | Windows UIA 支持对后台窗口直接 `Invoke()`/`SetValue()`，仅检查前景窗口会被绕过 | `window.list` 隐藏 L3 窗口 `hwnd`；`ui.tree` / `ui.invoke` / `ui.set_value` 强制校验实际 `target_hwnd` 的进程路径与窗口标题；`ui.input` 执行前毫秒级 Anti-TOCTOU 前景复核 |
| **微信桥出站数据外泄** | 上游 `ilink.py` 的 `cmd_send`/`cmd_proactive` 不校验收件人是否在白名单 | `ilink_safe_wrapper.py` 在所有出站命令前强制校验收件人属于 `owner.json`，并拦截前导 `-` / `--data-dir` 参数绕过 |
| **大模型忽略急停指令** | 被提示词注入的 AI 可能无视微信里的 `/lock` | `/lock` / `熔断` 在 `ilink-watch.sh` 唤醒 LLM 前由 `ilink_safe_wrapper.py intercept-batch` 确定性直调电脑 `policy.lockdown`；另备电脑托盘红键、全局热键 `Ctrl+Alt+Shift+Pause`、本地控制台红键 |
| **公网暴露与 OpenSSH 漏洞** | Windows OpenSSH 曾爆出预认证 RCE（如 `CVE-2026-125570`）及配置坑 | **完全不安装 OpenSSH Server**；Broker 仅经 Tailscale 私网 `18765` 端口接入，叠加 **Windows IPv4+IPv6 防火墙** + **Python 应用层源 IP CIDR 白名单** + **HMAC-SHA256 防重放签名** + **Tailscale Default-Deny Tag Grants** 四层防护 |
| **本地控制台 XSS / CSRF / DNS 重绑定** | 浏览器网页恶意脚本试图调用本机 `127.0.0.1` 管理接口 | 随机临时端口绑定 `127.0.0.1`、精确 `Host` 校验、256-bit `X-Muse-Dash-Token`（`hmac.compare_digest`）、`Origin` + `Sec-Fetch-Site` 校验、独立 `HttpOnly; SameSite=Strict` 页面刷新 Cookie、全量 HTML 转义且零 inline `onclick=` |

---

## 2. 双平面隔离架构

- **Plane 1：`MuseBroker`（Windows 服务，虚拟账号 `NT SERVICE\MuseBroker`，非 `SYSTEM`）**
  - 唯一持有 `secrets/broker_hmac.key`、`secrets/totp.key` 读权限及 `state/policy.json`、`state/leases.json`、`audit/audit.jsonl` 写权限。
  - 开机即以 `FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE | PIPE_REJECT_REMOTE_CLIENTS` 创建 Named Pipe `\\.\pipe\muse-desktop-v1`，SDDL 仅放行 `SYSTEM`、`Administrators`、`NT SERVICE\MuseBroker` 与指定登录用户 SID。
- **Plane 2：`MuseDesktopHelper`（登录用户 Session 1，Medium IL 非提权）**
  - 天然运行在 Windows UAC 隔离边界之下，**无法读取也无法点击 UAC 管理员安全桌面弹窗**。
  - 即使同账号下运行了恶意程序，也无法读取 `secrets/`、无法改写 `policy.json`、无法删除审计日志、也无法未经 TOTP 解封 `lockdown`。

---

## 3. 四级权限与 L3 永久禁区

| 层级 | 模式 | 能力边界 | 切换方式 |
|---|---|---|---|
| **L0** | `observe` | 只读巡检、白名单目录只读、L3 打码截屏、UIA 只读树（密码框自动脱敏）、只读 `git` 查询 | 随时降级，免验证 |
| **L1** | `dev`（默认） | 非系统盘及用户目录常规读写（删除强制进回收站）、沙箱化 `agy`/`codex`（自动 `muse/*` 分支）、非 L3 常规桌面软件 UIA/键鼠（L1 禁用终端/IDE/解释器/脚本后缀启动与高危热键） | 默认基线；从 `lockdown`/`observe` 恢复需 6 位 TOTP |
| **L2** | `full-assist` / 窄租约 | 按分项布尔位精确放行：永久删除、读剪贴板、受控 Shell、扩展应用/IDE GUI（窄租约绝不借 `tier=="L2"` 解锁其他能力） | 限时租约（15–240 分钟自动回落）+ 6 位 TOTP 审批 |
| **L3** | **永久硬锁** | `C:\ProgramData\MuseBroker\*`、`.ssh`/`.aws`/`.gnupg`/`.kube`、`.codex`/`.gemini`、Chrome/Edge/Firefox `User Data`、PC 微信（`WeChat.exe`/`Weixin.exe` 及数据目录）、密码管理器（KeePass/Bitwarden/1Password）、网银/支付窗口、Tailscale/Clash 配置、Windows 安全/防火墙/注册表/计划任务、既有远控软件（GameViewer/UU远程） | **即使输入正确 TOTP 也无法解锁**；路径规范化防御 `..`、符号链接/Junction、NTFS ADS (`:stream`)、UNC/`\\?\`、8.3 短名、尾部点与空格绕过 |

---

## 4. 审计与离线急停保证

- **防篡改哈希链日志（`C:\ProgramData\MuseBroker\audit\audit.jsonl`）**：每条记录包含 `prev_hash -> entry_hash`（SHA-256 链式校验）并自动脱敏密钥与 TOTP 码，可在本地控制台或微信随时核验完整性。
- **离线熔断保护**：若管道短暂离线期间用户在本地触发了紧急熔断，桌面小助手会锁定 `_pending_lockdown_reason`，待重连 Broker 后优先强推 `lockdown` 直至确认，绝不被 Broker 旧状态覆盖解封。
- **4 层独立急停开关**：全局热键 `Ctrl+Alt+Shift+Pause`（1s） / 托盘红键与控制台红键（1s） / 微信 `/lock` 确定性拦截（3s） / Tailscale 控制台断开 `tag:muse` 或停止 `MuseBroker` 服务（10s）。

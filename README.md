# Muse PC Control

> **用个人微信主号安全指挥你的 Windows 10/11 电脑** —— 基于 **Meta Muse（云端大脑）+ 腾讯官方 iLink 微信通道 + Tailscale 加密私网 + 本机双平面零信任架构**。

- 🔒 **零信任安全底座**：不开放公网端口、不装 OpenSSH Server、独立隔离 Python 运行时、L0–L3 四级权限、L3 核心隐私区永久硬锁、手机 6 位动态码（TOTP）动态改权限、SHA-256 哈希链防篡改审计。
- 🖥️ **原生感桌面控制台**：左键单击右下角托盘小绿点即开本地 `127.0.0.1` 控制台，实时查看连接/电量/磁盘/L2 租约与中文操作流水，支持一键紧急熔断、一键切只读、6 位码解封。
- 🤖 **全电脑可控 + 沙箱编程**：支持高清 DPI 感知截屏（自动涂黑打码 PC 微信/密码器等 L3 窗口）、回收站安全文件管理、Windows UIA/键鼠语义操控、沙箱化调度 `agy` 与 `codex`（自动隔离个人高危插件并切独立 `muse/*` 分支）。
- 💬 **微信体验深度打磨**：官方 iLink 通道 1 对 1 私聊护主号、强制出站白名单、确定性 `/lock` 急停、语音回复走 `.mp3` 文件回传、实测提速至 ~20 秒并附 Meta Muse 云端休眠保活与换代自愈实践。
- 🧩 **不破坏既有习惯**：兼容 Clash Verge Rev 2.6+（Mihomo TUN）、保留用户原有远程桌面软件（如 UU远程 / GameViewer / Sunshine）、支持保留笔记本合盖休眠习惯、开机进桌面自动恢复在线。

---

## 整体架构

```text
个人微信 ──> 腾讯官方 iLink 通道 ──> 加固版 wechat-ilink-muse-bridge (云端 $HOME)
                                            │  • 锁定 commit 127f267c / 禁自动更新
                                            │  • 出站强校验 owner.json / 每日主动<=6条
                                            │  • 非 LLM 确定性 /lock 急停 / 语音走 .mp3
                                    Meta Muse（云端大脑）
                                            │ Tailscale 私网 (Default-Deny: tag:muse -> tag:win-pc:18765)
                                            ▼
                     Plane 1: MuseBroker Windows 服务 (NT SERVICE\MuseBroker)
                     • 隔离 Embeddable Python 3.13.9 + WinSW + 独占 secrets/state/audit ACL
                     • HMAC-SHA256 签名防重放 + IPv4/IPv6 防火墙 + 源 IP 白名单
                     • L0~L3 策略引擎 + TTL 限时租约 + 纯 Python RFC 6238 TOTP
                     • SHA-256 哈希链审计日志 (audit.jsonl)
                                            │ ACL 反向 Named Pipe (\\.\pipe\muse-desktop-v1)
                                            ▼
                     Plane 2: MuseDesktopHelper (Session 1 交互式托盘进程，Medium IL)
                     • 左键打开本地 127.0.0.1 控制台 (防 XSS / CSRF / DNS 重绑定)
                     • 125%+ DPI 感知高清截屏 (锁屏检测 + L3 窗口涂黑打码)
                     • 沙箱化 agy / codex 调度 + 白名单文件 (回收站删除) + UIA / SendInput
                     • 全局急停热键 Ctrl+Alt+Shift+Pause + 托盘红键熔断
```

---

## 文档导航

| 文档 | 内容 |
|---|---|
| 📘 **[从零部署与实战调优指南](docs/SETUP_GUIDE.md)** | **新用户必读**：Clash Verge 2.6 TUN 避坑、Tailscale ACL 与标签、管理员一键安装、手机 TOTP 手动配置、云端加固、20 秒提速、云端 VM 休眠保活取舍、开机自启与排障大全 |
| 🛡️ **[安全模型与威胁分析](docs/SECURITY_MODEL.md)** | 双平面隔离、L0–L3 权限矩阵、防提示词注入、防 `D:\python` 提权、防 Codex 插件逃逸、防后台 `hwnd` 绕过与 Dashboard 防护 |
| 📋 **[云端 Meta Muse 部署指令](deploy/cloud_muse_pack/给萝卜仔的部署指令.md)** | 可直接复制发给 Meta Muse 的云端安装与加固清单 |
| 🧭 **[V2 纯微信设计方案](docs/微信指挥电脑方案_V2纯微信版.md)** | 方案选型背景与原版对比说明 |

---

## 快速开始（概览）

详细图文级步骤与避坑提示请直接阅读 **[docs/SETUP_GUIDE.md](docs/SETUP_GUIDE.md)**：

```powershell
# 1. 克隆仓库并运行全量自动化安全测试（76 项测试）
git clone https://github.com/CarrotRab/muse-pc-control.git
cd muse-pc-control
python -m unittest discover -s tests -v

# 2. 按 docs/SETUP_GUIDE.md 配置 Clash Verge TUN 排除与 Tailscale ACL

# 3. 管理员 PowerShell 一键安装本机底座（笔记本推荐加 -KeepLidSleep 保留合盖休眠）
powershell -ExecutionPolicy Bypass -File ".\deploy\install_pc_admin.ps1" -KeepLidSleep

# 4. 立刻拉起右下角托盘小助手（左键单击绿色圆点打开本地控制台）
schtasks /Run /TN "MuseDesktopHelper"

# 5. 将 deploy/cloud_muse_pack/ 下的 2 个脚本和部署指令发给 Meta Muse 完成微信对接
```

### 日常热更新与回滚
```powershell
# 代码修改后 3 秒无损热更新（绝不动 secrets / state / audit / Tailscale / 已有远控）
powershell -ExecutionPolicy Bypass -File ".\deploy\update_pc_app_admin.ps1"

# 一键卸载回滚（默认保留数据，加 -PurgeData 彻底清空）
powershell -ExecutionPolicy Bypass -File ".\deploy\uninstall_pc_admin.ps1"
```

---

## 客观能力边界（使用前必看）

- **响应速度**：经 Hybrid 常驻 + Worker 精简 + `--max-width 1280` 截屏优化后，端到端响应约 **20 秒**（受限于 Meta Muse 云端平台冷唤醒机制，无法做到本地 3 秒秒回）。
- **微信主动发消息限制**：受腾讯官方 iLink 协议限制，用户超过 **~24 小时** 未在微信主动发消息后 `context_token` 会失效，且每周期主动推送上限约 **10 条**（包装器默认护栏压在 6 条/天）。发任意一个字即可刷新下一个 24 小时窗；正常一来一回聊天不限量。
- **语音与动态画面**：微信通道支持你发语音给 AI，但 AI 发不出绿色微信语音条（本方案自动转 `.mp3` 文件发送）；日常看电脑走高清打码静态截图，实时动态操控请配合你原有的远程桌面软件。
- **云端休眠与保活取舍**：Meta Muse 云端 VM 存在平台级闲置休眠（`VmLease: held_not_engaged`）与定期换代机制，单靠 Windows 后台应用权限无法完全阻止。建议配合平台级轻量 Cron（约 **10～15 分钟**一次，静默脚本几乎不耗 Token）平衡保活与每日定时任务额度；休眠空档内微信顶部偶发「暂无法连接」不会丢消息，下一周期唤醒后自动处理（急用时点开手机/电脑 Muse App 可立刻唤醒）。详情见 [docs/SETUP_GUIDE.md](docs/SETUP_GUIDE.md#9-步骤八理解并缓解云端休眠掉线暂无法连接-openclaw)。

---

## 目录结构

```text
.
├── docs/
│   ├── SETUP_GUIDE.md                   # 从零部署、提速、云端保活与排障完整教程
│   ├── SECURITY_MODEL.md                # 安全架构与威胁模型详解
│   └── 微信指挥电脑方案_V2纯微信版.md     # 方案设计说明
├── src/
│   ├── common/protocol.py               # 共享协议、HMAC 签名与 L3 永久禁区匹配器
│   ├── broker/                          # Plane 1: Windows 服务安全门卫（纯标准库零依赖）
│   └── desktopd/                        # Plane 2: Session-1 托盘小助手与本地控制台
├── deploy/
│   ├── install_pc_admin.ps1             # 管理员一键安装脚本（自动识别当前用户名）
│   ├── update_pc_app_admin.ps1          # 3 秒无损热更新脚本
│   ├── uninstall_pc_admin.ps1           # 一键回滚卸载脚本
│   ├── clash_verge_tailscale_merge.yaml # Clash Verge Rev 2.6+ 放行配置
│   ├── tailscale_acl.json               # Tailscale 最小权限 Grants ACL
│   └── cloud_muse_pack/                 # 云端 Meta Muse 客户端、微信桥加固包装器与指令
└── tests/                               # 76 项单元、安全对抗与端到端自动化测试
```

---

## 开源协议与免责声明

本项目采用 [MIT License](LICENSE) 开源。请严格遵守腾讯《微信 ClawBot 功能使用条款》与 Meta Muse 服务条款，仅限个人合法效率场景使用，严禁用于群发营销、违规内容传播或未经授权访问他人设备。

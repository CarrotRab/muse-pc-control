# 从零部署与实战调优指南（Windows 10/11 × Meta Muse × 微信）

这份文档面向**任何第三方使用者**，完整记录从 0 到 1 跑通「微信主号 ↔ Meta Muse 云端大脑 ↔ Tailscale 私网 ↔ Windows 电脑零信任控制」的全部操作步骤、实测踩坑与提速保活细节。

> **安全前提**：全程不开放公网端口、不安装 Windows OpenSSH Server、不关闭系统防火墙、不卸载你原有的远程桌面软件（如 UU远程 / GameViewer / Sunshine）、不将任何密钥写入 Git 或聊天记录。

---

## 目录

1. [前置准备](#1-前置准备)
2. [步骤一：配置本机代理排除 Tailscale（Clash Verge Rev 2.6+ 避坑）](#2-步骤一配置本机代理排除-tailscaleclash-verge-rev-26-避坑)
3. [步骤二：安装 Tailscale 与配置最小权限 ACL](#3-步骤二安装-tailscale-与配置最小权限-acl)
4. [步骤三：可选安装本机 AI 编程 CLI（agy / codex）](#4-步骤三可选安装本机-ai-编程-cliagy--codex)
5. [步骤四：一键部署电脑端安全门卫与托盘控制台](#5-步骤四一键部署电脑端安全门卫与托盘控制台)
6. [步骤五：手机添加 6 位动态验证码（TOTP）](#6-步骤五手机添加-6-位动态验证码totp)
7. [步骤六：云端 Meta Muse 接入微信与加固](#7-步骤六云端-meta-muse-接入微信与加固)
8. [步骤七：实战提速（从 1～2 分钟压到 ~20 秒）](#8-步骤七实战提速从-12-分钟压到-20-秒)
9. [步骤八：理解并缓解云端休眠掉线（「暂无法连接 OpenClaw」）](#9-步骤八理解并缓解云端休眠掉线暂无法连接-openclaw)
10. [日常使用、本地控制台、开机自启与排障速查](#10-日常使用本地控制台开机自启与排障速查)

---

## 1. 前置准备

| 项 | 要求 | 说明 |
|---|---|---|
| **电脑系统** | Windows 10 / 11（家庭版、专业版均可） | 无需 RDP、无需 `gpedit.msc`、无需 OpenSSH Server |
| **宿主 Python** | Python 3.10+（仅安装时 `pip --target` 用一次） | 运行时完全使用安装脚本自动拉取并校验的独立 **Embeddable Python 3.13.9** |
| **私网组网** | 免费个人版 [Tailscale](https://tailscale.com/download/windows) | 无需公网 IP、无需自有域名、无需 VPS |
| **云端 AI 大脑** | Meta Muse（支持桌面版 + 云端 Secure VM + Tailscale Connector） | 微信桥跑在 Muse 云端 VM 持久家目录 `$HOME` 下 |
| **手机验证器** | 任意支持 TOTP（RFC 6238）的 App | 如 iPhone 自带「密码」App、微软 Authenticator、Google Authenticator、Bitwarden 或微信小程序验证器 |
| **可选远程看屏** | 保留你已有的远控软件（如 UU远程 / GameViewer / Sunshine+Moonlight） | 日常 95% 看桌面靠微信直接发高清打码截图；仅锁屏解锁或手动操鼠标时用远控 |

---

## 2. 步骤一：配置本机代理排除 Tailscale（Clash Verge Rev 2.6+ 避坑）

如果你的 Windows 电脑开启了 **Clash Verge Rev（Mihomo TUN 模式 + Fake-IP DNS）**，装完 Tailscale 前必须先把 Tailscale 网段排除，否则 TUN 虚拟网卡会抢路由导致 Tailscale 不通。

> **⚠️ Clash Verge Rev 2.6+ 关键踩坑**：
> Clash Verge 2.6 起由应用设置接管 `tun.route-exclude-address`，**把 `tun:` 写进 `Merge.yaml` 会弹出橙色警告并被丢弃！** 必须分成两步设置：

### 2.1 配置 `Merge.yaml`（DNS 与直连规则）
1. 打开 Clash Verge → 左侧「**订阅**」→ 右键「**全局扩展覆写配置（Merge）**」→ 编辑文件。
2. 将本仓库 [`deploy/clash_verge_tailscale_merge.yaml`](../deploy/clash_verge_tailscale_merge.yaml) 的 YAML 内容粘贴进去保存（保留 `profile.store-selected: true`，加入 `*.ts.net` Fake-IP 过滤、`nameserver-policy` 和 `prepend-rules` DIRECT）。
3. 点击「订阅」页右上角刷新/重载配置。

### 2.2 在 Clash Verge 界面设置 TUN 路由排除地址
1. 点击 Clash Verge 左下角「**设置**」。
2. 找到「**虚拟网卡模式（TUN）**」右侧的小齿轮图标点进去。
3. 在「**路由排除地址（Route Exclude Address）**」中填入以下两行并保存：
   ```text
   100.64.0.0/10
   fd7a:115c:a1e0::/48
   ```

---

## 3. 步骤二：安装 Tailscale 与配置最小权限 ACL

1. 从官方页面下载并安装 Windows 版 Tailscale：https://tailscale.com/download/windows
2. 登录你的 Tailscale 账号，记下这台电脑分配到的 `100.x.y.z` 私网 IP（运行 `tailscale ip -4` 可查看）。
3. 打开 Tailscale 网页后台 **Access Controls**（https://login.tailscale.com/admin/acls/file）：
   - 全选编辑框内容清空，完整粘贴本仓库 [`deploy/tailscale_acl.json`](../deploy/tailscale_acl.json)，点击 **Save**。
   - 该策略为 **Default-Deny 最小权限**：内置 `tests` 会自动校验 `tag:muse` **仅能访问 `tag:win-pc` 的 `tcp:18765`**，严格拒绝 22/80/443/445/3389/7897 等其他全部端口；不开启 Exit Node、Funnel 或 Subnet Router。
4. 打开后台顶部 **Machines** 页面打标签：
   - 找到你的 Windows 电脑 → 点最右侧 `...` → **Edit ACL tags** → 勾选 **`tag:win-pc`** → Save。
   - *(等第 7 步云端 Meta Muse 加入 Tailnet 后)* 找到当前在线的云端节点（例如 `muse` 或 `muse-1`）→ 同样勾选 **`tag:muse`** → Save。
   - **⚠️ 重要提醒**：如果云端 VM 换过节点（例如出现了新的 `muse-1`，旧的 `muse` 离线），**务必把 `tag:muse` 打在当前在线的新节点上，并 `Remove` 掉旧离线节点与任何带 `Funnel` 标记的旧设备！** 否则未打标签的云端节点会继承个人账号成员权限（放行全部端口）。

---

## 4. 步骤三：可选安装本机 AI 编程 CLI（agy / codex）

如果你想在微信里一句话让电脑自动写代码、修 Bug（自动开独立 `muse/*` Git 分支并在系统沙箱内运行）：

- **安装 Antigravity 独立 CLI (`agy`)**：
  ```powershell
  irm https://antigravity.google/cli/install.ps1 | iex
  ```
  验证：`& "$env:LOCALAPPDATA\agy\bin\agy.exe" --version`（若本机已登录 Antigravity 桌面端，通常会自动继承登录态；否则跑一次 `agy login`）。
  - *技术细节*：`agy` CLI 以进程工作目录 `cwd` 决定项目路径（`--project` 用于命名/远端项目 ID），本仓库的 `agent_runner.py` 已强制启用 `--mode auto --sandbox --disable-slash-commands --output-format json`，严禁 `--dangerously-skip-permissions`。
- **OpenAI Codex (`codex`)**：
  - 支持全局 npm 版 (`npm i -g @openai/codex`) 或 Microsoft Store MSIX 桌面应用（`agent_runner.py` 动态解析 `OpenAI.Codex` 的 `app\resources\codex.exe`，不硬编码版本号）。
  - **关键插件隔离**：为避免云端调用误触发你个人 `~/.codex/config.toml` 里挂的浏览器/邮箱/CUA 等高危插件，调度器强制以 `--ignore-user-config --ignore-rules --skip-git-repo-check -c windows.sandbox="elevated" --sandbox workspace-write` 运行，**完全不影响你自己平时正常使用 Codex**。

---

## 5. 步骤四：一键部署电脑端安全门卫与托盘控制台

克隆本仓库后，打开 **PowerShell（管理员）**，进入仓库目录运行：

```powershell
# 推荐（笔记本）：保留你原本的“合盖就休眠”，仅插电开盖不休眠
powershell -ExecutionPolicy Bypass -File ".\deploy\install_pc_admin.ps1" -KeepLidSleep

# 台式机或希望合盖也不休眠：去掉 -KeepLidSleep 即可
# 如以其他管理员账号运行，可显式指定日常登录用户名：-OwnerUser YourWindowsUser
```

脚本会自动完成以下全部工作（全程 SHA-256 校验官方安装包，绝不修改已有远控软件）：
1. 创建隔离目录 `C:\ProgramData\MuseBroker\`（`runtime/`、`app/`、`state/`、`secrets/`、`audit/`、`logs/`）。
2. 拉取并校验官方 **Python 3.13.9 Embeddable (64-bit)** 与 **WinSW v2.12.0**；移除 `import site` 并以 `-s` 启动，彻底隔绝宿主可写 Python 目录。
3. 先锁定 `secrets/` 仅 `SYSTEM`/`Administrators`/`NT SERVICE\MuseBroker` 可读（日常登录账号 **零访问权**），再生成 256-bit `broker_hmac.key` 与 160-bit `totp.key`。
4. 注册 Windows 服务 `MuseBroker`（以低权虚拟服务账号 `NT SERVICE\MuseBroker` 运行，非 `SYSTEM`）并验证 `http://127.0.0.1:18765/healthz`。
5. 配置 **IPv4 + IPv6 双保险防火墙**：仅允许 `100.64.0.0/10` 与 `fd7a:115c:a1e0::/48` 入站 TCP `18765`，显式阻断其余公网 IPv4 及 `2000::/3` IPv6 入站；将 Tailscale 网卡设为 `Private`。
6. 注册非提权 Session-1 登录自启任务 `MuseDesktopHelper`（右下角托盘图标 + 本地控制台 + 全局急停热键 `Ctrl+Alt+Shift+Pause`）。
7. 自动禁用多余开启的 `Guest` 账户、清理屏保。

安装完成后，运行一次拉起当前会话的托盘小助手（无需重启电脑）：
```powershell
schtasks /Run /TN "MuseDesktopHelper"
```

---

## 6. 步骤五：手机添加 6 位动态验证码（TOTP）

`install_pc_admin.ps1` 运行结束时会在终端一次性打印两份信息（**绝不落盘到日志，切勿发到公开位置或聊天记录！**）：

1. **`otpauth://totp/MuseBroker:...?secret=<32位大写密钥>&issuer=MuseBroker&algorithm=SHA1&digits=6&period=30`**：
   - **重要**：部分中文 Windows 终端不会渲染图形二维码，直接用这串 URI 即可！
   - 打开手机验证器（iPhone 自带「密码」App / 微软 Authenticator / Google Authenticator / 微信验证器小程序）→ 点「+」→ 选择「**手动输入 / 输入设置密钥**」→ 名称填 `MuseBroker`，密钥框**只填 `secret=` 后到 `&issuer` 前的 32 位字符** → 保存即可看到每 30 秒刷新的 6 位动态码。
   - **安全铁律：绝对不要把 TOTP 密钥发给云端 AI！**
2. **`MUSE_PC_SECRET=<64位十六进制>`**：
   - 仅用于下一步给云端 Meta Muse 写入 `~/.muse-pc/config.env`（`chmod 600`）。
   - 如果事后忘记复制，可在本机管理员 PowerShell 运行 `Get-Content C:\ProgramData\MuseBroker\secrets\broker_hmac.key` 查看。

---

## 7. 步骤六：云端 Meta Muse 接入微信与加固

1. 将 [`deploy/cloud_muse_pack/muse_client.py`](../deploy/cloud_muse_pack/muse_client.py) 与 [`deploy/cloud_muse_pack/ilink_safe_wrapper.py`](../deploy/cloud_muse_pack/ilink_safe_wrapper.py) 上传给你的 Meta Muse 助手。
2. 复制 [`deploy/cloud_muse_pack/给萝卜仔的部署指令.md`](../deploy/cloud_muse_pack/给萝卜仔的部署指令.md) 中的部署指令发给它执行。
3. 待云端建好 `~/.muse-pc/` 后，以**上传临时文件**（不要直接贴在聊天文本里！）的方式将 `MUSE_PC_URL=http://<你的电脑Tailscale_IP>:18765` 与 `MUSE_PC_SECRET` 交给它写入 `~/.muse-pc/config.env`（`chmod 600`）并立刻删除上传文件。
4. 在 Tailscale 后台把刚上线的云端节点打上 **`tag:muse`**。

### 云端侧内置的 5 项关键实测加固
- **版本锁死 & 禁自动更新**：锁定上游 `gfydfhcf/wechat-ilink-muse-bridge` commit `127f267c`（`v1.3.4`），注释 `ilink-watch.sh` 中全部 `version-check --notify`，`ilink_safe_wrapper.py` 无条件阻断 `update-to`/`version-check`/`subscribe`/`rollback`。
- **出站白名单硬锁**：修补上游 `ilink.py` 出站不校验收件人的漏洞，`ilink_safe_wrapper.py` 强制校验所有发往微信的消息/图/文件收件人都在 `owner.json` 内，并拦截 `--data-dir`/`-d` 前导参数绕过。
- **确定性 `/lock` 急停**：在 `~/hooks/scripts/ilink-watch.sh` 唤醒 LLM Worker **之前**执行 `ilink_safe_wrapper.py intercept-batch "$HOME/hooks/state/ilink-pending.json"`，微信发 `/lock` 或 `熔断` 时**完全不经过大模型**直接锁死电脑。
- **Meta Muse VM `:3130` Tailnet 代理自动适配**：Meta Muse 云端 VM 访问 Tailnet 必须走运行时代理（端口 `3130`），`muse_client.py` 已内置 `_resolve_tailnet_proxy()` 对 `100.64.0.0/10` / `*.ts.net` 自动推导 `:3130`（不劫持 `localhost`，保留 `NoRedirect` 防签名外泄，只读查询遇 `RemoteDisconnected` 自动重试 1 次）。
- **微信主号防风控 4 条红线**：仅用官方 iLink 通道 1 对 1 私聊（绝不拉群）；每日主动推送硬上限 6 条（防触及腾讯 ~10 条 `ret=-2` 限流）；语音回复用 `send-voice-mp3` 转 `.mp3` 文件发送（腾讯会静默吞掉机器人语音条）；不经微信媒体通道（AES-128-ECB 无完整性）传输密码或证件。

---

## 8. 步骤七：实战提速（从 1～2 分钟压到 ~20 秒）

默认部署后，部分用户会遇到微信发一条消息要等 1～2 分钟才回复。经实测拆解，主要耗时在云端轮询空等、Worker 冗长自检与跨境 DERP 中继传大图。按以下 3 步优化后，实测可将端到端响应压到 **~20 秒**（`落盘→唤醒 ~10s` + `思考 ~8s` + `发送 ~2s`，已接近 Meta Muse 云端 Hook 平台极限）：

1. **开启常驻长轮询（Hybrid）**：运行常驻 `ilink.py daemon` + `ilink-keeper-dispatch` 守护（不要纯靠短轮询空等），确保微信发消息 0.5 秒内落盘。
2. **精简微信 Worker 启动指令**：去掉每次唤醒重复读长文档和多余自检命令，取消不必要的阻塞式连发合并等待，收到消息第一时间发 `send-typing` 亮起「对方正在输入…」。
3. **截屏轻量化**：因为国内家庭宽带连海外云端常走海外 DERP 中继（例如 `relay "nyc"`），日常截屏统一加 `--max-width 1280`（`muse_client.py screenshot --max-width 1280 --out /tmp/pc_shot.png`），大幅缩小 PNG 体积（需看极小字时再请求原图）。

---

## 9. 步骤八：理解并缓解云端休眠掉线（「暂无法连接 OpenClaw」）

### 现象与真实根因
当你关闭或隐藏电脑上的桌面版 Meta Muse 窗口一段时间后，桌面 Muse 托盘图标可能会变灰打红叉 `×`，微信顶部随之显示 **「暂无法连接 OpenClaw」**。

经实测核验，**这通常不是本地 Windows 电脑休眠导致的**，而是 Meta Muse 云端平台的两个固有生命周期机制共同作用的结果：
1. **平台闲置休眠（`VmLease: held_not_engaged`）**：当用户一段时间未在 Muse 官方客户端（桌面/网页/App）进行活跃交互时，即使 Windows 已将 Muse 的「后台应用权限」设为「始终」，Muse 客户端自身的 `engagement_gate` 仍会上报空闲，Meta 云端随即挂起虚拟机省电，导致跑在虚拟机里的微信长轮询冻结。
2. **云端虚拟机定期换代**：Meta 云端 VM 会每隔数小时自动替换重建，普通后台常驻进程会随之终止，必须依赖平台级 `hook`/`cron` + `$HOME` 持久化目录在新实例上自动拉起恢复。

### 实用应对方案与取舍说明

1. **推荐做法：配置轻量平台级 Cron 保活（建议间隔 10～15 分钟）**
   - 在 Meta Muse 平台注册一条纯脚本巡检的定时任务（调用 `ilink-dispatch.sh` + `keeper`，正常时静默退出，**几乎不消耗大模型 Token**，且在 VM 换代后可自动重新拉起 `ilink.py daemon`）。
   - **间隔取舍与后果说明**：
     - **间隔过密（例如仅几分钟一次）**：容易快速消耗甚至触及 Meta 平台每日定时任务配额上限，导致无法再添加日常简报、日程提醒等其他定时任务。
     - **间隔过长（例如半小时以上）**：一旦遇到虚拟机休眠或换代，离线等待自动拉起与拉取消息的延迟会明显拉长。
     - **建议设在 10～15 分钟**：在「保留充裕的日常定时任务配额」与「维持规律唤醒、换代后较快自愈」之间较为折中（可按自身定时任务数量微调）。
     - **需要接受的客观后果**：纯后台定时唤醒后，若期间无新的前台交互，云端 VM 仍可能在短时间内再次进入休眠；因此处于休眠空档时，微信顶部偶发「暂无法连接 OpenClaw」属于平台机制使然。**消息不会丢失**，等下一个定时唤醒周期会自动拉取并回复；若当下急用，随手点开手机或电脑 Muse App 即可立即唤醒。
2. **辅助配合**：
   - 在 Windows **设置 → 应用 → 已安装应用 → Muse → 高级选项** 中将「后台应用权限」设为「始终」，并在使用电脑期间保持桌面版 Muse 后台运行，可减少使用电脑过程中的频繁断连。
3. **关于外置网关与本机直连的客观说明**：
   - 不建议盲目切换依赖非官方逆向 SDK 的外置桥（例如部分社区项目首次配对强依赖 macOS + 蓝牙、不支持语音/普通文件，且电脑关机后手机微信连日常闲聊也会断线）。
   - 若未来你的核心诉求转为「必须 24/7 永不休眠且 3～6 秒秒回」，可直接将微信桥与大模型代理部署在常开电脑或个人 VPS 上，无缝复用本仓库已经建好的 `MuseBroker` 安全门卫与本地控制台。

---

## 10. 日常使用、本地控制台、开机自启与排障速查

### 10.1 本地托盘与「Muse 电脑控制台」
- **托盘颜色含义**：🟢 绿色 = 正常在线（L1 日常工作区） · 🔵 蓝色 = 只读巡检（L0） · 🟠 琥珀色 = 正在执行任务 · 🔴 红色 = 紧急熔断（Lockdown） · ⚪ 灰色 = 等待连接安全门卫。
- **左键单击小绿点**：直接弹出原生感独立窗口 **「Muse 电脑控制台」**（仅监听 `127.0.0.1` 随机端口，带 256-bit Token + `HttpOnly; SameSite=Strict` F5 刷新 Cookie + CSRF/XSS 防护）：
  - 实时查看安全门卫、管道、Tailscale、`muse-1`、`agy`/`codex`、电量与磁盘；
  - 一键免验证执行：**紧急熔断**、**切只读模式**、**收回全部/单条 L2 临时租约**；
  - 输入手机 **6 位动态码** 即可直接在电脑上解封恢复日常模式；
  - 实时查看最近 30 条中文操作流水与 **SHA-256 哈希链防篡改校验**状态。
- **右键小绿点**：快捷菜单（打开控制台 / 切只读 / 紧急熔断 / 打开日志目录 / 退出）。
- **全局物理急停热键**：任何界面下按 **`Ctrl+Alt+Shift+Pause`** 立即终止子任务并锁死。

### 10.2 电脑关机重启后会怎样？
- **无需重新配置任何东西！** Tailscale IP、密钥、防火墙、ACL、手机 6 位动态码全部永久生效。
- `MuseBroker` 与 `Tailscale` 开机自动启动；`MuseDesktopHelper` 设为登录后自动启动——**你开机输密码进入 Windows 桌面后 3～5 秒自动恢复在线**。
- 锁屏期间：后台文件/`agy`/`codex`/系统巡检照常运行；仅截屏和 GUI 点击会返回 `ERR_DESKTOP_LOCKED`（解锁桌面即可）。

### 10.3 代码热更新与一键回滚
```powershell
# 修改本仓库代码后，3 秒无损热更新到 C:\ProgramData\MuseBroker\app\（绝不动 secrets / state / audit / 远控）
powershell -ExecutionPolicy Bypass -File ".\deploy\update_pc_app_admin.ps1"

# 一键卸载回滚（默认保留 secrets / state / audit；加 -PurgeData 彻底清空）
powershell -ExecutionPolicy Bypass -File ".\deploy\uninstall_pc_admin.ps1"
```

### 10.4 常见排障速查

| 现象 | 原因 | 解决方法 |
|---|---|---|
| Clash Verge 刷新订阅弹橙色警告丢弃 `tun.route-exclude-address` | Clash Verge 2.6+ 由界面接管 TUN 排除字段 | 从 `Merge.yaml` 删除 `tun:` 段，改在「设置 → 虚拟网卡模式(TUN) → 小齿轮 → 路由排除地址」填入 `100.64.0.0/10` 和 `fd7a:115c:a1e0::/48` |
| 桌面小助手没在托盘显示，或从命令行拉起后很快消失 | 从普通终端 `Start-Process` 启动的后台进程可能随终端关闭被回收 | 统一用 Windows 计划任务常驻拉起：`schtasks /Run /TN "MuseDesktopHelper"` |
| `muse_client.py health` 在云端报 `Remote end closed connection` | 未走 Meta Muse VM `:3130` Tailnet 代理，或 Tailscale ACL 未放行 | 使用本仓库最新版 `muse_client.py`（已内置 `:3130` 自动推导），并核对在线云端节点已打 `tag:muse` |
| 微信主动推送报 `ret=-2` | 腾讯 iLink `context_token` 约 24 小时硬过期，或触发每周期 ~10 条限流 | 无需重扫！自己在微信给机器人随便发一个字（如“1”）即可刷新 24 小时窗口 |
| 6 位动态码审批报 `ERR_TOTP_INVALID` 或 `ERR_TOTP_LOCKED` | 手机/电脑时钟偏差、同 30 秒重复提交、或连错 3 次触发 10 分钟保护锁 | 校准系统时间；等下一组 30 秒新码；触发锁定静候 10 分钟自动解锁 |
| 微信顶部显示「暂无法连接 OpenClaw」且桌面 Muse 变灰打红叉 | Meta 云端 VM 因闲置触发 `VmLease: held_not_engaged` 休眠或定期换代 | 注册 10～15 分钟轻量平台级 Cron 保活（`ilink-dispatch.sh` + `keeper`），并可将 Windows Muse「后台应用权限」设为「始终」辅助减少断连；空档期不丢消息，急用时点开手机/电脑 Muse App 即可立刻唤醒 |

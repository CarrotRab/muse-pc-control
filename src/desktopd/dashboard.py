"""Local zero-trust Control Center web server & embedded Chinese SPA for ``muse-desktopd``.

Pure Python standard library only (zero external CDNs, zero extra pip packages).
Security hardening:
- Binds strictly to ``127.0.0.1`` on an ephemeral port (NEVER ``0.0.0.0``).
- Per-launch 256-bit random session token (``secrets.token_urlsafe(32)``).
- Strict ``Host: 127.0.0.1:<port>`` validation (blocks DNS rebinding).
- ``X-Muse-Dash-Token`` verified via ``hmac.compare_digest`` on all ``/api/*`` endpoints.
- Strict ``Origin`` validation on all ``POST /api/*`` requests (blocks CSRF).
- Never reads or handles HMAC/TOTP secrets directly — delegates privileged actions
  to ``MuseBroker`` via the ACL-protected Named Pipe ``owner_req``/``owner_res``.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import secrets
import shutil
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
import webbrowser
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from . import ERR_BAD_REQUEST, ERR_DESKTOP_OFFLINE, PROTOCOL_VERSION, DesktopError
from .agent_runner import detect_local_proxy, resolve_agy_binary, resolve_codex_binary
from .screen_tools import get_system_dpi, is_desktop_locked
from .system_tools import get_disks_info, get_power_status

logger = logging.getLogger("muse.desktopd.dashboard")

DEFAULT_DATA_DIR = r"C:\ProgramData\MuseBroker"
DEFAULT_WORKSPACE_DIR = os.environ.get("MUSE_WORKSPACE_DIR") or os.path.expanduser("~")
DEFAULT_BROKER_HEALTH_URL = "http://127.0.0.1:18765/healthz"
MAX_DASH_BODY_BYTES = 64 * 1024  # 64 KiB


# ---------------------------------------------------------------------------
# Fast Tailscale + fallback read-only state inspection helpers
# ---------------------------------------------------------------------------


def get_tailscale_detailed() -> Dict[str, Any]:
    """Query local Tailscale IP, backend state, and cloud ``muse-1`` peer status."""
    ts_bin = shutil.which("tailscale") or shutil.which("tailscale.exe")
    if not ts_bin:
        default_path = r"C:\Program Files\Tailscale\tailscale.exe"
        if os.path.isfile(default_path):
            ts_bin = default_path
    if not ts_bin:
        return {
            "installed": False,
            "ip": None,
            "backend_state": None,
            "muse_peer": None,
        }
    try:
        proc = subprocess.run(
            [ts_bin, "status", "--json"],
            capture_output=True,
            text=True,
            timeout=2.5,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            data = json.loads(proc.stdout)
            self_info = data.get("Self") or {}
            ips = self_info.get("TailscaleIPs") or []
            muse_peer: Optional[Dict[str, Any]] = None
            peers = data.get("Peer") or {}
            if isinstance(peers, dict):
                for peer in peers.values():
                    if not isinstance(peer, dict):
                        continue
                    hname = str(peer.get("HostName") or "").lower()
                    dname = str(peer.get("DNSName") or "").lower()
                    tags = [str(t).lower() for t in (peer.get("Tags") or [])]
                    if (
                        "muse" in hname
                        or "muse" in dname
                        or any("muse" in t for t in tags)
                    ):
                        p_ips = peer.get("TailscaleIPs") or []
                        muse_peer = {
                            "hostname": peer.get("HostName") or "muse-1",
                            "online": bool(peer.get("Online")),
                            "ip": p_ips[0] if p_ips else None,
                            "relay": peer.get("Relay") or "",
                            "direct": bool(peer.get("CurAddr")),
                        }
                        if hname == "muse-1":
                            break
            return {
                "installed": True,
                "ip": ips[0] if ips else None,
                "hostname": self_info.get("HostName"),
                "backend_state": data.get("BackendState"),
                "muse_peer": muse_peer,
            }
    except Exception:
        pass
    return {
        "installed": True,
        "ip": None,
        "backend_state": "unknown",
        "muse_peer": None,
    }


def _check_broker_health(health_url: str, timeout: float = 0.8) -> bool:
    try:
        req = urllib.request.Request(health_url, method="GET")
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if resp.status == 200:
                payload = json.loads(resp.read(4096).decode("utf-8", errors="replace"))
                return payload.get("status") == "ok"
    except Exception:
        pass
    return False


def _verify_audit_jsonl_readonly(audit_path: Path, tail_limit: int = 30) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Read-only tail + SHA-256 hash-chain verification for fallback mode."""
    if not audit_path.is_file():
        return [], {"valid": True, "error": None, "count": 0}
    entries: List[Dict[str, Any]] = []
    prev_hash = "0" * 64
    count = 0
    valid = True
    err_msg: Optional[str] = None
    try:
        with audit_path.open("r", encoding="utf-8", errors="replace") as f:
            for idx, line in enumerate(f, start=1):
                raw = line.strip()
                if not raw:
                    continue
                try:
                    rec = json.loads(raw)
                except Exception as exc:
                    valid = False
                    err_msg = f"line {idx}: invalid JSON ({exc})"
                    break
                count += 1
                recorded_prev = rec.get("prev_hash")
                recorded_entry = rec.get("entry_hash")
                if recorded_prev != prev_hash:
                    valid = False
                    err_msg = f"line {idx}: prev_hash mismatch"
                else:
                    body = {k: v for k, v in rec.items() if k != "entry_hash"}
                    canonical = json.dumps(
                        body, sort_keys=True, ensure_ascii=False, separators=(",", ":")
                    ).encode("utf-8")
                    calc = hashlib.sha256(canonical).hexdigest()
                    if recorded_entry != calc:
                        valid = False
                        err_msg = f"line {idx}: entry_hash mismatch"
                prev_hash = str(recorded_entry or "")
                entries.append(rec)
    except OSError as exc:
        return [], {"valid": False, "error": str(exc), "count": 0}

    return entries[-tail_limit:], {"valid": valid, "error": err_msg, "count": count}


def _read_fallback_broker_state(data_dir: str, audit_limit: int = 30) -> Dict[str, Any]:
    """Read-only fallback inspection when the Named Pipe is temporarily disconnected."""
    base = Path(data_dir)
    policy_data: Dict[str, Any] = {
        "mode": "unknown",
        "effective_mode": "unknown",
        "tier": "L0",
        "allowed_roots": [os.path.expanduser("~")],
        "active_leases": [],
        "pending_proposals": [],
    }
    policy_file = base / "state" / "policy.json"
    if policy_file.is_file():
        try:
            raw_p = json.loads(policy_file.read_text(encoding="utf-8"))
            mode = raw_p.get("mode", "dev")
            policy_data.update(
                {
                    "mode": mode,
                    "effective_mode": mode,
                    "baseline_mode": raw_p.get("baseline_mode", "dev"),
                    "lockdown_reason": raw_p.get("lockdown_reason"),
                    "allowed_roots": raw_p.get("allowed_roots") or policy_data["allowed_roots"],
                    "tier": "L0" if mode in ("observe", "lockdown") else "L1",
                }
            )
        except Exception:
            pass

    leases_file = base / "state" / "leases.json"
    if leases_file.is_file():
        try:
            raw_l = json.loads(leases_file.read_text(encoding="utf-8"))
            now = time.time()
            if isinstance(raw_l, list):
                active = [ls for ls in raw_l if isinstance(ls, dict) and float(ls.get("expires_at", 0)) > now]
                policy_data["active_leases"] = active
                if active and policy_data["mode"] != "lockdown":
                    policy_data["tier"] = "L2"
        except Exception:
            pass

    audit_entries, audit_chain = _verify_audit_jsonl_readonly(
        base / "audit" / "audit.jsonl", tail_limit=audit_limit
    )
    return {
        "policy": policy_data,
        "audit_entries": audit_entries,
        "audit_chain": audit_chain,
    }


# ---------------------------------------------------------------------------
# App-window launcher (Edge/Chrome --app mode -> webbrowser fallback)
# ---------------------------------------------------------------------------


def _find_app_browser() -> Optional[str]:
    candidates = [
        shutil.which("msedge"),
        shutil.which("msedge.exe"),
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        shutil.which("chrome"),
        shutil.which("chrome.exe"),
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    ]
    for path in candidates:
        if path and os.path.isfile(path):
            return path
    return None


def open_dashboard_window(
    url: str,
    *,
    _find_browser_fn: Callable[[], Optional[str]] = _find_app_browser,
    _spawn_fn: Callable[..., Any] = subprocess.Popen,
    _open_browser_fn: Callable[[str], Any] = webbrowser.open,
) -> str:
    """Open the Control Center in native-looking Edge/Chrome ``--app`` mode."""
    browser = _find_browser_fn()
    if browser:
        flags = 0
        if sys.platform == "win32":
            flags = getattr(subprocess, "DETACHED_PROCESS", 0x00000008) | getattr(
                subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200
            )
        try:
            _spawn_fn(
                [browser, f"--app={url}", "--window-size=980,780"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=flags,
            )
            return "app_window"
        except Exception as exc:
            logger.debug("App-mode launch failed, falling back to browser: %s", exc)
    _open_browser_fn(url)
    return "webbrowser"


# ---------------------------------------------------------------------------
# Embedded single-page Chinese Control Center HTML/CSS/JS (Zero CDN deps!)
# ---------------------------------------------------------------------------

_DASHBOARD_HTML_TEMPLATE = r"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Muse 电脑控制台</title>
<style>
  :root {
    --bg: #0b1120;
    --bg2: #0f172a;
    --card: #131c31;
    --card-border: #1e293b;
    --card-hover: #26354d;
    --text: #e2e8f0;
    --muted: #94a3b8;
    --dim: #64748b;
    --green: #22c55e;
    --green-bg: rgba(34, 197, 94, 0.14);
    --cyan: #38bdf8;
    --cyan-bg: rgba(56, 189, 248, 0.14);
    --amber: #f59e0b;
    --amber-bg: rgba(245, 158, 11, 0.15);
    --red: #ef4444;
    --red-bg: rgba(239, 68, 68, 0.16);
    --radius: 14px;
    --font: "Segoe UI Variable", "Segoe UI", "Microsoft YaHei UI", system-ui, -apple-system, sans-serif;
    --mono: "Cascadia Code", "Consolas", ui-monospace, monospace;
  }
  * { box-sizing: border-box; }
  html, body {
    margin: 0; padding: 0;
    background: radial-gradient(circle at top right, #16223d 0%, var(--bg) 52%);
    color: var(--text);
    font-family: var(--font);
    font-size: 13.5px;
    line-height: 1.5;
    min-height: 100vh;
  }
  .wrap { max-width: 1040px; margin: 0 auto; padding: 18px 20px 30px; }

  /* Header */
  .header {
    display: flex; align-items: center; justify-content: space-between;
    flex-wrap: wrap; gap: 12px;
    padding: 14px 18px;
    background: rgba(19, 28, 49, 0.9);
    border: 1px solid var(--card-border);
    border-radius: var(--radius);
    backdrop-filter: blur(12px);
    margin-bottom: 14px;
  }
  .title-group { display: flex; align-items: center; gap: 12px; flex-wrap: wrap; }
  .logo-dot {
    width: 13px; height: 13px; border-radius: 50%;
    background: var(--dim);
    box-shadow: 0 0 0 4px rgba(148, 163, 184, 0.18);
    flex-shrink: 0;
  }
  .logo-dot.dev { background: var(--green); box-shadow: 0 0 0 4px rgba(34,197,94,0.22), 0 0 12px rgba(34,197,94,0.55); }
  .logo-dot.observe { background: var(--cyan); box-shadow: 0 0 0 4px rgba(56,189,248,0.22), 0 0 12px rgba(56,189,248,0.55); }
  .logo-dot.lockdown { background: var(--red); box-shadow: 0 0 0 4px rgba(239,68,68,0.25), 0 0 14px rgba(239,68,68,0.7); }
  h1 { margin: 0; font-size: 18px; font-weight: 650; letter-spacing: 0.2px; }
  .badge {
    display: inline-flex; align-items: center; gap: 6px;
    padding: 4px 11px; border-radius: 999px;
    font-size: 12px; font-weight: 600;
    border: 1px solid transparent;
  }
  .badge.dev { color: #86efac; background: var(--green-bg); border-color: rgba(34,197,94,0.35); }
  .badge.observe { color: #7dd3fc; background: var(--cyan-bg); border-color: rgba(56,189,248,0.35); }
  .badge.lockdown { color: #fca5a5; background: var(--red-bg); border-color: rgba(239,68,68,0.45); }
  .badge.offline { color: #cbd5e1; background: rgba(148,163,184,0.14); border-color: rgba(148,163,184,0.3); }
  .hdr-right { display: flex; align-items: center; gap: 10px; color: var(--muted); font-size: 12px; }

  /* Buttons & inputs */
  button {
    font-family: var(--font); font-size: 12.5px; font-weight: 600;
    color: var(--text); background: #1e293b;
    border: 1px solid #334155; border-radius: 9px;
    padding: 7px 13px; cursor: pointer;
    display: inline-flex; align-items: center; gap: 6px;
    transition: background .15s, border-color .15s, transform .08s, opacity .15s;
  }
  button:hover { background: #283548; border-color: #475569; }
  button:active { transform: translateY(1px); }
  button:disabled { opacity: 0.48; cursor: not-allowed; }
  .btn-red { background: rgba(220,38,38,0.22); border-color: rgba(239,68,68,0.55); color: #fecaca; }
  .btn-red:hover { background: rgba(220,38,38,0.38); border-color: #ef4444; }
  .btn-cyan { background: rgba(14,165,233,0.18); border-color: rgba(56,189,248,0.45); color: #bae6fd; }
  .btn-cyan:hover { background: rgba(14,165,233,0.3); }
  .btn-amber { background: rgba(217,119,6,0.2); border-color: rgba(245,158,11,0.45); color: #fde68a; }
  .btn-amber:hover { background: rgba(217,119,6,0.32); }
  .btn-green { background: rgba(22,163,74,0.24); border-color: rgba(34,197,94,0.5); color: #bbf7d0; }
  .btn-green:hover { background: rgba(22,163,74,0.38); }
  .btn-xs { padding: 3px 9px; font-size: 11.5px; border-radius: 7px; }

  .totp-input {
    width: 126px; padding: 7px 10px;
    background: #0b1120; color: #f8fafc;
    border: 1px solid #334155; border-radius: 9px;
    font-family: var(--mono); font-size: 14px; letter-spacing: 3px; text-align: center;
    outline: none;
  }
  .totp-input:focus { border-color: var(--green); box-shadow: 0 0 0 3px rgba(34,197,94,0.18); }

  /* Toast Banner */
  .banner {
    display: none; padding: 10px 14px; border-radius: 10px;
    margin-bottom: 12px; font-size: 13px; font-weight: 500;
    border: 1px solid transparent;
  }
  .banner.show { display: flex; justify-content: space-between; align-items: center; }
  .banner.ok { background: var(--green-bg); border-color: rgba(34,197,94,0.35); color: #bbf7d0; }
  .banner.err { background: var(--red-bg); border-color: rgba(239,68,68,0.45); color: #fecaca; }
  .banner.info { background: var(--cyan-bg); border-color: rgba(56,189,248,0.35); color: #bae6fd; }

  /* 4 KPI Cards */
  .kpi-grid {
    display: grid; grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 12px; margin-bottom: 14px;
  }
  @media (max-width: 860px) { .kpi-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
  .card {
    background: var(--card);
    border: 1px solid var(--card-border);
    border-radius: var(--radius);
    padding: 14px 15px;
  }
  .card-title {
    font-size: 12px; font-weight: 600; color: var(--muted);
    text-transform: uppercase; letter-spacing: 0.4px;
    margin-bottom: 9px; display: flex; justify-content: space-between; align-items: center;
  }
  .kv { display: flex; justify-content: space-between; align-items: center; margin: 5px 0; font-size: 12.5px; gap: 6px; }
  .kv .k { color: var(--muted); }
  .kv .v { font-weight: 600; text-align: right; word-break: break-all; }
  .mono { font-family: var(--mono); font-size: 12px; }
  .ok-txt { color: #86efac; }
  .warn-txt { color: #fde68a; }
  .err-txt { color: #fca5a5; }
  .cyan-txt { color: #7dd3fc; }

  /* Disk progress bars */
  .disk-row { margin: 6px 0; }
  .disk-meta { display: flex; justify-content: space-between; font-size: 11.5px; color: var(--muted); margin-bottom: 3px; }
  .bar-bg { height: 6px; background: #1e293b; border-radius: 99px; overflow: hidden; }
  .bar-fill { height: 100%; border-radius: 99px; background: linear-gradient(90deg, #38bdf8, #22c55e); }
  .bar-fill.high { background: linear-gradient(90deg, #f59e0b, #ef4444); }

  /* Action dock */
  .action-card { margin-bottom: 14px; display: flex; flex-direction: column; gap: 11px; }
  .action-row { display: flex; flex-wrap: wrap; align-items: center; gap: 9px; }
  .divider { width: 1px; height: 22px; background: #26354d; margin: 0 3px; }
  .totp-group {
    display: inline-flex; align-items: center; gap: 8px;
    background: rgba(15, 23, 42, 0.75);
    border: 1px solid #26354d; border-radius: 11px; padding: 4px 6px 4px 10px;
  }

  /* Permissions & Leases */
  .two-col { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; margin-bottom: 14px; }
  @media (max-width: 820px) { .two-col { grid-template-columns: 1fr; } }
  .pill-list { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 7px; }
  .pill {
    font-size: 11.5px; padding: 3px 9px; border-radius: 999px;
    background: #1a2640; border: 1px solid #293954; color: #cbd5e1;
  }
  .pill.l3 { background: rgba(239,68,68,0.1); border-color: rgba(239,68,68,0.32); color: #fca5a5; }
  .lease-item {
    display: flex; justify-content: space-between; align-items: center; gap: 8px;
    padding: 8px 10px; border-radius: 10px; margin-top: 7px;
    background: rgba(245, 158, 11, 0.08); border: 1px solid rgba(245, 158, 11, 0.28);
  }
  .lease-info { font-size: 12.5px; }
  .lease-ttl { font-family: var(--mono); font-size: 11.5px; color: #fde68a; }
  .empty { color: var(--dim); font-size: 12.5px; padding: 10px 0 4px; }

  /* Audit Timeline */
  .audit-table { width: 100%; border-collapse: collapse; margin-top: 6px; }
  .audit-table th, .audit-table td {
    text-align: left; padding: 7px 8px;
    border-bottom: 1px solid #1b263b; font-size: 12.5px;
  }
  .audit-table th { color: var(--muted); font-weight: 600; font-size: 11.5px; }
  .audit-table tr:last-child td { border-bottom: none; }
  .tag-ok { color: #86efac; background: var(--green-bg); padding: 2px 7px; border-radius: 99px; font-size: 11px; font-weight: 600; }
  .tag-deny { color: #fca5a5; background: var(--red-bg); padding: 2px 7px; border-radius: 99px; font-size: 11px; font-weight: 600; }
  .tag-warn { color: #fde68a; background: var(--amber-bg); padding: 2px 7px; border-radius: 99px; font-size: 11px; font-weight: 600; }
  .scroll-box { max-height: 310px; overflow-y: auto; }
</style>
</head>
<body>
<div class="wrap">
  <div class="header">
    <div class="title-group">
      <span id="statusDot" class="logo-dot"></span>
      <h1>Muse 电脑控制台</h1>
      <span id="modeBadge" class="badge offline">连接中...</span>
    </div>
    <div class="hdr-right">
      <span id="refreshMeta">每 3 秒自动刷新</span>
      <button type="button" id="btnRefresh">↻ 刷新</button>
    </div>
  </div>

  <div id="banner" class="banner"><span id="bannerMsg"></span></div>

  <div class="kpi-grid">
    <div class="card">
      <div class="card-title"><span>🛡 安全门卫 &amp; 管道</span></div>
      <div class="kv"><span class="k">MuseBroker</span><span id="kpiBroker" class="v">--</span></div>
      <div class="kv"><span class="k">本地管道</span><span id="kpiPipe" class="v">--</span></div>
      <div class="kv"><span class="k">活动子任务</span><span id="kpiTasks" class="v">0</span></div>
      <div class="kv"><span class="k">桌面锁屏</span><span id="kpiLock" class="v">--</span></div>
    </div>

    <div class="card">
      <div class="card-title"><span>🌐 Tailscale 私网</span></div>
      <div class="kv"><span class="k">本机私网 IP</span><span id="kpiTsIp" class="v mono">--</span></div>
      <div class="kv"><span class="k">私网状态</span><span id="kpiTsState" class="v">--</span></div>
      <div class="kv"><span class="k">云端 muse-1</span><span id="kpiMusePeer" class="v">--</span></div>
      <div class="kv"><span class="k">本地代理 7897</span><span id="kpiProxy" class="v">--</span></div>
    </div>

    <div class="card">
      <div class="card-title"><span>🤖 AI 引擎状态</span></div>
      <div class="kv"><span class="k">Antigravity (agy)</span><span id="kpiAgy" class="v">--</span></div>
      <div class="kv"><span class="k">Codex CLI</span><span id="kpiCodex" class="v">--</span></div>
      <div class="kv"><span class="k">屏幕缩放</span><span id="kpiDpi" class="v">--</span></div>
      <div class="kv"><span class="k">UU远程保护</span><span class="v ok-txt">原封不动 ✓</span></div>
    </div>

    <div class="card">
      <div class="card-title"><span>🔋 电源与磁盘</span><span id="kpiPower" class="mono">--</span></div>
      <div id="kpiDisks"><div class="empty">读取中...</div></div>
    </div>
  </div>

  <div class="card action-card">
    <div class="action-row">
      <button type="button" class="btn-red js-action" data-action="lockdown">🛑 紧急熔断</button>
      <button type="button" class="btn-cyan js-action" data-action="set_observe">👁 切只读模式 (L0)</button>
      <button type="button" class="btn-amber js-action" data-action="revoke_all">🧹 收回全部临时权限</button>
      <span class="divider"></span>
      <div class="totp-group">
        <span style="font-size:12px;color:var(--muted);">🔓 动态码</span>
        <input id="totpInput" class="totp-input" type="text" inputmode="numeric" maxlength="6" placeholder="6位数字" autocomplete="one-time-code" />
        <button type="button" id="btnUnlock" class="btn-green">恢复日常模式 (L1)</button>
      </div>
    </div>
    <div class="action-row">
      <button type="button" class="js-action" data-action="open_logs">📂 日志目录</button>
      <button type="button" class="js-action" data-action="open_workspace">📂 项目目录</button>
      <button type="button" class="js-action" data-action="restart_helper">🔄 重启小助手</button>
      <span style="font-size:12px;color:var(--dim);margin-left:auto;">全局急停热键：<span class="mono">Ctrl+Alt+Shift+Pause</span></span>
    </div>
  </div>

  <div class="two-col">
    <div class="card">
      <div class="card-title"><span>🔓 当前权限 &amp; 临时 L2 租约</span><span id="leaseCount" class="mono">0 条</span></div>
      <div style="font-size:12.5px;color:var(--muted);">L1 默认工作区：<span id="l1Roots" class="mono" style="color:var(--text);">加载中...</span>（回收站删除 · 沙箱编程 · 打码截屏）</div>
      <div id="leaseList"><div class="empty">当前无临时 L2 授权，系统处于最小权限基线。</div></div>
    </div>

    <div class="card">
      <div class="card-title"><span>🔒 L3 永久硬锁禁区（验证码亦无法解锁）</span></div>
      <div class="pill-list">
        <span class="pill l3">PC 版微信 &amp; 聊天库</span>
        <span class="pill l3">Chrome / Edge 主凭据</span>
        <span class="pill l3">.ssh / .aws / .gnupg / .kube</span>
        <span class="pill l3">.codex / .gemini 登录态</span>
        <span class="pill l3">MuseBroker 密钥与策略</span>
        <span class="pill l3">密码管理器 &amp; 网银支付</span>
        <span class="pill l3">UU远程 / GameViewer</span>
        <span class="pill l3">Tailscale / Clash 配置</span>
        <span class="pill l3">注册表 / 防火墙 / 计划任务</span>
      </div>
    </div>
  </div>

  <div class="card">
    <div class="card-title">
      <span>📜 实时审计日志（最近 30 条）</span>
      <span id="chainBadge" class="badge offline">校验中...</span>
    </div>
    <div class="scroll-box">
      <table class="audit-table">
        <thead>
          <tr><th style="width:92px;">时间</th><th style="width:130px;">操作</th><th style="width:78px;">结果</th><th>详情 / 原因</th></tr>
        </thead>
        <tbody id="auditBody"><tr><td colspan="4" class="empty">加载中...</td></tr></tbody>
      </table>
    </div>
  </div>
</div>

<script>
const DASH_TOKEN = __DASH_TOKEN_JSON__;
try { window.history.replaceState(null, "", "/"); } catch (e) {}

const METHOD_ZH = {
  "system.info": "查系统状态",
  "ui.screenshot": "高清打码截屏",
  "fs.list": "列目录",
  "fs.read": "读文件",
  "fs.write": "写文件",
  "fs.move": "移动文件",
  "fs.trash": "移入回收站",
  "fs.search": "搜索文件",
  "fs.delete_permanent": "永久删除 (L2)",
  "agent.run": "沙箱 AI 编程",
  "shell.run": "命令行执行",
  "window.list": "查窗口列表",
  "window.focus": "切换窗口",
  "app.launch": "启动应用",
  "ui.tree": "读取控件树",
  "ui.invoke": "点击控件",
  "ui.set_value": "填写输入框",
  "ui.input": "桌面键鼠输入",
  "clipboard.get": "读剪贴板 (L2)",
  "policy.status": "查权限状态",
  "policy.propose": "发起扩权提案",
  "policy.approve": "6位码审批",
  "policy.revoke": "收回临时权限",
  "policy.lockdown": "紧急熔断",
  "audit.tail": "查审计日志",
  "owner.status": "控制台状态",
  "owner.lockdown": "控制台熔断",
  "owner.set_observe": "切只读模式 (L0)",
  "owner.revoke": "控制台收回权限",
  "owner.unlock_totp": "控制台6位码解封",
  "event.lockdown": "桌面紧急熔断",
  "auth": "签名校验失败",
  "http.ip_filter": "非法来源 IP 拦截",
  "http.auth": "签名校验失败"
};

const CAP_ZH = {
  "fs_read": "读文件",
  "fs_write": "写文件",
  "fs_trash": "回收站删除",
  "fs_delete_permanent": "永久删除",
  "clipboard_read": "读剪贴板",
  "shell_freeform": "自由命令行",
  "shell_l1_git": "只读Git",
  "ui_input": "桌面键鼠",
  "app_launch": "启动应用",
  "agent_run": "AI编程"
};

let lastLeases = [];

function esc(s) {
  return String(s == null ? "" : s)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function showBanner(kind, msg) {
  const el = document.getElementById("banner");
  const txt = document.getElementById("bannerMsg");
  el.className = "banner show " + kind;
  txt.textContent = msg;
}

function fmtTime(ts) {
  if (!ts) return "--";
  const d = new Date(Number(ts) * 1000);
  if (isNaN(d.getTime())) return String(ts);
  const pad = n => String(n).padStart(2, "0");
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

function fmtCountdown(expiresAt) {
  const rem = Math.max(0, Math.floor(Number(expiresAt) - Date.now() / 1000));
  const h = Math.floor(rem / 3600);
  const m = Math.floor((rem % 3600) / 60);
  const s = rem % 60;
  if (h > 0) return `剩余 ${h}小时${m}分${s}秒`;
  return `剩余 ${m}分${String(s).padStart(2, "0")}秒`;
}

function formatLeaseScope(ls) {
  const parts = [];
  const diff = (ls && typeof ls.diff === "object" && ls.diff) ? ls.diff : {};
  if (diff.mode) parts.push(`模式: ${diff.mode}`);
  if (Array.isArray(diff.add_paths_read) && diff.add_paths_read.length) {
    parts.push(`读目录: ${diff.add_paths_read.join(", ")}`);
  }
  if (Array.isArray(diff.add_paths_write) && diff.add_paths_write.length) {
    parts.push(`写目录: ${diff.add_paths_write.join(", ")}`);
  }
  if (Array.isArray(diff.add_apps) && diff.add_apps.length) {
    parts.push(`应用: ${diff.add_apps.join(", ")}`);
  }
  if (Array.isArray(diff.add_capabilities) && diff.add_capabilities.length) {
    const caps = diff.add_capabilities.map(c => CAP_ZH[c] || String(c));
    parts.push(`能力: ${caps.join(", ")}`);
  }
  if (!parts.length && ls && (ls.summary_zh || ls.scope || ls.kind)) {
    parts.push(String(ls.summary_zh || ls.scope || ls.kind));
  }
  return parts.length ? parts.join(" · ") : "临时 L2 权限";
}

function renderLeases() {
  const listEl = document.getElementById("leaseList");
  const cntEl = document.getElementById("leaseCount");
  const now = Date.now() / 1000;
  const active = (lastLeases || []).filter(ls => Number(ls.expires_at || 0) > now);
  cntEl.textContent = `${active.length} 条`;
  if (!active.length) {
    listEl.innerHTML = '<div class="empty">当前无临时 L2 授权，系统处于最小权限基线。</div>';
    return;
  }
  listEl.innerHTML = active.map(ls => {
    const lid = esc(ls.lease_id || ls.id || "");
    const scope = esc(formatLeaseScope(ls));
    const reasonHtml = ls.reason ? `<div style="font-size:11.5px;color:var(--muted);">原因：${esc(ls.reason)}</div>` : "";
    return `<div class="lease-item">
      <div class="lease-info">
        <div><strong>${scope}</strong> <span class="mono" style="color:var(--dim);">(${lid})</span></div>
        ${reasonHtml}
        <div class="lease-ttl">${esc(fmtCountdown(ls.expires_at))}</div>
      </div>
      <button type="button" class="btn-xs btn-amber js-revoke-lease" data-lease-id="${lid}">收回</button>
    </div>`;
  }).join("");
}

document.getElementById("leaseList").addEventListener("click", e => {
  const btn = e.target && e.target.closest ? e.target.closest(".js-revoke-lease") : null;
  if (!btn) return;
  const lid = btn.getAttribute("data-lease-id") || "";
  if (lid) doAction("revoke", { lease_id: lid });
});

function renderStatus(data) {
  const pol = data.policy || {};
  const mode = data.desktopd_locked_down ? "lockdown" : (pol.effective_mode || pol.mode || "offline");
  const dot = document.getElementById("statusDot");
  const badge = document.getElementById("modeBadge");

  if (mode === "lockdown") {
    dot.className = "logo-dot lockdown";
    badge.className = "badge lockdown";
    badge.textContent = "🛑 熔断锁死 (LOCKDOWN)";
  } else if (mode === "observe") {
    dot.className = "logo-dot observe";
    badge.className = "badge observe";
    badge.textContent = "👁 只读巡检 · L0";
  } else if (mode === "dev" || mode === "full-assist") {
    dot.className = "logo-dot dev";
    badge.className = "badge dev";
    badge.textContent = pol.tier === "L2" ? "运行中 · L1 + L2 临时授权" : "运行中 · L1 日常工作区";
  } else {
    dot.className = "logo-dot";
    badge.className = "badge offline";
    badge.textContent = "未连接安全门卫";
  }

  // KPI 1: Broker & Pipe
  const bAlive = data.broker_live || data.broker_health_ok;
  document.getElementById("kpiBroker").innerHTML = bAlive ? '<span class="ok-txt">在线 ✓</span>' : '<span class="err-txt">离线 ✗</span>';
  document.getElementById("kpiPipe").innerHTML = data.pipe_connected ? '<span class="ok-txt">已连接 ✓</span>' : '<span class="warn-txt">重连中...</span>';
  document.getElementById("kpiTasks").textContent = String(data.active_tasks || 0);
  const disp = (data.system || {}).display || {};
  document.getElementById("kpiLock").innerHTML = disp.desktop_locked ? '<span class="warn-txt">已锁屏</span>' : '<span class="ok-txt">已解锁</span>';

  // KPI 2: Tailscale
  const ts = (data.system || {}).tailscale || {};
  document.getElementById("kpiTsIp").textContent = ts.ip || (ts.installed ? "未分配" : "未安装");
  document.getElementById("kpiTsState").innerHTML = ts.backend_state === "Running"
    ? '<span class="ok-txt">Running ✓</span>'
    : `<span class="warn-txt">${esc(ts.backend_state || "未运行")}</span>`;
  const mp = ts.muse_peer;
  if (mp) {
    document.getElementById("kpiMusePeer").innerHTML = mp.online
      ? `<span class="ok-txt">${esc(mp.hostname)} 在线</span>`
      : `<span class="warn-txt">${esc(mp.hostname)} 离线</span>`;
  } else {
    document.getElementById("kpiMusePeer").innerHTML = '<span style="color:var(--dim);">待接入</span>';
  }
  document.getElementById("kpiProxy").innerHTML = (data.system || {}).local_proxy_7897
    ? '<span class="ok-txt">监听中 ✓</span>' : '<span style="color:var(--dim);">未监听</span>';

  // KPI 3: AI engines
  const tools = (data.system || {}).tools || {};
  document.getElementById("kpiAgy").innerHTML = (tools.agy && tools.agy.installed)
    ? '<span class="ok-txt">就绪 ✓</span>' : '<span class="warn-txt">未装 CLI</span>';
  document.getElementById("kpiCodex").innerHTML = (tools.codex && tools.codex.installed)
    ? '<span class="ok-txt">就绪 ✓</span>' : '<span class="warn-txt">未找到</span>';
  document.getElementById("kpiDpi").textContent = disp.scale_percent ? `${disp.scale_percent}% (${disp.dpi} DPI)` : "--";

  // KPI 4: Power & Disks
  const pwr = (data.system || {}).power || {};
  const acStr = pwr.ac_plugged === true ? "⚡插电" : (pwr.ac_plugged === false ? "🔋电池" : "");
  const pctStr = pwr.battery_percent != null ? `${pwr.battery_percent}%` : "";
  document.getElementById("kpiPower").textContent = `${acStr} ${pctStr}`.trim() || "--";

  const disks = (data.system || {}).disks || [];
  document.getElementById("kpiDisks").innerHTML = disks.length ? disks.map(d => {
    const totalGb = Number(d.total_gb) || 0;
    const usedGb = Number(d.used_gb) || 0;
    const freeGb = Number(d.free_gb) || 0;
    const pct = totalGb > 0 ? Math.min(100, Math.max(0, Math.round((usedGb / totalGb) * 100))) : 0;
    const cls = pct >= 85 ? "bar-fill high" : "bar-fill";
    return `<div class="disk-row">
      <div class="disk-meta"><span class="mono">${esc(d.drive)}</span><span>余 ${esc(freeGb)} GB / ${esc(totalGb)} GB</span></div>
      <div class="bar-bg"><div class="${cls}" style="width:${pct}%"></div></div>
    </div>`;
  }).join("") : '<div class="empty">无磁盘信息</div>';

  // L1 roots & Leases
  const roots = pol.allowed_roots || pol.allowed_read_roots || [];
  if (roots.length) document.getElementById("l1Roots").textContent = roots.join(", ");
  lastLeases = pol.active_leases || [];
  renderLeases();

  // Audit chain & timeline
  const chain = data.audit_chain || {};
  const cb = document.getElementById("chainBadge");
  if (chain.valid === true) {
    cb.className = "badge dev";
    cb.textContent = `SHA-256 哈希链校验：完好 ✅ (${chain.count || 0} 条)`;
  } else if (chain.valid === false) {
    cb.className = "badge lockdown";
    cb.textContent = `SHA-256 哈希链异常 ⚠️ ${chain.error || ""}`;
  } else {
    cb.className = "badge offline";
    cb.textContent = "等待门卫校验";
  }

  const entries = (data.audit_entries || []).slice().reverse();
  const tbody = document.getElementById("auditBody");
  if (!entries.length) {
    tbody.innerHTML = '<tr><td colspan="4" class="empty">暂无审计记录。</td></tr>';
  } else {
    tbody.innerHTML = entries.map(e => {
      const m = e.method || e.action || "unknown";
      const label = METHOD_ZH[m] ? `${METHOD_ZH[m]}` : m;
      const ok = e.ok !== false && !e.error_code && e.decision !== "deny";
      const tag = (m.includes("lockdown"))
        ? '<span class="tag-warn">熔断</span>'
        : (ok ? '<span class="tag-ok">放行</span>' : '<span class="tag-deny">拦截</span>');
      const detail = e.result_summary || e.summary || e.error_message || e.error_code || (e.params_summary ? JSON.stringify(e.params_summary) : "");
      return `<tr>
        <td class="mono" style="color:var(--muted);">${esc(fmtTime(e.ts || e.timestamp))}</td>
        <td><strong>${esc(label)}</strong><div class="mono" style="font-size:10.5px;color:var(--dim);">${esc(m)}</div></td>
        <td>${tag}</td>
        <td style="color:var(--muted);word-break:break-word;">${esc(detail || "-")}</td>
      </tr>`;
    }).join("");
  }

  const nowStr = fmtTime(Date.now() / 1000);
  document.getElementById("refreshMeta").textContent = `每 3 秒自动刷新 · 更新于 ${nowStr}`;
}

async function refreshStatus(force) {
  try {
    const url = force ? "/api/status?force=1" : "/api/status";
    const resp = await fetch(url, { headers: { "X-Muse-Dash-Token": DASH_TOKEN } });
    const data = await resp.json();
    if (!resp.ok) {
      showBanner("err", (data.error && data.error.message) || `状态拉取失败 (${resp.status})`);
      return;
    }
    renderStatus(data);
  } catch (e) {
    showBanner("err", "无法连接本地桌面小助手：" + e.message);
  }
}

async function doAction(action, params) {
  try {
    const resp = await fetch("/api/action", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Muse-Dash-Token": DASH_TOKEN
      },
      body: JSON.stringify({ action, params: params || {} })
    });
    const data = await resp.json();
    if (data.ok) {
      const r = data.result || {};
      const msg = r.summary_zh || (r.lockdown && r.lockdown.summary_zh) || (r.revoke && r.revoke.summary_zh) || r.message || `操作已执行：${action}`;
      showBanner("ok", msg);
      setTimeout(() => refreshStatus(true), 250);
    } else {
      const msg = (data.error && data.error.message) || `操作失败：${action}`;
      showBanner("err", msg);
    }
  } catch (e) {
    showBanner("err", "请求失败：" + e.message);
  }
}

async function doUnlock() {
  const inp = document.getElementById("totpInput");
  const code = (inp.value || "").replace(/\s+/g, "");
  if (!/^\d{6}$/.test(code)) {
    showBanner("err", "请输入手机验证器里的 6 位数字动态码");
    inp.focus();
    return;
  }
  await doAction("unlock_totp", { totp_code: code });
  inp.value = "";
}

document.getElementById("btnRefresh").addEventListener("click", () => refreshStatus(true));
document.getElementById("btnUnlock").addEventListener("click", () => doUnlock());
document.querySelectorAll(".js-action").forEach(btn => {
  btn.addEventListener("click", () => {
    const act = btn.getAttribute("data-action");
    if (act === "revoke_all") doAction("revoke", { all: true });
    else if (act) doAction(act);
  });
});
document.getElementById("totpInput").addEventListener("keydown", e => {
  if (e.key === "Enter") doUnlock();
});

refreshStatus(true);
setInterval(() => refreshStatus(false), 3000);
setInterval(renderLeases, 1000);
</script>
</body>
</html>
"""


class LocalDashboardServer:
    """Zero-trust localhost-only HTTP dashboard bound to ``127.0.0.1:0``."""

    def __init__(
        self,
        daemon: Any,
        *,
        data_dir: str = DEFAULT_DATA_DIR,
        workspace_dir: str = DEFAULT_WORKSPACE_DIR,
        broker_health_url: str = DEFAULT_BROKER_HEALTH_URL,
        cache_ttl: float = 15.0,
        _startfile_fn: Optional[Callable[[str], Any]] = None,
        _tailscale_fn: Optional[Callable[[], Dict[str, Any]]] = None,
        _health_fn: Optional[Callable[[str], bool]] = None,
    ) -> None:
        self.daemon = daemon
        self.data_dir = data_dir
        self.workspace_dir = workspace_dir
        self.broker_health_url = broker_health_url
        self.cache_ttl = max(1.0, float(cache_ttl))
        self.token = secrets.token_urlsafe(32)
        self.session_cookie = secrets.token_urlsafe(32)

        self._startfile_fn = _startfile_fn
        self._tailscale_fn = _tailscale_fn or get_tailscale_detailed
        self._health_fn = _health_fn or _check_broker_health

        self._httpd: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self._port: int = 0
        self._cache_lock = threading.Lock()
        self._cached_sys_at: float = 0.0
        self._cached_sys_slow: Dict[str, Any] = {}

    @property
    def port(self) -> int:
        return self._port

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self._port}"

    @property
    def entry_url(self) -> str:
        return f"{self.base_url}/?token={urllib.parse.quote(self.token, safe='')}"

    @property
    def is_running(self) -> bool:
        return self._httpd is not None and self._port > 0

    def start(self) -> str:
        if self._httpd is not None:
            return self.entry_url

        dashboard = self

        class _Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:
                logger.debug("dashboard %s", format % args)

            def _send_security_headers(self) -> None:
                self.send_header("Referrer-Policy", "no-referrer")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Cache-Control", "no-store")
                self.send_header(
                    "Content-Security-Policy",
                    "default-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:",
                )

            def _send_json(self, status: int, payload: Dict[str, Any]) -> None:
                body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                self.send_response(status)
                self._send_security_headers()
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _send_html(
                self,
                status: int,
                html: str,
                *,
                extra_headers: Optional[List[Tuple[str, str]]] = None,
            ) -> None:
                body = html.encode("utf-8")
                self.send_response(status)
                self._send_security_headers()
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                for hk, hv in (extra_headers or []):
                    self.send_header(hk, hv)
                self.end_headers()
                self.wfile.write(body)

            def _has_valid_session_cookie(self) -> bool:
                raw_cookie = self.headers.get("Cookie") or ""
                if not raw_cookie:
                    return False
                jar = SimpleCookie()
                try:
                    jar.load(raw_cookie)
                except Exception:
                    return False
                morsel = jar.get("muse_dash_sid")
                if morsel is None or not morsel.value:
                    return False
                return hmac.compare_digest(morsel.value, dashboard.session_cookie)

            def _check_host_and_client(self) -> bool:
                # Strict localhost client & Host header (blocks DNS rebinding)
                if self.client_address[0] not in ("127.0.0.1", "::1"):
                    self._send_json(
                        HTTPStatus.FORBIDDEN,
                        {"ok": False, "error": {"code": "ERR_FORBIDDEN", "message": "localhost only"}},
                    )
                    return False
                expected_host = f"127.0.0.1:{dashboard.port}"
                host = (self.headers.get("Host") or "").strip().lower()
                if host != expected_host:
                    self._send_json(
                        HTTPStatus.FORBIDDEN,
                        {"ok": False, "error": {"code": "ERR_FORBIDDEN", "message": "invalid Host header"}},
                    )
                    return False
                return True

            def _check_api_token(self) -> bool:
                provided = (self.headers.get("X-Muse-Dash-Token") or "").strip()
                if not provided or not hmac.compare_digest(provided, dashboard.token):
                    self._send_json(
                        HTTPStatus.FORBIDDEN,
                        {"ok": False, "error": {"code": "ERR_AUTH", "message": "invalid dashboard token"}},
                    )
                    return False
                return True

            def _check_post_origin(self) -> bool:
                origin = (self.headers.get("Origin") or "").strip()
                expected_origin = dashboard.base_url
                if origin and origin.lower() != expected_origin.lower():
                    self._send_json(
                        HTTPStatus.FORBIDDEN,
                        {"ok": False, "error": {"code": "ERR_CSRF", "message": "Origin mismatch"}},
                    )
                    return False
                fetch_site = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
                if fetch_site and fetch_site not in ("same-origin", "none"):
                    self._send_json(
                        HTTPStatus.FORBIDDEN,
                        {"ok": False, "error": {"code": "ERR_CSRF", "message": "Cross-site request blocked"}},
                    )
                    return False
                return True

            def do_GET(self) -> None:
                if not self._check_host_and_client():
                    return
                parsed = urllib.parse.urlsplit(self.path)
                path = parsed.path
                query = urllib.parse.parse_qs(parsed.query)

                if path == "/":
                    qtok = (query.get("token") or [""])[0]
                    tok_ok = bool(qtok) and hmac.compare_digest(qtok, dashboard.token)
                    cookie_ok = self._has_valid_session_cookie()
                    if not (tok_ok or cookie_ok):
                        self._send_json(
                            HTTPStatus.FORBIDDEN,
                            {"ok": False, "error": {"code": "ERR_AUTH", "message": "missing or invalid token"}},
                        )
                        return
                    html = _DASHBOARD_HTML_TEMPLATE.replace(
                        "__DASH_TOKEN_JSON__", json.dumps(dashboard.token)
                    )
                    extra_hdrs: List[Tuple[str, str]] = []
                    if tok_ok:
                        extra_hdrs.append(
                            (
                                "Set-Cookie",
                                f"muse_dash_sid={dashboard.session_cookie}; HttpOnly; SameSite=Strict; Path=/",
                            )
                        )
                    self._send_html(HTTPStatus.OK, html, extra_headers=extra_hdrs)
                    return

                if path == "/api/status":
                    if not self._check_api_token():
                        return
                    force = (query.get("force") or ["0"])[0] in ("1", "true", "yes")
                    payload = dashboard.collect_status(force_refresh=force)
                    self._send_json(HTTPStatus.OK, payload)
                    return

                self._send_json(
                    HTTPStatus.NOT_FOUND,
                    {"ok": False, "error": {"code": "ERR_NOT_FOUND", "message": "not found"}},
                )

            def do_POST(self) -> None:
                if not self._check_host_and_client():
                    return
                if not self._check_api_token():
                    return
                if not self._check_post_origin():
                    return

                parsed = urllib.parse.urlsplit(self.path)
                if parsed.path != "/api/action":
                    self._send_json(
                        HTTPStatus.NOT_FOUND,
                        {"ok": False, "error": {"code": "ERR_NOT_FOUND", "message": "not found"}},
                    )
                    return

                try:
                    length = int(self.headers.get("Content-Length") or "0")
                except ValueError:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"ok": False, "error": {"code": ERR_BAD_REQUEST, "message": "invalid Content-Length"}},
                    )
                    return
                if length < 0 or length > MAX_DASH_BODY_BYTES:
                    self._send_json(
                        HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                        {"ok": False, "error": {"code": ERR_BAD_REQUEST, "message": "body too large"}},
                    )
                    return

                raw = self.rfile.read(length) if length > 0 else b"{}"
                try:
                    body = json.loads(raw.decode("utf-8"))
                    if not isinstance(body, dict):
                        raise ValueError("JSON body must be an object")
                except Exception as exc:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"ok": False, "error": {"code": ERR_BAD_REQUEST, "message": f"invalid JSON: {exc}"}},
                    )
                    return

                action = str(body.get("action") or "").strip()
                params = body.get("params")
                if not isinstance(params, dict):
                    params = {k: v for k, v in body.items() if k != "action"}

                result = dashboard.handle_action(action, params)
                status = HTTPStatus.OK if result.get("ok") else HTTPStatus.BAD_REQUEST
                if not result.get("ok"):
                    code = (result.get("error") or {}).get("code", "")
                    if code == ERR_DESKTOP_OFFLINE:
                        status = HTTPStatus.SERVICE_UNAVAILABLE
                self._send_json(status, result)

        httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        httpd.daemon_threads = True
        self._httpd = httpd
        self._port = int(httpd.server_address[1])
        self._thread = threading.Thread(
            target=httpd.serve_forever,
            kwargs={"poll_interval": 0.25},
            name="muse-dashboard-http",
            daemon=True,
        )
        self._thread.start()
        logger.info("Local Control Center listening on 127.0.0.1:%d", self._port)
        return self.entry_url

    def stop(self) -> None:
        httpd = self._httpd
        self._httpd = None
        if httpd is not None:
            try:
                httpd.shutdown()
                httpd.server_close()
            except Exception:
                pass
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=2.0)
        self._port = 0

    def _get_cached_slow_system_info(self, force: bool = False) -> Dict[str, Any]:
        now = time.monotonic()
        with self._cache_lock:
            if not force and self._cached_sys_slow and (now - self._cached_sys_at) < self.cache_ttl:
                return dict(self._cached_sys_slow)

        agy_bin = resolve_agy_binary()
        codex_bin = resolve_codex_binary()
        slow = {
            "tailscale": self._tailscale_fn(),
            "local_proxy_7897": detect_local_proxy(),
            "tools": {
                "agy": {"installed": agy_bin is not None, "path": agy_bin},
                "codex": {"installed": codex_bin is not None, "path": codex_bin},
            },
            "disks": get_disks_info(),
        }
        with self._cache_lock:
            self._cached_sys_slow = slow
            self._cached_sys_at = time.monotonic()
        return dict(slow)

    def collect_status(self, *, force_refresh: bool = False) -> Dict[str, Any]:
        broker_live = False
        broker_health_ok = False
        broker_data: Optional[Dict[str, Any]] = None

        if self.daemon.pipe_client.connected:
            # Flush any pending offline lockdown to Broker BEFORE reading status so
            # Broker's stale 'dev' state can NEVER silently unlock an emergency stop!
            if getattr(self.daemon, "pending_lockdown_reason", None):
                self.daemon.flush_pending_lockdown()
            try:
                resp = self.daemon.pipe_client.send_owner_command(
                    "status", {"audit_limit": 30}, timeout=3.0
                )
                if resp.get("ok") and isinstance(resp.get("result"), dict):
                    broker_live = True
                    broker_health_ok = True
                    broker_data = resp["result"]
            except Exception as exc:
                logger.debug("Owner status over pipe failed, using fallback: %s", exc)

        if broker_data is None:
            broker_health_ok = self._health_fn(self.broker_health_url)
            broker_data = _read_fallback_broker_state(self.data_dir, audit_limit=30)

        # Keep tray synced with Broker's authoritative mode ONLY when no offline
        # lockdown is still waiting to be acknowledged by Broker!
        pol = broker_data.get("policy") or {}
        eff_mode = pol.get("effective_mode") or pol.get("mode")
        if (
            broker_live
            and not getattr(self.daemon, "pending_lockdown_reason", None)
            and eff_mode in ("dev", "full-assist", "observe", "lockdown")
        ):
            self.daemon.set_mode_indicator(eff_mode)

        dpi = get_system_dpi()
        slow = self._get_cached_slow_system_info(force=force_refresh)
        sys_snapshot = {
            **slow,
            "power": get_power_status(),
            "display": {
                "dpi": dpi,
                "scale_percent": int(round(dpi * 100.0 / 96.0)),
                "desktop_locked": is_desktop_locked(),
            },
        }
        return {
            "ok": True,
            "protocol_version": PROTOCOL_VERSION,
            "broker_live": broker_live,
            "broker_health_ok": broker_health_ok,
            "pipe_connected": bool(self.daemon.pipe_client.connected),
            "desktopd_locked_down": bool(self.daemon.locked_down),
            "active_tasks": len(self.daemon.registry.active_pids()),
            "policy": pol,
            "audit_entries": broker_data.get("audit_entries") or [],
            "audit_chain": broker_data.get("audit_chain") or {},
            "system": sys_snapshot,
        }

    def _open_local_dir(self, path_str: str, label: str) -> Dict[str, Any]:
        if not os.path.exists(path_str):
            return {
                "ok": False,
                "result": None,
                "error": {"code": ERR_BAD_REQUEST, "message": f"{label}不存在: {path_str}"},
            }
        opener = self._startfile_fn
        if opener is None:
            opener = getattr(os, "startfile", None)
        if opener is None:
            return {
                "ok": False,
                "result": None,
                "error": {"code": ERR_BAD_REQUEST, "message": "当前系统不支持打开资源管理器"},
            }
        opener(path_str)
        return {"ok": True, "result": {"opened": path_str, "summary_zh": f"已打开{label}: {path_str}"}, "error": None}

    def _handle_restart_helper(self) -> Dict[str, Any]:
        launcher = Path(self.data_dir) / "app" / "launch_desktopd.py"
        pyw = Path(self.data_dir) / "runtime" / "pythonw.exe"
        if not (launcher.is_file() and pyw.is_file()):
            return {
                "ok": False,
                "result": None,
                "error": {
                    "code": ERR_BAD_REQUEST,
                    "message": "当前处于开发/测试模式，未检测到已安装的 launch_desktopd.py",
                },
            }
        flags = 0
        if sys.platform == "win32":
            flags = getattr(subprocess, "DETACHED_PROCESS", 0x00000008) | getattr(
                subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200
            )
        subprocess.Popen(
            [str(pyw), "-s", str(launcher)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=flags,
        )
        threading.Timer(0.35, self.daemon.stop).start()
        return {
            "ok": True,
            "result": {"restarting": True, "summary_zh": "正在重启桌面小助手..."},
            "error": None,
        }

    def handle_action(self, action: str, params: Dict[str, Any]) -> Dict[str, Any]:
        act = str(action or "").strip().lower()
        if act == "lockdown":
            if self.daemon.pipe_client.connected:
                # Kill local subprocesses & turn tray red immediately, then send synchronous owner command
                self.daemon.trigger_lockdown("dashboard_red_button", send_event=False)
                try:
                    resp = self.daemon.pipe_client.send_owner_command(
                        "lockdown", {"reason": "dashboard_red_button"}, timeout=4.0
                    )
                    if resp.get("ok"):
                        self.daemon.clear_pending_lockdown()
                    else:
                        self.daemon.mark_pending_lockdown("dashboard_red_button")
                    return resp
                except DesktopError as exc:
                    self.daemon.mark_pending_lockdown("dashboard_red_button")
                    return {"ok": False, "result": None, "error": exc.to_dict()}
            lk = self.daemon.trigger_lockdown("dashboard_red_button", send_event=True)
            return {
                "ok": True,
                "result": {**lk, "summary_zh": "已在桌面端触发紧急熔断（门卫离线，重连后自动强制同步熔断）"},
                "error": None,
            }

        if act == "set_observe":
            try:
                resp = self.daemon.pipe_client.send_owner_command(
                    "set_observe",
                    {"reason": str(params.get("reason") or "dashboard_observe")},
                    timeout=5.0,
                )
                if resp.get("ok"):
                    self.daemon.set_mode_indicator("observe")
                return resp
            except DesktopError as exc:
                return {"ok": False, "result": None, "error": exc.to_dict()}

        if act == "revoke":
            payload: Dict[str, Any] = {}
            if params.get("all") or params.get("lease_id") == "all":
                payload["all"] = True
            elif params.get("lease_id"):
                payload["lease_id"] = str(params["lease_id"])
            else:
                payload["all"] = True
            try:
                return self.daemon.pipe_client.send_owner_command(
                    "revoke", payload, timeout=5.0
                )
            except DesktopError as exc:
                return {"ok": False, "result": None, "error": exc.to_dict()}

        if act == "unlock_totp":
            code = str(params.get("totp_code") or "").strip()
            if not code:
                return {
                    "ok": False,
                    "result": None,
                    "error": {"code": ERR_BAD_REQUEST, "message": "请输入 6 位动态验证码"},
                }
            try:
                resp = self.daemon.pipe_client.send_owner_command(
                    "unlock_totp",
                    {
                        "totp_code": code,
                        "reason": str(params.get("reason") or "dashboard_totp"),
                    },
                    timeout=5.0,
                )
                if resp.get("ok"):
                    self.daemon.clear_local_lockdown()
                return resp
            except DesktopError as exc:
                return {"ok": False, "result": None, "error": exc.to_dict()}

        if act == "open_logs":
            audit_dir = os.path.join(self.data_dir, "audit")
            target = audit_dir if os.path.isdir(audit_dir) else os.path.join(self.data_dir, "logs")
            return self._open_local_dir(target, "审计日志目录")

        if act == "open_workspace":
            return self._open_local_dir(self.workspace_dir, "项目工作区")

        if act == "restart_helper":
            return self._handle_restart_helper()

        return {
            "ok": False,
            "result": None,
            "error": {"code": ERR_BAD_REQUEST, "message": f"不支持的控制台操作: {action}"},
        }


__all__ = [
    "DEFAULT_DATA_DIR",
    "DEFAULT_WORKSPACE_DIR",
    "get_tailscale_detailed",
    "open_dashboard_window",
    "LocalDashboardServer",
]

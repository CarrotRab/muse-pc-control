"""System telemetry tool (`system.info`) for ``muse-desktopd``.

Reports OS build, hostname, logged-in user, uptime, AC/battery power state,
disk free space (C:/D:/G:), Tailscale status/IP (if installed), ``agy``/``codex``
availability, DPI & lock state, and foreground window title (STRICTLY redacted
if L3).
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import getpass
import json
import os
import platform
import shutil
import socket
import subprocess
import sys
from typing import Any, Dict, List, Optional, Sequence

from . import PROTOCOL_VERSION, check_l3_process, check_l3_window_title
from .agent_runner import (
    detect_local_proxy,
    resolve_agy_binary,
    resolve_codex_binary,
)
from .screen_tools import get_system_dpi, is_desktop_locked
from .ui_tools import get_foreground_window_info


class _SYSTEM_POWER_STATUS(ctypes.Structure):
    _fields_ = [
        ("ACLineStatus", wt.BYTE),
        ("BatteryFlag", wt.BYTE),
        ("BatteryLifePercent", wt.BYTE),
        ("SystemStatusFlag", wt.BYTE),
        ("BatteryLifeTime", wt.DWORD),
        ("BatteryFullLifeTime", wt.DWORD),
    ]


def get_power_status() -> Dict[str, Any]:
    if sys.platform != "win32":
        return {"ac_plugged": None, "battery_percent": None}
    st = _SYSTEM_POWER_STATUS()
    if ctypes.windll.kernel32.GetSystemPowerStatus(ctypes.byref(st)):
        ac = True if st.ACLineStatus == 1 else (False if st.ACLineStatus == 0 else None)
        pct = None if st.BatteryLifePercent == 255 else int(st.BatteryLifePercent)
        return {
            "ac_plugged": ac,
            "battery_percent": pct,
            "battery_saver": bool(st.SystemStatusFlag),
        }
    return {"ac_plugged": None, "battery_percent": None}


def get_uptime_seconds() -> int:
    if sys.platform == "win32":
        try:
            k32 = ctypes.windll.kernel32
            k32.GetTickCount64.restype = ctypes.c_uint64
            return int(k32.GetTickCount64() // 1000)
        except Exception:
            pass
    return 0


def _discover_local_drives() -> List[str]:
    if sys.platform != "win32":
        return ["/"]
    drives: List[str] = []
    try:
        bitmask = ctypes.windll.kernel32.GetLogicalDrives()
        for idx in range(26):
            if bitmask & (1 << idx):
                drv = f"{chr(65 + idx)}:\\"
                # DRIVE_FIXED = 3
                if ctypes.windll.kernel32.GetDriveTypeW(drv) == 3:
                    drives.append(drv)
    except Exception:
        pass
    return drives or ["C:\\"]


def get_disks_info(drives: Optional[Sequence[str]] = None) -> List[Dict[str, Any]]:
    target_drives = _discover_local_drives() if drives is None else drives
    result: List[Dict[str, Any]] = []
    for drv in target_drives:
        if os.path.exists(drv):
            try:
                usage = shutil.disk_usage(drv)
                result.append(
                    {
                        "drive": drv,
                        "total_gb": round(usage.total / (1024**3), 2),
                        "used_gb": round(usage.used / (1024**3), 2),
                        "free_gb": round(usage.free / (1024**3), 2),
                    }
                )
            except OSError:
                continue
    return result


def get_tailscale_info() -> Dict[str, Any]:
    ts_bin = shutil.which("tailscale") or shutil.which("tailscale.exe")
    if not ts_bin:
        default_path = r"C:\Program Files\Tailscale\tailscale.exe"
        if os.path.isfile(default_path):
            ts_bin = default_path
    if not ts_bin:
        return {"installed": False, "ip": None, "backend_state": None}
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
            ips = (data.get("Self") or {}).get("TailscaleIPs") or []
            return {
                "installed": True,
                "ip": ips[0] if ips else None,
                "backend_state": data.get("BackendState"),
            }
    except Exception:
        pass
    return {"installed": True, "ip": None, "backend_state": "unknown"}


def _probe_version(binary: Optional[str]) -> Optional[str]:
    if not binary:
        return None
    try:
        proc = subprocess.run(
            [binary, "--version"],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        out = (proc.stdout or proc.stderr or "").strip()
        return out.splitlines()[0][:120] if out else None
    except Exception:
        return None


def system_info(
    params: Dict[str, Any],
    policy_ctx: Dict[str, Any],
    *,
    _foreground_fn: Any = None,
) -> Dict[str, Any]:
    """Collect host status with L3 redaction on foreground window metadata."""
    include_versions = bool(params.get("include_versions", False))
    dpi = get_system_dpi()

    fg = (_foreground_fn or get_foreground_window_info)()
    fg_exe = str(fg.get("exe", ""))
    fg_title = str(fg.get("title", ""))
    l3_p, _ = check_l3_process(fg_exe)
    l3_t, _ = check_l3_window_title(fg_title)
    if fg.get("is_l3") or l3_p or l3_t:
        fg_summary = {
            "l3_redacted": True,
            "exe": "[L3 REDACTED]",
            "title": "[L3 REDACTED]",
        }
    else:
        fg_summary = {
            "l3_redacted": False,
            "exe": os.path.basename(fg_exe.replace("/", "\\")),
            "title": fg_title[:160],
        }

    agy_bin = resolve_agy_binary()
    codex_bin = resolve_codex_binary()

    return {
        "protocol_version": PROTOCOL_VERSION,
        "hostname": socket.gethostname(),
        "os": platform.platform(),
        "os_version": platform.version(),
        "architecture": platform.machine(),
        "python_version": platform.python_version(),
        "logged_in_user": getpass.getuser(),
        "uptime_seconds": get_uptime_seconds(),
        "power": get_power_status(),
        "disks": get_disks_info(),
        "display": {
            "dpi": dpi,
            "scale_percent": int(round(dpi * 100.0 / 96.0)),
            "desktop_locked": is_desktop_locked(),
        },
        "tailscale": get_tailscale_info(),
        "local_proxy_7897": detect_local_proxy(),
        "tools": {
            "agy": {
                "installed": agy_bin is not None,
                "path": agy_bin,
                "version": _probe_version(agy_bin) if include_versions else None,
            },
            "codex": {
                "installed": codex_bin is not None,
                "path": codex_bin,
                "version": _probe_version(codex_bin) if include_versions else None,
            },
        },
        "foreground_window": fg_summary,
    }


__all__ = [
    "get_power_status",
    "get_uptime_seconds",
    "get_disks_info",
    "get_tailscale_info",
    "system_info",
]

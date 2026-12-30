"""Session-1 interactive desktop helper daemon (`muse-desktopd`).

Imports canonical protocol constants and L3 hard-lock matchers from
``src.common.protocol`` when available, with matching defense-in-depth
fallbacks for standalone unit testing.
"""

from __future__ import annotations

import os
import re
from typing import Any, Dict, Optional, Tuple

try:
    from src.common import protocol as _proto  # type: ignore
except Exception:  # pragma: no cover - standalone fallback before common lands
    _proto = None

DEFAULT_PIPE_NAME: str = getattr(_proto, "DEFAULT_PIPE_NAME", r"\\.\pipe\muse-desktop-v1")
PIPE_NAME: str = DEFAULT_PIPE_NAME
DEFAULT_HTTP_HOST: str = getattr(_proto, "DEFAULT_HTTP_HOST", "127.0.0.1")
DEFAULT_HTTP_PORT: int = getattr(_proto, "DEFAULT_HTTP_PORT", 18765)
PROTOCOL_VERSION: str = getattr(_proto, "PROTOCOL_VERSION", "2.0.0")
DESKTOP_METHODS = getattr(
    _proto,
    "DESKTOP_METHODS",
    frozenset(
        {
            "system.info",
            "fs.list",
            "fs.read",
            "fs.write",
            "fs.move",
            "fs.trash",
            "fs.search",
            "fs.delete_permanent",
            "ui.screenshot",
            "agent.run",
            "window.list",
            "window.focus",
            "app.launch",
            "ui.tree",
            "ui.invoke",
            "ui.set_value",
            "ui.input",
            "clipboard.get",
            "shell.run",
        }
    ),
)

ERR_AUTH: str = getattr(_proto, "ERR_AUTH", "ERR_AUTH")
ERR_REPLAY: str = getattr(_proto, "ERR_REPLAY", "ERR_REPLAY")
ERR_L3_BLOCKED: str = getattr(_proto, "ERR_L3_BLOCKED", "ERR_L3_BLOCKED")
ERR_POLICY_DENIED: str = getattr(_proto, "ERR_POLICY_DENIED", "ERR_POLICY_DENIED")
ERR_TOTP_INVALID: str = getattr(_proto, "ERR_TOTP_INVALID", "ERR_TOTP_INVALID")
ERR_TOTP_LOCKED: str = getattr(_proto, "ERR_TOTP_LOCKED", "ERR_TOTP_LOCKED")
ERR_DESKTOP_OFFLINE: str = getattr(_proto, "ERR_DESKTOP_OFFLINE", "ERR_DESKTOP_OFFLINE")
ERR_DESKTOP_LOCKED: str = getattr(_proto, "ERR_DESKTOP_LOCKED", "ERR_DESKTOP_LOCKED")
ERR_LOCKDOWN: str = getattr(_proto, "ERR_LOCKDOWN", "ERR_LOCKDOWN")
ERR_RATE_LIMIT: str = getattr(_proto, "ERR_RATE_LIMIT", "ERR_RATE_LIMIT")
ERR_BAD_REQUEST: str = getattr(_proto, "ERR_BAD_REQUEST", "ERR_BAD_REQUEST")
ERR_INTERNAL: str = getattr(_proto, "ERR_INTERNAL", "ERR_INTERNAL")
ERR_TIMEOUT: str = getattr(_proto, "ERR_TIMEOUT", "ERR_TIMEOUT")
ERR_UNAVAILABLE: str = getattr(_proto, "ERR_UNAVAILABLE", "ERR_UNAVAILABLE")


class DesktopError(Exception):
    """Structured error returned over the Broker <-> desktopd Named Pipe."""

    def __init__(
        self,
        code: str,
        message: str,
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.details = details or {}

    def to_dict(self) -> Dict[str, Any]:
        payload: Dict[str, Any] = {"code": self.code, "message": self.message}
        if self.details:
            payload["details"] = self.details
        return payload


# ---------------------------------------------------------------------------
# Defense-in-depth L3 fallback matchers (always consulted alongside protocol.py)
# ---------------------------------------------------------------------------

_FALLBACK_L3_PATH_SEGMENTS = (
    r"c:\programdata\musebroker",
    r"\.ssh",
    r"\.aws",
    r"\.gnupg",
    r"\.kube",
    r"\.codex",
    r"\.gemini",
    r"\google\chrome\user data",
    r"\microsoft\edge\user data",
    r"\mozilla\firefox\profiles",
    r"\appdata\roaming\mozilla\firefox",
    r"\tencent\wechat",
    r"\wechat files",
    r"\xwechat_files",
    r"\appdata\roaming\tencent\wechat",
    r"\appdata\roaming\tencent\xwechat",
    r"\keepass",
    r"\bitwarden",
    r"\1password",
    r"\windows\system32\config",
    r"\programdata\ssh",
)

_FALLBACK_L3_PROCESS_NAMES = frozenset(
    {
        "wechat.exe",
        "weixin.exe",
        "wechatappex.exe",
        "wechatplayer.exe",
        "keepass.exe",
        "keepassxc.exe",
        "bitwarden.exe",
        "1password.exe",
        "lastpass.exe",
        "enpass.exe",
        "dashlane.exe",
        "gameviewer.exe",
        "gameviewerservice.exe",
        "uu.exe",
        "uuremote.exe",
        "uuremotecontrol.exe",
        "consent.exe",
        "credentialuibroker.exe",
        "regedit.exe",
        "taskmgr.exe",
        "mmc.exe",
        "secpol.exe",
        "taskschd.exe",
        "msconfig.exe",
        "wf.msc",
        "msmpeng.exe",
        "sechealthui.exe",
        "securityhealthsystray.exe",
        "vaultcmd.exe",
        "cmdkey.exe",
    }
)

_FALLBACK_L3_TITLE_PATTERNS = tuple(
    re.compile(pat, re.IGNORECASE)
    for pat in (
        r"\bwechat\b",
        r"微信",
        r"企业微信",
        r"\bkeepass",
        r"\bbitwarden\b",
        r"\b1password\b",
        r"\blastpass\b",
        r"密码管理",
        r"网银",
        r"网上银行",
        r"支付宝",
        r"微信支付",
        r"\balipay\b",
        r"工商银行|建设银行|招商银行|农业银行|中国银行|交通银行|邮储银行|平安银行",
        r"用户账户控制|user account control",
        r"windows\s*安全|windows\s*security|windows\s*defender",
        r"防火墙|firewall",
        r"注册表编辑器|registry editor",
        r"任务计划程序|task scheduler",
        r"凭据管理器|credential manager",
        r"uu远程|gameviewer",
    )
)


def _normalize_match_result(raw: Any, default_reason: str) -> Tuple[bool, str]:
    if isinstance(raw, tuple) and len(raw) >= 2:
        return bool(raw[0]), str(raw[1] or (default_reason if raw[0] else ""))
    blocked = bool(raw)
    return blocked, (default_reason if blocked else "")


def _has_ntfs_ads(path_str: str) -> bool:
    """Detect NTFS Alternate Data Streams (any ':' after the drive specifier)."""
    s = path_str
    if s.startswith("\\\\?\\") or s.startswith("\\\\.\\"):
        s = s[4:]
    if len(s) >= 2 and s[0].isalpha() and s[1] == ":":
        rest = s[2:]
    else:
        rest = s
    return ":" in rest


def _is_unc_or_device_path(path_str: str) -> bool:
    s = path_str.replace("/", "\\")
    if s.startswith("\\\\?\\UNC\\") or s.startswith("\\\\?\\unc\\"):
        return True
    if s.startswith("\\\\.\\"):
        return True
    if s.startswith("\\\\") and not s.startswith("\\\\?\\"):
        return True
    return False


def _fallback_is_l3_path(path: str) -> Tuple[bool, str]:
    if not path or "\x00" in path:
        return True, "empty_or_null_path"
    if _is_unc_or_device_path(path):
        return True, "unc_or_device_path_blocked"
    if _has_ntfs_ads(path):
        return True, "ntfs_ads_blocked"

    candidates = [path]
    stripped = path
    if stripped.startswith("\\\\?\\"):
        stripped = stripped[4:]
        candidates.append(stripped)
    try:
        candidates.append(os.path.abspath(stripped))
        candidates.append(os.path.realpath(stripped))
    except OSError:
        pass

    for cand in candidates:
        norm = os.path.normpath(cand).replace("/", "\\").lower()
        for seg in _FALLBACK_L3_PATH_SEGMENTS:
            if seg.startswith("c:"):
                if norm == seg or norm.startswith(seg + "\\"):
                    return True, f"l3_path_segment:{seg}"
            else:
                if seg in norm:
                    idx = norm.find(seg)
                    end = idx + len(seg)
                    if end == len(norm) or norm[end] == "\\":
                        return True, f"l3_path_segment:{seg}"
    return False, ""


def _fallback_is_l3_process(exe_name_or_path: str) -> Tuple[bool, str]:
    if not exe_name_or_path:
        return False, ""
    norm = exe_name_or_path.replace("/", "\\").strip().lower()
    base = os.path.basename(norm)
    if base in _FALLBACK_L3_PROCESS_NAMES:
        return True, f"l3_process:{base}"
    if "musebroker" in norm or "gameviewer" in norm or "uuremote" in norm:
        return True, f"l3_process_path:{base}"
    return False, ""


def _fallback_is_l3_window_title(title: str) -> Tuple[bool, str]:
    if not title:
        return False, ""
    for pat in _FALLBACK_L3_TITLE_PATTERNS:
        if pat.search(title):
            return True, f"l3_window_title:{pat.pattern}"
    return False, ""


def check_l3_path(path: str) -> Tuple[bool, str]:
    """Return ``(is_blocked, reason)`` using canonical ``src.common.protocol``."""
    if _proto is not None and hasattr(_proto, "is_l3_path"):
        return _normalize_match_result(_proto.is_l3_path(path), "l3_path_blocked")
    return _fallback_is_l3_path(path)


def check_l3_process(exe_name_or_path: str) -> Tuple[bool, str]:
    """Return ``(is_blocked, reason)`` for an executable name or full path."""
    if _proto is not None and hasattr(_proto, "is_l3_process"):
        return _normalize_match_result(
            _proto.is_l3_process(exe_name_or_path), "l3_process_blocked"
        )
    return _fallback_is_l3_process(exe_name_or_path)


def check_l3_window_title(title: str) -> Tuple[bool, str]:
    """Return ``(is_blocked, reason)`` for a window title."""
    if _proto is not None and hasattr(_proto, "is_l3_window_title"):
        return _normalize_match_result(
            _proto.is_l3_window_title(title), "l3_window_title_blocked"
        )
    return _fallback_is_l3_window_title(title)


def canonicalize_path_safe(path: str) -> Tuple[Optional[str], Optional[str]]:
    """Delegate to ``src.common.protocol.canonicalize_path`` when available."""
    if _proto is not None and hasattr(_proto, "canonicalize_path"):
        return _proto.canonicalize_path(path)
    if not isinstance(path, str) or not path.strip():
        return None, "empty_path"
    if _is_unc_or_device_path(path) or _has_ntfs_ads(path):
        return None, "unc_device_or_ads_blocked"
    clean = path[4:] if path.startswith("\\\\?\\") else path
    return os.path.realpath(os.path.abspath(clean)), None


__all__ = [
    "DEFAULT_PIPE_NAME",
    "PIPE_NAME",
    "DEFAULT_HTTP_HOST",
    "DEFAULT_HTTP_PORT",
    "PROTOCOL_VERSION",
    "DESKTOP_METHODS",
    "ERR_AUTH",
    "ERR_REPLAY",
    "ERR_L3_BLOCKED",
    "ERR_POLICY_DENIED",
    "ERR_TOTP_INVALID",
    "ERR_TOTP_LOCKED",
    "ERR_DESKTOP_OFFLINE",
    "ERR_DESKTOP_LOCKED",
    "ERR_LOCKDOWN",
    "ERR_RATE_LIMIT",
    "ERR_BAD_REQUEST",
    "ERR_INTERNAL",
    "ERR_TIMEOUT",
    "ERR_UNAVAILABLE",
    "DesktopError",
    "check_l3_path",
    "check_l3_process",
    "check_l3_window_title",
    "canonicalize_path_safe",
]

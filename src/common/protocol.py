"""Shared protocol contract for Muse Broker, Desktop Helper, and Muse Cloud Client.

Pure Python standard library only (zero external dependencies) so it works
identically inside the isolated Embeddable Python broker runtime, desktopd,
and the single-file cloud client.
"""

from __future__ import annotations

import ctypes
import hashlib
import hmac
import ntpath
import os
import re
import sys
import threading
import time
from typing import Any, Dict, Optional, Tuple

# ---------------------------------------------------------------------------
# Protocol & transport constants
# ---------------------------------------------------------------------------
PROTOCOL_VERSION = "2.0.0"
DEFAULT_PIPE_NAME = r"\\.\pipe\muse-desktop-v1"
DEFAULT_HTTP_HOST = "127.0.0.1"
DEFAULT_HTTP_PORT = 18765
DEFAULT_DATA_DIR = r"C:\ProgramData\MuseBroker"

HEADER_TIMESTAMP = "X-Muse-Timestamp"
HEADER_NONCE = "X-Muse-Nonce"
HEADER_SIGNATURE = "X-Muse-Signature"

MAX_CLOCK_SKEW_SECONDS = 120
MAX_BODY_BYTES = 16 * 1024 * 1024  # 16 MiB cap for RPC payloads

# ---------------------------------------------------------------------------
# Standard error codes
# ---------------------------------------------------------------------------
ERR_AUTH = "ERR_AUTH"
ERR_REPLAY = "ERR_REPLAY"
ERR_L3_BLOCKED = "ERR_L3_BLOCKED"
ERR_POLICY_DENIED = "ERR_POLICY_DENIED"
ERR_TOTP_INVALID = "ERR_TOTP_INVALID"
ERR_TOTP_LOCKED = "ERR_TOTP_LOCKED"
ERR_DESKTOP_OFFLINE = "ERR_DESKTOP_OFFLINE"
ERR_DESKTOP_LOCKED = "ERR_DESKTOP_LOCKED"
ERR_LOCKDOWN = "ERR_LOCKDOWN"
ERR_RATE_LIMIT = "ERR_RATE_LIMIT"
ERR_BAD_REQUEST = "ERR_BAD_REQUEST"
ERR_INTERNAL = "ERR_INTERNAL"
ERR_TIMEOUT = "ERR_TIMEOUT"

# ---------------------------------------------------------------------------
# RPC method catalog
# ---------------------------------------------------------------------------
BROKER_METHODS = frozenset(
    {
        "policy.status",
        "policy.propose",
        "policy.approve",
        "policy.revoke",
        "policy.lockdown",
        "audit.tail",
    }
)

DESKTOP_METHODS = frozenset(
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
)

# ---------------------------------------------------------------------------
# Pipe & RPC frame constructors
# ---------------------------------------------------------------------------


def make_error(code: str, message: str, details: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    err: Dict[str, Any] = {"code": code, "message": message}
    if details:
        err["details"] = details
    return err


def make_pipe_req(
    req_id: str,
    method: str,
    params: Optional[Dict[str, Any]] = None,
    policy_ctx: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    return {
        "type": "req",
        "id": req_id,
        "method": method,
        "params": params or {},
        "policy_ctx": policy_ctx or {},
    }


def make_pipe_res(
    req_id: str,
    ok: bool,
    result: Any = None,
    error: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    return {
        "type": "res",
        "id": req_id,
        "ok": bool(ok),
        "result": result,
        "error": error,
    }


def make_pipe_event(event: str, reason: str = "", extra: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    frame: Dict[str, Any] = {"type": "event", "event": event, "reason": reason}
    if extra:
        frame.update(extra)
    return frame


# ---------------------------------------------------------------------------
# HMAC-SHA256 request signing & anti-replay verification
# ---------------------------------------------------------------------------
_NONCE_RE = re.compile(r"^[A-Za-z0-9._:-]{8,128}$")


def _to_bytes(secret: bytes | str) -> bytes:
    if isinstance(secret, bytes):
        return secret
    return secret.encode("utf-8")


def sign_request(secret: bytes | str, timestamp: int, nonce: str, raw_body: bytes) -> str:
    """Compute hex-encoded HMAC-SHA256 signature over timestamp, nonce, and body.

    Canonical signing string:
        f"{int(timestamp)}\\n{nonce}\\n".encode("utf-8") + raw_body
    """
    key = _to_bytes(secret)
    if not key:
        raise ValueError("HMAC secret must be non-empty")
    prefix = f"{int(timestamp)}\n{nonce}\n".encode("utf-8")
    return hmac.new(key, prefix + raw_body, hashlib.sha256).hexdigest()


class NonceCache:
    """Thread-safe bounded TTL cache for anti-replay nonce tracking."""

    def __init__(self, ttl_seconds: int = MAX_CLOCK_SKEW_SECONDS * 2, max_entries: int = 8192) -> None:
        self._ttl = max(1, int(ttl_seconds))
        self._max_entries = max(64, int(max_entries))
        self._seen: Dict[str, float] = {}
        self._lock = threading.Lock()

    def _prune_locked(self, now: float) -> None:
        cutoff = now - self._ttl
        expired = [k for k, ts in self._seen.items() if ts < cutoff]
        for k in expired:
            del self._seen[k]
        if len(self._seen) > self._max_entries:
            # Drop oldest entries if still above cap.
            by_age = sorted(self._seen.items(), key=lambda kv: kv[1])
            for k, _ in by_age[: len(self._seen) - self._max_entries]:
                del self._seen[k]

    def check_and_add(self, nonce: str, now: Optional[float] = None) -> bool:
        """Return True if nonce is fresh and newly recorded; False if replayed."""
        ts = time.time() if now is None else float(now)
        with self._lock:
            self._prune_locked(ts)
            if nonce in self._seen:
                return False
            self._seen[nonce] = ts
            return True

    def clear(self) -> None:
        with self._lock:
            self._seen.clear()


def verify_request(
    secret: bytes | str,
    timestamp: int,
    nonce: str,
    raw_body: bytes,
    signature: str,
    nonce_cache: Optional[NonceCache] = None,
    now: Optional[float] = None,
    max_skew: int = MAX_CLOCK_SKEW_SECONDS,
) -> Tuple[bool, Optional[str]]:
    """Verify HMAC-SHA256 request signature, timestamp skew, and nonce freshness.

    Returns (True, None) on success, or (False, ERR_AUTH | ERR_REPLAY) on failure.
    HMAC is checked BEFORE inserting into nonce_cache to prevent cache poisoning.
    """
    if not secret or not signature or not isinstance(nonce, str):
        return False, ERR_AUTH
    if not _NONCE_RE.match(nonce):
        return False, ERR_AUTH

    try:
        ts_int = int(timestamp)
    except (TypeError, ValueError):
        return False, ERR_AUTH

    current = time.time() if now is None else float(now)
    if abs(current - ts_int) > max_skew:
        return False, ERR_AUTH

    try:
        expected = sign_request(secret, ts_int, nonce, raw_body)
    except ValueError:
        return False, ERR_AUTH

    provided = signature.strip().lower()
    if not hmac.compare_digest(expected, provided):
        return False, ERR_AUTH

    if nonce_cache is not None and not nonce_cache.check_and_add(nonce, now=current):
        return False, ERR_REPLAY

    return True, None


# ---------------------------------------------------------------------------
# L3 PERMANENT HARD-LOCK BLACKLIST (Canonical Path, Process, Window Title)
# ---------------------------------------------------------------------------

_DRIVE_ABS_RE = re.compile(r"^[A-Za-z]:[\\/]")
_SHORT_83_SEGMENT_RE = re.compile(r"^[^\\]+~\d+(?:\.[^\\]{1,3})?$")

# Exact/prefix paths (lowercased, backslash normalized)
_L3_EXACT_PREFIXES = (
    r"c:\programdata\musebroker",
    r"c:\programdata\tailscale",
    r"c:\programdata\ssh",
    r"c:\programdata\microsoft\windows defender",
    r"c:\programdata\microsoft\crypto",
    r"c:\programdata\microsoft\protect",
    r"c:\programdata\microsoft\windows\start menu\programs\startup",
    r"c:\windows\system32\config",
    r"c:\windows\system32\tasks",
    r"c:\windows\system32\grouppolicy",
    r"c:\windows\system32\grouppolicyusers",
    r"c:\windows\ntds",
    r"c:\windows\repair",
    r"c:\windows\system32\drivers\etc\hosts",
)

# Segment-bounded subpaths (matched anywhere under any drive/user, case-insensitive).
# Stored cleanly without leading/trailing backslashes, then wrapped with single `\` on both sides.
_L3_SUBPATH_RAW = (
    # Broker, Tailscale, and Clash Verge config/secrets on any drive
    r"programdata\musebroker",
    r"programdata\tailscale",
    r"io.github.clash-verge-rev.clash-verge-rev",
    # Sensitive user dot-directories & credential files
    r".ssh",
    r".aws",
    r".gnupg",
    r".kube",
    r".codex",
    r".gemini",
    r".azure",
    r".docker\config.json",
    r".npmrc",
    r".pypirc",
    r".netrc",
    r"_netrc",
    r".git-credentials",
    # Browsers' personal User Data / profiles
    r"google\chrome\user data",
    r"microsoft\edge\user data",
    r"mozilla\firefox\profiles",
    r"bravesoftware\brave-browser\user data",
    r"opera software",
    r"vivaldi\user data",
    r"chromium\user data",
    # PC WeChat data & installation
    r"tencent\wechat",
    r"tencent\xwechat",
    r"tencent\weixin",
    r"wechat files",
    r"xwechat_files",
    # Windows Credential Manager / DPAPI / Vault / Startup persistence
    r"appdata\local\microsoft\credentials",
    r"appdata\roaming\microsoft\credentials",
    r"appdata\local\microsoft\vault",
    r"appdata\roaming\microsoft\vault",
    r"appdata\roaming\microsoft\protect",
    r"appdata\roaming\microsoft\crypto",
    r"appdata\roaming\microsoft\windows\start menu\programs\startup",
    # Password managers
    r"1password",
    r"bitwarden",
    r"keepass",
    r"keepassxc",
    r"lastpass",
    r"dashlane",
    r"enpass",
    r"proton pass",
    r"authy desktop",
    # Crypto wallets
    r"electrum",
    r"exodus",
    r"ledger live",
    r"metamask",
    # UU Remote / GameViewer (must remain untouched)
    r"gameviewer",
    r"uuremote",
    r"netease\gameviewer",
    r"netease\uuremote",
)
_L3_SUBPATH_FRAGMENTS = tuple("\\" + frag.strip("\\").lower() + "\\" for frag in _L3_SUBPATH_RAW)

# Sensitive file extensions / exact basenames anywhere on disk
_L3_SENSITIVE_EXTENSIONS = (".kdbx", ".kdb", ".keychain", ".pfx", ".p12")
_L3_BROWSER_CRED_FILES = frozenset(
    {
        "login data",
        "login data for account",
        "cookies",
        "local state",
        "web data",
        "logins.json",
        "key4.db",
        "cert9.db",
    }
)


def _get_long_path_windows(path: str) -> str:
    """Resolve 8.3 short names on Windows via GetLongPathNameW if path exists."""
    if sys.platform != "win32":
        return path
    try:
        get_long = ctypes.windll.kernel32.GetLongPathNameW
        get_long.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint32]
        get_long.restype = ctypes.c_uint32
        buf_len = get_long(path, None, 0)
        if buf_len == 0:
            return path
        buf = ctypes.create_unicode_buffer(buf_len + 1)
        written = get_long(path, buf, buf_len + 1)
        if written > 0:
            return buf.value
    except Exception:
        pass
    return path


def _strip_extended_drive_prefix(raw: str) -> Tuple[str, bool]:
    """Strip \\\\?\\ prefix ONLY when followed by a local drive letter.

    Returns (stripped_path, is_suspicious_unc_or_device).
    """
    s = raw.strip()
    if not s:
        return "", True
    if "\x00" in s or any(ord(c) < 32 for c in s):
        return "", True

    # Normalize forward slashes for prefix inspection
    bs = s.replace("/", "\\")

    # Reject Win32 NT namespace (\??\...)
    if bs.startswith("\\??\\"):
        return "", True

    # Extended-length path prefix \\?\
    if bs.startswith("\\\\?\\"):
        rest = bs[4:]
        # \\?\UNC\server\share or \\?\Volume{...} -> block!
        if not _DRIVE_ABS_RE.match(rest):
            return "", True
        bs = rest
    elif bs.startswith("\\\\.\\"):
        # Win32 device namespace (e.g., \\.\PhysicalDrive0, \\.\C:, \\.\pipe\...)
        return "", True
    elif bs.startswith("\\\\"):
        # Standard UNC path \\server\share -> block!
        return "", True

    # Reject NTFS Alternate Data Streams (any colon after drive letter index 1)
    if ":" in bs[2:]:
        return "", True

    return bs, False


def _resolve_longest_existing(norm_path: str) -> str:
    """Resolve symlinks, junctions, and 8.3 names on the longest existing ancestor."""
    cur = norm_path
    tail_parts = []
    while True:
        try:
            if os.path.exists(cur) or os.path.islink(cur):
                real = os.path.realpath(cur)
                # realpath on Windows may return \\?\ prefix for long paths
                if real.startswith("\\\\?\\") and _DRIVE_ABS_RE.match(real[4:]):
                    real = real[4:]
                real = _get_long_path_windows(real)
                if tail_parts:
                    return ntpath.normpath(ntpath.join(real, *reversed(tail_parts)))
                return ntpath.normpath(real)
        except OSError:
            pass
        parent, leaf = ntpath.split(cur)
        if not leaf or parent == cur:
            break
        tail_parts.append(leaf)
        cur = parent
    return norm_path


def canonicalize_path(path: str) -> Tuple[Optional[str], Optional[str]]:
    """Canonicalize a Windows filesystem path safely.

    Returns (canonical_path, reject_reason).
    If reject_reason is not None, the path is unsafe (UNC/ADS/device/control chars/etc.).
    """
    if not isinstance(path, str) or not path.strip():
        return None, "empty_path"

    cleaned, bad_prefix = _strip_extended_drive_prefix(path)
    if bad_prefix:
        return None, "unc_device_or_ads_blocked"

    # Must be absolute with drive letter or resolvable relative path
    if not _DRIVE_ABS_RE.match(cleaned):
        # Resolve relative paths against current working directory
        cleaned = ntpath.normpath(os.path.abspath(cleaned))
        cleaned, bad_after = _strip_extended_drive_prefix(cleaned)
        if bad_after:
            return None, "unc_device_or_ads_blocked"
    else:
        cleaned = ntpath.normpath(cleaned)

    resolved = _resolve_longest_existing(cleaned)
    # Re-check resolved target in case symlink/junction pointed to UNC/device/ADS!
    resolved_clean, bad_resolved = _strip_extended_drive_prefix(resolved)
    if bad_resolved:
        return None, "symlink_target_unc_device_or_ads_blocked"

    return ntpath.normpath(resolved_clean), None


def _matches_l3_normalized(norm_path: str) -> bool:
    """Check a single already-normalized Windows path against L3 rules."""
    low = norm_path.lower().rstrip("\\")
    if not low:
        return True

    parts = [p for p in low.split("\\") if p]
    if not parts:
        return True

    # Normalize Windows trailing dots/spaces per path component (Win32 strips them silently:
    # e.g. `MuseBroker.` or `MuseBroker ` opens `MuseBroker` in NTFS!).
    cleaned_parts = [parts[0]]
    for seg in parts[1:]:
        stripped = seg.rstrip(" .")
        if not stripped:
            # Segment consisting solely of dots/spaces (e.g. "   " or "...") -> block evasion!
            return True
        # 1) Block unresolved 8.3 short-name evasion segments (e.g., PROGRA~3, USERDA~1)
        if _SHORT_83_SEGMENT_RE.match(stripped):
            return True
        cleaned_parts.append(stripped)

    sanitized = "\\".join(cleaned_parts)

    # 2) Exact/prefix protected roots
    for prefix in _L3_EXACT_PREFIXES:
        if sanitized == prefix or sanitized.startswith(prefix + "\\"):
            return True

    # 3) Segment-bounded subpath fragments
    bounded = "\\" + sanitized + "\\"
    for frag in _L3_SUBPATH_FRAGMENTS:
        if frag in bounded:
            return True

    # 4) Sensitive extensions & browser credential DB basenames
    basename = cleaned_parts[-1] if len(cleaned_parts) > 1 else ""
    if any(basename.endswith(ext) for ext in _L3_SENSITIVE_EXTENSIONS):
        return True
    if basename in _L3_BROWSER_CRED_FILES and (
        "\\chrome\\" in bounded
        or "\\edge\\" in bounded
        or "\\firefox\\" in bounded
        or "\\brave" in bounded
        or "\\opera" in bounded
        or "\\vivaldi\\" in bounded
        or "\\appdata\\" in bounded
    ):
        return True

    return False


def is_l3_path(path: str) -> bool:
    """Return True if path is permanently blocked under L3 hard-lock rules.

    Hardened against:
    - `..` traversal
    - Symlinks / NTFS junctions (checks BOTH pre-realpath and post-realpath)
    - NTFS Alternate Data Streams (`:` after drive letter)
    - UNC (`\\\\server\\share`) & Win32 device paths (`\\\\.\\...`, `\\\\?\\UNC\\...`, `\\??\\...`)
    - Extended-length prefix evasion (`\\\\?\\C:\\...`)
    - 8.3 short names (resolved via GetLongPathNameW + unresolved `~N` segment guard)
    - Case-insensitivity & mixed slashes
    """
    if not isinstance(path, str) or not path.strip():
        return True

    cleaned, bad_prefix = _strip_extended_drive_prefix(path)
    if bad_prefix:
        return True

    # Check pre-realpath normalized path (catches links inside L3 dirs)
    pre_norm = ntpath.normpath(cleaned if _DRIVE_ABS_RE.match(cleaned) else os.path.abspath(cleaned))
    pre_clean, bad_pre = _strip_extended_drive_prefix(pre_norm)
    if bad_pre:
        return True
    if _matches_l3_normalized(pre_clean):
        return True

    # Check post-realpath + GetLongPathNameW resolved path (catches links pointing into L3 dirs)
    resolved = _resolve_longest_existing(pre_clean)
    post_clean, bad_post = _strip_extended_drive_prefix(resolved)
    if bad_post:
        return True
    if _matches_l3_normalized(post_clean):
        return True

    return False


# ---------------------------------------------------------------------------
# L3 Process & Window Title Matchers
# ---------------------------------------------------------------------------

_L3_PROCESS_BASENAMES = frozenset(
    {
        # PC WeChat
        "wechat.exe",
        "weixin.exe",
        "wechatappex.exe",
        "wechatplayer.exe",
        "wechatbrowser.exe",
        "wechatutility.exe",
        "weixinappex.exe",
        # Password managers & desktop authenticators
        "1password.exe",
        "bitwarden.exe",
        "keepass.exe",
        "keepassxc.exe",
        "lastpass.exe",
        "dashlane.exe",
        "enpass.exe",
        "protonpass.exe",
        "authy.exe",
        "winauth.exe",
        # System security / UAC / Registry / Firewall / Tasks / Credentials / Broker itself
        "consent.exe",
        "credentialuibroker.exe",
        "logonui.exe",
        "winlogon.exe",
        "lsass.exe",
        "regedit.exe",
        "reg.exe",
        "regini.exe",
        "taskschd.exe",
        "schtasks.exe",
        "mmc.exe",
        "gpedit.exe",
        "secpol.exe",
        "lusrmgr.exe",
        "compmgmt.exe",
        "sechealthui.exe",
        "msmpeng.exe",
        "mpcmdrun.exe",
        "netsh.exe",
        "icacls.exe",
        "takeown.exe",
        "sc.exe",
        "runas.exe",
        "vaultcmd.exe",
        "cmdkey.exe",
        "credwiz.exe",
        "musebroker.exe",
        "winsw.exe",
        # UU Remote / GameViewer (strictly untouched!)
        "gameviewer.exe",
        "gamevieweragent.exe",
        "gameviewerservice.exe",
        "gameviewerupdate.exe",
        "gameviewerlauncher.exe",
        "gameviewerhelper.exe",
        "uuremote.exe",
        "uu_remote.exe",
        "gvserver.exe",
        # Banking & payment native clients
        "alipay.exe",
        "aliedit.exe",
        "cmb.exe",
        "icbc.exe",
        "ccb.exe",
        "boc.exe",
        "abchina.exe",
        "unionpay.exe",
    }
)


def is_l3_process(exe_name_or_path: str) -> bool:
    """Return True if an executable name or full path belongs to the L3 hard-lock list."""
    if not isinstance(exe_name_or_path, str) or not exe_name_or_path.strip():
        return False
    raw = exe_name_or_path.strip()
    # If it looks like a full path, check L3 path rules first
    if "\\" in raw or "/" in raw or ":" in raw:
        if is_l3_path(raw):
            return True
        base = ntpath.basename(raw.replace("/", "\\")).lower()
    else:
        base = raw.lower()

    if not base.endswith(".exe") and "." not in base:
        base_exe = base + ".exe"
    else:
        base_exe = base

    if base_exe in _L3_PROCESS_BASENAMES:
        return True

    # Prefix checks for variant GameViewer / UU / WeChat binaries
    stem = base_exe[:-4] if base_exe.endswith(".exe") else base_exe
    if (
        stem.startswith("gameviewer")
        or stem.startswith("uuremote")
        or stem.startswith("uu_remote")
        or stem in ("wechat", "weixin", "1password", "bitwarden", "keepass", "keepassxc")
    ):
        return True

    return False


_L3_TITLE_EXACT = frozenset(
    {
        "微信",
        "wechat",
        "weixin",
        "微信登录",
        "登录微信",
    }
)

_L3_TITLE_SUBSTRINGS = (
    # Banking & Payments (CN + EN)
    "支付宝",
    "alipay",
    "微信支付",
    "财付通",
    "tenpay",
    "网上银行",
    "网银",
    "工商银行",
    "建设银行",
    "农业银行",
    "中国银行",
    "招商银行",
    "交通银行",
    "邮储银行",
    "中信银行",
    "光大银行",
    "浦发银行",
    "民生银行",
    "兴业银行",
    "平安银行",
    "银联",
    "unionpay",
    "云闪付",
    "收银台",
    "付款确认",
    "支付密码",
    "paypal",
    "online banking",
    "internet banking",
    # Crypto
    "metamask",
    "binance",
    "okx",
    "coinbase",
    # Password managers & authenticators
    "1password",
    "bitwarden",
    "keepass",
    "lastpass",
    "dashlane",
    "enpass",
    "proton pass",
    "authenticator",
    # Windows Security / Admin / Credentials
    "凭据管理器",
    "credential manager",
    "windows 安全中心",
    "windows security",
    "用户账户控制",
    "user account control",
    "注册表编辑器",
    "registry editor",
    "任务计划程序",
    "task scheduler",
    "高级安全 windows defender 防火墙",
    "windows defender firewall",
    # UU Remote / GameViewer
    "uu远程",
    "uu 远程",
    "gameviewer",
    "网易uu远程",
)


def is_l3_window_title(title: str) -> bool:
    """Return True if a window title matches any L3 hard-locked privacy/security surface."""
    if not isinstance(title, str) or not title.strip():
        return False
    norm = " ".join(title.strip().lower().split())
    if norm in _L3_TITLE_EXACT:
        return True
    for kw in _L3_TITLE_SUBSTRINGS:
        if kw in norm:
            return True
    return False

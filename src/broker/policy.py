"""Four-tier zero-trust policy engine (L0/L1/L2/L3) with TTL leases & TOTP approval."""

from __future__ import annotations

import json
import ntpath
import os
import secrets
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional, Set, Tuple

from src.broker.totp_auth import TOTPAuthenticator
from src.common.protocol import (
    ERR_BAD_REQUEST,
    ERR_L3_BLOCKED,
    ERR_LOCKDOWN,
    ERR_POLICY_DENIED,
    ERR_RATE_LIMIT,
    PROTOCOL_VERSION,
    canonicalize_path,
    is_l3_path,
    is_l3_process,
    is_l3_window_title,
    make_error,
)

PROPOSAL_TTL_SECONDS = 180  # 3 minutes to confirm a proposal
MIN_LEASE_TTL_MINUTES = 15
MAX_LEASE_TTL_MINUTES = 240
DEFAULT_LEASE_TTL_MINUTES = 30

_PROPOSAL_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

ALL_CAPABILITIES = frozenset(
    {
        "system_info",
        "fs_read",
        "fs_write",
        "fs_trash",
        "fs_delete_permanent",
        "ui_screenshot",
        "ui_read",
        "ui_input",
        "app_launch",
        "agent_run",
        "clipboard_read",
        "shell_l1_git",
        "shell_freeform",
    }
)

MODE_PRESETS: Dict[str, Dict[str, bool]] = {
    "lockdown": {cap: False for cap in ALL_CAPABILITIES},
    "observe": {
        "system_info": True,
        "fs_read": True,
        "fs_write": False,
        "fs_trash": False,
        "fs_delete_permanent": False,
        "ui_screenshot": True,
        "ui_read": True,
        "ui_input": False,
        "app_launch": False,
        "agent_run": False,
        "clipboard_read": False,
        "shell_l1_git": True,
        "shell_freeform": False,
    },
    # Broad L1 default approved by owner: non-system drives + non-sensitive user profile,
    # Recycle Bin delete only, sandboxed agy/codex, HD masked screenshots, non-L3 UIA/SendInput.
    "dev": {
        "system_info": True,
        "fs_read": True,
        "fs_write": True,
        "fs_trash": True,
        "fs_delete_permanent": False,
        "ui_screenshot": True,
        "ui_read": True,
        "ui_input": True,
        "app_launch": True,
        "agent_run": True,
        "clipboard_read": False,
        "shell_l1_git": True,
        "shell_freeform": False,
    },
    # L2 elevated preset (ONLY via TTL lease, never permanent baseline; still obeys L3 hard-lock!)
    "full-assist": {
        "system_info": True,
        "fs_read": True,
        "fs_write": True,
        "fs_trash": True,
        "fs_delete_permanent": True,
        "ui_screenshot": True,
        "ui_read": True,
        "ui_input": True,
        "app_launch": True,
        "agent_run": True,
        "clipboard_read": True,
        "shell_l1_git": True,
        "shell_freeform": True,
    },
}

# Interactive shells, IDEs, script interpreters, and LOLBins blocked from L1 app.launch
# (require explicit L2 lease grant; L3 processes remain permanently locked even in L2).
_L2_ONLY_APPS = frozenset(
    {
        # Shells / terminals
        "cmd.exe",
        "powershell.exe",
        "pwsh.exe",
        "wt.exe",
        "windowsterminal.exe",
        "conhost.exe",
        "bash.exe",
        "sh.exe",
        "wsl.exe",
        # IDEs with integrated unrestricted terminals
        "code.exe",
        "cursor.exe",
        "pycharm64.exe",
        "pycharm.exe",
        "devenv.exe",
        # Script interpreters & package runners
        "python.exe",
        "pythonw.exe",
        "python3.exe",
        "py.exe",
        "node.exe",
        "npm.cmd",
        "npm.exe",
        "npx.cmd",
        "npx.exe",
        "wscript.exe",
        "cscript.exe",
        "mshta.exe",
        # LOLBins / downloaders / installers
        "rundll32.exe",
        "regsvr32.exe",
        "msiexec.exe",
        "certutil.exe",
        "bitsadmin.exe",
        "curl.exe",
    }
)

_L2_ONLY_SCRIPT_EXTENSIONS = (
    ".bat",
    ".cmd",
    ".ps1",
    ".vbs",
    ".vbe",
    ".js",
    ".jse",
    ".wsf",
    ".hta",
    ".msc",
    ".scr",
)

_SAFE_GIT_SUBCOMMANDS = frozenset({"status", "diff", "log", "branch", "rev-parse", "show"})
_DANGEROUS_GIT_FLAG_PREFIXES = (
    "-c",
    "--config-env",
    "--exec-path",
    "--git-dir",
    "--work-tree",
    "--ext-diff",
    "--textconv",
    "--upload-pack",
    "--receive-pack",
    "--output",
)
_GIT_BRANCH_READONLY_FLAGS = frozenset(
    {
        "-a",
        "--all",
        "-r",
        "--remotes",
        "-v",
        "-vv",
        "--verbose",
        "-l",
        "--list",
        "--show-current",
        "--merged",
        "--no-merged",
        "--contains",
        "--no-contains",
        "--points-at",
        "--sort",
        "--format",
        "--color",
        "--no-color",
        "--abbrev",
        "--no-abbrev",
    }
)
_SHELL_META_TOKENS = (";", "&&", "||", "|", "`", "$(", ">", "<", "\n", "\r")

_MODIFIER_ALIASES = {
    "control": "ctrl",
    "lctrl": "ctrl",
    "rctrl": "ctrl",
    "lshift": "shift",
    "rshift": "shift",
    "lalt": "alt",
    "ralt": "alt",
    "menu": "alt",
    "lwin": "win",
    "rwin": "win",
    "windows": "win",
    "super": "win",
    "meta": "win",
    "escape": "esc",
    "delete": "del",
    "break": "pause",
}

_L1_BLOCKED_HOTKEYS = frozenset(
    {
        frozenset({"win", "r"}),
        frozenset({"win", "x"}),
        frozenset({"win", "l"}),
        frozenset({"win", "i"}),
        frozenset({"win", "pause"}),
        frozenset({"ctrl", "shift", "esc"}),
        frozenset({"ctrl", "alt", "del"}),
    }
)


def _normalize_exe_name(app: str) -> str:
    raw = str(app or "").strip().replace("/", "\\")
    base = ntpath.basename(raw).lower() if "\\" in raw else raw.lower()
    if base and "." not in base:
        base += ".exe"
    return base


def _path_under_roots(canon_path: str, roots: List[str]) -> bool:
    low = canon_path.lower().rstrip("\\")
    for root in roots:
        r_canon, err = canonicalize_path(root)
        if err or not r_canon:
            continue
        r_low = r_canon.lower().rstrip("\\")
        # Handle bare drive root e.g. "d:"
        if len(r_low) == 2 and r_low[1] == ":":
            if low == r_low or low.startswith(r_low + "\\"):
                return True
        else:
            if low == r_low or low.startswith(r_low + "\\"):
                return True
    return False


def _normalize_hotkey(raw: Any) -> Optional[frozenset]:
    if not raw:
        return None
    if isinstance(raw, str):
        parts = [p.strip().lower() for p in raw.replace("-", "+").split("+") if p.strip()]
    elif isinstance(raw, (list, tuple)):
        parts = [str(p).strip().lower() for p in raw if str(p).strip()]
    else:
        return None
    if not parts:
        return None
    return frozenset(_MODIFIER_ALIASES.get(p, p) for p in parts)


def _extract_shell_tokens(params: Dict[str, Any]) -> Tuple[Optional[List[str]], bool]:
    """Extract argv token list from `argv`, `command`, or `cmd`.

    Returns (tokens_or_None, has_shell_meta).
    """
    raw_argv = params.get("argv")
    if isinstance(raw_argv, list) and raw_argv:
        tokens = [str(x) for x in raw_argv]
        has_meta = any(tok in s for s in tokens for tok in _SHELL_META_TOKENS)
        return tokens, has_meta

    cmd = params.get("command") or params.get("cmd")
    if isinstance(cmd, list) and cmd:
        tokens = [str(x) for x in cmd]
        has_meta = any(tok in s for s in tokens for tok in _SHELL_META_TOKENS)
        return tokens, has_meta

    if isinstance(cmd, str) and cmd.strip():
        s = cmd.strip()
        has_meta = any(tok in s for tok in _SHELL_META_TOKENS)
        return s.split(), has_meta

    return None, False


def _shell_tokens_hit_l3(tokens: Optional[List[str]]) -> Optional[str]:
    """Check shell argv tokens against L3 hard-locked binaries & path arguments (applies even in L2!)."""
    if not tokens:
        return None
    exe_tok = tokens[0].strip()
    if is_l3_process(exe_tok):
        return exe_tok
    if ("\\" in exe_tok or "/" in exe_tok or ":" in exe_tok) and is_l3_path(exe_tok):
        return exe_tok

    for arg in tokens[1:]:
        a = arg.strip().strip('"').strip("'")
        if not a:
            continue
        # For `--flag=value` options, inspect ONLY the value side so `--out=D:\foo`
        # is never misclassified as an NTFS ADS colon!
        if a.startswith("-") and "=" in a:
            cand = a.split("=", 1)[1].strip().strip('"').strip("'")
        elif a.startswith("-"):
            # Pure CLI flag like `--format=%H:%s` or `-v` (not a path)
            continue
        else:
            cand = a

        if not cand:
            continue
        if ("\\" in cand or "/" in cand or (len(cand) >= 2 and cand[1] == ":") or ":" in cand) and is_l3_path(cand):
            return cand
        low = cand.lower().rstrip(" .")
        if low in (".ssh", ".aws", ".gnupg", ".kube", ".codex", ".gemini", "musebroker", "totp.key", "broker_hmac.key"):
            return cand
        if is_l3_process(cand) and cand.lower().endswith(".exe"):
            return cand
    return None


def _is_safe_readonly_git(params: Dict[str, Any]) -> bool:
    tokens, has_meta = _extract_shell_tokens(params)
    if not tokens:
        # Only allow pure mode="git_readonly" if no raw argv/command was given and subcommand is explicitly safe
        if params.get("mode") == "git_readonly":
            sub = str(params.get("subcommand", "")).strip().lower()
            return sub in _SAFE_GIT_SUBCOMMANDS
        return False

    if has_meta or len(tokens) < 2:
        return False

    if _normalize_exe_name(tokens[0]) != "git.exe":
        return False

    # Subcommand MUST immediately follow `git` (blocks `git -c ... status`, `git --git-dir=... status`, etc.)
    sub = tokens[1].strip().lower()
    if sub.startswith("-") or sub not in _SAFE_GIT_SUBCOMMANDS:
        return False

    for raw_arg in tokens[2:]:
        a = raw_arg.strip()
        al = a.lower()
        # Reject any dangerous config/execution/output flags
        for bad in _DANGEROUS_GIT_FLAG_PREFIXES:
            if al == bad or al.startswith(bad + "="):
                return False
        if al == "-c" or (al.startswith("-c") and len(al) > 2 and not al.startswith("--")):
            return False
        # Extra strict allowlist for `git branch` (blocks -d/-D/-m/-M/-f and branch creation!)
        if sub == "branch":
            if a.startswith("-"):
                flag_key = al.split("=", 1)[0]
                if flag_key not in _GIT_BRANCH_READONLY_FLAGS:
                    return False
            else:
                # Positional args on `git branch` create/modify branches unless preceded by --list/--contains/--merged
                return False

    return True


class PolicyEngine:
    """Thread-safe persistent policy engine enforcing L0/L1/L2/L3 + TTL leases."""

    def __init__(
        self,
        *,
        policy_path: Path,
        leases_path: Path,
        totp: TOTPAuthenticator,
        default_allowed_roots: Optional[List[str]] = None,
        max_actions_per_min: int = 60,
        max_bytes_per_write: int = 10 * 1024 * 1024,
        max_files_per_op: int = 20,
    ) -> None:
        self._policy_path = Path(policy_path)
        self._leases_path = Path(leases_path)
        self._totp = totp
        self._lock = threading.Lock()

        roots = default_allowed_roots if default_allowed_roots is not None else [os.path.expanduser("~")]
        self._baseline_mode: str = "dev"
        self._mode: str = "dev"  # "lockdown" | "observe" | "dev"
        self._lockdown_reason: Optional[str] = None
        self._lockdown_at: Optional[float] = None
        self._allowed_roots: List[str] = list(roots)
        self._limits: Dict[str, int] = {
            "max_actions_per_min": int(max_actions_per_min),
            "max_bytes_per_write": int(max_bytes_per_write),
            "max_files_per_op": int(max_files_per_op),
        }

        self._leases: List[Dict[str, Any]] = []
        self._pending_proposals: Dict[str, Dict[str, Any]] = {}
        self._action_timestamps: Deque[float] = deque()

        self._load_state()

    # ------------------------------------------------------------------
    # Persistence
    # ------------------------------------------------------------------
    def _atomic_write_json(self, path: Path, data: Any) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, path)

    def _load_state(self) -> None:
        if self._policy_path.exists():
            try:
                data = json.loads(self._policy_path.read_text(encoding="utf-8"))
                if data.get("baseline_mode") in ("observe", "dev"):
                    self._baseline_mode = data["baseline_mode"]
                if data.get("mode") in ("lockdown", "observe", "dev"):
                    self._mode = data["mode"]
                self._lockdown_reason = data.get("lockdown_reason")
                self._lockdown_at = data.get("lockdown_at")
                if isinstance(data.get("allowed_roots"), list) and data["allowed_roots"]:
                    self._allowed_roots = [str(p) for p in data["allowed_roots"]]
                if isinstance(data.get("limits"), dict):
                    self._limits.update({k: int(v) for k, v in data["limits"].items() if k in self._limits})
            except Exception:
                pass
        else:
            self._save_policy_locked()

        if self._leases_path.exists():
            try:
                raw = json.loads(self._leases_path.read_text(encoding="utf-8"))
                if isinstance(raw, list):
                    self._leases = [x for x in raw if isinstance(x, dict)]
            except Exception:
                self._leases = []
        else:
            self._save_leases_locked()

    def _save_policy_locked(self) -> None:
        self._atomic_write_json(
            self._policy_path,
            {
                "protocol_version": PROTOCOL_VERSION,
                "baseline_mode": self._baseline_mode,
                "mode": self._mode,
                "lockdown_reason": self._lockdown_reason,
                "lockdown_at": self._lockdown_at,
                "allowed_roots": self._allowed_roots,
                "limits": self._limits,
            },
        )

    def _save_leases_locked(self) -> None:
        self._atomic_write_json(self._leases_path, self._leases)

    def _prune_expired_locked(self, now: float) -> bool:
        before_leases = len(self._leases)
        self._leases = [ls for ls in self._leases if float(ls.get("expires_at", 0)) > now]
        changed = len(self._leases) != before_leases
        if changed:
            self._save_leases_locked()

        expired_props = [pid for pid, p in self._pending_proposals.items() if float(p.get("expires_at", 0)) <= now]
        for pid in expired_props:
            del self._pending_proposals[pid]
        return changed

    # ------------------------------------------------------------------
    # Effective policy computation
    # ------------------------------------------------------------------
    def _compute_effective_locked(self, now: float) -> Dict[str, Any]:
        self._prune_expired_locked(now)
        if self._mode == "lockdown":
            return {
                "mode": "lockdown",
                "tier": "LOCKDOWN",
                "capabilities": dict(MODE_PRESETS["lockdown"]),
                "read_roots": [],
                "write_roots": [],
                "extra_apps": set(),
                "lease_ids": [],
            }

        caps = dict(MODE_PRESETS[self._mode])
        effective_mode = self._mode
        read_roots = list(self._allowed_roots)
        write_roots = list(self._allowed_roots) if self._mode == "dev" else []
        extra_apps: Set[str] = set()
        lease_ids: List[str] = []

        for ls in self._leases:
            lease_ids.append(str(ls["lease_id"]))
            diff = ls.get("diff", {})
            if diff.get("mode") == "full-assist":
                effective_mode = "full-assist"
                for k, v in MODE_PRESETS["full-assist"].items():
                    if v:
                        caps[k] = True
            for p in diff.get("add_paths_read", []):
                if p not in read_roots:
                    read_roots.append(p)
            for p in diff.get("add_paths_write", []):
                if p not in write_roots:
                    write_roots.append(p)
                if p not in read_roots:
                    read_roots.append(p)
            for app in diff.get("add_apps", []):
                extra_apps.add(_normalize_exe_name(app))
            for cap in diff.get("add_capabilities", []):
                if cap in ALL_CAPABILITIES:
                    caps[cap] = True

        tier = "L2" if (effective_mode == "full-assist" or bool(lease_ids)) else ("L1" if self._mode == "dev" else "L0")
        return {
            "mode": effective_mode,
            "tier": tier,
            "capabilities": caps,
            "read_roots": read_roots,
            "write_roots": write_roots,
            "extra_apps": extra_apps,
            "lease_ids": lease_ids,
        }

    # ------------------------------------------------------------------
    # Broker-native policy operations
    # ------------------------------------------------------------------
    def _status_locked(self, ts: float) -> Dict[str, Any]:
        eff = self._compute_effective_locked(ts)
        leases_view = [
            {
                "lease_id": ls["lease_id"],
                "granted_at": ls["granted_at"],
                "expires_at": ls["expires_at"],
                "remaining_seconds": max(0, int(ls["expires_at"] - ts)),
                "diff": ls["diff"],
                "reason": ls.get("reason", ""),
            }
            for ls in self._leases
        ]
        return {
            "protocol_version": PROTOCOL_VERSION,
            "mode": self._mode,
            "effective_mode": eff["mode"],
            "tier": eff["tier"],
            "baseline_mode": self._baseline_mode,
            "lockdown_reason": self._lockdown_reason,
            "allowed_roots": list(self._allowed_roots),
            "effective_read_roots": eff["read_roots"],
            "effective_write_roots": eff["write_roots"],
            "effective_capabilities": eff["capabilities"],
            "active_leases": leases_view,
            "pending_proposals_count": len(self._pending_proposals),
            "limits": dict(self._limits),
            "totp": self._totp.status(now=ts),
        }

    def status(self, now: Optional[float] = None) -> Dict[str, Any]:
        ts = time.time() if now is None else float(now)
        with self._lock:
            return self._status_locked(ts)

    def downgrade_to_observe(self, reason: str = "owner_dashboard", now: Optional[float] = None) -> Dict[str, Any]:
        """Zero-auth strictly-downward transition from dev/full-assist to observe (L0).

        MUST REFUSE exiting lockdown (exiting lockdown ALWAYS requires TOTP!).
        Clears active elevated leases so effective_mode becomes strictly L0 observe.
        """
        ts = time.time() if now is None else float(now)
        with self._lock:
            self._prune_expired_locked(ts)
            if self._mode == "lockdown":
                return {
                    "ok": False,
                    "error": make_error(
                        ERR_LOCKDOWN,
                        "当前处于紧急熔断锁死状态，不能免验证切至只读模式；解除熔断必须输入手机 6 位动态码",
                    ),
                }
            cleared_leases = len(self._leases)
            self._leases = []
            self._mode = "observe"
            self._baseline_mode = "observe"
            self._save_policy_locked()
            self._save_leases_locked()
            st = self._status_locked(ts)
            return {
                "ok": True,
                "mode": "observe",
                "effective_mode": st["effective_mode"],
                "cleared_leases": cleared_leases,
                "reason": str(reason or "owner_dashboard")[:200],
                "summary_zh": f"已切换为只读巡检模式 (L0 observe)，并清空 {cleared_leases} 条临时授权",
                "policy": st,
            }

    def unlock_to_dev(
        self,
        totp_code: str,
        reason: str = "owner_dashboard",
        now: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Verify 6-digit TOTP (anti-replay + 3-fail 10-min lockout), clear lockdown, and set dev (L1)."""
        ts = time.time() if now is None else float(now)
        with self._lock:
            self._prune_expired_locked(ts)
            ok, err_code, err_msg = self._totp.verify(totp_code, now=ts)
            if not ok:
                return {
                    "ok": False,
                    "error": make_error(err_code or ERR_BAD_REQUEST, err_msg),
                }
            prev_mode = self._mode
            self._mode = "dev"
            self._baseline_mode = "dev"
            self._lockdown_reason = None
            self._lockdown_at = None
            self._save_policy_locked()
            st = self._status_locked(ts)
            return {
                "ok": True,
                "unlocked": True,
                "previous_mode": prev_mode,
                "mode": "dev",
                "effective_mode": st["effective_mode"],
                "reason": str(reason or "owner_dashboard")[:200],
                "summary_zh": f"动态码校验通过，已从 {prev_mode} 恢复至日常工作区模式 (L1 dev)",
                "policy": st,
            }

    def propose(self, params: Dict[str, Any], now: Optional[float] = None) -> Tuple[bool, Optional[Dict[str, Any]], Optional[Dict[str, Any]]]:
        """Create a 3-minute pending permission proposal; rejects any L3 path/process immediately."""
        ts = time.time() if now is None else float(now)
        if not isinstance(params, dict):
            return False, None, make_error(ERR_BAD_REQUEST, "params 必须为 JSON 对象")

        target_mode = params.get("mode")
        if target_mode is not None:
            if target_mode not in ("observe", "dev", "full-assist"):
                return False, None, make_error(
                    ERR_BAD_REQUEST,
                    f"无效的目标模式: {target_mode}（仅支持 observe / dev / full-assist；紧急锁死请直接调用 policy.lockdown）",
                )

        raw_ttl = params.get("ttl_minutes", DEFAULT_LEASE_TTL_MINUTES)
        try:
            ttl_minutes = int(raw_ttl)
        except (TypeError, ValueError):
            return False, None, make_error(ERR_BAD_REQUEST, "ttl_minutes 必须为整数（15–240 分钟）")
        if ttl_minutes < MIN_LEASE_TTL_MINUTES or ttl_minutes > MAX_LEASE_TTL_MINUTES:
            return False, None, make_error(
                ERR_BAD_REQUEST,
                f"临时权限有效期必须在 {MIN_LEASE_TTL_MINUTES} 到 {MAX_LEASE_TTL_MINUTES} 分钟之间",
            )

        raw_read = params.get("add_paths_read") or []
        raw_write = params.get("add_paths_write") or []
        raw_apps = params.get("add_apps") or []
        raw_caps = params.get("add_capabilities") or []
        if isinstance(raw_caps, dict):
            raw_caps = [k for k, v in raw_caps.items() if v]

        if not (isinstance(raw_read, list) and isinstance(raw_write, list) and isinstance(raw_apps, list) and isinstance(raw_caps, list)):
            return False, None, make_error(ERR_BAD_REQUEST, "add_paths_read / add_paths_write / add_apps / add_capabilities 必须为数组")

        # Validate & canonicalize paths; strictly reject ANY L3 path before even creating a proposal!
        clean_read: List[str] = []
        for p in raw_read:
            if is_l3_path(str(p)):
                return False, None, make_error(
                    ERR_L3_BLOCKED,
                    f"路径命中 L3 永久禁区，禁止申请或解锁: {p}",
                )
            canon, err = canonicalize_path(str(p))
            if err or not canon:
                return False, None, make_error(ERR_L3_BLOCKED, f"非法或不安全路径已拦截: {p}")
            clean_read.append(canon)

        clean_write: List[str] = []
        for p in raw_write:
            if is_l3_path(str(p)):
                return False, None, make_error(
                    ERR_L3_BLOCKED,
                    f"路径命中 L3 永久禁区，禁止申请或解锁: {p}",
                )
            canon, err = canonicalize_path(str(p))
            if err or not canon:
                return False, None, make_error(ERR_L3_BLOCKED, f"非法或不安全路径已拦截: {p}")
            # Prevent granting bare C:\ write root
            if canon.lower().rstrip("\\") == "c:":
                return False, None, make_error(
                    ERR_POLICY_DENIED,
                    "禁止直接申请整个 C:\\ 盘写入权限，请指定具体子目录",
                )
            clean_write.append(canon)

        clean_apps: List[str] = []
        for a in raw_apps:
            if is_l3_process(str(a)):
                return False, None, make_error(
                    ERR_L3_BLOCKED,
                    f"程序命中 L3 永久禁区，禁止申请或解锁: {a}",
                )
            exe = _normalize_exe_name(str(a))
            if not exe:
                return False, None, make_error(ERR_BAD_REQUEST, f"无效程序名: {a}")
            clean_apps.append(exe)

        clean_caps: List[str] = []
        for c in raw_caps:
            cs = str(c).strip()
            if cs not in ALL_CAPABILITIES:
                return False, None, make_error(ERR_BAD_REQUEST, f"未知权限能力项: {cs}")
            clean_caps.append(cs)

        if not (target_mode or clean_read or clean_write or clean_apps or clean_caps):
            return False, None, make_error(ERR_BAD_REQUEST, "权限申请内容为空，请指定模式、目录、应用或能力项")

        reason = str(params.get("reason") or "").strip()[:200]
        diff = {
            "mode": target_mode,
            "add_paths_read": clean_read,
            "add_paths_write": clean_write,
            "add_apps": clean_apps,
            "add_capabilities": clean_caps,
            "ttl_minutes": ttl_minutes,
        }

        with self._lock:
            self._prune_expired_locked(ts)
            pid = "P-" + "".join(secrets.choice(_PROPOSAL_ALPHABET) for _ in range(4))
            while pid in self._pending_proposals:
                pid = "P-" + "".join(secrets.choice(_PROPOSAL_ALPHABET) for _ in range(4))

            expires_at = ts + PROPOSAL_TTL_SECONDS
            summary_zh = self._format_proposal_summary_zh(pid, diff, reason)
            proposal = {
                "proposal_id": pid,
                "created_at": ts,
                "expires_at": expires_at,
                "ttl_minutes": ttl_minutes,
                "diff": diff,
                "reason": reason,
                "summary_zh": summary_zh,
            }
            self._pending_proposals[pid] = proposal

        return True, proposal, None

    def _format_proposal_summary_zh(self, pid: str, diff: Dict[str, Any], reason: str) -> str:
        lines = [f"[权限变更申请 {pid} | 限时 {diff['ttl_minutes']} 分钟]"]
        if diff.get("mode"):
            lines.append(f"• 模式切换: {diff['mode']}")
        if diff.get("add_paths_read"):
            lines.append(f"• 新增只读目录: {', '.join(diff['add_paths_read'])}")
        if diff.get("add_paths_write"):
            lines.append(f"• 新增读写目录: {', '.join(diff['add_paths_write'])}")
        if diff.get("add_apps"):
            lines.append(f"• 新增受控应用: {', '.join(diff['add_apps'])}")
        if diff.get("add_capabilities"):
            lines.append(f"• 新增能力项: {', '.join(diff['add_capabilities'])}")
        if reason:
            lines.append(f"• 申请事由: {reason}")
        lines.append("• 安全底线: L3 永久禁区（.ssh/PC微信/主浏览器/密码器/网银/UU远程/门卫自身）仍完全锁定")
        lines.append(f"• 请在 3 分钟内于微信回复: 同意 {pid} <手机6位动态码>")
        return "\n".join(lines)

    def approve(
        self,
        proposal_id: str,
        totp_code: str,
        now: Optional[float] = None,
    ) -> Tuple[bool, Optional[Dict[str, Any]], Optional[Dict[str, Any]]]:
        """Verify TOTP and activate a pending proposal as a TTL lease (or exit lockdown)."""
        ts = time.time() if now is None else float(now)
        pid = str(proposal_id or "").strip().upper()
        if not pid:
            return False, None, make_error(ERR_BAD_REQUEST, "缺少 proposal_id")

        with self._lock:
            self._prune_expired_locked(ts)
            proposal = self._pending_proposals.get(pid)
            if proposal is None:
                return False, None, make_error(
                    ERR_BAD_REQUEST,
                    f"提案 {pid} 不存在或已超过 3 分钟有效期，请重新发起权限申请",
                )

            # Verify TOTP BEFORE consuming proposal (so 1 typo doesn't kill the proposal,
            # while 3 consecutive failures trigger 10-minute lockout).
            ok, err_code, err_msg = self._totp.verify(totp_code, now=ts)
            if not ok:
                return False, None, make_error(err_code or ERR_BAD_REQUEST, err_msg)

            diff = proposal["diff"]
            # Defense-in-depth re-check against L3
            for p in diff.get("add_paths_read", []) + diff.get("add_paths_write", []):
                if is_l3_path(p):
                    del self._pending_proposals[pid]
                    return False, None, make_error(ERR_L3_BLOCKED, f"L3 硬锁拦截: {p}")
            for a in diff.get("add_apps", []):
                if is_l3_process(a):
                    del self._pending_proposals[pid]
                    return False, None, make_error(ERR_L3_BLOCKED, f"L3 硬锁拦截: {a}")

            # Consume single-use proposal
            del self._pending_proposals[pid]

            target_mode = diff.get("mode")
            if target_mode in ("observe", "dev"):
                self._mode = target_mode
                self._baseline_mode = target_mode
                self._lockdown_reason = None
                self._lockdown_at = None
                self._save_policy_locked()
            elif self._mode == "lockdown":
                # Approving full-assist or specific lease while in lockdown exits lockdown to baseline
                self._mode = self._baseline_mode
                self._lockdown_reason = None
                self._lockdown_at = None
                self._save_policy_locked()

            lease_id: Optional[str] = None
            lease_expires_at: Optional[float] = None
            has_lease_items = bool(
                target_mode == "full-assist"
                or diff.get("add_paths_read")
                or diff.get("add_paths_write")
                or diff.get("add_apps")
                or diff.get("add_capabilities")
            )
            if has_lease_items:
                lease_id = "L-" + secrets.token_hex(4).upper()
                lease_expires_at = ts + int(proposal["ttl_minutes"]) * 60
                lease = {
                    "lease_id": lease_id,
                    "proposal_id": pid,
                    "granted_at": ts,
                    "expires_at": lease_expires_at,
                    "ttl_minutes": int(proposal["ttl_minutes"]),
                    "diff": diff,
                    "reason": proposal.get("reason", ""),
                }
                self._leases.append(lease)
                self._save_leases_locked()

            eff = self._compute_effective_locked(ts)
            result = {
                "approved": True,
                "proposal_id": pid,
                "lease_id": lease_id,
                "mode": self._mode,
                "effective_mode": eff["mode"],
                "tier": eff["tier"],
                "expires_at": lease_expires_at,
                "summary_zh": f"已批准 {pid}，当前生效模式：{eff['mode']}（到期自动回落至 {self._baseline_mode}）",
            }
            return True, result, None

    def revoke(
        self,
        lease_id: Optional[str] = None,
        mode: Optional[str] = None,
        now: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Zero-auth immediate privilege downgrade / lease revocation (NEVER escalates)."""
        ts = time.time() if now is None else float(now)
        with self._lock:
            self._prune_expired_locked(ts)
            removed: List[str] = []
            if lease_id in (None, "", "all", "*"):
                removed = [str(ls["lease_id"]) for ls in self._leases]
                self._leases = []
            else:
                kept = []
                for ls in self._leases:
                    if str(ls.get("lease_id")) == str(lease_id):
                        removed.append(str(ls["lease_id"]))
                    else:
                        kept.append(ls)
                self._leases = kept
            self._save_leases_locked()

            # Allow ONLY downward mode transition (dev -> observe); never exit lockdown!
            if mode == "observe" and self._mode != "lockdown":
                self._mode = "observe"
                self._baseline_mode = "observe"
                self._save_policy_locked()

            eff = self._compute_effective_locked(ts)
            return {
                "revoked_leases": removed,
                "mode": self._mode,
                "effective_mode": eff["mode"],
                "tier": eff["tier"],
                "summary_zh": f"已收回 {len(removed)} 条临时授权，当前模式：{eff['mode']}",
            }

    def lockdown(self, reason: str = "manual_lockdown", now: Optional[float] = None) -> Dict[str, Any]:
        """Zero-auth emergency kill switch: clears ALL leases & pending proposals immediately."""
        ts = time.time() if now is None else float(now)
        with self._lock:
            cleared_leases = len(self._leases)
            cleared_proposals = len(self._pending_proposals)
            self._mode = "lockdown"
            self._lockdown_reason = str(reason or "manual_lockdown")[:200]
            self._lockdown_at = ts
            self._leases = []
            self._pending_proposals.clear()
            self._save_policy_locked()
            self._save_leases_locked()
            return {
                "mode": "lockdown",
                "reason": self._lockdown_reason,
                "cleared_leases": cleared_leases,
                "cleared_proposals": cleared_proposals,
                "summary_zh": f"已触发紧急熔断（{self._lockdown_reason}），清空 {cleared_leases} 条临时授权与 {cleared_proposals} 条待批提案。恢复需重新申请并输入 6 位动态码。",
            }

    # ------------------------------------------------------------------
    # Per-request authorization for Desktop RPC methods
    # ------------------------------------------------------------------
    def _check_rate_limit_locked(self, now: float) -> bool:
        cutoff = now - 60.0
        while self._action_timestamps and self._action_timestamps[0] < cutoff:
            self._action_timestamps.popleft()
        if len(self._action_timestamps) >= self._limits["max_actions_per_min"]:
            return False
        self._action_timestamps.append(now)
        return True

    def authorize(
        self,
        method: str,
        params: Optional[Dict[str, Any]] = None,
        now: Optional[float] = None,
    ) -> Tuple[bool, Optional[Dict[str, Any]], Dict[str, Any]]:
        """Authorize a desktop method call.

        Returns (allowed, error_dict_or_None, policy_ctx).
        """
        ts = time.time() if now is None else float(now)
        p = params if isinstance(params, dict) else {}

        with self._lock:
            eff = self._compute_effective_locked(ts)
            if eff["mode"] == "lockdown":
                return (
                    False,
                    make_error(
                        ERR_LOCKDOWN,
                        f"系统处于紧急熔断锁定状态（原因：{self._lockdown_reason or 'manual'}），所有电脑操作已禁止",
                    ),
                    {"mode": "lockdown"},
                )

            if not self._check_rate_limit_locked(ts):
                return (
                    False,
                    make_error(ERR_RATE_LIMIT, "操作频率超出安全上限，请稍后再试"),
                    {"mode": eff["mode"]},
                )

            caps = eff["capabilities"]
            read_roots = eff["read_roots"]
            write_roots = eff["write_roots"]
            extra_apps = eff["extra_apps"]

            policy_ctx = {
                "mode": eff["mode"],
                "tier": eff["tier"],
                "allowed_read_roots": read_roots,
                "allowed_write_roots": write_roots,
                "allow_permanent_delete": bool(caps.get("fs_delete_permanent")),
                "allow_clipboard": bool(caps.get("clipboard_read")),
                "allow_l2_gui": bool(caps.get("shell_freeform")),
                "allow_l2_hotkeys": bool(caps.get("shell_freeform")),
                "allow_l2_shell": bool(caps.get("shell_freeform")),
                "allowed_extra_apps": sorted(extra_apps),
                "max_bytes_per_write": self._limits["max_bytes_per_write"],
                "max_files_per_op": self._limits["max_files_per_op"],
                "lease_ids": eff["lease_ids"],
            }

            err = self._check_method_locked(method, p, caps, read_roots, write_roots, extra_apps)
            if err is not None:
                return False, err, policy_ctx
            return True, None, policy_ctx

    def _validate_path_arg(
        self,
        raw_path: Any,
        roots: List[str],
        label: str = "path",
    ) -> Optional[Dict[str, Any]]:
        if not isinstance(raw_path, str) or not raw_path.strip():
            return make_error(ERR_BAD_REQUEST, f"缺少路径参数: {label}")
        if is_l3_path(raw_path):
            return make_error(ERR_L3_BLOCKED, f"L3 永久禁区已拦截路径访问: {raw_path}")
        canon, bad = canonicalize_path(raw_path)
        if bad or not canon:
            return make_error(ERR_L3_BLOCKED, f"非法路径格式已拦截: {raw_path}")
        if not _path_under_roots(canon, roots):
            return make_error(
                ERR_POLICY_DENIED,
                f"路径超出当前授权目录范围: {canon}（如需临时访问，请发起 policy.propose 并经 6 位动态码审批）",
            )
        return None

    def _check_method_locked(
        self,
        method: str,
        p: Dict[str, Any],
        caps: Dict[str, bool],
        read_roots: List[str],
        write_roots: List[str],
        extra_apps: Set[str],
    ) -> Optional[Dict[str, Any]]:
        if method == "system.info":
            return None if caps.get("system_info") else make_error(ERR_POLICY_DENIED, "当前模式禁止 system.info")

        if method == "ui.screenshot":
            return None if caps.get("ui_screenshot") else make_error(ERR_POLICY_DENIED, "当前模式禁止截屏")

        if method in ("window.list", "ui.tree"):
            if not caps.get("ui_read"):
                return make_error(ERR_POLICY_DENIED, f"当前模式禁止 {method}")
            for k in ("process", "exe", "app"):
                if p.get(k) and is_l3_process(str(p[k])):
                    return make_error(ERR_L3_BLOCKED, f"L3 禁区进程已拦截: {p[k]}")
            if p.get("title") and is_l3_window_title(str(p["title"])):
                return make_error(ERR_L3_BLOCKED, f"L3 禁区窗口已拦截: {p['title']}")
            return None

        if method in ("fs.list", "fs.read", "fs.search"):
            if not caps.get("fs_read"):
                return make_error(ERR_POLICY_DENIED, f"当前模式禁止 {method}")
            return self._validate_path_arg(p.get("path"), read_roots, "path")

        if method == "fs.write":
            if not caps.get("fs_write"):
                return make_error(ERR_POLICY_DENIED, "当前模式禁止写入文件")
            err = self._validate_path_arg(p.get("path"), write_roots, "path")
            if err:
                return err
            content = p.get("content", "")
            size = len(content.encode("utf-8", errors="ignore")) if isinstance(content, str) else 0
            if size > self._limits["max_bytes_per_write"]:
                return make_error(
                    ERR_POLICY_DENIED,
                    f"单次写入超过安全上限 ({self._limits['max_bytes_per_write']} bytes)",
                )
            return None

        if method == "fs.trash":
            if not caps.get("fs_trash"):
                return make_error(ERR_POLICY_DENIED, "当前模式禁止移入回收站")
            return self._validate_path_arg(p.get("path"), write_roots, "path")

        if method == "fs.move":
            if not caps.get("fs_write"):
                return make_error(ERR_POLICY_DENIED, "当前模式禁止移动文件")
            err = self._validate_path_arg(p.get("src"), write_roots, "src")
            if err:
                return err
            return self._validate_path_arg(p.get("dst"), write_roots, "dst")

        if method == "fs.delete_permanent":
            err = self._validate_path_arg(p.get("path"), write_roots, "path")
            if err and err["code"] == ERR_L3_BLOCKED:
                return err
            if not caps.get("fs_delete_permanent"):
                return make_error(
                    ERR_POLICY_DENIED,
                    "永久删除属于 L2 高危操作；日常请使用 fs.trash 移入回收站，或申请 L2 限时授权",
                )
            return err

        if method == "agent.run":
            if not caps.get("agent_run"):
                return make_error(ERR_POLICY_DENIED, "当前模式禁止调度 agy/codex")
            if p.get("dangerously_skip_permissions"):
                return make_error(ERR_POLICY_DENIED, "严禁绕过沙箱权限标志 (dangerously_skip_permissions)")
            proj = p.get("project_dir") or p.get("cwd")
            return self._validate_path_arg(proj, write_roots, "project_dir")

        if method in ("window.focus", "ui.invoke", "ui.set_value", "ui.input"):
            for k in ("process", "exe", "app"):
                if p.get(k) and is_l3_process(str(p[k])):
                    return make_error(ERR_L3_BLOCKED, f"L3 禁区进程已拦截: {p[k]}")
            if p.get("title") and is_l3_window_title(str(p["title"])):
                return make_error(ERR_L3_BLOCKED, f"L3 禁区窗口已拦截: {p['title']}")
            if not caps.get("ui_input"):
                return make_error(ERR_POLICY_DENIED, f"当前模式禁止桌面交互 ({method})")
            if method == "ui.input":
                hk = _normalize_hotkey(p.get("keys") or p.get("hotkey"))
                if hk is not None:
                    if hk == frozenset({"ctrl", "alt", "del"}):
                        return make_error(ERR_L3_BLOCKED, "永久禁止发送 Ctrl+Alt+Del")
                    if hk in _L1_BLOCKED_HOTKEYS and not caps.get("shell_freeform"):
                        return make_error(
                            ERR_POLICY_DENIED,
                            f"L1 模式禁止高危组合键 {sorted(hk)}（需 L2 授权）",
                        )
            return None

        if method == "app.launch":
            target = p.get("target") or p.get("app") or p.get("exe")
            if not isinstance(target, str) or not target.strip():
                return make_error(ERR_BAD_REQUEST, "缺少要启动的应用参数 (target/app/exe)")
            if is_l3_process(target):
                return make_error(ERR_L3_BLOCKED, f"L3 永久禁区禁止启动: {target}")
            if ("\\" in target or "/" in target or ":" in target) and is_l3_path(target):
                return make_error(ERR_L3_BLOCKED, f"L3 永久禁区路径禁止启动: {target}")
            if not caps.get("app_launch"):
                return make_error(ERR_POLICY_DENIED, "当前模式禁止启动应用")
            exe = _normalize_exe_name(target)
            raw_base = ntpath.basename(target.strip().replace("/", "\\")).lower().rstrip(" .")
            is_script_ext = any(raw_base.endswith(ext) for ext in _L2_ONLY_SCRIPT_EXTENSIONS)
            is_python_variant = exe.startswith("python") and exe.endswith(".exe")
            if (exe in _L2_ONLY_APPS or is_script_ext or is_python_variant) and not (
                caps.get("shell_freeform") or exe in extra_apps or raw_base in extra_apps
            ):
                return make_error(
                    ERR_POLICY_DENIED,
                    f"L1 模式禁止直接启动命令行/IDE/脚本解释器或脚本文件 ({raw_base or exe})，需 L2 临时授权",
                )
            return None

        if method == "clipboard.get":
            if not caps.get("clipboard_read"):
                return make_error(
                    ERR_POLICY_DENIED,
                    "读取剪贴板属于 L2 高敏操作（防误读密码/验证码），请先申请 L2 限时授权",
                )
            return None

        if method == "shell.run":
            raw_cwd = p.get("cwd") if p.get("cwd") is not None else p.get("project_dir")
            cwd: Optional[str] = None
            if raw_cwd is not None:
                if not isinstance(raw_cwd, str):
                    return make_error(ERR_BAD_REQUEST, "cwd 参数必须为字符串")
                stripped_cwd = raw_cwd.strip()
                if stripped_cwd:
                    cwd = stripped_cwd

            if cwd is not None and is_l3_path(cwd):
                return make_error(ERR_L3_BLOCKED, f"L3 永久禁区路径禁止执行命令: {cwd}")

            tokens, _ = _extract_shell_tokens(p)
            l3_hit = _shell_tokens_hit_l3(tokens)
            if l3_hit is not None:
                return make_error(ERR_L3_BLOCKED, f"L3 永久禁区已拦截命令参数: {l3_hit}")

            if _is_safe_readonly_git(p) and caps.get("shell_l1_git"):
                if cwd is not None:
                    return self._validate_path_arg(cwd, read_roots, "cwd")
                return None
            if not caps.get("shell_freeform"):
                return make_error(
                    ERR_POLICY_DENIED,
                    "自由命令行/脚本属于 L2 高危操作（L1 仅允许只读 Git 查询与沙箱化 agy/codex），请申请 L2 限时授权",
                )
            if cwd is not None:
                return self._validate_path_arg(cwd, write_roots, "cwd")
            return None

        return make_error(ERR_BAD_REQUEST, f"未知或未注册的方法: {method}")

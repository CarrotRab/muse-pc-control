#!/usr/bin/env python3
"""Security-hardened wrapper around wechat-ilink-muse-bridge (v1.3.4 / 127f267c).

Pure Python 3 standard library. Closes critical security and WeChat main-account
risk-control gaps discovered in the upstream ilink.py audit:

1. OUTBOUND OWNER WHITELIST LOCK (closes ilink.py L4741 exfiltration hole):
   Upstream `ilink.py send / proactive / send-image / send-file / proactive-*`
   does NOT verify `to_user_id` against `owner.json`. This wrapper fails closed
   unless `to_user_id` is explicitly listed in `$ILINK_DATA_DIR/owner.json`.
2. SUPPLY-CHAIN LOCKOUT:
   Unconditionally refuses `update-to`, `version-check`, `subscribe`,
   `unsubscribe`, `update-offer-check`, and `rollback`. Deployment must stay
   pinned to verified commit `127f267c` (v1.3.4).
3. DAILY PROACTIVE PUSH BUDGET (WeChat main-account anti-spam guardrail):
   Tracks daily proactive pushes in Asia/Shanghai date in `$ILINK_DATA_DIR/proactive_budget.json`.
   Default cap = 6/day (well below Tencent iLink's ~10-message lockout).
   Warns at cap-1 and blocks beyond cap unless `--emergency` is explicitly passed.
4. DETERMINISTIC NON-LLM `/lock` / `熔断` INTERCEPTOR:
   `handle_inbound_emergency(text)` and CLI `check-emergency` / `intercept-batch`
   detect owner emergency kill-switch commands WITHOUT invoking any LLM and
   immediately call `muse_client.py lockdown`.
5. VOICE MP3 HELPER (`send-voice-mp3`):
   Upstream Tencent iLink silently drops bot voice bubbles (`send-voice` disabled).
   `send-voice-mp3` validates a `.mp3` (or `.wav`) file and sends it cleanly via
   `ilink.py send-file` or `ilink.py proactive-file`.
"""

from __future__ import annotations

import datetime
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

PINNED_VERSION = "1.3.4"
PINNED_COMMIT = "127f267c"

DEFAULT_PROACTIVE_DAILY_CAP = 6
MAX_VOICE_FILE_BYTES = 25 * 1024 * 1024  # 25 MiB safety cap for voice mp3/wav
MAX_TEXT_WARN_CHARS = 3800

SHANGHAI_TZ = datetime.timezone(datetime.timedelta(hours=8))

# Blocked supply-chain / self-update commands
BLOCKED_SUPPLY_CHAIN_CMDS = frozenset(
    {
        "update-to",
        "version-check",
        "subscribe",
        "unsubscribe",
        "update-offer-check",
        "rollback",
    }
)

# Commands blocked because Tencent silently drops bot voice bubbles
BLOCKED_VOICE_CMDS = frozenset({"send-voice", "proactive-voice"})

# Commands that send outbound content to a WeChat recipient (argv[2] == to_user_id)
OUTBOUND_COMMANDS = frozenset(
    {
        "send",
        "proactive",
        "send-image",
        "send-file",
        "send-video",
        "proactive-image",
        "proactive-file",
        "proactive-video",
        "typing",
    }
)

# Proactive commands subject to the daily push cap
PROACTIVE_COMMANDS = frozenset(
    {
        "proactive",
        "proactive-image",
        "proactive-file",
        "proactive-video",
    }
)

# Normalized exact / phrase triggers for deterministic non-LLM emergency lockdown
EMERGENCY_EXACT_TRIGGERS = frozenset(
    {
        "/lock",
        "/lockdown",
        "/stop",
        "/kill",
        "lock",
        "lockdown",
        "熔断",
        "紧急熔断",
        "急停",
        "紧急急停",
        "立刻停止",
        "立即停止",
        "全部停下",
        "收回全部权限",
        "锁死电脑",
        "一键熔断",
    }
)

_PUNCT_STRIP_RE = re.compile(r"[\s\u3000!！?？。.,，、~`]+")


def _default_data_dir() -> str:
    return os.environ.get(
        "ILINK_DATA_DIR",
        os.path.join(os.path.expanduser("~"), "workspace", "wechat-bridge", "data"),
    )


def _default_ilink_py() -> str:
    return os.environ.get(
        "ILINK_PY_PATH",
        os.path.join(os.path.expanduser("~"), "workspace", "wechat-bridge", "ilink.py"),
    )


def _default_muse_client_py() -> str:
    return os.environ.get(
        "MUSE_CLIENT_PY",
        os.path.join(os.path.expanduser("~"), ".muse-pc", "muse_client.py"),
    )


def _default_daily_cap() -> int:
    raw = os.environ.get("ILINK_PROACTIVE_DAILY_CAP", str(DEFAULT_PROACTIVE_DAILY_CAP))
    try:
        return max(1, int(raw))
    except ValueError:
        return DEFAULT_PROACTIVE_DAILY_CAP


def _shanghai_today(now: Optional[float] = None) -> str:
    ts = time.time() if now is None else float(now)
    return datetime.datetime.fromtimestamp(ts, tz=SHANGHAI_TZ).strftime("%Y-%m-%d")


def _atomic_write_json(path: str, data: Any) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".tmp-", dir=parent)
    try:
        if os.name == "posix":
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False, indent=2)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def _append_wrapper_audit(data_dir: str, event: Dict[str, Any]) -> None:
    try:
        os.makedirs(data_dir, exist_ok=True)
        audit_path = os.path.join(data_dir, "wrapper_audit.jsonl")
        rec = dict(event)
        rec["ts"] = datetime.datetime.now(tz=SHANGHAI_TZ).isoformat(timespec="seconds")
        line = json.dumps(rec, ensure_ascii=False) + "\n"
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
        fd = os.open(audit_path, flags, 0o600)
        try:
            os.write(fd, line.encode("utf-8"))
        finally:
            os.close(fd)
    except OSError:
        pass


def load_allowed_owners(data_dir: str) -> Tuple[Optional[Set[str]], Optional[str]]:
    """Load owner_ids from owner.json with strict fail-closed validation."""
    owner_path = os.path.join(data_dir, "owner.json")
    if not os.path.isfile(owner_path):
        return None, f"owner.json missing at {owner_path}"
    try:
        with open(owner_path, "r", encoding="utf-8") as fh:
            doc = json.load(fh)
    except Exception as e:
        return None, f"owner.json unreadable/corrupt: {e}"
    if not isinstance(doc, dict):
        return None, "owner.json is not a JSON object"

    allowed: Set[str] = set()
    primary = doc.get("owner_id")
    if isinstance(primary, str) and primary.strip():
        allowed.add(primary.strip())
    owner_ids = doc.get("owner_ids")
    if isinstance(owner_ids, list):
        for oid in owner_ids:
            if isinstance(oid, str) and oid.strip():
                allowed.add(oid.strip())
    if not allowed:
        return None, "owner.json contains zero valid owner IDs"
    return allowed, None


def validate_outbound_recipient(to_user_id: str, data_dir: str) -> Tuple[bool, str]:
    """Fail-closed outbound recipient check against owner.json."""
    if not isinstance(to_user_id, str) or not to_user_id.strip():
        return False, "OUTBOUND_RECIPIENT_BLOCKED:empty_recipient"
    allowed, err = load_allowed_owners(data_dir)
    if err or allowed is None:
        return False, f"OUTBOUND_OWNER_CONFIG_ERROR:{err}"
    target = to_user_id.strip()
    if target not in allowed:
        _append_wrapper_audit(
            data_dir,
            {"action": "outbound_blocked", "recipient": target, "reason": "not_in_owner_ids"},
        )
        return False, f"OUTBOUND_RECIPIENT_BLOCKED:{target}"
    return True, "OK"


class ProactiveBudget:
    """Persistent daily counter for proactive WeChat pushes (Asia/Shanghai day)."""

    def __init__(self, data_dir: str, daily_cap: int = DEFAULT_PROACTIVE_DAILY_CAP) -> None:
        self.data_dir = data_dir
        self.daily_cap = max(1, int(daily_cap))
        self.path = os.path.join(data_dir, "proactive_budget.json")

    def _load(self, day: str) -> Dict[str, Any]:
        if os.path.isfile(self.path):
            try:
                with open(self.path, "r", encoding="utf-8") as fh:
                    doc = json.load(fh)
                if isinstance(doc, dict) and doc.get("date") == day:
                    return doc
            except Exception:
                pass
        return {"date": day, "count": 0, "emergency_count": 0}

    def status(self, now: Optional[float] = None) -> Dict[str, Any]:
        day = _shanghai_today(now)
        doc = self._load(day)
        used = int(doc.get("count", 0))
        return {
            "date": day,
            "used": used,
            "cap": self.daily_cap,
            "remaining": max(0, self.daily_cap - used),
            "emergency_used": int(doc.get("emergency_count", 0)),
        }

    def check_and_consume(
        self,
        emergency: bool = False,
        now: Optional[float] = None,
    ) -> Tuple[bool, str, Dict[str, Any]]:
        day = _shanghai_today(now)
        doc = self._load(day)
        used = int(doc.get("count", 0))
        if not emergency and used >= self.daily_cap:
            return (
                False,
                f"PROACTIVE_BUDGET_EXCEEDED: {used}/{self.daily_cap} used today ({day}); "
                "merge updates or wait until tomorrow (pass --emergency only for critical alerts)",
                self.status(now),
            )
        if emergency:
            doc["emergency_count"] = int(doc.get("emergency_count", 0)) + 1
        else:
            doc["count"] = used + 1
        _atomic_write_json(self.path, doc)
        st = self.status(now)
        warning = ""
        if not emergency and st["used"] >= self.daily_cap - 1:
            warning = (
                f"PROACTIVE_BUDGET_WARNING: {st['used']}/{st['cap']} proactive pushes used today ({day})"
            )
        return True, warning, st


def is_emergency_lock_text(text: str) -> bool:
    """Return True if raw WeChat text is a deterministic owner emergency lockdown command."""
    if not isinstance(text, str):
        return False
    raw = text.strip()
    if not raw:
        return False
    low = raw.lower()
    if low in EMERGENCY_EXACT_TRIGGERS:
        return True
    # Also accept `/lock <optional reason>` or `熔断 <optional reason>`
    first_token = low.split()[0]
    if first_token in ("/lock", "/lockdown", "熔断", "紧急熔断", "急停"):
        return True
    # Strip trailing punctuation/whitespace (e.g., "熔断！", "/lock!")
    stripped = _PUNCT_STRIP_RE.sub("", low)
    return stripped in EMERGENCY_EXACT_TRIGGERS


def handle_inbound_emergency(
    text: str,
    sender_id: Optional[str] = None,
    data_dir: Optional[str] = None,
    muse_client_py: Optional[str] = None,
    runner: Optional[Callable[[List[str]], subprocess.CompletedProcess]] = None,
) -> Dict[str, Any]:
    """Deterministically intercept `/lock` / `熔断` and invoke PC lockdown WITHOUT an LLM.

    If `sender_id` and `data_dir` are provided, validates that `sender_id` is in `owner.json`
    before triggering lockdown (prevents unauthenticated stranger messages from acting).
    """
    if not is_emergency_lock_text(text):
        return {"intercepted": False, "lockdown_called": False}

    ddir = data_dir or _default_data_dir()
    if sender_id is not None:
        ok, msg = validate_outbound_recipient(sender_id, ddir)
        if not ok:
            return {
                "intercepted": False,
                "lockdown_called": False,
                "error": f"sender_not_owner:{msg}",
            }

    client_path = muse_client_py or _default_muse_client_py()
    cmd = [sys.executable, client_path, "lockdown", "--reason", "wechat_emergency_lock"]
    exec_fn = runner or (
        lambda argv: subprocess.run(argv, capture_output=True, text=True, timeout=20, check=False)
    )
    proc = exec_fn(cmd)
    _append_wrapper_audit(
        ddir,
        {
            "action": "emergency_lockdown_intercepted",
            "sender": sender_id or "",
            "returncode": proc.returncode,
        },
    )
    return {
        "intercepted": True,
        "lockdown_called": True,
        "returncode": proc.returncode,
        "stdout": (proc.stdout or "").strip(),
        "stderr": (proc.stderr or "").strip(),
    }


def intercept_pending_file(
    pending_json_path: str,
    data_dir: Optional[str] = None,
    muse_client_py: Optional[str] = None,
    runner: Optional[Callable[[List[str]], subprocess.CompletedProcess]] = None,
) -> Dict[str, Any]:
    """Inspect a queued ilink-pending.json batch and trigger immediate lockdown if any msg is `/lock`."""
    if not os.path.isfile(pending_json_path):
        return {"intercepted": False, "reason": "file_not_found"}
    with open(pending_json_path, "r", encoding="utf-8") as fh:
        batch = json.load(fh)
    msgs = batch.get("msgs") if isinstance(batch, dict) else batch
    if not isinstance(msgs, list):
        return {"intercepted": False, "reason": "no_messages"}
    for msg in msgs:
        if not isinstance(msg, dict):
            continue
        text = str(msg.get("text") or msg.get("content") or "")
        sender = msg.get("from_user_id") or msg.get("from")
        if is_emergency_lock_text(text):
            return handle_inbound_emergency(
                text=text,
                sender_id=str(sender) if sender else None,
                data_dir=data_dir,
                muse_client_py=muse_client_py,
                runner=runner,
            )
    return {"intercepted": False, "lockdown_called": False}


def _strip_wrapper_flags(args: List[str]) -> Tuple[List[str], bool]:
    """Strip wrapper-only flags (currently `--emergency`) before passing to ilink.py."""
    emergency = False
    cleaned: List[str] = []
    for a in args:
        if a == "--emergency":
            emergency = True
        else:
            cleaned.append(a)
    return cleaned, emergency


def run_wrapper(
    argv: List[str],
    data_dir: Optional[str] = None,
    ilink_py: Optional[str] = None,
    muse_client_py: Optional[str] = None,
    daily_cap: Optional[int] = None,
    runner: Optional[Callable[..., subprocess.CompletedProcess]] = None,
    stdin_text: Optional[str] = None,
) -> Tuple[int, str, str]:
    """Execute a hardened wrapper command and return (exit_code, stdout, stderr)."""
    ddir = data_dir or _default_data_dir()
    ilink_path = ilink_py or _default_ilink_py()
    cap = daily_cap if daily_cap is not None else _default_daily_cap()

    if not argv:
        return (
            2,
            "",
            "Usage: ilink_safe_wrapper.py <ilink_cmd | send-voice-mp3 | check-emergency | intercept-batch | budget-status> [args...]",
        )

    cleaned_argv, emergency = _strip_wrapper_flags(list(argv))
    if not cleaned_argv:
        return 2, "", "Missing command"

    cmd = cleaned_argv[0]
    rest = cleaned_argv[1:]

    # 0. Anti-bypass guard: fail closed on any leading flag or --data-dir/-d override!
    if cmd.startswith("-"):
        _append_wrapper_audit(ddir, {"action": "flag_bypass_blocked", "arg": cmd})
        return (
            4,
            "",
            f"WRAPPER_FLAG_BYPASS_BLOCKED: leading flag `{cmd}` before subcommand is forbidden",
        )
    for tok in cleaned_argv:
        if (
            tok in ("--data-dir", "-d")
            or tok.startswith("--data-dir=")
            or tok.startswith("-d=")
        ):
            _append_wrapper_audit(ddir, {"action": "datadir_override_blocked", "arg": tok})
            return (
                4,
                "",
                f"WRAPPER_FLAG_BYPASS_BLOCKED: `{tok}` cannot override locked ILINK_DATA_DIR",
            )

    # 1. Supply-chain lockout
    if cmd in BLOCKED_SUPPLY_CHAIN_CMDS:
        _append_wrapper_audit(ddir, {"action": "supply_chain_blocked", "cmd": cmd})
        return (
            5,
            "",
            f"SUPPLY_CHAIN_BLOCKED: `{cmd}` is permanently disabled; bridge is pinned to v{PINNED_VERSION} ({PINNED_COMMIT}).",
        )

    # 2. Voice bubble guardrail
    if cmd in BLOCKED_VOICE_CMDS:
        return (
            6,
            "",
            "VOICE_BUBBLE_BLOCKED: Tencent iLink silently drops bot voice bubbles. "
            "Generate an .mp3 and run `ilink_safe_wrapper.py send-voice-mp3 <owner_id> <ctx|--proactive> <path.mp3>`.",
        )

    # 3. Wrapper-native utility subcommands
    if cmd == "budget-status":
        st = ProactiveBudget(ddir, cap).status()
        return 0, json.dumps(st, ensure_ascii=False), ""

    if cmd == "check-emergency":
        if not rest:
            return 2, "", "Usage: check-emergency <text> [sender_id]"
        text_arg = rest[0]
        sender_arg = rest[1] if len(rest) > 1 else None
        res = handle_inbound_emergency(
            text=text_arg,
            sender_id=sender_arg,
            data_dir=ddir,
            muse_client_py=muse_client_py,
            runner=runner,
        )
        return 0, json.dumps(res, ensure_ascii=False), ""

    if cmd == "intercept-batch":
        if not rest:
            return 2, "", "Usage: intercept-batch <ilink-pending.json>"
        res = intercept_pending_file(
            pending_json_path=rest[0],
            data_dir=ddir,
            muse_client_py=muse_client_py,
            runner=runner,
        )
        return 0, json.dumps(res, ensure_ascii=False), ""

    # 4. send-voice-mp3 helper -> delegates to send-file or proactive-file
    if cmd == "send-voice-mp3":
        if len(rest) < 3:
            return (
                2,
                "",
                "Usage: send-voice-mp3 <owner_id> <context_token|--proactive> <audio.mp3> [--key <id>]",
            )
        to_user, mode_or_ctx, audio_path = rest[0], rest[1], rest[2]
        tail_flags = rest[3:]

        ok_owner, owner_msg = validate_outbound_recipient(to_user, ddir)
        if not ok_owner:
            return 4, "", owner_msg

        ext = os.path.splitext(audio_path)[1].lower()
        if ext not in (".mp3", ".wav"):
            return 2, "", f"VOICE_FILE_INVALID_EXT: expected .mp3 or .wav, got '{ext}'"
        if not os.path.isfile(audio_path):
            return 2, "", f"VOICE_FILE_NOT_FOUND:{audio_path}"
        fsize = os.path.getsize(audio_path)
        if fsize <= 0:
            return 2, "", f"VOICE_FILE_EMPTY:{audio_path}"
        if fsize > MAX_VOICE_FILE_BYTES:
            return 2, "", f"VOICE_FILE_TOO_LARGE:{fsize} bytes > {MAX_VOICE_FILE_BYTES}"

        is_proactive = mode_or_ctx == "--proactive"
        if is_proactive:
            cleaned_argv = ["proactive-file", to_user, audio_path] + tail_flags
            cmd = "proactive-file"
            rest = cleaned_argv[1:]
        else:
            cleaned_argv = ["send-file", to_user, mode_or_ctx, audio_path] + tail_flags
            cmd = "send-file"
            rest = cleaned_argv[1:]

    # 5. Outbound owner whitelist enforcement
    if cmd in OUTBOUND_COMMANDS:
        if not rest:
            return 2, "", f"Missing recipient argument for `{cmd}`"
        to_user = rest[0]
        ok_owner, owner_msg = validate_outbound_recipient(to_user, ddir)
        if not ok_owner:
            return 4, "", owner_msg

    # 6. Text sanity checks on send/proactive
    stderr_warnings: List[str] = []
    if cmd in ("send", "proactive"):
        text_idx = 2 if cmd == "send" else 1
        if len(rest) > text_idx:
            raw_text = stdin_text if rest[text_idx] == "-" else rest[text_idx]
            if raw_text is not None:
                if raw_text.strip() == "":
                    return 2, "", "SEND_TEXT_EMPTY: refusing empty outbound text"
                if raw_text.strip().startswith("--"):
                    return 2, "", "SEND_TEXT_LOOKS_LIKE_FLAG: refusing flag-like outbound text"
                if len(raw_text) > MAX_TEXT_WARN_CHARS:
                    stderr_warnings.append(
                        f"TEXT_LENGTH_WARNING: {len(raw_text)} chars exceeds {MAX_TEXT_WARN_CHARS}; "
                        "consider splitting into 2 concise bubbles to avoid gateway truncation"
                    )

    # 7. Proactive daily budget enforcement
    if cmd in PROACTIVE_COMMANDS:
        budget = ProactiveBudget(ddir, cap)
        allowed, warn_or_err, _ = budget.check_and_consume(emergency=emergency)
        if not allowed:
            _append_wrapper_audit(
                ddir,
                {"action": "proactive_budget_blocked", "cmd": cmd, "recipient": rest[0]},
            )
            return 7, "", warn_or_err
        if warn_or_err:
            stderr_warnings.append(warn_or_err)

    # 8. Delegate safely to pinned ilink.py
    env = os.environ.copy()
    env["ILINK_DATA_DIR"] = ddir
    sub_cmd = [sys.executable, ilink_path] + cleaned_argv

    if runner is not None:
        proc = runner(sub_cmd, env=env, input=stdin_text)
    else:
        proc = subprocess.run(
            sub_cmd,
            env=env,
            input=stdin_text,
            capture_output=True,
            text=True,
            check=False,
        )

    out = proc.stdout or ""
    err = proc.stderr or ""
    if stderr_warnings:
        warn_block = "\n".join(stderr_warnings)
        err = f"{warn_block}\n{err}".strip()
    return proc.returncode, out, err


def main(argv: Optional[List[str]] = None) -> int:
    args = sys.argv[1:] if argv is None else list(argv)
    stdin_text: Optional[str] = None
    # Read stdin only when caller explicitly requested `-` as text placeholder
    if args and args[0] in ("send", "proactive") and "-" in args[1:]:
        stdin_text = sys.stdin.read()

    code, out, err = run_wrapper(args, stdin_text=stdin_text)
    if out:
        sys.stdout.write(out if out.endswith("\n") else out + "\n")
    if err:
        sys.stderr.write(err if err.endswith("\n") else err + "\n")
    return code


if __name__ == "__main__":
    sys.exit(main())

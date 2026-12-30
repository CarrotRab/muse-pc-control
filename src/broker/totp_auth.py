"""Pure-Python RFC 6238 TOTP authenticator with anti-replay & brute-force lockout.

Zero third-party dependencies so MuseBroker runs cleanly inside the isolated
Python Embeddable Package runtime without supply-chain bloat. Compatible with
Google Authenticator, Microsoft Authenticator, Apple Passwords, Bitwarden,
WeChat TOTP mini-programs, and pyotp.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import struct
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Optional, Tuple

from src.common.protocol import ERR_TOTP_INVALID, ERR_TOTP_LOCKED


def generate_totp_secret(num_bytes: int = 20) -> str:
    """Generate a cryptographically secure Base32 TOTP secret (default 160-bit)."""
    raw = secrets.token_bytes(max(16, int(num_bytes)))
    return base64.b32encode(raw).decode("ascii").rstrip("=")


def provisioning_uri(secret: str, account: str = "owner", issuer: str = "MuseBroker") -> str:
    """Build a standard otpauth:// URI for scanning into authenticator apps."""
    clean_secret = _normalize_base32(secret)
    label = urllib.parse.quote(f"{issuer}:{account}")
    params = urllib.parse.urlencode(
        {
            "secret": clean_secret,
            "issuer": issuer,
            "algorithm": "SHA1",
            "digits": "6",
            "period": "30",
        }
    )
    return f"otpauth://totp/{label}?{params}"


def _normalize_base32(secret: str) -> str:
    cleaned = "".join(secret.strip().split()).upper().rstrip("=")
    if not cleaned:
        raise ValueError("TOTP secret must be non-empty")
    return cleaned


def _decode_base32(secret: str) -> bytes:
    cleaned = _normalize_base32(secret)
    pad_len = (-len(cleaned)) % 8
    padded = cleaned + ("=" * pad_len)
    return base64.b32decode(padded, casefold=True)


def compute_hotp(key: bytes, counter: int, digits: int = 6) -> str:
    """RFC 4226 HOTP with HMAC-SHA1."""
    msg = struct.pack(">Q", int(counter))
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    binary = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    otp = binary % (10**digits)
    return str(otp).zfill(digits)


def compute_totp(secret: str, timestamp: Optional[float] = None, period: int = 30, digits: int = 6) -> str:
    """RFC 6238 TOTP for a given Unix timestamp."""
    ts = time.time() if timestamp is None else float(timestamp)
    step = int(ts // period)
    return compute_hotp(_decode_base32(secret), step, digits=digits)


class TOTPAuthenticator:
    """Stateful TOTP verifier enforcing single-use anti-replay and brute-force lockout."""

    def __init__(
        self,
        secret: str,
        state_path: Optional[Path] = None,
        period: int = 30,
        digits: int = 6,
        valid_window: int = 1,
        max_failures: int = 3,
        lockout_seconds: int = 600,
    ) -> None:
        self._key = _decode_base32(secret)
        self._secret_clean = _normalize_base32(secret)
        self._state_path = Path(state_path) if state_path is not None else None
        self._period = int(period)
        self._digits = int(digits)
        self._valid_window = max(0, int(valid_window))
        self._max_failures = max(1, int(max_failures))
        self._lockout_seconds = max(1, int(lockout_seconds))

        self._lock = threading.Lock()
        self._last_used_step: int = -1
        self._consecutive_failures: int = 0
        self._locked_until: float = 0.0
        self._load_state()

    def _load_state(self) -> None:
        if self._state_path is None or not self._state_path.exists():
            return
        try:
            data = json.loads(self._state_path.read_text(encoding="utf-8"))
            self._last_used_step = int(data.get("last_used_step", -1))
            self._consecutive_failures = int(data.get("consecutive_failures", 0))
            self._locked_until = float(data.get("locked_until", 0.0))
        except Exception:
            # Fail safe: preserve defaults if state file was empty/corrupted.
            pass

    def _save_state_locked(self) -> None:
        if self._state_path is None:
            return
        self._state_path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(
            {
                "last_used_step": self._last_used_step,
                "consecutive_failures": self._consecutive_failures,
                "locked_until": self._locked_until,
            },
            indent=2,
        )
        tmp = self._state_path.with_suffix(".tmp")
        tmp.write_text(payload, encoding="utf-8")
        os.replace(tmp, self._state_path)

    def current_code(self, now: Optional[float] = None) -> str:
        ts = time.time() if now is None else float(now)
        return compute_hotp(self._key, int(ts // self._period), digits=self._digits)

    def status(self, now: Optional[float] = None) -> dict:
        ts = time.time() if now is None else float(now)
        with self._lock:
            locked = ts < self._locked_until
            return {
                "locked": locked,
                "locked_remaining_seconds": max(0, int(self._locked_until - ts)) if locked else 0,
                "consecutive_failures": self._consecutive_failures,
                "max_failures": self._max_failures,
            }

    def verify(self, code: str, now: Optional[float] = None) -> Tuple[bool, Optional[str], str]:
        """Verify a 6-digit TOTP code with anti-replay & 3-failure 10-minute lockout.

        Returns (ok, error_code, message_zh).
        """
        ts = time.time() if now is None else float(now)
        with self._lock:
            # 1) Check active lockout first
            if ts < self._locked_until:
                remaining = max(1, int(self._locked_until - ts))
                return (
                    False,
                    ERR_TOTP_LOCKED,
                    f"连续验证码错误已触发锁定，请 {remaining} 秒后再试",
                )

            # Clear stale lockout counter once lockout window has elapsed
            if self._locked_until > 0.0 and ts >= self._locked_until:
                self._locked_until = 0.0
                self._consecutive_failures = 0

            normalized = "".join(str(code or "").strip().split())
            if len(normalized) != self._digits or not normalized.isdigit():
                return self._record_failure_locked(ts, "验证码格式错误，请输入 6 位数字动态码")

            current_step = int(ts // self._period)
            matched_step: Optional[int] = None
            for offset in range(-self._valid_window, self._valid_window + 1):
                candidate_step = current_step + offset
                if candidate_step < 0:
                    continue
                expected = compute_hotp(self._key, candidate_step, digits=self._digits)
                if hmac.compare_digest(expected, normalized):
                    matched_step = candidate_step
                    break

            if matched_step is None:
                return self._record_failure_locked(ts, "6 位动态验证码不正确")

            # 2) Strict single-use anti-replay check (cannot reuse same or older step)
            if matched_step <= self._last_used_step:
                return self._record_failure_locked(
                    ts,
                    "该动态验证码已被使用（防重放拦截），请等待 30 秒后使用下一组验证码",
                )

            # 3) Success -> record consumed step & reset failure counter
            self._last_used_step = matched_step
            self._consecutive_failures = 0
            self._locked_until = 0.0
            self._save_state_locked()
            return True, None, "ok"

    def _record_failure_locked(self, ts: float, reason: str) -> Tuple[bool, str, str]:
        self._consecutive_failures += 1
        if self._consecutive_failures >= self._max_failures:
            self._locked_until = ts + self._lockout_seconds
            self._save_state_locked()
            return (
                False,
                ERR_TOTP_LOCKED,
                f"{reason}；已连续失败 {self._consecutive_failures} 次，权限审批锁定 {self._lockout_seconds // 60} 分钟",
            )
        remaining_tries = self._max_failures - self._consecutive_failures
        self._save_state_locked()
        return (
            False,
            ERR_TOTP_INVALID,
            f"{reason}（剩余尝试次数：{remaining_tries}）",
        )

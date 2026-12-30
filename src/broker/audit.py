"""Append-only tamper-evident audit logger with SHA-256 hash chaining."""

from __future__ import annotations

import hashlib
import json
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

GENESIS_HASH = "0" * 64

_SENSITIVE_KEY_TOKENS = (
    "totp",
    "secret",
    "token",
    "password",
    "passwd",
    "signature",
    "authorization",
    "cookie",
    "hmac",
    "api_key",
    "apikey",
    "private_key",
)

_MAX_STR_LEN = 512


def _is_sensitive_key(key: str) -> bool:
    low = key.lower()
    if low == "code" or low.endswith("_code"):
        # Redact TOTP / verification codes while keeping error_code intact.
        return low != "error_code"
    return any(tok in low for tok in _SENSITIVE_KEY_TOKENS)


def redact_obj(obj: Any, _depth: int = 0) -> Any:
    """Recursively redact secrets and truncate oversized blobs for safe logging."""
    if _depth > 8:
        return "<max_depth>"
    if isinstance(obj, dict):
        out: Dict[str, Any] = {}
        for k, v in obj.items():
            ks = str(k)
            if _is_sensitive_key(ks):
                out[ks] = "***REDACTED***"
            else:
                out[ks] = redact_obj(v, _depth + 1)
        return out
    if isinstance(obj, (list, tuple)):
        items = [redact_obj(x, _depth + 1) for x in obj[:50]]
        if len(obj) > 50:
            items.append(f"<+{len(obj) - 50} more>")
        return items
    if isinstance(obj, bytes):
        h = hashlib.sha256(obj).hexdigest()[:16]
        return f"<bytes len={len(obj)} sha256={h}>"
    if isinstance(obj, str):
        if len(obj) > _MAX_STR_LEN:
            h = hashlib.sha256(obj.encode("utf-8", errors="replace")).hexdigest()[:16]
            return f"{obj[:120]}...<truncated len={len(obj)} sha256={h}>"
        return obj
    return obj


def _canonical_json(data: Dict[str, Any]) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _compute_entry_hash(entry_without_hash: Dict[str, Any]) -> str:
    return hashlib.sha256(_canonical_json(entry_without_hash).encode("utf-8")).hexdigest()


class AuditLogger:
    """Append-only JSONL audit log with verifiable SHA-256 hash chain."""

    def __init__(self, log_path: Path) -> None:
        self._path = Path(log_path)
        self._lock = threading.Lock()
        self._seq = 0
        self._prev_hash = GENESIS_HASH
        self._init_chain_head()

    @property
    def path(self) -> Path:
        return self._path

    def _init_chain_head(self) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        if not self._path.exists():
            return
        last_line = ""
        try:
            with self._path.open("r", encoding="utf-8") as fh:
                for line in fh:
                    stripped = line.strip()
                    if stripped:
                        last_line = stripped
            if last_line:
                rec = json.loads(last_line)
                self._seq = int(rec.get("seq", 0))
                self._prev_hash = str(rec.get("entry_hash", GENESIS_HASH))
        except Exception:
            # Keep safe defaults; verify_chain() will flag any corruption.
            pass

    def append(
        self,
        *,
        req_id: str,
        method: str,
        decision: str,
        mode: str = "",
        lease_id: Optional[str] = None,
        params: Optional[Dict[str, Any]] = None,
        result_summary: str = "",
        error_code: Optional[str] = None,
        now: Optional[float] = None,
    ) -> Dict[str, Any]:
        ts = time.time() if now is None else float(now)
        ts_iso = datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self._lock:
            self._seq += 1
            body: Dict[str, Any] = {
                "seq": self._seq,
                "ts": round(ts, 3),
                "ts_iso": ts_iso,
                "req_id": str(req_id or ""),
                "method": str(method or ""),
                "decision": str(decision or ""),
                "mode": str(mode or ""),
                "lease_id": lease_id,
                "params": redact_obj(params or {}),
                "result_summary": redact_obj(result_summary),
                "error_code": error_code,
                "prev_hash": self._prev_hash,
            }
            entry_hash = _compute_entry_hash(body)
            record = dict(body)
            record["entry_hash"] = entry_hash

            self._path.parent.mkdir(parents=True, exist_ok=True)
            with self._path.open("a", encoding="utf-8") as fh:
                fh.write(_canonical_json(record) + "\n")
                fh.flush()

            self._prev_hash = entry_hash
            return record

    def tail(self, limit: int = 50) -> List[Dict[str, Any]]:
        count = max(1, min(500, int(limit)))
        with self._lock:
            if not self._path.exists():
                return []
            lines: List[str] = []
            with self._path.open("r", encoding="utf-8") as fh:
                for line in fh:
                    stripped = line.strip()
                    if stripped:
                        lines.append(stripped)
            out: List[Dict[str, Any]] = []
            for raw in lines[-count:]:
                try:
                    out.append(json.loads(raw))
                except json.JSONDecodeError:
                    out.append({"corrupt_line": raw})
            return out

    def verify_chain(self) -> Tuple[bool, Optional[str], int]:
        """Verify entire audit.jsonl hash chain from genesis to head."""
        with self._lock:
            if not self._path.exists():
                return True, None, 0
            expected_prev = GENESIS_HASH
            expected_seq = 0
            with self._path.open("r", encoding="utf-8") as fh:
                for line_no, raw_line in enumerate(fh, start=1):
                    stripped = raw_line.strip()
                    if not stripped:
                        continue
                    expected_seq += 1
                    try:
                        rec = json.loads(stripped)
                    except json.JSONDecodeError as exc:
                        return False, f"Line {line_no}: invalid JSON ({exc})", expected_seq - 1

                    if rec.get("seq") != expected_seq:
                        return (
                            False,
                            f"Line {line_no}: sequence mismatch (expected {expected_seq}, got {rec.get('seq')})",
                            expected_seq - 1,
                        )
                    if rec.get("prev_hash") != expected_prev:
                        return (
                            False,
                            f"Line {line_no}: prev_hash broken (expected {expected_prev}, got {rec.get('prev_hash')})",
                            expected_seq - 1,
                        )
                    stored_hash = rec.get("entry_hash")
                    body = {k: v for k, v in rec.items() if k != "entry_hash"}
                    recomputed = _compute_entry_hash(body)
                    if stored_hash != recomputed:
                        return (
                            False,
                            f"Line {line_no}: entry_hash mismatch (tampered record)",
                            expected_seq - 1,
                        )
                    expected_prev = stored_hash
            return True, None, expected_seq

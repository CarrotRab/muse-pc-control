"""Configuration loader for MuseBroker (Plane 1)."""

from __future__ import annotations

import getpass
import os
import string
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional

from src.common.protocol import (
    DEFAULT_DATA_DIR,
    DEFAULT_HTTP_HOST,
    DEFAULT_HTTP_PORT,
    DEFAULT_PIPE_NAME,
)


DEFAULT_ALLOWED_CLIENT_CIDRS = (
    "127.0.0.0/8",
    "::1/128",
    "100.64.0.0/10",
    "fd7a:115c:a1e0::/48",
)


def _default_owner_username() -> str:
    return (os.environ.get("MUSE_OWNER_USER") or "").strip() or getpass.getuser()


def _discover_non_system_drives() -> List[str]:
    drives: List[str] = []
    if os.name == "nt":
        for letter in string.ascii_uppercase:
            if letter == "C":
                continue
            root = f"{letter}:\\"
            if os.path.isdir(root):
                drives.append(root)
    return drives


def _default_l1_roots() -> List[str]:
    env_roots = (os.environ.get("MUSE_ALLOWED_ROOTS") or "").strip()
    if env_roots:
        parsed = [r.strip() for r in env_roots.split(";") if r.strip()]
        if parsed:
            return parsed
    user_profile = (os.environ.get("MUSE_OWNER_PROFILE") or "").strip() or os.path.expanduser("~")
    roots = _discover_non_system_drives()
    if user_profile and user_profile not in roots:
        roots.append(user_profile)
    return roots or [user_profile]


def _default_allowed_client_cidrs() -> List[str]:
    env_val = os.environ.get("MUSE_ALLOWED_CLIENT_CIDRS", "").strip()
    if env_val:
        return [c.strip() for c in env_val.split(",") if c.strip()]
    return list(DEFAULT_ALLOWED_CLIENT_CIDRS)


@dataclass
class BrokerConfig:
    data_dir: Path = field(default_factory=lambda: Path(os.environ.get("MUSE_BROKER_DATA_DIR", DEFAULT_DATA_DIR)))
    http_host: str = field(default_factory=lambda: os.environ.get("MUSE_BROKER_HOST", DEFAULT_HTTP_HOST))
    http_port: int = field(default_factory=lambda: int(os.environ.get("MUSE_BROKER_PORT", str(DEFAULT_HTTP_PORT))))
    pipe_name: str = field(default_factory=lambda: os.environ.get("MUSE_PIPE_NAME", DEFAULT_PIPE_NAME))
    owner_username: str = field(default_factory=_default_owner_username)
    owner_sid: str = field(default_factory=lambda: os.environ.get("MUSE_OWNER_SID", ""))
    service_account: str = field(default_factory=lambda: os.environ.get("MUSE_SERVICE_ACCOUNT", r"NT SERVICE\MuseBroker"))
    pipe_timeout_seconds: float = field(default_factory=lambda: float(os.environ.get("MUSE_PIPE_TIMEOUT", "180.0")))
    default_allowed_roots: List[str] = field(default_factory=_default_l1_roots)
    allowed_client_cidrs: List[str] = field(default_factory=_default_allowed_client_cidrs)
    hmac_secret_override: Optional[bytes] = None
    totp_secret_override: Optional[str] = None

    @property
    def state_dir(self) -> Path:
        return self.data_dir / "state"

    @property
    def secrets_dir(self) -> Path:
        return self.data_dir / "secrets"

    @property
    def audit_dir(self) -> Path:
        return self.data_dir / "audit"

    @property
    def policy_path(self) -> Path:
        return self.state_dir / "policy.json"

    @property
    def leases_path(self) -> Path:
        return self.state_dir / "leases.json"

    @property
    def totp_state_path(self) -> Path:
        return self.state_dir / "totp_state.json"

    @property
    def audit_log_path(self) -> Path:
        return self.audit_dir / "audit.jsonl"

    @property
    def hmac_secret_path(self) -> Path:
        return self.secrets_dir / "broker_hmac.key"

    @property
    def totp_secret_path(self) -> Path:
        return self.secrets_dir / "totp.key"

    def ensure_runtime_dirs(self) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.audit_dir.mkdir(parents=True, exist_ok=True)

    def load_hmac_secret(self) -> bytes:
        if self.hmac_secret_override is not None:
            return self.hmac_secret_override
        env_val = os.environ.get("MUSE_BROKER_HMAC_SECRET", "").strip()
        if env_val:
            return env_val.encode("utf-8")
        if not self.hmac_secret_path.exists():
            raise FileNotFoundError(
                f"HMAC secret file not found: {self.hmac_secret_path}. Run deploy/install_pc_admin.ps1 first."
            )
        raw = self.hmac_secret_path.read_text(encoding="utf-8").strip()
        if not raw:
            raise ValueError(f"HMAC secret file is empty: {self.hmac_secret_path}")
        return raw.encode("utf-8")

    def load_totp_secret(self) -> str:
        if self.totp_secret_override is not None:
            return self.totp_secret_override
        env_val = os.environ.get("MUSE_BROKER_TOTP_SECRET", "").strip()
        if env_val:
            return env_val
        if not self.totp_secret_path.exists():
            raise FileNotFoundError(
                f"TOTP secret file not found: {self.totp_secret_path}. Run deploy/install_pc_admin.ps1 first."
            )
        raw = self.totp_secret_path.read_text(encoding="utf-8").strip()
        if not raw:
            raise ValueError(f"TOTP secret file is empty: {self.totp_secret_path}")
        return raw

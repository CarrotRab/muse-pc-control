#!/usr/bin/env python3
"""Zero-dependency Muse Cloud VM -> Windows PC Broker RPC client.

Single-file, pure Python 3 standard library only.
Designed to live under `$HOME/.muse-pc/muse_client.py` inside Meta Muse's
cloud Secure VM (persistent home directory).

Authentication protocol (byte-for-byte compatible with src/common/protocol.py):
  - Endpoint: POST <MUSE_PC_URL>/rpc  (health: GET <MUSE_PC_URL>/healthz)
  - Headers:
      X-Muse-Timestamp: <unix_epoch_int>
      X-Muse-Nonce: <32-char hex>
      X-Muse-Signature: hex(HMAC-SHA256(secret, f"{ts}\\n{nonce}\\n" + raw_body))
  - Body: {"id": "<req_id>", "method": "<method>", "params": {...}}
  - Redirects are refused outright so signed payloads/headers can never leak.

Configuration (priority: explicit args > env vars > ~/.muse-pc/config.env):
  MUSE_PC_URL=http://100.x.y.z:18765
  MUSE_PC_SECRET=<64-hex-char broker_hmac.key>
  MUSE_PC_TIMEOUT=60
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import secrets
import stat
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, Mapping, Optional, Tuple

PROTOCOL_VERSION = "2.0.0"
DEFAULT_PC_URL = "http://127.0.0.1:18765"
DEFAULT_TIMEOUT = 60
DEFAULT_MUSE_TAILNET_PROXY_PORT = 3130

HEADER_TIMESTAMP = "X-Muse-Timestamp"
HEADER_NONCE = "X-Muse-Nonce"
HEADER_SIGNATURE = "X-Muse-Signature"

DEFAULT_CONFIG_PATH = os.path.join(os.path.expanduser("~"), ".muse-pc", "config.env")

_TAILNET_IPV4 = ipaddress.ip_network("100.64.0.0/10")
_TAILNET_IPV6 = ipaddress.ip_network("fd7a:115c:a1e0::/48")
_IDEMPOTENT_READ_METHODS = frozenset({
    "system.info",
    "policy.status",
    "audit.tail",
    "window.list",
    "fs.list",
    "fs.read",
    "fs.search",
})


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse 3xx redirects so signed RPC headers are never forwarded elsewhere."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None


def _is_tailnet_url(url: str) -> bool:
    """Return True if ``url`` targets a Tailscale IP (100.64/10, fd7a:115c:a1e0::/48) or *.ts.net."""
    try:
        parsed = urllib.parse.urlsplit(url)
        host = (parsed.hostname or "").strip().lower()
    except Exception:
        return False
    if not host:
        return False
    if host.endswith(".ts.net"):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv4Address):
        return ip in _TAILNET_IPV4
    return ip in _TAILNET_IPV6


def _replace_url_port(raw_proxy: str, port: int) -> Optional[str]:
    """Rewrite a proxy URL's port (e.g., Meta Muse HTTPS_PROXY -> :3130 tailnet proxy)."""
    text = raw_proxy.strip()
    if not text:
        return None
    if "://" not in text:
        text = "http://" + text
    parsed = urllib.parse.urlsplit(text)
    if not parsed.hostname:
        return None
    host = parsed.hostname
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    userinfo = ""
    if parsed.username is not None:
        userinfo = parsed.username
        if parsed.password is not None:
            userinfo += f":{parsed.password}"
        userinfo += "@"
    scheme = parsed.scheme or "http"
    return urllib.parse.urlunsplit((scheme, f"{userinfo}{host}:{int(port)}", "", "", ""))


def _resolve_tailnet_proxy(
    base_url: str,
    env: Optional[Mapping[str, str]] = None,
) -> Optional[str]:
    """Resolve runtime proxy for Tailnet URLs (Meta Muse VM routes tailnet via :3130)."""
    if not _is_tailnet_url(base_url):
        return None
    source = os.environ if env is None else env
    explicit = (source.get("MUSE_TAILNET_PROXY") or "").strip()
    if explicit:
        if explicit.lower() in ("none", "direct", "off", "0"):
            return None
        return explicit if "://" in explicit else ("http://" + explicit)
    for key in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"):
        val = (source.get(key) or "").strip()
        if val:
            return _replace_url_port(val, DEFAULT_MUSE_TAILNET_PROXY_PORT)
    return None


def _build_opener(
    base_url: str,
    proxy_url: Optional[str] = None,
    env: Optional[Mapping[str, str]] = None,
) -> Tuple[urllib.request.OpenerDirector, Optional[str]]:
    """Build a no-redirect urllib opener with optional Tailnet proxy support."""
    resolved_proxy = proxy_url if proxy_url is not None else _resolve_tailnet_proxy(base_url, env=env)
    proxies = {"http": resolved_proxy, "https": resolved_proxy} if resolved_proxy else {}
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler(proxies),
        _NoRedirectHandler(),
    )
    return opener, resolved_proxy


_NO_REDIRECT_OPENER = urllib.request.build_opener(
    urllib.request.ProxyHandler({}),
    _NoRedirectHandler(),
)


class MuseClientError(Exception):
    """Raised when configuration, transport, or RPC framing fails."""


def _to_bytes(secret: bytes | str) -> bytes:
    if isinstance(secret, bytes):
        return secret
    return secret.encode("utf-8")


def sign_request(secret: bytes | str, timestamp: int, nonce: str, raw_body: bytes) -> str:
    """Compute hex-encoded HMAC-SHA256 signature matching src/common/protocol.py."""
    key = _to_bytes(secret)
    if not key:
        raise ValueError("HMAC secret must be non-empty")
    prefix = f"{int(timestamp)}\n{nonce}\n".encode("utf-8")
    return hmac.new(key, prefix + raw_body, hashlib.sha256).hexdigest()


def parse_env_file(path: str) -> Dict[str, str]:
    """Parse a simple KEY=VALUE config.env file (ignores comments/blank lines)."""
    result: Dict[str, str] = {}
    if not path or not os.path.isfile(path):
        return result
    if os.name == "posix":
        try:
            mode = stat.S_IMODE(os.stat(path).st_mode)
            if mode & 0o077:
                print(
                    f"WARNING: {path} permissions ({oct(mode)}) are too wide; run `chmod 600 {path}`",
                    file=sys.stderr,
                )
        except OSError:
            pass
    with open(path, "r", encoding="utf-8") as fh:
        for raw_line in fh:
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("export "):
                line = line[7:].strip()
            if "=" not in line:
                continue
            k, v = line.split("=", 1)
            k = k.strip()
            v = v.strip()
            if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
                v = v[1:-1]
            if k:
                result[k] = v
    return result


def load_config(
    config_path: Optional[str] = None,
    url_override: Optional[str] = None,
    secret_override: Optional[str] = None,
    timeout_override: Optional[int] = None,
) -> Tuple[str, str, int]:
    """Resolve (url, secret, timeout) from overrides -> env -> config.env."""
    cfg_file = config_path or os.environ.get("MUSE_PC_CONFIG") or DEFAULT_CONFIG_PATH
    file_vals = parse_env_file(cfg_file)

    url = (
        url_override
        or os.environ.get("MUSE_PC_URL")
        or file_vals.get("MUSE_PC_URL")
        or DEFAULT_PC_URL
    ).strip().rstrip("/")
    secret = (
        secret_override
        or os.environ.get("MUSE_PC_SECRET")
        or file_vals.get("MUSE_PC_SECRET")
        or ""
    ).strip()

    raw_timeout = (
        str(timeout_override)
        if timeout_override is not None
        else (
            os.environ.get("MUSE_PC_TIMEOUT")
            or file_vals.get("MUSE_PC_TIMEOUT")
            or str(DEFAULT_TIMEOUT)
        )
    )
    try:
        timeout = max(1, int(raw_timeout))
    except ValueError:
        timeout = DEFAULT_TIMEOUT

    return url, secret, timeout


class MusePCClient:
    """HTTP JSON-RPC client with HMAC-SHA256 signing and anti-replay nonces."""

    def __init__(
        self,
        base_url: str,
        secret: bytes | str,
        timeout: int = DEFAULT_TIMEOUT,
        opener: Optional[urllib.request.OpenerDirector] = None,
        proxy_url: Optional[str] = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.secret = _to_bytes(secret)
        self.timeout = max(1, int(timeout))
        if opener is not None:
            self._opener = opener
            self.proxy_url = proxy_url
        else:
            self._opener, self.proxy_url = _build_opener(self.base_url, proxy_url=proxy_url)

    def _transport_hint(self, err: Exception) -> str:
        proxy_desc = self.proxy_url or "direct (no proxy)"
        if isinstance(err, http.client.RemoteDisconnected) or "Remote end closed" in str(err):
            return (
                f"connection closed via {proxy_desc}; verify Tailnet runtime proxy "
                f"(MUSE_TAILNET_PROXY / port {DEFAULT_MUSE_TAILNET_PROXY_PORT}), "
                "Tailscale Connector approval/ACL (tag:muse -> tag:win-pc:18765), "
                "and PC MuseBroker service status"
            )
        return f"transport error via {proxy_desc}: {err}"

    def healthz(self) -> Dict[str, Any]:
        last_err: Optional[Exception] = None
        for attempt in range(2):
            req = urllib.request.Request(f"{self.base_url}/healthz", method="GET")
            try:
                with self._opener.open(req, timeout=self.timeout) as resp:
                    return json.loads(resp.read().decode("utf-8"))
            except urllib.error.HTTPError as e:
                body = e.read().decode("utf-8", "replace")
                raise MuseClientError(f"HTTP {e.code} from /healthz: {body[:300]}") from e
            except http.client.RemoteDisconnected as e:
                last_err = e
                if attempt == 0:
                    time.sleep(0.5)
                    continue
                raise MuseClientError(f"Failed to reach /healthz: {self._transport_hint(e)}") from e
            except Exception as e:
                raise MuseClientError(f"Failed to reach /healthz: {self._transport_hint(e)}") from e
        raise MuseClientError(f"Failed to reach /healthz: {self._transport_hint(last_err or RuntimeError('unknown'))}")

    def build_signed_request(
        self,
        method: str,
        params: Optional[Dict[str, Any]] = None,
        req_id: Optional[str] = None,
        timestamp: Optional[int] = None,
        nonce: Optional[str] = None,
    ) -> Tuple[urllib.request.Request, bytes, Dict[str, str]]:
        if not self.secret:
            raise MuseClientError("MUSE_PC_SECRET is missing; set env or ~/.muse-pc/config.env")
        rid = req_id or f"req-{secrets.token_hex(8)}"
        ts = int(time.time()) if timestamp is None else int(timestamp)
        nc = nonce or secrets.token_hex(16)
        payload = {"id": rid, "method": method, "params": params or {}}
        raw_body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        sig = sign_request(self.secret, ts, nc, raw_body)
        headers = {
            "Content-Type": "application/json; charset=utf-8",
            "User-Agent": f"muse-pc-client/{PROTOCOL_VERSION}",
            HEADER_TIMESTAMP: str(ts),
            HEADER_NONCE: nc,
            HEADER_SIGNATURE: sig,
        }
        req = urllib.request.Request(
            f"{self.base_url}/rpc",
            data=raw_body,
            headers=headers,
            method="POST",
        )
        return req, raw_body, headers

    def call(
        self,
        method: str,
        params: Optional[Dict[str, Any]] = None,
        timeout: Optional[int] = None,
    ) -> Dict[str, Any]:
        eff_timeout = max(1, int(timeout)) if timeout is not None else self.timeout
        max_attempts = 2 if method in _IDEMPOTENT_READ_METHODS else 1
        for attempt in range(max_attempts):
            req, _, _ = self.build_signed_request(method, params=params)
            try:
                with self._opener.open(req, timeout=eff_timeout) as resp:
                    raw = resp.read().decode("utf-8")
                    return json.loads(raw)
            except urllib.error.HTTPError as e:
                body = e.read().decode("utf-8", "replace")
                try:
                    parsed = json.loads(body)
                    if isinstance(parsed, dict) and "ok" in parsed:
                        return parsed
                except Exception:
                    pass
                raise MuseClientError(f"HTTP {e.code} calling {method}: {body[:400]}") from e
            except http.client.RemoteDisconnected as e:
                if attempt + 1 < max_attempts:
                    time.sleep(0.5)
                    continue
                raise MuseClientError(f"RPC calling {method} failed: {self._transport_hint(e)}") from e
            except Exception as e:
                raise MuseClientError(f"RPC calling {method} failed: {self._transport_hint(e)}") from e
        raise MuseClientError(f"RPC calling {method} failed after retries")


def _read_text_arg(value: str) -> str:
    if value == "-":
        return sys.stdin.read()
    return value


def _parse_json_obj(raw: Optional[str], flag_name: str) -> Dict[str, Any]:
    if not raw:
        return {}
    try:
        val = json.loads(raw)
    except json.JSONDecodeError as e:
        raise MuseClientError(f"Invalid JSON for {flag_name}: {e}") from e
    if not isinstance(val, dict):
        raise MuseClientError(f"{flag_name} must be a JSON object")
    return val


def _print_json(data: Any) -> None:
    print(json.dumps(data, ensure_ascii=False, indent=2))


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="muse_client.py",
        description="Signed HTTP JSON-RPC client for Windows PC MuseBroker over Tailscale.",
    )
    p.add_argument("--config", help="Path to config.env (default ~/.muse-pc/config.env)")
    p.add_argument("--url", help="Override MUSE_PC_URL (e.g. http://100.x.y.z:18765)")
    p.add_argument("--secret", help="Override MUSE_PC_SECRET (prefer env/config.env)")
    p.add_argument("--timeout", type=int, help="HTTP timeout in seconds (default 60)")

    sub = p.add_subparsers(dest="cmd", required=True)

    # health / status
    sub.add_parser("health", help="Check GET /healthz (unauthenticated liveness check)")
    sub.add_parser("status", help="Query PC system.info")

    # screenshot (NO video recording!)
    sc = sub.add_parser("screenshot", help="Capture masked HD desktop screenshot (PNG)")
    sc.add_argument("--monitor", type=int, default=1, help="Monitor index (default 1)")
    sc.add_argument("--out", help="Optional path to save decoded PNG image")
    sc.add_argument("--max-width", type=int, default=0, help="Optional resize max width in pixels")

    # fs
    fs_p = sub.add_parser("fs", help="Policy-checked file operations")
    fs_sub = fs_p.add_subparsers(dest="fs_cmd", required=True)

    fs_ls = fs_sub.add_parser("list", help="List directory entries")
    fs_ls.add_argument("path")
    fs_ls.add_argument("--max-entries", "--limit", dest="limit", type=int, default=200)

    fs_rd = fs_sub.add_parser("read", help="Read UTF-8 text file")
    fs_rd.add_argument("path")
    fs_rd.add_argument("--max-bytes", type=int, default=262144)

    fs_wr = fs_sub.add_parser("write", help="Write UTF-8 text file (use - for stdin)")
    fs_wr.add_argument("path")
    fs_wr.add_argument("content", help="Text content or '-' to read from stdin")

    fs_mv = fs_sub.add_parser("move", help="Move/rename file or folder")
    fs_mv.add_argument("src")
    fs_mv.add_argument("dst")

    fs_tr = fs_sub.add_parser("trash", help="Move file/folder to Windows Recycle Bin")
    fs_tr.add_argument("path")

    fs_sr = fs_sub.add_parser("search", help="Search files by glob pattern")
    fs_sr.add_argument("root")
    fs_sr.add_argument("--pattern", default="*")
    fs_sr.add_argument("--max-results", "--limit", dest="limit", type=int, default=100)
    fs_sr.add_argument("--max-depth", type=int, default=5)

    fs_dp = fs_sub.add_parser("delete-permanent", help="L2-gated permanent delete")
    fs_dp.add_argument("path")

    # agent
    ag = sub.add_parser("agent", help="Run sandboxed agy or codex coding task")
    ag.add_argument("--tool", choices=("agy", "codex"), required=True)
    ag.add_argument("--project", required=True, help="Target project directory on PC")
    ag.add_argument("--prompt", required=True, help="Prompt string or '-' for stdin")
    ag.add_argument("--task-timeout", type=int, default=600, help="Agent execution timeout (s)")

    # ui
    ui_p = sub.add_parser("ui", help="Desktop UIA / window / SendInput / shell tools")
    ui_sub = ui_p.add_subparsers(dest="ui_cmd", required=True)

    ui_sub.add_parser("window-list", help="List visible top-level windows")

    wf = ui_sub.add_parser("window-focus", help="Focus window by title or handle")
    wf.add_argument("--title", default="")
    wf.add_argument("--hwnd", type=int, default=0)

    al = ui_sub.add_parser("app-launch", help="Launch whitelisted application")
    al.add_argument("app", help="Executable name or path")
    al.add_argument("--args-json", default="", help="Optional JSON list of arguments")

    ut = ui_sub.add_parser("tree", help="Inspect UIA control tree (passwords redacted)")
    ut.add_argument("--hwnd", type=int, default=0, help="Optional target window HWND")
    ut.add_argument("--title", default="", help="Optional window title substring")
    ut.add_argument("--max-depth", type=int, default=4)

    ui_inv = ui_sub.add_parser("invoke", help="Invoke UIA element (click/press)")
    ui_inv.add_argument("--params-json", required=True, help="JSON object of element selector")

    ui_sv = ui_sub.add_parser("set-value", help="Set UIA input control value")
    ui_sv.add_argument("--params-json", required=True, help="JSON object of selector + value")

    ui_in = ui_sub.add_parser("input", help="SendInput mouse/keyboard action")
    ui_in.add_argument("--params-json", required=True, help="JSON object of input action")

    ui_sub.add_parser("clipboard", help="Read clipboard (L2-gated)")

    ui_sh = ui_sub.add_parser("shell", help="Run policy-gated shell/git command")
    ui_sh.add_argument("--argv-json", required=True, help="JSON array of argv strings")
    ui_sh.add_argument("--cwd", default="")
    ui_sh.add_argument("--cmd-timeout", type=int, default=60)

    # policy & audit
    sub.add_parser("policy-status", help="Show current policy tier, rules, and active leases")

    pr = sub.add_parser("propose", help="Create a time-boxed L2 permission expansion proposal")
    pr.add_argument("--mode", choices=("observe", "dev", "full-assist"), default=None, help="Target policy mode")
    pr.add_argument("--add-path-read", action="append", default=[], help="Extra read-only path (repeatable)")
    pr.add_argument("--add-path-write", action="append", default=[], help="Extra read-write path (repeatable)")
    pr.add_argument("--add-app", action="append", default=[], help="Extra app exe name (repeatable)")
    pr.add_argument("--add-capability", action="append", default=[], help="Extra capability name (repeatable)")
    pr.add_argument("--ttl-minutes", type=int, default=30, help="Lease TTL in minutes (15-240)")
    pr.add_argument("--reason", required=True, help="Human-readable Chinese/English justification")
    pr.add_argument("--params-json", default="", help="Optional extra JSON parameters")

    ap = sub.add_parser("approve", help="Approve proposal with owner's 6-digit TOTP code")
    ap.add_argument("--proposal-id", required=True)
    ap.add_argument("--totp", required=True, help="6-digit TOTP code from owner's phone")

    rv = sub.add_parser("revoke", help="Revoke one lease or all active leases (zero-auth)")
    rv.add_argument("--lease-id", default="", help="Specific lease ID to revoke")
    rv.add_argument("--all", action="store_true", dest="revoke_all", help="Revoke all active leases")
    rv.add_argument("--mode", choices=("observe",), default=None, help="Optional downward mode switch to observe")

    lk = sub.add_parser("lockdown", help="Zero-auth emergency lockdown (immediately kills leases)")
    lk.add_argument("--reason", default="owner_wechat_lockdown")

    au = sub.add_parser("audit", help="Read recent SHA-256 hash-chained audit entries")
    au.add_argument("--limit", type=int, default=20)

    # generic RPC escape hatch
    rp = sub.add_parser("rpc", help="Invoke an arbitrary broker/desktop RPC method")
    rp.add_argument("method")
    rp.add_argument("params_json", nargs="?", default="{}")

    return p


def _dispatch(client: MusePCClient, args: argparse.Namespace) -> Tuple[Dict[str, Any], int]:
    cmd = args.cmd

    if cmd == "health":
        res = client.healthz()
        return res, 0 if res.get("status") == "ok" else 1

    if cmd == "status":
        res = client.call("system.info", {})
        return res, 0 if res.get("ok") else 1

    if cmd == "screenshot":
        sc_params: Dict[str, Any] = {"monitor": args.monitor, "include_base64": True}
        if args.max_width and args.max_width > 0:
            sc_params["max_width"] = args.max_width
        res = client.call("ui.screenshot", sc_params)
        if res.get("ok") and args.out and isinstance(res.get("result"), dict):
            b64 = res["result"].get("png_base64") or res["result"].get("image_base64")
            if b64:
                out_dir = os.path.dirname(os.path.abspath(args.out))
                if out_dir:
                    os.makedirs(out_dir, exist_ok=True)
                with open(args.out, "wb") as fh:
                    fh.write(base64.b64decode(b64))
                # Strip huge base64 from stdout summary after saving
                sanitized = dict(res)
                sanitized_result = dict(res["result"])
                sanitized_result.pop("png_base64", None)
                sanitized_result.pop("image_base64", None)
                sanitized_result["saved_to"] = os.path.abspath(args.out)
                sanitized["result"] = sanitized_result
                return sanitized, 0
        return res, 0 if res.get("ok") else 1

    if cmd == "fs":
        fc = args.fs_cmd
        if fc == "list":
            res = client.call(
                "fs.list",
                {"path": args.path, "limit": args.limit},
            )
        elif fc == "read":
            res = client.call("fs.read", {"path": args.path, "max_bytes": args.max_bytes})
        elif fc == "write":
            res = client.call("fs.write", {"path": args.path, "content": _read_text_arg(args.content)})
        elif fc == "move":
            res = client.call("fs.move", {"src": args.src, "dst": args.dst})
        elif fc == "trash":
            res = client.call("fs.trash", {"path": args.path})
        elif fc == "search":
            res = client.call(
                "fs.search",
                {
                    "path": args.root,
                    "pattern": args.pattern,
                    "limit": args.limit,
                    "max_depth": args.max_depth,
                },
            )
        elif fc == "delete-permanent":
            res = client.call("fs.delete_permanent", {"path": args.path})
        else:
            raise MuseClientError(f"Unsupported fs subcommand: {fc}")
        return res, 0 if res.get("ok") else 1

    if cmd == "agent":
        params = {
            "agent": args.tool,
            "project_dir": args.project,
            "prompt": _read_text_arg(args.prompt),
            "timeout": args.task_timeout,
        }
        res = client.call("agent.run", params, timeout=max(client.timeout, args.task_timeout + 30))
        return res, 0 if res.get("ok") else 1

    if cmd == "ui":
        uc = args.ui_cmd
        if uc == "window-list":
            res = client.call("window.list", {})
        elif uc == "window-focus":
            wf_params: Dict[str, Any] = {}
            if args.hwnd and args.hwnd > 0:
                wf_params["hwnd"] = args.hwnd
            if args.title and args.title.strip():
                wf_params["title_contains"] = args.title.strip()
            res = client.call("window.focus", wf_params)
        elif uc == "app-launch":
            extra_args = []
            if args.args_json:
                parsed = json.loads(args.args_json)
                if not isinstance(parsed, list):
                    raise MuseClientError("--args-json must be a JSON list")
                extra_args = parsed
            res = client.call("app.launch", {"app": args.app, "args": extra_args})
        elif uc == "tree":
            tree_params: Dict[str, Any] = {"max_depth": args.max_depth}
            if args.hwnd and args.hwnd > 0:
                tree_params["hwnd"] = args.hwnd
            if args.title and args.title.strip():
                tree_params["title_contains"] = args.title.strip()
            res = client.call("ui.tree", tree_params)
        elif uc == "invoke":
            res = client.call("ui.invoke", _parse_json_obj(args.params_json, "--params-json"))
        elif uc == "set-value":
            res = client.call("ui.set_value", _parse_json_obj(args.params_json, "--params-json"))
        elif uc == "input":
            res = client.call("ui.input", _parse_json_obj(args.params_json, "--params-json"))
        elif uc == "clipboard":
            res = client.call("clipboard.get", {})
        elif uc == "shell":
            argv_val = json.loads(args.argv_json)
            if not isinstance(argv_val, list) or not all(isinstance(x, str) for x in argv_val):
                raise MuseClientError("--argv-json must be a JSON array of strings")
            sh_params: Dict[str, Any] = {"argv": argv_val, "timeout": args.cmd_timeout}
            if args.cwd and args.cwd.strip():
                sh_params["cwd"] = args.cwd.strip()
            res = client.call(
                "shell.run",
                sh_params,
                timeout=max(client.timeout, args.cmd_timeout + 15),
            )
        else:
            raise MuseClientError(f"Unsupported ui subcommand: {uc}")
        return res, 0 if res.get("ok") else 1

    if cmd == "policy-status":
        res = client.call("policy.status", {})
        return res, 0 if res.get("ok") else 1

    if cmd == "propose":
        params = _parse_json_obj(args.params_json, "--params-json")
        if args.mode is not None:
            params["mode"] = args.mode
        if args.add_path_read:
            params["add_paths_read"] = list(params.get("add_paths_read", [])) + list(args.add_path_read)
        if args.add_path_write:
            params["add_paths_write"] = list(params.get("add_paths_write", [])) + list(args.add_path_write)
        if args.add_app:
            params["add_apps"] = list(params.get("add_apps", [])) + list(args.add_app)
        if args.add_capability:
            params["add_capabilities"] = list(params.get("add_capabilities", [])) + list(args.add_capability)
        params["ttl_minutes"] = args.ttl_minutes
        params["reason"] = args.reason
        res = client.call("policy.propose", params)
        return res, 0 if res.get("ok") else 1

    if cmd == "approve":
        res = client.call("policy.approve", {"proposal_id": args.proposal_id, "totp_code": args.totp})
        return res, 0 if res.get("ok") else 1

    if cmd == "revoke":
        params: Dict[str, Any] = {"lease_id": "all" if args.revoke_all else (args.lease_id or None)}
        if args.mode:
            params["mode"] = args.mode
        res = client.call("policy.revoke", params)
        return res, 0 if res.get("ok") else 1

    if cmd == "lockdown":
        res = client.call("policy.lockdown", {"reason": args.reason})
        return res, 0 if res.get("ok") else 1

    if cmd == "audit":
        res = client.call("audit.tail", {"limit": args.limit})
        return res, 0 if res.get("ok") else 1

    if cmd == "rpc":
        res = client.call(args.method, _parse_json_obj(args.params_json, "params_json"))
        return res, 0 if res.get("ok") else 1

    raise MuseClientError(f"Unknown command: {cmd}")


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        url, secret, timeout = load_config(
            config_path=args.config,
            url_override=args.url,
            secret_override=args.secret,
            timeout_override=args.timeout,
        )
        client = MusePCClient(base_url=url, secret=secret, timeout=timeout)
        res, code = _dispatch(client, args)
        _print_json(res)
        return code
    except MuseClientError as e:
        _print_json({"ok": False, "error": {"code": "CLIENT_ERROR", "message": str(e)}})
        return 2
    except Exception as e:
        _print_json({"ok": False, "error": {"code": "CLIENT_UNEXPECTED", "message": str(e)}})
        return 2


if __name__ == "__main__":
    sys.exit(main())

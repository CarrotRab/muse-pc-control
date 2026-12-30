"""Authenticated HTTP JSON-RPC server for MuseBroker (Plane 1)."""

from __future__ import annotations

import ipaddress
import json
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple, Union

from src.broker.audit import AuditLogger
from src.broker.config import DEFAULT_ALLOWED_CLIENT_CIDRS
from src.broker.pipe_server import DesktopTransport
from src.broker.policy import PolicyEngine
from src.common.protocol import (
    BROKER_METHODS,
    DESKTOP_METHODS,
    ERR_AUTH,
    ERR_BAD_REQUEST,
    ERR_INTERNAL,
    ERR_REPLAY,
    HEADER_NONCE,
    HEADER_SIGNATURE,
    HEADER_TIMESTAMP,
    MAX_BODY_BYTES,
    NonceCache,
    make_error,
    verify_request,
)


class BrokerApp:
    """Core RPC dispatcher combining HMAC auth, policy enforcement, audit, and pipe forwarding."""

    def __init__(
        self,
        *,
        hmac_secret: bytes,
        policy: PolicyEngine,
        audit: AuditLogger,
        desktop_transport: DesktopTransport,
        pipe_timeout: float = 180.0,
        allowed_client_cidrs: Optional[Iterable[str]] = None,
        clock: Optional[Callable[[], float]] = None,
    ) -> None:
        self._hmac_secret = hmac_secret
        self._policy = policy
        self._audit = audit
        self._desktop = desktop_transport
        self._pipe_timeout = float(pipe_timeout)
        self._nonce_cache = NonceCache()
        self._clock = clock or time.time

        cidrs = list(allowed_client_cidrs) if allowed_client_cidrs is not None else list(DEFAULT_ALLOWED_CLIENT_CIDRS)
        self._allowed_networks: List[Union[ipaddress.IPv4Network, ipaddress.IPv6Network]] = [
            ipaddress.ip_network(c.strip(), strict=False) for c in cidrs if c and c.strip()
        ]

    @property
    def policy(self) -> PolicyEngine:
        return self._policy

    @property
    def audit(self) -> AuditLogger:
        return self._audit

    def is_client_ip_allowed(self, client_ip: str) -> bool:
        """Defense-in-depth source-IP CIDR allowlist (default: localhost + Tailscale CGNAT/ULA)."""
        raw = str(client_ip or "").strip()
        if not raw:
            return False
        if "%" in raw:
            raw = raw.split("%", 1)[0]
        try:
            ip = ipaddress.ip_address(raw)
        except ValueError:
            return False
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        return any(ip in net for net in self._allowed_networks)

    def record_ip_rejected(self, client_ip: str, path: str) -> None:
        self._audit.append(
            req_id="",
            method="http.ip_filter",
            decision="deny",
            error_code=ERR_AUTH,
            params={"client_ip": client_ip, "path": path},
            result_summary=f"rejected_client_ip={client_ip}",
            now=self._clock(),
        )

    def handle_desktop_lockdown_event(self, reason: str) -> None:
        """Callback invoked immediately when muse-desktopd fires tray red-button lockdown."""
        now = self._clock()
        res = self._policy.lockdown(reason=reason or "tray_red_button", now=now)
        self._audit.append(
            req_id="event-" + uuid.uuid4().hex[:8],
            method="event.lockdown",
            decision="event",
            mode="lockdown",
            params={"reason": reason},
            result_summary=res.get("summary_zh", "lockdown"),
            now=now,
        )

    def handle_owner_command(self, action: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Zero-trust owner Control Center IPC handler over ACL-restricted Named Pipe.

        Supports strictly 5 actions: status, lockdown, set_observe, revoke, unlock_totp.
        Never exposes HMAC/TOTP secrets; upward transitions ALWAYS verify TOTP locally.
        """
        now = self._clock()
        p = params if isinstance(params, dict) else {}
        act = str(action or "").strip()
        req_id = "owner-" + uuid.uuid4().hex[:8]

        if act == "status":
            try:
                audit_limit = max(1, min(500, int(p.get("audit_limit", 30))))
            except (TypeError, ValueError):
                audit_limit = 30
            chain_ok, chain_err, chain_cnt = self._audit.verify_chain()
            return {
                "ok": True,
                "result": {
                    "policy": self._policy.status(now=now),
                    "audit_entries": self._audit.tail(limit=audit_limit),
                    "audit_chain": {
                        "valid": chain_ok,
                        "error": chain_err,
                        "count": chain_cnt,
                    },
                    "desktopd_connected": self._desktop.is_connected(),
                },
                "error": None,
            }

        if act == "lockdown":
            reason = str(p.get("reason") or "owner_dashboard")
            res = self._policy.lockdown(reason=reason, now=now)
            self._audit.append(
                req_id=req_id,
                method="owner.lockdown",
                decision="allow",
                mode="lockdown",
                params={"reason": reason},
                result_summary=res.get("summary_zh", "lockdown"),
                now=now,
            )
            return {
                "ok": True,
                "result": {
                    "lockdown": res,
                    "policy": self._policy.status(now=now),
                },
                "error": None,
            }

        if act == "set_observe":
            reason = str(p.get("reason") or "owner_dashboard")
            res = self._policy.downgrade_to_observe(reason=reason, now=now)
            if not res.get("ok"):
                err = res.get("error") or make_error(ERR_BAD_REQUEST, "切换只读模式失败")
                self._audit.append(
                    req_id=req_id,
                    method="owner.set_observe",
                    decision="deny",
                    mode=self._policy.status(now=now)["effective_mode"],
                    params={"reason": reason},
                    result_summary=err.get("message", "denied"),
                    error_code=err.get("code"),
                    now=now,
                )
                return {"ok": False, "result": None, "error": err}
            self._audit.append(
                req_id=req_id,
                method="owner.set_observe",
                decision="allow",
                mode="observe",
                params={"reason": reason},
                result_summary=res.get("summary_zh", "observe"),
                now=now,
            )
            return {"ok": True, "result": res, "error": None}

        if act == "revoke":
            revoke_all = bool(p.get("all"))
            raw_lid = p.get("lease_id")
            lease_id = None if (revoke_all or raw_lid in (None, "", "all", "*")) else str(raw_lid)
            res = self._policy.revoke(lease_id=lease_id, now=now)
            self._audit.append(
                req_id=req_id,
                method="owner.revoke",
                decision="allow",
                mode=res["effective_mode"],
                params={"lease_id": lease_id or "all"},
                result_summary=res.get("summary_zh", "revoked"),
                now=now,
            )
            return {
                "ok": True,
                "result": {
                    "revoke": res,
                    "policy": self._policy.status(now=now),
                },
                "error": None,
            }

        if act == "unlock_totp":
            totp_code = str(p.get("totp_code") or "")
            reason = str(p.get("reason") or "owner_dashboard")
            res = self._policy.unlock_to_dev(totp_code, reason=reason, now=now)
            if not res.get("ok"):
                err = res.get("error") or make_error(ERR_BAD_REQUEST, "动态码解锁失败")
                self._audit.append(
                    req_id=req_id,
                    method="owner.unlock_totp",
                    decision="deny",
                    mode=self._policy.status(now=now)["effective_mode"],
                    params=p,  # AuditLogger redacts totp_code automatically!
                    result_summary=err.get("message", "denied"),
                    error_code=err.get("code"),
                    now=now,
                )
                return {"ok": False, "result": None, "error": err}
            self._audit.append(
                req_id=req_id,
                method="owner.unlock_totp",
                decision="allow",
                mode=res.get("effective_mode", "dev"),
                params=p,  # AuditLogger redacts totp_code automatically!
                result_summary=res.get("summary_zh", "unlocked"),
                now=now,
            )
            return {
                "ok": True,
                "result": {
                    "unlocked": True,
                    "policy": res["policy"],
                    "summary_zh": res["summary_zh"],
                },
                "error": None,
            }

        err = make_error(ERR_BAD_REQUEST, f"未知控制台指令: {act}")
        self._audit.append(
            req_id=req_id,
            method=f"owner.{act or 'unknown'}",
            decision="deny",
            mode=self._policy.status(now=now)["effective_mode"],
            params=p,
            result_summary="unknown_owner_action",
            error_code=ERR_BAD_REQUEST,
            now=now,
        )
        return {"ok": False, "result": None, "error": err}

    def handle_rpc_http(
        self,
        *,
        headers: Dict[str, str],
        raw_body: bytes,
    ) -> Tuple[int, Dict[str, Any]]:
        """Process an incoming POST /rpc request and return (http_status, response_dict)."""
        now = self._clock()
        # Case-insensitive header lookup
        hdr_map = {k.lower(): v for k, v in headers.items()}
        ts_raw = hdr_map.get(HEADER_TIMESTAMP.lower(), "")
        nonce = hdr_map.get(HEADER_NONCE.lower(), "")
        sig = hdr_map.get(HEADER_SIGNATURE.lower(), "")

        try:
            ts_int = int(ts_raw)
        except (TypeError, ValueError):
            self._audit.append(
                req_id="",
                method="auth",
                decision="deny",
                error_code=ERR_AUTH,
                result_summary="invalid_timestamp_header",
                now=now,
            )
            return 401, {
                "id": "",
                "ok": False,
                "result": None,
                "error": make_error(ERR_AUTH, "缺少或非法的时间戳请求头"),
            }

        auth_ok, auth_err = verify_request(
            self._hmac_secret,
            ts_int,
            nonce,
            raw_body,
            sig,
            nonce_cache=self._nonce_cache,
            now=now,
        )
        if not auth_ok:
            http_status = 409 if auth_err == ERR_REPLAY else 401
            msg = "检测到重放请求 (nonce 已使用)" if auth_err == ERR_REPLAY else "请求 HMAC 签名校验失败或时间偏差超限"
            self._audit.append(
                req_id="",
                method="auth",
                decision="deny",
                error_code=auth_err,
                result_summary=msg,
                now=now,
            )
            return http_status, {
                "id": "",
                "ok": False,
                "result": None,
                "error": make_error(auth_err or ERR_AUTH, msg),
            }

        try:
            payload = json.loads(raw_body.decode("utf-8"))
        except Exception as exc:
            return 400, {
                "id": "",
                "ok": False,
                "result": None,
                "error": make_error(ERR_BAD_REQUEST, f"JSON 解析失败: {exc}"),
            }

        if not isinstance(payload, dict):
            return 400, {
                "id": "",
                "ok": False,
                "result": None,
                "error": make_error(ERR_BAD_REQUEST, "请求体必须为 JSON 对象"),
            }

        req_id = str(payload.get("id") or uuid.uuid4().hex[:12])
        method = str(payload.get("method") or "").strip()
        params = payload.get("params")
        if params is None:
            params = {}
        if not method or not isinstance(params, dict):
            return 400, {
                "id": req_id,
                "ok": False,
                "result": None,
                "error": make_error(ERR_BAD_REQUEST, "缺少有效的 method 或 params"),
            }

        resp = self.dispatch_authenticated(req_id=req_id, method=method, params=params, now=now)
        return 200, resp

    def dispatch_authenticated(
        self,
        *,
        req_id: str,
        method: str,
        params: Dict[str, Any],
        now: Optional[float] = None,
    ) -> Dict[str, Any]:
        ts = self._clock() if now is None else float(now)

        # 1) Broker-native methods
        if method in BROKER_METHODS:
            return self._dispatch_broker_method(req_id=req_id, method=method, params=params, now=ts)

        # 2) Policy-authorized Desktop methods
        if method in DESKTOP_METHODS:
            allowed, err, policy_ctx = self._policy.authorize(method, params, now=ts)
            lease_ids = policy_ctx.get("lease_ids") or []
            lease_id = lease_ids[0] if lease_ids else None
            mode = str(policy_ctx.get("mode", ""))

            if not allowed:
                self._audit.append(
                    req_id=req_id,
                    method=method,
                    decision="deny",
                    mode=mode,
                    lease_id=lease_id,
                    params=params,
                    result_summary=(err or {}).get("message", "denied"),
                    error_code=(err or {}).get("code"),
                    now=ts,
                )
                return {"id": req_id, "ok": False, "result": None, "error": err}

            try:
                ok, result, derr = self._desktop.request(
                    method=method,
                    params=params,
                    policy_ctx=policy_ctx,
                    timeout=self._pipe_timeout,
                )
            except Exception as exc:
                ok, result, derr = False, None, make_error(ERR_INTERNAL, f"转发桌面执行异常: {exc}")

            self._audit.append(
                req_id=req_id,
                method=method,
                decision="allow" if ok else "error",
                mode=mode,
                lease_id=lease_id,
                params=params,
                result_summary="ok" if ok else (derr or {}).get("message", "desktop_error"),
                error_code=None if ok else (derr or {}).get("code"),
                now=ts,
            )
            return {"id": req_id, "ok": ok, "result": result, "error": derr}

        err = make_error(ERR_BAD_REQUEST, f"未知的 RPC 方法: {method}")
        self._audit.append(
            req_id=req_id,
            method=method,
            decision="deny",
            params=params,
            error_code=ERR_BAD_REQUEST,
            result_summary="unknown_method",
            now=ts,
        )
        return {"id": req_id, "ok": False, "result": None, "error": err}

    def _dispatch_broker_method(
        self,
        *,
        req_id: str,
        method: str,
        params: Dict[str, Any],
        now: float,
    ) -> Dict[str, Any]:
        if method == "policy.status":
            res = self._policy.status(now=now)
            res["desktop_connected"] = self._desktop.is_connected()
            self._audit.append(
                req_id=req_id,
                method=method,
                decision="allow",
                mode=res["effective_mode"],
                params=params,
                result_summary=f"mode={res['effective_mode']} desktop={res['desktop_connected']}",
                now=now,
            )
            return {"id": req_id, "ok": True, "result": res, "error": None}

        if method == "policy.propose":
            ok, proposal, err = self._policy.propose(params, now=now)
            self._audit.append(
                req_id=req_id,
                method=method,
                decision="allow" if ok else "deny",
                mode=self._policy.status(now=now)["effective_mode"],
                params=params,
                result_summary=(proposal or {}).get("proposal_id", "") if ok else (err or {}).get("message", ""),
                error_code=None if ok else (err or {}).get("code"),
                now=now,
            )
            return {"id": req_id, "ok": ok, "result": proposal, "error": err}

        if method == "policy.approve":
            pid = str(params.get("proposal_id") or "")
            totp_code = str(params.get("totp_code") or "")
            was_lockdown = self._policy.status(now=now)["mode"] == "lockdown"
            ok, res, err = self._policy.approve(pid, totp_code, now=now)
            if ok and res is not None and was_lockdown and res.get("mode") != "lockdown":
                resumed = False
                if self._desktop.is_connected():
                    try:
                        d_ok, _, _ = self._desktop.request(
                            method="desktop.resume",
                            params={"mode": res.get("effective_mode", "dev"), "proposal_id": pid},
                            policy_ctx={"mode": res.get("effective_mode", "dev")},
                            timeout=4.0,
                        )
                        resumed = bool(d_ok)
                    except Exception:
                        resumed = False
                res["desktop_resumed"] = resumed
            self._audit.append(
                req_id=req_id,
                method=method,
                decision="allow" if ok else "deny",
                mode=(res or {}).get("effective_mode", self._policy.status(now=now)["effective_mode"]),
                lease_id=(res or {}).get("lease_id"),
                params=params,  # AuditLogger redacts totp_code automatically!
                result_summary=(res or {}).get("summary_zh", "") if ok else (err or {}).get("message", ""),
                error_code=None if ok else (err or {}).get("code"),
                now=now,
            )
            return {"id": req_id, "ok": ok, "result": res, "error": err}

        if method == "policy.revoke":
            res = self._policy.revoke(
                lease_id=params.get("lease_id"),
                mode=params.get("mode"),
                now=now,
            )
            self._audit.append(
                req_id=req_id,
                method=method,
                decision="allow",
                mode=res["effective_mode"],
                params=params,
                result_summary=res["summary_zh"],
                now=now,
            )
            return {"id": req_id, "ok": True, "result": res, "error": None}

        if method == "policy.lockdown":
            reason = str(params.get("reason") or "wechat_lockdown")
            res = self._policy.lockdown(reason=reason, now=now)
            # Best-effort immediate notification to desktopd to kill active agy/codex child processes
            # and switch the tray indicator red (never blocks Broker lockdown!).
            desktop_notified = False
            if self._desktop.is_connected():
                try:
                    d_ok, _, _ = self._desktop.request(
                        method="desktop.lockdown",
                        params={"reason": reason},
                        policy_ctx={"mode": "lockdown"},
                        timeout=4.0,
                    )
                    desktop_notified = bool(d_ok)
                except Exception:
                    desktop_notified = False
            res["desktop_notified"] = desktop_notified
            self._audit.append(
                req_id=req_id,
                method=method,
                decision="allow",
                mode="lockdown",
                params=params,
                result_summary=f"{res['summary_zh']} (desktop_notified={desktop_notified})",
                now=now,
            )
            return {"id": req_id, "ok": True, "result": res, "error": None}

        if method == "audit.tail":
            limit = int(params.get("limit", 50))
            entries = self._audit.tail(limit=limit)
            chain_ok, chain_err, total = self._audit.verify_chain()
            res = {
                "entries": entries,
                "count": len(entries),
                "total_records": total,
                "chain_valid": chain_ok,
                "chain_error": chain_err,
            }
            return {"id": req_id, "ok": True, "result": res, "error": None}

        return {"id": req_id, "ok": False, "result": None, "error": make_error(ERR_BAD_REQUEST, f"未知方法: {method}")}


class _BrokerHTTPRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def version_string(self) -> str:
        return "MuseBroker"

    def log_message(self, format: str, *args: Any) -> None:
        # Keep stdout/stderr clean; structured audit log handles all requests.
        return

    def _send_json(self, status: int, obj: Dict[str, Any]) -> None:
        body = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _enforce_client_ip(self) -> bool:
        app: BrokerApp = self.server.broker_app  # type: ignore[attr-defined]
        client_ip = str(self.client_address[0]) if self.client_address else ""
        if not app.is_client_ip_allowed(client_ip):
            app.record_ip_rejected(client_ip, self.path)
            self._send_json(
                403,
                {
                    "id": "",
                    "ok": False,
                    "result": None,
                    "error": make_error(ERR_AUTH, f"来源 IP 不在允许白名单内: {client_ip}"),
                },
            )
            return False
        return True

    def do_GET(self) -> None:
        if not self._enforce_client_ip():
            return
        if self.path.split("?", 1)[0] == "/healthz":
            self._send_json(200, {"status": "ok"})
            return
        self._send_json(404, {"ok": False, "error": make_error(ERR_BAD_REQUEST, "Not Found")})

    def do_POST(self) -> None:
        if not self._enforce_client_ip():
            return
        if self.path.split("?", 1)[0] != "/rpc":
            self._send_json(404, {"ok": False, "error": make_error(ERR_BAD_REQUEST, "Not Found")})
            return

        cl_raw = self.headers.get("Content-Length")
        try:
            content_length = int(cl_raw or "0")
        except ValueError:
            self._send_json(400, {"id": "", "ok": False, "result": None, "error": make_error(ERR_BAD_REQUEST, "Invalid Content-Length")})
            return

        if content_length <= 0 or content_length > MAX_BODY_BYTES:
            self._send_json(413 if content_length > MAX_BODY_BYTES else 400, {"id": "", "ok": False, "result": None, "error": make_error(ERR_BAD_REQUEST, "Body size out of bounds")})
            return

        raw_body = self.rfile.read(content_length)
        app: BrokerApp = self.server.broker_app  # type: ignore[attr-defined]
        status, resp = app.handle_rpc_http(headers=dict(self.headers.items()), raw_body=raw_body)
        self._send_json(status, resp)


class BrokerHTTPServer:
    """Managed ThreadingHTTPServer bound strictly to configured host:port."""

    def __init__(self, host: str, port: int, app: BrokerApp) -> None:
        self._host = host
        self._port = int(port)
        self._app = app
        self._httpd = ThreadingHTTPServer((self._host, self._port), _BrokerHTTPRequestHandler)
        self._httpd.broker_app = app  # type: ignore[attr-defined]
        self._thread: Optional[threading.Thread] = None

    @property
    def server_address(self) -> Tuple[str, int]:
        addr = self._httpd.server_address
        return str(addr[0]), int(addr[1])

    def start_background(self) -> None:
        self._thread = threading.Thread(target=self._httpd.serve_forever, name="MuseHTTPServer", daemon=True)
        self._thread.start()

    def serve_forever(self) -> None:
        self._httpd.serve_forever()

    def stop(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        if self._thread is not None:
            self._thread.join(timeout=3.0)

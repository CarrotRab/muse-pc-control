"""CLI & Windows Service entrypoint for MuseBroker (Plane 1)."""

from __future__ import annotations

import argparse
import signal
import sys
import threading

from src.broker.audit import AuditLogger
from src.broker.config import BrokerConfig
from src.broker.http_server import BrokerApp, BrokerHTTPServer
from src.broker.pipe_server import WindowsNamedPipeServer
from src.broker.policy import PolicyEngine
from src.broker.totp_auth import TOTPAuthenticator


def run_broker(config: BrokerConfig) -> int:
    config.ensure_runtime_dirs()
    hmac_secret = config.load_hmac_secret()
    totp_secret = config.load_totp_secret()

    totp = TOTPAuthenticator(totp_secret, state_path=config.totp_state_path)
    policy = PolicyEngine(
        policy_path=config.policy_path,
        leases_path=config.leases_path,
        totp=totp,
        default_allowed_roots=config.default_allowed_roots,
    )
    audit = AuditLogger(config.audit_log_path)

    # Wire Named Pipe lockdown & owner-dashboard callbacks -> BrokerApp
    app_ref: list[BrokerApp] = []

    def _on_pipe_lockdown(reason: str) -> None:
        if app_ref:
            app_ref[0].handle_desktop_lockdown_event(reason)

    def _on_owner_command(action: str, params: dict) -> dict:
        if app_ref:
            return app_ref[0].handle_owner_command(action, params)
        return {"ok": False, "result": None, "error": {"code": "ERR_INTERNAL", "message": "BrokerApp not initialized"}}

    pipe_server = WindowsNamedPipeServer(
        pipe_name=config.pipe_name,
        owner_sid=config.owner_sid,
        owner_username=config.owner_username,
        service_account=config.service_account,
        on_lockdown=_on_pipe_lockdown,
        on_owner_command=_on_owner_command,
    )
    app = BrokerApp(
        hmac_secret=hmac_secret,
        policy=policy,
        audit=audit,
        desktop_transport=pipe_server,
        pipe_timeout=config.pipe_timeout_seconds,
        allowed_client_cidrs=config.allowed_client_cidrs,
    )
    app_ref.append(app)

    http_server = BrokerHTTPServer(config.http_host, config.http_port, app)

    stop_event = threading.Event()

    def _handle_signal(signum: int, _frame: object) -> None:
        stop_event.set()

    signal.signal(signal.SIGINT, _handle_signal)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _handle_signal)

    audit.append(
        req_id="startup",
        method="broker.start",
        decision="event",
        mode=policy.status()["effective_mode"],
        result_summary=f"listening http={config.http_host}:{config.http_port} pipe={config.pipe_name}",
    )

    pipe_server.start()
    http_server.start_background()
    print(f"[MuseBroker] Listening on http://{config.http_host}:{config.http_port} | pipe={config.pipe_name}", flush=True)

    try:
        while not stop_event.is_set():
            stop_event.wait(0.5)
    finally:
        http_server.stop()
        pipe_server.stop()
        audit.append(
            req_id="shutdown",
            method="broker.stop",
            decision="event",
            mode=policy.status()["effective_mode"],
            result_summary="graceful_shutdown",
        )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="MuseBroker Plane-1 Policy Gateway")
    parser.add_argument("--data-dir", help="Override data directory (default: C:\\ProgramData\\MuseBroker)")
    parser.add_argument("--host", help="HTTP bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, help="HTTP bind port (default: 18765)")
    parser.add_argument("--pipe", help="Windows Named Pipe path")
    args = parser.parse_args(argv)

    cfg = BrokerConfig()
    if args.data_dir:
        from pathlib import Path

        cfg.data_dir = Path(args.data_dir)
    if args.host:
        cfg.http_host = args.host
    if args.port:
        cfg.http_port = args.port
    if args.pipe:
        cfg.pipe_name = args.pipe

    return run_broker(cfg)


if __name__ == "__main__":
    sys.exit(main())

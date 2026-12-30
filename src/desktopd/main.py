"""Entrypoint and RPC router for ``muse-desktopd`` (Session-1 helper daemon)."""

from __future__ import annotations

import argparse
import logging
import signal
import sys
import threading
from typing import Any, Callable, Dict, Optional

from . import (
    ERR_BAD_REQUEST,
    ERR_LOCKDOWN,
    PIPE_NAME,
    PROTOCOL_VERSION,
    DesktopError,
)
from .agent_runner import ActiveProcessRegistry, agent_run, shell_run
from .dashboard import (
    DEFAULT_DATA_DIR,
    LocalDashboardServer,
    open_dashboard_window,
)
from .fs_tools import (
    fs_delete_permanent,
    fs_list,
    fs_move,
    fs_read,
    fs_search,
    fs_trash,
    fs_write,
)
from .pipe_client import PipeClient, PipeTransport
from .screen_tools import ensure_dpi_awareness, ui_screenshot
from .system_tools import system_info
from .tray import GlobalKillSwitchHotkey, TrayController
from .ui_tools import (
    app_launch,
    clipboard_get,
    ui_input,
    ui_invoke,
    ui_set_value,
    ui_tree,
    window_focus,
    window_list,
)

logger = logging.getLogger("muse.desktopd")

_TOAST_METHODS = frozenset(
    {
        "fs.write",
        "fs.move",
        "fs.trash",
        "fs.delete_permanent",
        "agent.run",
        "shell.run",
        "window.focus",
        "app.launch",
        "ui.invoke",
        "ui.set_value",
        "ui.input",
        "clipboard.get",
    }
)


class DesktopDaemon:
    """Session-1 interactive daemon wiring Broker Pipe, tools, tray, and kill switch."""

    def __init__(
        self,
        pipe_name: str = PIPE_NAME,
        *,
        transport: Optional[PipeTransport] = None,
        headless: bool = False,
        enable_hotkey: bool = True,
        heartbeat_interval: float = 15.0,
    ) -> None:
        ensure_dpi_awareness()
        self.pipe_name = pipe_name
        self.headless = headless
        self.registry = ActiveProcessRegistry()
        self._lock = threading.Lock()
        self.locked_down = False
        self.current_mode = "dev"
        self._pending_lockdown_reason: Optional[str] = None
        self._stop_event = threading.Event()
        self.dashboard: Optional[LocalDashboardServer] = (
            None if headless else LocalDashboardServer(self)
        )

        self.tray = TrayController(
            on_lockdown=self.trigger_lockdown,
            on_quit=self.stop,
            on_open_dashboard=self.open_dashboard,
            on_set_observe=self.request_observe_mode,
            on_open_logs=self.open_logs_dir,
            headless=headless,
        )
        self.hotkey = (
            GlobalKillSwitchHotkey(on_trigger=self.trigger_lockdown)
            if enable_hotkey and not headless
            else None
        )
        self.pipe_client = PipeClient(
            handler=self.dispatch,
            pipe_name=pipe_name,
            transport=transport,
            heartbeat_interval=heartbeat_interval,
            on_connection_change=self._on_connection_change,
        )

        self._routes: Dict[str, Callable[[Dict[str, Any], Dict[str, Any]], Any]] = {
            "ping": lambda p, c: {"pong": True, "version": PROTOCOL_VERSION},
            "system.info": system_info,
            "fs.list": fs_list,
            "fs.read": fs_read,
            "fs.write": fs_write,
            "fs.move": fs_move,
            "fs.trash": fs_trash,
            "fs.search": fs_search,
            "fs.delete_permanent": fs_delete_permanent,
            "ui.screenshot": ui_screenshot,
            "agent.run": lambda p, c: agent_run(p, c, registry=self.registry),
            "shell.run": lambda p, c: shell_run(p, c, registry=self.registry),
            "window.list": window_list,
            "window.focus": window_focus,
            "app.launch": app_launch,
            "ui.tree": ui_tree,
            "ui.invoke": ui_invoke,
            "ui.set_value": ui_set_value,
            "ui.input": ui_input,
            "clipboard.get": clipboard_get,
            "desktop.lockdown": self._handle_remote_lockdown,
            "desktop.resume": self._handle_remote_resume,
        }

    @property
    def pending_lockdown_reason(self) -> Optional[str]:
        with self._lock:
            return self._pending_lockdown_reason

    def mark_pending_lockdown(self, reason: str) -> None:
        with self._lock:
            self.locked_down = True
            self.current_mode = "lockdown"
            self._pending_lockdown_reason = reason

    def clear_pending_lockdown(self) -> None:
        with self._lock:
            self._pending_lockdown_reason = None

    def flush_pending_lockdown(self) -> bool:
        """Deliver any unsent offline emergency lockdown to Broker on reconnect."""
        reason = self.pending_lockdown_reason
        if not reason:
            return True
        if not self.pipe_client.connected:
            return False
        try:
            resp = self.pipe_client.send_owner_command(
                "lockdown", {"reason": reason}, timeout=4.0
            )
            if resp.get("ok"):
                self.clear_pending_lockdown()
                self.tray.set_state("lockdown", f"已熔断 ({reason})")
                return True
        except Exception as exc:
            logger.warning("Failed to flush pending offline lockdown: %s", exc)
        return False

    def _on_connection_change(self, connected: bool) -> None:
        if self.locked_down:
            self.tray.set_state("lockdown", "已熔断 (LOCKDOWN)")
            if connected and self.pending_lockdown_reason:
                threading.Thread(
                    target=self.sync_broker_state,
                    name="muse-lockdown-flush",
                    daemon=True,
                ).start()
        elif connected:
            if self.current_mode == "observe":
                self.tray.set_state("observe", "只读巡检 (L0)")
            else:
                self.tray.set_state("connected", "运行中 · L1 日常工作区")
            if not self.headless:
                threading.Thread(
                    target=self.sync_broker_state,
                    name="muse-mode-sync",
                    daemon=True,
                ).start()
        else:
            self.tray.set_state("disconnected", "等待连接 MuseBroker...")

    def sync_broker_state(self) -> None:
        """Synchronize local desktopd state with Broker cleanly.

        Safety invariant: if an emergency lockdown was triggered while the pipe
        was offline (``_pending_lockdown_reason`` is set), push ``lockdown`` to
        Broker FIRST and NEVER allow Broker's stale ``dev`` mode to overwrite
        local ``locked_down=True``.
        """
        if self.pending_lockdown_reason:
            self.flush_pending_lockdown()
            return
        try:
            resp = self.pipe_client.send_owner_command(
                "status", {"audit_limit": 1}, timeout=2.5
            )
            if resp.get("ok") and isinstance(resp.get("result"), dict):
                if self.pending_lockdown_reason:
                    return
                pol = resp["result"].get("policy") or {}
                mode = pol.get("effective_mode") or pol.get("mode")
                if mode in ("lockdown", "observe", "dev", "full-assist"):
                    self.set_mode_indicator(mode)
        except Exception:
            pass

    def _sync_broker_mode_bg(self) -> None:
        self.sync_broker_state()

    def set_mode_indicator(self, mode: str) -> None:
        """Update local mode indicator and tray icon/text without altering Broker policy."""
        m = str(mode or "").lower()
        with self._lock:
            if m == "lockdown":
                self.locked_down = True
                self.current_mode = "lockdown"
            elif m == "observe":
                self.locked_down = False
                self.current_mode = "observe"
            elif m in ("dev", "full-assist"):
                self.locked_down = False
                self.current_mode = "dev"
        if self.locked_down:
            self.tray.set_state("lockdown", "已熔断 (LOCKDOWN)")
        elif not self.pipe_client.connected:
            self.tray.set_state("disconnected", "等待连接 MuseBroker...")
        elif self.current_mode == "observe":
            self.tray.set_state("observe", "只读巡检 (L0)")
        else:
            self.tray.set_state("connected", "运行中 · L1 日常工作区")

    def clear_local_lockdown(self) -> None:
        """Clear local lockdown flag after Broker TOTP unlock succeeds and turn tray green."""
        with self._lock:
            self.locked_down = False
            self.current_mode = "dev"
            self._pending_lockdown_reason = None
        if self.pipe_client.connected:
            self.tray.set_state("connected", "运行中 · L1 日常工作区")
        else:
            self.tray.set_state("disconnected", "等待连接 MuseBroker...")
        self.tray.show_toast("Muse 已恢复运行", "6 位动态码验真通过，已恢复日常模式 (L1)")

    def open_dashboard(self) -> Optional[str]:
        """Start local Control Center if needed and open it in an app window."""
        if self.dashboard is None:
            self.dashboard = LocalDashboardServer(self)
        url = self.dashboard.start()
        open_dashboard_window(url)
        return url

    def request_observe_mode(self) -> None:
        """Downgrade Broker mode to L0 observe from tray menu (zero-auth)."""
        try:
            resp = self.pipe_client.send_owner_command(
                "set_observe", {"reason": "tray_menu_observe"}, timeout=4.0
            )
            if resp.get("ok"):
                self.set_mode_indicator("observe")
                self.tray.show_toast("Muse 已切只读模式", "当前为 L0 只读巡检，仅允许查看状态/文件/截屏")
            else:
                msg = (resp.get("error") or {}).get("message") or "切换失败"
                self.tray.show_toast("切换只读失败", str(msg))
        except Exception as exc:
            self.tray.show_toast("切换只读失败", str(exc))

    def open_logs_dir(self) -> None:
        """Open ``C:\\ProgramData\\MuseBroker\\audit`` in Explorer."""
        import os

        audit_dir = os.path.join(DEFAULT_DATA_DIR, "audit")
        target = audit_dir if os.path.isdir(audit_dir) else DEFAULT_DATA_DIR
        opener = getattr(os, "startfile", None)
        if opener is not None and os.path.exists(target):
            try:
                opener(target)
            except Exception:
                pass

    def _handle_remote_lockdown(
        self, params: Dict[str, Any], policy_ctx: Dict[str, Any]
    ) -> Dict[str, Any]:
        reason = str(params.get("reason", "broker_lockdown"))
        with self._lock:
            self.locked_down = True
            self.current_mode = "lockdown"
        killed = self.registry.kill_all()
        self.tray.set_state("lockdown", f"已熔断 ({reason})")
        self.tray.show_toast("Muse 紧急熔断", f"已停止 {len(killed)} 个活动任务并锁定桌面操作")
        return {"locked_down": True, "killed_pids": killed, "reason": reason}

    def _handle_remote_resume(
        self, params: Dict[str, Any], policy_ctx: Dict[str, Any]
    ) -> Dict[str, Any]:
        self.clear_local_lockdown()
        return {"locked_down": False}

    def trigger_lockdown(
        self, reason: str = "tray_red_button", *, send_event: bool = True
    ) -> Dict[str, Any]:
        """Local emergency Kill Switch: kill children + notify Broker immediately."""
        with self._lock:
            self.locked_down = True
            self.current_mode = "lockdown"
        killed = self.registry.kill_all()
        notified = self.pipe_client.send_lockdown(reason=reason) if send_event else False
        with self._lock:
            if send_event:
                self._pending_lockdown_reason = None if notified else reason
        self.tray.set_state("lockdown", f"已熔断 ({reason})")
        self.tray.show_toast(
            "Muse 已紧急熔断",
            f"原因: {reason}；已终止 {len(killed)} 个任务并通知安全门卫",
        )
        return {
            "locked_down": True,
            "reason": reason,
            "killed_pids": killed,
            "broker_notified": notified,
            "pending_sync": bool(self.pending_lockdown_reason),
        }

    def dispatch(
        self,
        method: str,
        params: Dict[str, Any],
        policy_ctx: Dict[str, Any],
    ) -> Any:
        if method in ("desktop.lockdown", "desktop.resume", "ping"):
            return self._routes[method](params, policy_ctx)

        if self.locked_down or policy_ctx.get("mode") == "lockdown":
            raise DesktopError(
                ERR_LOCKDOWN,
                "桌面小助手处于紧急熔断状态，已拒绝执行一切操作",
            )

        handler = self._routes.get(method)
        if handler is None:
            raise DesktopError(ERR_BAD_REQUEST, f"unknown desktop method: {method}")

        if method in _TOAST_METHODS:
            self.tray.set_state("busy", f"正在执行: {method}")
            self.tray.show_toast("Muse 正在操作电脑", f"执行动作: {method}")

        try:
            return handler(params, policy_ctx)
        finally:
            if not self.locked_down:
                self._on_connection_change(self.pipe_client.connected)

    def start(self) -> None:
        self._stop_event.clear()
        if self.dashboard is not None:
            self.dashboard.start()
        self.tray.start()
        if self.hotkey is not None:
            self.hotkey.start()
        self.pipe_client.start()

    def stop(self) -> None:
        self._stop_event.set()
        self.registry.kill_all()
        self.pipe_client.stop()
        if self.dashboard is not None:
            self.dashboard.stop()
        if self.hotkey is not None:
            self.hotkey.stop()
        self.tray.stop()

    def run_forever(self) -> None:
        self.start()
        try:
            while not self._stop_event.wait(0.5):
                pass
        except KeyboardInterrupt:
            pass
        finally:
            self.stop()


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Muse Session-1 Desktop Helper")
    parser.add_argument("--pipe", default=PIPE_NAME, help="Broker Named Pipe path")
    parser.add_argument(
        "--headless",
        action="store_true",
        help="Disable system tray icon and global Win32 hotkey",
    )
    parser.add_argument(
        "--log-level",
        default="INFO",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
    )
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=getattr(logging, args.log_level),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    daemon = DesktopDaemon(pipe_name=args.pipe, headless=args.headless)

    def _sig_handler(_signum: int, _frame: Any) -> None:
        daemon.stop()

    signal.signal(signal.SIGINT, _sig_handler)
    signal.signal(signal.SIGTERM, _sig_handler)

    daemon.run_forever()
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())

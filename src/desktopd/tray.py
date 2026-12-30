"""System tray icon, live Toast notifications, and global Kill-Switch hotkey.

- Uses ``pystray`` + ``Pillow`` when installed, with a clean headless fallback
  controller for unit tests or pre-deployment environments.
- Registers global emergency hotkey ``Ctrl+Alt+Shift+Pause`` via pure-ctypes
  Win32 ``RegisterHotKey`` to fire instant lockdown regardless of active window.
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import logging
import sys
import threading
from typing import Callable, Optional

from PIL import Image, ImageDraw

logger = logging.getLogger("muse.desktopd.tray")

_MOD_ALT = 0x0001
_MOD_CONTROL = 0x0002
_MOD_SHIFT = 0x0004
_MOD_NOREPEAT = 0x4000
_VK_PAUSE = 0x13
_WM_HOTKEY = 0x0312
_WM_QUIT = 0x0012


def render_status_icon(state: str = "connected", size: int = 64) -> Image.Image:
    """Render a crisp circular tray icon without external ``.ico`` files."""
    palette = {
        "connected": (34, 197, 94, 255),       # emerald green (L1 dev)
        "observe": (56, 189, 248, 255),        # sky cyan (L0 read-only)
        "busy": (245, 158, 11, 255),           # amber
        "lockdown": (239, 68, 68, 255),        # crimson red
        "disconnected": (148, 163, 184, 255),  # slate gray
    }
    fill = palette.get(state, palette["disconnected"])
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    pad = 4
    draw.ellipse([pad, pad, size - pad, size - pad], fill=fill, outline=(15, 23, 42, 255), width=3)
    # Center white dot for high visibility on light/dark Windows 11 taskbars
    inner = size // 3
    draw.ellipse([inner, inner, size - inner, size - inner], fill=(255, 255, 255, 230))
    return img


class GlobalKillSwitchHotkey:
    """Listens for ``Ctrl+Alt+Shift+Pause`` globally and triggers lockdown."""

    HOTKEY_ID = 0x4D55  # 'MU'

    def __init__(self, on_trigger: Callable[[str], None]) -> None:
        self.on_trigger = on_trigger
        self._thread: Optional[threading.Thread] = None
        self._win32_tid: Optional[int] = None
        self._stop = threading.Event()
        self.registered = False

    def start(self) -> None:
        if sys.platform != "win32":
            return
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(
            target=self._run, name="muse-killswitch-hotkey", daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if sys.platform == "win32" and self._win32_tid is not None:
            try:
                ctypes.windll.user32.PostThreadMessageW(self._win32_tid, _WM_QUIT, 0, 0)
            except Exception:
                pass
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=2.0)

    def _run(self) -> None:
        user32 = ctypes.windll.user32
        kernel32 = ctypes.windll.kernel32
        self._win32_tid = int(kernel32.GetCurrentThreadId())

        mods = _MOD_CONTROL | _MOD_ALT | _MOD_SHIFT | _MOD_NOREPEAT
        if not user32.RegisterHotKey(None, self.HOTKEY_ID, mods, _VK_PAUSE):
            logger.warning("RegisterHotKey(Ctrl+Alt+Shift+Pause) failed")
            return
        self.registered = True
        msg = wt.MSG()
        try:
            while not self._stop.is_set():
                rc = user32.GetMessageW(ctypes.byref(msg), None, 0, 0)
                if rc <= 0:
                    break
                if msg.message == _WM_HOTKEY and msg.wParam == self.HOTKEY_ID:
                    logger.warning("Global kill-switch hotkey pressed!")
                    try:
                        self.on_trigger("global_hotkey_ctrl_alt_shift_pause")
                    except Exception:
                        logger.exception("on_trigger failed")
        finally:
            try:
                user32.UnregisterHotKey(None, self.HOTKEY_ID)
            except Exception:
                pass
            self.registered = False


class TrayController:
    """Windows system tray controller with graceful headless fallback."""

    def __init__(
        self,
        on_lockdown: Callable[[str], None],
        on_quit: Optional[Callable[[], None]] = None,
        on_open_dashboard: Optional[Callable[[], None]] = None,
        on_set_observe: Optional[Callable[[], None]] = None,
        on_open_logs: Optional[Callable[[], None]] = None,
        *,
        headless: bool = False,
    ) -> None:
        self.on_lockdown = on_lockdown
        self.on_quit = on_quit
        self.on_open_dashboard = on_open_dashboard
        self.on_set_observe = on_set_observe
        self.on_open_logs = on_open_logs
        self.headless = headless
        self.state = "disconnected"
        self.last_status_text = "等待连接 MuseBroker..."
        self._icon: Optional[object] = None
        self._thread: Optional[threading.Thread] = None
        self.toast_history: list[tuple[str, str]] = []
        self._menu_spec: list[dict[str, object]] = []

    def set_state(self, state: str, status_text: Optional[str] = None) -> None:
        self.state = state
        if status_text:
            self.last_status_text = status_text
        if self._icon is not None:
            try:
                self._icon.icon = render_status_icon(state)  # type: ignore[attr-defined]
                self._icon.title = f"Muse 桌面小助手 - {self.last_status_text}"  # type: ignore[attr-defined]
                self._icon.update_menu()  # type: ignore[attr-defined]
            except Exception:
                pass

    def show_toast(self, title: str, message: str) -> None:
        """Display non-blocking desktop notification (recorded for auditing/tests)."""
        self.toast_history.append((title, message))
        if len(self.toast_history) > 50:
            self.toast_history = self.toast_history[-50:]
        if self._icon is not None:
            try:
                self._icon.notify(message, title)  # type: ignore[attr-defined]
                return
            except Exception:
                pass
        logger.info("[Toast] %s: %s", title, message)

    def build_menu_spec(self) -> list[dict[str, object]]:
        """Declarative menu metadata (enables deterministic left-click default tests)."""
        return [
            {"label": "打开 Muse 控制台", "default": True, "action": "open_dashboard"},
            {"label": f"状态: {self.last_status_text}", "enabled": False, "action": None},
            {"label": "切换只读模式 (L0)", "action": "set_observe"},
            {"label": "紧急熔断 / Lockdown (Ctrl+Alt+Shift+Pause)", "action": "lockdown"},
            {"label": "打开审计日志目录", "action": "open_logs"},
            {"label": "退出桌面小助手", "action": "quit"},
        ]

    def trigger_default_click(self) -> None:
        """Invoke the left-click default tray action (opens Control Center)."""
        if self.on_open_dashboard is not None:
            self.on_open_dashboard()

    def start(self) -> None:
        self._menu_spec = self.build_menu_spec()
        if self.headless:
            return
        try:
            import pystray  # type: ignore
        except ImportError:
            logger.info("pystray not installed; running TrayController in headless mode")
            return

        def _status_label(_item: object) -> str:
            return f"状态: {self.last_status_text}"

        def _handle_open_dashboard(_icon: object, _item: object) -> None:
            if self.on_open_dashboard is not None:
                self.on_open_dashboard()

        def _handle_set_observe(_icon: object, _item: object) -> None:
            if self.on_set_observe is not None:
                self.on_set_observe()

        def _handle_open_logs(_icon: object, _item: object) -> None:
            if self.on_open_logs is not None:
                self.on_open_logs()

        def _handle_lockdown(_icon: object, _item: object) -> None:
            self.on_lockdown("tray_red_button")

        def _handle_quit(_icon: object, _item: object) -> None:
            self.stop()
            if self.on_quit is not None:
                self.on_quit()

        menu = pystray.Menu(
            pystray.MenuItem(
                "打开 Muse 控制台",
                _handle_open_dashboard,
                default=True,
            ),
            pystray.MenuItem(_status_label, None, enabled=False),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("👁 切换只读模式 (L0)", _handle_set_observe),
            pystray.MenuItem(
                "🛑 紧急熔断 / Lockdown (Ctrl+Alt+Shift+Pause)",
                _handle_lockdown,
            ),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("📂 打开审计日志目录", _handle_open_logs),
            pystray.MenuItem("退出桌面小助手", _handle_quit),
        )
        icon = pystray.Icon(
            "muse-desktopd",
            render_status_icon(self.state),
            f"Muse 桌面小助手 - {self.last_status_text}",
            menu,
        )
        self._icon = icon
        self._thread = threading.Thread(
            target=icon.run, name="muse-tray-ui", daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        icon = self._icon
        self._icon = None
        if icon is not None:
            try:
                icon.stop()  # type: ignore[attr-defined]
            except Exception:
                pass


__all__ = [
    "render_status_icon",
    "GlobalKillSwitchHotkey",
    "TrayController",
]

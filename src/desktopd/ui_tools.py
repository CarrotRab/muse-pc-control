"""Desktop UI Automation (UIA), window management, and Win32 ``SendInput`` tools.

Supported methods:
- ``window.list``
- ``window.focus``
- ``app.launch``
- ``ui.tree`` (with mandatory ``IsPassword=True`` redaction)
- ``ui.invoke``
- ``ui.set_value``
- ``ui.input`` (mouse move/click/double_click/right_click/scroll, Unicode text, hotkeys)
- ``clipboard.get`` (L2-only!)

Security invariants:
1. Anti-TOCTOU live foreground check runs IMMEDIATELY before every ``SendInput``,
   ``ui.invoke``, or ``ui.set_value`` call — aborts with ``ERR_L3_BLOCKED`` if
   foreground window is an L3 process/title.
2. Dangerous hotkeys (``Win+R``, ``Win+X``, ``Ctrl+Shift+Esc``, ``Ctrl+Alt+Del``,
   ``Win+L``, ``Win+I``) are blocked in L1 (and ``Ctrl+Alt+Del`` is blocked always).
3. Terminals & IDE script hosts (``cmd``, ``powershell``, ``wt``, ``Code.exe``)
   cannot be driven via L1 GUI automation (require L2).
4. ``IsPassword=True`` UIA controls ALWAYS have values replaced with
   ``"[REDACTED_PASSWORD]"``.
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import os
import subprocess
import sys
import time
from typing import Any, Callable, Dict, FrozenSet, List, Optional, Sequence, Tuple

from . import (
    ERR_BAD_REQUEST,
    ERR_DESKTOP_LOCKED,
    ERR_INTERNAL,
    ERR_L3_BLOCKED,
    ERR_POLICY_DENIED,
    ERR_UNAVAILABLE,
    DesktopError,
    check_l3_path,
    check_l3_process,
    check_l3_window_title,
)
from .screen_tools import (
    ensure_dpi_awareness,
    enumerate_visible_windows,
    get_window_info,
    is_desktop_locked,
)

# Terminals & IDEs can trivially spawn unrestricted shells -> require L2 for GUI control
L2_GUI_RESTRICTED_PROCESSES: FrozenSet[str] = frozenset(
    {
        "cmd.exe",
        "powershell.exe",
        "pwsh.exe",
        "wt.exe",
        "windowsterminal.exe",
        "conhost.exe",
        "code.exe",
        "cursor.exe",
        "pycharm64.exe",
        "devenv.exe",
        "wscript.exe",
        "cscript.exe",
        "mshta.exe",
    }
)

# Script interpreters & LOLBins blocked in L1 app.launch (prevent L1 sandbox escape)
L1_BLOCKED_LAUNCH_PROCESSES: FrozenSet[str] = L2_GUI_RESTRICTED_PROCESSES | frozenset(
    {
        "python.exe",
        "pythonw.exe",
        "python3.exe",
        "py.exe",
        "node.exe",
        "npm.cmd",
        "npm.exe",
        "npx.cmd",
        "npx.exe",
        "bash.exe",
        "sh.exe",
        "wsl.exe",
        "rundll32.exe",
        "regsvr32.exe",
        "msiexec.exe",
        "certutil.exe",
        "bitsadmin.exe",
        "curl.exe",
    }
)

L1_BLOCKED_SCRIPT_EXTENSIONS: Tuple[str, ...] = (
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


def _normalize_exe_base(raw_exe: str) -> str:
    base = os.path.basename(str(raw_exe or "").strip().replace("/", "\\")).lower()
    if base and "." not in base:
        return base + ".exe"
    return base


def _allowed_extra_apps(policy_ctx: Optional[Dict[str, Any]]) -> FrozenSet[str]:
    ctx = policy_ctx or {}
    raw = ctx.get("allowed_extra_apps") or ()
    return frozenset(_normalize_exe_base(str(x)) for x in raw if str(x).strip())


def _is_l1_blocked_launcher(raw_exe: str) -> bool:
    raw_low = os.path.basename(str(raw_exe or "").strip().replace("/", "\\")).lower()
    if not raw_low:
        return False
    if any(raw_low.endswith(ext) for ext in L1_BLOCKED_SCRIPT_EXTENSIONS):
        return True
    exe_base = _normalize_exe_base(raw_low)
    if exe_base in L1_BLOCKED_LAUNCH_PROCESSES:
        return True
    stem = exe_base[:-4] if exe_base.endswith(".exe") else exe_base
    if stem.startswith("python") or stem in ("npm", "npx"):
        return True
    return False

_ALWAYS_BLOCKED_HOTKEYS: FrozenSet[FrozenSet[str]] = frozenset(
    {
        frozenset({"ctrl", "alt", "delete"}),
    }
)

_L1_BLOCKED_HOTKEYS: FrozenSet[FrozenSet[str]] = frozenset(
    {
        frozenset({"win", "r"}),
        frozenset({"win", "x"}),
        frozenset({"win", "l"}),
        frozenset({"win", "i"}),
        frozenset({"win", "pause"}),
        frozenset({"ctrl", "shift", "escape"}),
        frozenset({"ctrl", "alt", "delete"}),
    }
)

_KEY_ALIASES: Dict[str, str] = {
    "control": "ctrl",
    "lctrl": "ctrl",
    "rctrl": "ctrl",
    "lcontrol": "ctrl",
    "rcontrol": "ctrl",
    "lshift": "shift",
    "rshift": "shift",
    "lalt": "alt",
    "ralt": "alt",
    "menu": "alt",
    "windows": "win",
    "lwin": "win",
    "rwin": "win",
    "meta": "win",
    "super": "win",
    "esc": "escape",
    "del": "delete",
    "return": "enter",
    "spacebar": "space",
    "pgup": "pageup",
    "pgdn": "pagedown",
}

_VK_MAP: Dict[str, int] = {
    "backspace": 0x08,
    "tab": 0x09,
    "enter": 0x0D,
    "shift": 0x10,
    "ctrl": 0x11,
    "alt": 0x12,
    "pause": 0x13,
    "capslock": 0x14,
    "escape": 0x1B,
    "space": 0x20,
    "pageup": 0x21,
    "pagedown": 0x22,
    "end": 0x23,
    "home": 0x24,
    "left": 0x25,
    "up": 0x26,
    "right": 0x27,
    "down": 0x28,
    "printscreen": 0x2C,
    "insert": 0x2D,
    "delete": 0x2E,
    "win": 0x5B,
    "f1": 0x70,
    "f2": 0x71,
    "f3": 0x72,
    "f4": 0x73,
    "f5": 0x74,
    "f6": 0x75,
    "f7": 0x76,
    "f8": 0x77,
    "f9": 0x78,
    "f10": 0x79,
    "f11": 0x7A,
    "f12": 0x7B,
}


# ---------------------------------------------------------------------------
# Guard helpers (Anti-TOCTOU, hotkey validation, IsPassword redaction)
# ---------------------------------------------------------------------------


def get_foreground_window_info() -> Dict[str, Any]:
    """Query the live foreground window on Windows."""
    if sys.platform != "win32":
        return {"hwnd": 0, "pid": 0, "exe": "", "title": "", "rect": (0, 0, 0, 0), "is_l3": False, "l3_reason": ""}
    hwnd = ctypes.windll.user32.GetForegroundWindow()
    return get_window_info(int(hwnd))


def assert_foreground_safe(
    policy_ctx: Optional[Dict[str, Any]] = None,
    *,
    expected_pid: Optional[int] = None,
    expected_exe: Optional[str] = None,
    _foreground_fn: Optional[Callable[[], Dict[str, Any]]] = None,
    _locked_fn: Optional[Callable[[], bool]] = None,
) -> Dict[str, Any]:
    """Live Anti-TOCTOU guard executed right before ANY GUI input or invoke."""
    locked_check = _locked_fn if _locked_fn is not None else is_desktop_locked
    if locked_check():
        raise DesktopError(ERR_DESKTOP_LOCKED, "桌面当前已锁屏或处于 UAC 安全桌面，操作已中止")

    fg = (_foreground_fn or get_foreground_window_info)()
    exe = str(fg.get("exe", ""))
    title = str(fg.get("title", ""))
    exe_base = os.path.basename(exe.replace("/", "\\")).lower()

    l3_proc, rsn_p = check_l3_process(exe)
    l3_title, rsn_t = check_l3_window_title(title)
    if fg.get("is_l3") or l3_proc or l3_title:
        raise DesktopError(
            ERR_L3_BLOCKED,
            f"Anti-TOCTOU 拦截：当前前景窗口命中 L3 永久禁区 ({rsn_p or rsn_t or fg.get('l3_reason') or exe_base})",
        )

    ctx = policy_ctx or {}
    allow_l2_gui = bool(ctx.get("allow_l2_gui"))
    extra_apps = _allowed_extra_apps(ctx)
    if not allow_l2_gui and exe_base in L2_GUI_RESTRICTED_PROCESSES and exe_base not in extra_apps:
        raise DesktopError(
            ERR_POLICY_DENIED,
            f"前景程序 {exe_base} 属于终端/IDE 宿主，L1 禁止直接 GUI 操控（请使用沙箱版 agent.run 或申请 L2 授权）",
        )

    if expected_pid is not None and int(fg.get("pid", 0)) != int(expected_pid):
        raise DesktopError(
            ERR_POLICY_DENIED,
            f"Anti-TOCTOU 拦截：前景窗口 PID 已变化（期望 {expected_pid}，实际 {fg.get('pid')}）",
        )
    if expected_exe:
        want_base = os.path.basename(expected_exe.replace("/", "\\")).lower()
        if exe_base != want_base:
            raise DesktopError(
                ERR_POLICY_DENIED,
                f"Anti-TOCTOU 拦截：前景程序已切换（期望 {want_base}，实际 {exe_base}）",
            )
    return fg


def assert_target_window_safe(
    target_hwnd: int,
    policy_ctx: Optional[Dict[str, Any]] = None,
    *,
    _window_info_fn: Optional[Callable[[int], Dict[str, Any]]] = None,
    _locked_fn: Optional[Callable[[], bool]] = None,
) -> Dict[str, Any]:
    """Verify ANY explicit target ``hwnd`` (including background windows) is non-L3 & allowed."""
    locked_check = _locked_fn if _locked_fn is not None else is_desktop_locked
    if locked_check():
        raise DesktopError(ERR_DESKTOP_LOCKED, "桌面当前已锁屏或处于 UAC 安全桌面，操作已中止")

    info = (_window_info_fn or get_window_info)(int(target_hwnd))
    exe = str(info.get("exe", ""))
    title = str(info.get("title", ""))
    exe_base = _normalize_exe_base(exe) if exe else ""

    l3_proc, rsn_p = check_l3_process(exe)
    l3_title, rsn_t = check_l3_window_title(title)
    if info.get("is_l3") or l3_proc or l3_title:
        raise DesktopError(
            ERR_L3_BLOCKED,
            f"目标窗口 (hwnd={target_hwnd}) 命中 L3 永久禁区 ({rsn_p or rsn_t or info.get('l3_reason') or exe_base})",
        )

    ctx = policy_ctx or {}
    allow_l2_gui = bool(ctx.get("allow_l2_gui"))
    extra_apps = _allowed_extra_apps(ctx)
    if not allow_l2_gui and exe_base in L2_GUI_RESTRICTED_PROCESSES and exe_base not in extra_apps:
        raise DesktopError(
            ERR_POLICY_DENIED,
            f"目标窗口 {exe_base} 属于终端/IDE 宿主，L1 禁止后台或前台 UIA 操控（需 L2 授权）",
        )
    return info


def normalize_hotkey(keys: Sequence[str] | str) -> List[str]:
    if isinstance(keys, str):
        raw = [k.strip() for k in keys.replace("-", "+").split("+") if k.strip()]
    else:
        raw = [str(k).strip() for k in keys if str(k).strip()]
    if not raw:
        raise DesktopError(ERR_BAD_REQUEST, "keys must be non-empty")
    out: List[str] = []
    for k in raw:
        low = k.lower()
        out.append(_KEY_ALIASES.get(low, low))
    return out


def validate_hotkey(
    keys: Sequence[str] | str, policy_ctx: Optional[Dict[str, Any]] = None
) -> List[str]:
    """Validate a hotkey combo against always-blocked and L1-blocked lists."""
    norm = normalize_hotkey(keys)
    combo = frozenset(norm)

    if combo in _ALWAYS_BLOCKED_HOTKEYS:
        raise DesktopError(ERR_L3_BLOCKED, f"hotkey permanently blocked: {'+'.join(norm)}")

    ctx = policy_ctx or {}
    allow_hotkeys = bool(
        ctx.get("allow_l2_hotkeys") or ctx.get("allow_system_hotkeys")
    )
    if not allow_hotkeys and combo in _L1_BLOCKED_HOTKEYS:
        raise DesktopError(
            ERR_POLICY_DENIED,
            f"L1 禁止系统高危快捷键 {'+'.join(norm)}（需要 L2 专项授权）",
        )
    return norm


def sanitize_uia_node(node: Dict[str, Any]) -> Dict[str, Any]:
    """Recursively redact any UIA node flagged as ``is_password=True``."""
    out = dict(node)
    is_pwd = bool(out.get("is_password", False))
    name_low = str(out.get("name", "")).lower()
    auto_id_low = str(out.get("automation_id", "")).lower()
    if not is_pwd and ("password" in auto_id_low or "密码" in name_low):
        if str(out.get("control_type", "")).lower() in ("editcontrol", "edit"):
            is_pwd = True

    if is_pwd:
        out["is_password"] = True
        out["value"] = "[REDACTED_PASSWORD]"
    if "children" in out and isinstance(out["children"], list):
        out["children"] = [sanitize_uia_node(c) for c in out["children"]]
    return out


# ---------------------------------------------------------------------------
# Pure-ctypes Win32 SendInput implementation (64-bit safe)
# ---------------------------------------------------------------------------

_INPUT_MOUSE = 0
_INPUT_KEYBOARD = 1
_MOUSEEVENTF_MOVE = 0x0001
_MOUSEEVENTF_LEFTDOWN = 0x0002
_MOUSEEVENTF_LEFTUP = 0x0004
_MOUSEEVENTF_RIGHTDOWN = 0x0008
_MOUSEEVENTF_RIGHTUP = 0x0010
_MOUSEEVENTF_WHEEL = 0x0800
_MOUSEEVENTF_VIRTUALDESK = 0x4000
_MOUSEEVENTF_ABSOLUTE = 0x8000

_KEYEVENTF_KEYUP = 0x0002
_KEYEVENTF_UNICODE = 0x0004

_ULONG_PTR = ctypes.c_uint64 if ctypes.sizeof(ctypes.c_void_p) == 8 else ctypes.c_uint32


class _MOUSEINPUT(ctypes.Structure):
    _fields_ = [
        ("dx", wt.LONG),
        ("dy", wt.LONG),
        ("mouseData", wt.DWORD),
        ("dwFlags", wt.DWORD),
        ("time", wt.DWORD),
        ("dwExtraInfo", _ULONG_PTR),
    ]


class _KEYBDINPUT(ctypes.Structure):
    _fields_ = [
        ("wVk", wt.WORD),
        ("wScan", wt.WORD),
        ("dwFlags", wt.DWORD),
        ("time", wt.DWORD),
        ("dwExtraInfo", _ULONG_PTR),
    ]


class _HARDWAREINPUT(ctypes.Structure):
    _fields_ = [
        ("uMsg", wt.DWORD),
        ("wParamL", wt.WORD),
        ("wParamH", wt.WORD),
    ]


class _INPUT_UNION(ctypes.Union):
    _fields_ = [
        ("mi", _MOUSEINPUT),
        ("ki", _KEYBDINPUT),
        ("hi", _HARDWAREINPUT),
    ]


class _INPUT(ctypes.Structure):
    _anonymous_ = ("u",)
    _fields_ = [
        ("type", wt.DWORD),
        ("u", _INPUT_UNION),
    ]


def _send_inputs(items: Sequence[_INPUT]) -> None:
    if sys.platform != "win32":
        raise DesktopError(ERR_UNAVAILABLE, "SendInput requires Windows")
    if not items:
        return
    arr = (_INPUT * len(items))(*items)
    user32 = ctypes.windll.user32
    user32.SendInput.argtypes = [wt.UINT, ctypes.POINTER(_INPUT), ctypes.c_int]
    user32.SendInput.restype = wt.UINT
    sent = user32.SendInput(len(items), arr, ctypes.sizeof(_INPUT))
    if sent != len(items):
        raise DesktopError(ERR_INTERNAL, f"SendInput sent {sent}/{len(items)} events")


def _normalize_screen_coords(x: int, y: int) -> Tuple[int, int]:
    ensure_dpi_awareness()
    user32 = ctypes.windll.user32
    vx = int(user32.GetSystemMetrics(76))  # SM_XVIRTUALSCREEN
    vy = int(user32.GetSystemMetrics(77))  # SM_YVIRTUALSCREEN
    vw = max(1, int(user32.GetSystemMetrics(78)))  # SM_CXVIRTUALSCREEN
    vh = max(1, int(user32.GetSystemMetrics(79)))  # SM_CYVIRTUALSCREEN
    nx = int(round((x - vx) * 65535.0 / max(1, vw - 1)))
    ny = int(round((y - vy) * 65535.0 / max(1, vh - 1)))
    return max(0, min(65535, nx)), max(0, min(65535, ny))


def _key_to_vk(key: str) -> int:
    low = _KEY_ALIASES.get(key.lower(), key.lower())
    if low in _VK_MAP:
        return _VK_MAP[low]
    if len(low) == 1:
        ch = low.upper()
        if "A" <= ch <= "Z" or "0" <= ch <= "9":
            return ord(ch)
    raise DesktopError(ERR_BAD_REQUEST, f"unsupported key name: {key}")


def _make_mouse_input(dx: int, dy: int, flags: int, mouse_data: int = 0) -> _INPUT:
    inp = _INPUT()
    inp.type = _INPUT_MOUSE
    inp.mi.dx = dx
    inp.mi.dy = dy
    inp.mi.mouseData = mouse_data & 0xFFFFFFFF
    inp.mi.dwFlags = flags
    return inp


def _make_key_input(vk: int = 0, scan: int = 0, flags: int = 0) -> _INPUT:
    inp = _INPUT()
    inp.type = _INPUT_KEYBOARD
    inp.ki.wVk = vk
    inp.ki.wScan = scan
    inp.ki.dwFlags = flags
    return inp


def _send_unicode_text(text: str) -> int:
    """Send arbitrary Unicode (including Chinese) via ``KEYEVENTF_UNICODE``."""
    raw_u16 = text.encode("utf-16-le")
    code_units = [
        int.from_bytes(raw_u16[i : i + 2], "little")
        for i in range(0, len(raw_u16), 2)
    ]
    events: List[_INPUT] = []
    for unit in code_units:
        events.append(_make_key_input(vk=0, scan=unit, flags=_KEYEVENTF_UNICODE))
        events.append(
            _make_key_input(vk=0, scan=unit, flags=_KEYEVENTF_UNICODE | _KEYEVENTF_KEYUP)
        )
    _send_inputs(events)
    return len(code_units)


# ---------------------------------------------------------------------------
# Public tool handlers
# ---------------------------------------------------------------------------


def window_list(
    params: Dict[str, Any],
    policy_ctx: Dict[str, Any],
    *,
    _windows_fn: Any = None,
) -> Dict[str, Any]:
    windows = (_windows_fn or enumerate_visible_windows)()
    out: List[Dict[str, Any]] = []
    for w in windows:
        if w.get("is_l3"):
            out.append(
                {
                    "hwnd": None,
                    "l3_redacted": True,
                    "title": "[L3 REDACTED]",
                    "exe": "[L3 REDACTED]",
                }
            )
        else:
            out.append(
                {
                    "hwnd": w.get("hwnd"),
                    "pid": w.get("pid"),
                    "exe": os.path.basename(str(w.get("exe", ""))),
                    "title": w.get("title", ""),
                    "rect": list(w.get("rect", (0, 0, 0, 0))),
                    "l3_redacted": False,
                }
            )
    return {"count": len(out), "windows": out}


def _parse_optional_hwnd(raw: Any) -> Optional[int]:
    if raw is None or raw == "":
        return None
    val = int(raw)
    return val if val > 0 else None


def _match_visible_window(
    windows: Sequence[Dict[str, Any]],
    *,
    hwnd: Optional[int] = None,
    title_contains: str = "",
    exe_filter: str = "",
) -> Optional[Dict[str, Any]]:
    t_low = title_contains.strip().lower()
    e_low = _normalize_exe_base(exe_filter) if exe_filter.strip() else ""
    for w in windows:
        if hwnd is not None and int(w.get("hwnd", 0)) == hwnd:
            return w
        if t_low and t_low in str(w.get("title", "")).lower():
            return w
        if e_low and _normalize_exe_base(str(w.get("exe", ""))) == e_low:
            return w
    return None


def window_focus(
    params: Dict[str, Any],
    policy_ctx: Dict[str, Any],
    *,
    _windows_fn: Any = None,
) -> Dict[str, Any]:
    hwnd = _parse_optional_hwnd(params.get("hwnd"))
    title_contains = str(params.get("title_contains") or params.get("title") or "").strip()
    exe_filter = str(params.get("exe") or params.get("process") or "").strip()

    if hwnd is None and not title_contains and not exe_filter:
        raise DesktopError(ERR_BAD_REQUEST, "window.focus requires hwnd, title_contains/title, or exe")

    windows = (_windows_fn or enumerate_visible_windows)()
    target = _match_visible_window(
        windows, hwnd=hwnd, title_contains=title_contains, exe_filter=exe_filter
    )

    if target is None:
        raise DesktopError(ERR_BAD_REQUEST, "no matching visible window found")

    if target.get("is_l3"):
        raise DesktopError(
            ERR_L3_BLOCKED, "cannot focus L3 hard-locked window"
        )
    exe_base = _normalize_exe_base(str(target.get("exe", "")))
    allow_l2_gui = bool(policy_ctx.get("allow_l2_gui"))
    extra_apps = _allowed_extra_apps(policy_ctx)
    if not allow_l2_gui and exe_base in L2_GUI_RESTRICTED_PROCESSES and exe_base not in extra_apps:
        raise DesktopError(
            ERR_POLICY_DENIED,
            f"L1 禁止切换焦点至终端/IDE 窗口 ({exe_base})",
        )

    if sys.platform == "win32":
        user32 = ctypes.windll.user32
        SW_RESTORE = 9
        if user32.IsIconic(int(target["hwnd"])):
            user32.ShowWindow(int(target["hwnd"]), SW_RESTORE)
        user32.SetForegroundWindow(int(target["hwnd"]))

    return {
        "hwnd": target["hwnd"],
        "pid": target["pid"],
        "exe": exe_base,
        "title": target["title"],
    }


def app_launch(
    params: Dict[str, Any],
    policy_ctx: Dict[str, Any],
    *,
    _spawn_fn: Any = None,
) -> Dict[str, Any]:
    exe = str(params.get("exe") or params.get("target") or params.get("app") or "").strip()
    args = [str(a) for a in params.get("args", [])]
    if not exe:
        raise DesktopError(ERR_BAD_REQUEST, "exe is required")

    l3_p, rsn_p = check_l3_process(exe)
    if l3_p:
        raise DesktopError(ERR_L3_BLOCKED, f"L3 application launch blocked ({rsn_p})")
    if "\\" in exe or "/" in exe or ":" in exe:
        l3_path, rsn_path = check_l3_path(exe)
        if l3_path:
            raise DesktopError(ERR_L3_BLOCKED, f"L3 path blocked ({rsn_path})")

    exe_base = _normalize_exe_base(exe)
    allow_l2 = bool(policy_ctx.get("allow_l2_shell") or policy_ctx.get("allow_l2_gui"))
    extra_apps = _allowed_extra_apps(policy_ctx)
    if not allow_l2 and _is_l1_blocked_launcher(exe) and exe_base not in extra_apps:
        raise DesktopError(
            ERR_POLICY_DENIED,
            f"L1 禁止启动终端/IDE/脚本解释器或脚本文件 {exe_base}（需 L2 专项授权）",
        )

    for arg in args:
        if ("\\" in arg or "/" in arg or ":" in arg) and not arg.startswith("-"):
            blk, rsn = check_l3_path(arg)
            if blk:
                raise DesktopError(ERR_L3_BLOCKED, f"L3 path in app args blocked ({rsn})")

    spawn = _spawn_fn if _spawn_fn is not None else subprocess.Popen
    proc = spawn([exe, *args], shell=False)
    return {"exe": exe, "args": args, "pid": getattr(proc, "pid", None)}


def _load_uia() -> Any:
    try:
        import uiautomation as auto  # type: ignore

        return auto
    except ImportError as exc:
        raise DesktopError(
            ERR_UNAVAILABLE,
            "uiautomation 未安装（部署 install_pc_admin.ps1 后即可使用 UIA 控件树）",
            {"import_error": str(exc)},
        )


def _walk_uia_control(
    ctrl: Any, depth: int, max_depth: int, counter: List[int], max_nodes: int
) -> Optional[Dict[str, Any]]:
    if counter[0] >= max_nodes:
        return None
    counter[0] += 1
    try:
        is_pwd = bool(getattr(ctrl, "IsPassword", False))
    except Exception:
        is_pwd = False
    value = ""
    if not is_pwd:
        try:
            vp = ctrl.GetValuePattern()
            if vp is not None:
                value = str(vp.Value or "")[:200]
        except Exception:
            value = ""
    else:
        value = "[REDACTED_PASSWORD]"

    rect_obj = None
    try:
        r = ctrl.BoundingRectangle
        rect_obj = [int(r.left), int(r.top), int(r.right), int(r.bottom)]
    except Exception:
        rect_obj = None

    node: Dict[str, Any] = {
        "name": str(getattr(ctrl, "Name", "") or "")[:120],
        "control_type": str(getattr(ctrl, "ControlTypeName", "") or ""),
        "automation_id": str(getattr(ctrl, "AutomationId", "") or ""),
        "is_password": is_pwd,
        "value": value,
        "rect": rect_obj,
        "children": [],
    }
    if depth < max_depth:
        try:
            for child in ctrl.GetChildren():
                cnode = _walk_uia_control(child, depth + 1, max_depth, counter, max_nodes)
                if cnode is not None:
                    node["children"].append(cnode)
                if counter[0] >= max_nodes:
                    break
        except Exception:
            pass
    return sanitize_uia_node(node)


def _resolve_target_window(
    params: Dict[str, Any],
    policy_ctx: Dict[str, Any],
    *,
    _foreground_fn: Any = None,
    _window_info_fn: Any = None,
    _windows_fn: Any = None,
    _locked_fn: Any = None,
) -> Dict[str, Any]:
    """Resolve explicit ``hwnd`` or ``title``/``title_contains``, or fall back to foreground.

    ALWAYS validates the actual target window against L3 & L1 GUI restrictions
    so background ``hwnd`` can NEVER bypass Anti-TOCTOU / L3 hard-locks!
    """
    explicit_hwnd = _parse_optional_hwnd(params.get("hwnd"))
    title_q = str(params.get("title_contains") or params.get("title") or "").strip()

    if explicit_hwnd is not None:
        return assert_target_window_safe(
            explicit_hwnd,
            policy_ctx,
            _window_info_fn=_window_info_fn,
            _locked_fn=_locked_fn,
        )

    if title_q:
        windows = (_windows_fn or enumerate_visible_windows)()
        matched = _match_visible_window(windows, title_contains=title_q)
        if matched is None:
            raise DesktopError(ERR_BAD_REQUEST, f"no visible window matching title: {title_q}")
        if matched.get("is_l3"):
            raise DesktopError(ERR_L3_BLOCKED, "matching window is L3 hard-locked")
        return assert_target_window_safe(
            int(matched["hwnd"]),
            policy_ctx,
            _window_info_fn=(lambda _h: matched) if _window_info_fn is None else _window_info_fn,
            _locked_fn=_locked_fn,
        )

    return assert_foreground_safe(
        policy_ctx,
        expected_pid=params.get("expected_pid"),
        expected_exe=params.get("expected_exe"),
        _foreground_fn=_foreground_fn,
        _locked_fn=_locked_fn,
    )


def ui_tree(
    params: Dict[str, Any],
    policy_ctx: Dict[str, Any],
    *,
    _foreground_fn: Any = None,
    _window_info_fn: Any = None,
    _windows_fn: Any = None,
    _locked_fn: Any = None,
    _raw_tree_fn: Any = None,
) -> Dict[str, Any]:
    target = _resolve_target_window(
        params,
        policy_ctx,
        _foreground_fn=_foreground_fn,
        _window_info_fn=_window_info_fn,
        _windows_fn=_windows_fn,
        _locked_fn=_locked_fn,
    )
    max_depth = min(max(1, int(params.get("max_depth", 4))), 8)
    max_nodes = min(max(10, int(params.get("max_nodes", 150))), 400)

    if _raw_tree_fn is not None:
        raw_tree = _raw_tree_fn(target, max_depth, max_nodes)
        return {
            "window": {
                "hwnd": target.get("hwnd"),
                "pid": target.get("pid"),
                "exe": os.path.basename(str(target.get("exe", ""))),
                "title": target.get("title", ""),
            },
            "tree": sanitize_uia_node(raw_tree),
        }

    auto = _load_uia()
    ctrl = auto.ControlFromHandle(int(target["hwnd"]))
    tree = _walk_uia_control(ctrl, 0, max_depth, [0], max_nodes)
    return {
        "window": {
            "hwnd": target["hwnd"],
            "pid": target["pid"],
            "exe": os.path.basename(str(target["exe"])),
            "title": target["title"],
        },
        "tree": tree,
    }


def _find_uia_target(auto: Any, hwnd: int, params: Dict[str, Any]) -> Any:
    root = auto.ControlFromHandle(hwnd)
    name = params.get("name")
    automation_id = params.get("automation_id")
    control_type = params.get("control_type")
    kwargs: Dict[str, Any] = {"searchDepth": min(int(params.get("max_depth", 6)), 10)}
    if name:
        kwargs["Name"] = str(name)
    if automation_id:
        kwargs["AutomationId"] = str(automation_id)
    if control_type:
        kwargs["ControlTypeName"] = str(control_type)
    ctrl = root.Control(**kwargs)
    if not ctrl.Exists(1.0, 0.2):
        raise DesktopError(ERR_BAD_REQUEST, f"UIA control not found: {kwargs}")
    return ctrl


def ui_invoke(
    params: Dict[str, Any],
    policy_ctx: Dict[str, Any],
    *,
    _foreground_fn: Any = None,
    _window_info_fn: Any = None,
    _windows_fn: Any = None,
    _locked_fn: Any = None,
) -> Dict[str, Any]:
    target = _resolve_target_window(
        params,
        policy_ctx,
        _foreground_fn=_foreground_fn,
        _window_info_fn=_window_info_fn,
        _windows_fn=_windows_fn,
        _locked_fn=_locked_fn,
    )
    target_hwnd = int(target["hwnd"])
    auto = _load_uia()
    ctrl = _find_uia_target(auto, target_hwnd, params)
    # Re-check Anti-TOCTOU on the actual target HWND immediately before invoking
    assert_target_window_safe(
        target_hwnd,
        policy_ctx,
        _window_info_fn=_window_info_fn,
        _locked_fn=_locked_fn,
    )
    try:
        ctrl.GetInvokePattern().Invoke()
        method_used = "InvokePattern"
    except Exception:
        ctrl.Click()
        method_used = "ClickFallback"
    return {"invoked": True, "method": method_used, "name": getattr(ctrl, "Name", "")}


def ui_set_value(
    params: Dict[str, Any],
    policy_ctx: Dict[str, Any],
    *,
    _foreground_fn: Any = None,
    _window_info_fn: Any = None,
    _windows_fn: Any = None,
    _locked_fn: Any = None,
) -> Dict[str, Any]:
    if "value" not in params:
        raise DesktopError(ERR_BAD_REQUEST, "value is required")
    target = _resolve_target_window(
        params,
        policy_ctx,
        _foreground_fn=_foreground_fn,
        _window_info_fn=_window_info_fn,
        _windows_fn=_windows_fn,
        _locked_fn=_locked_fn,
    )
    target_hwnd = int(target["hwnd"])
    auto = _load_uia()
    ctrl = _find_uia_target(auto, target_hwnd, params)
    if bool(getattr(ctrl, "IsPassword", False)):
        raise DesktopError(ERR_L3_BLOCKED, "refusing to type/set value into password field")
    assert_target_window_safe(
        target_hwnd,
        policy_ctx,
        _window_info_fn=_window_info_fn,
        _locked_fn=_locked_fn,
    )
    val = str(params["value"])
    ctrl.GetValuePattern().SetValue(val)
    return {"set_value": True, "length": len(val)}


def ui_input(
    params: Dict[str, Any],
    policy_ctx: Dict[str, Any],
    *,
    _foreground_fn: Any = None,
    _locked_fn: Any = None,
    _send_fn: Optional[Callable[[str, Dict[str, Any]], Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Send validated mouse/keyboard/Unicode/hotkey input via Win32 SendInput."""
    action = str(params.get("action", "")).strip().lower()
    if action not in (
        "move",
        "click",
        "double_click",
        "right_click",
        "scroll",
        "type_text",
        "hotkey",
        "key",
    ):
        raise DesktopError(ERR_BAD_REQUEST, f"unsupported ui.input action: {action}")

    # Validate hotkeys BEFORE touching the OS
    norm_keys: Optional[List[str]] = None
    if action == "hotkey":
        norm_keys = validate_hotkey(
            params.get("keys") or params.get("hotkey") or [], policy_ctx
        )
    elif action == "key":
        norm_keys = validate_hotkey([str(params.get("key", ""))], policy_ctx)

    # Mandatory Anti-TOCTOU live foreground check right before input
    fg = assert_foreground_safe(
        policy_ctx,
        expected_pid=params.get("expected_pid"),
        expected_exe=params.get("expected_exe"),
        _foreground_fn=_foreground_fn,
        _locked_fn=_locked_fn,
    )

    if _send_fn is not None:
        return _send_fn(action, {"fg": fg, "keys": norm_keys, **params})

    if action in ("move", "click", "double_click", "right_click"):
        x = int(params["x"])
        y = int(params["y"])
        nx, ny = _normalize_screen_coords(x, y)
        base_move = _MOUSEEVENTF_MOVE | _MOUSEEVENTF_ABSOLUTE | _MOUSEEVENTF_VIRTUALDESK
        events = [_make_mouse_input(nx, ny, base_move)]
        if action == "click":
            events.append(_make_mouse_input(nx, ny, base_move | _MOUSEEVENTF_LEFTDOWN))
            events.append(_make_mouse_input(nx, ny, base_move | _MOUSEEVENTF_LEFTUP))
        elif action == "double_click":
            for _ in range(2):
                events.append(_make_mouse_input(nx, ny, base_move | _MOUSEEVENTF_LEFTDOWN))
                events.append(_make_mouse_input(nx, ny, base_move | _MOUSEEVENTF_LEFTUP))
        elif action == "right_click":
            events.append(_make_mouse_input(nx, ny, base_move | _MOUSEEVENTF_RIGHTDOWN))
            events.append(_make_mouse_input(nx, ny, base_move | _MOUSEEVENTF_RIGHTUP))
        _send_inputs(events)
        return {"action": action, "x": x, "y": y}

    if action == "scroll":
        delta = int(params.get("delta", -120))
        if "x" in params and "y" in params:
            nx, ny = _normalize_screen_coords(int(params["x"]), int(params["y"]))
            _send_inputs(
                [
                    _make_mouse_input(
                        nx, ny, _MOUSEEVENTF_MOVE | _MOUSEEVENTF_ABSOLUTE | _MOUSEEVENTF_VIRTUALDESK
                    )
                ]
            )
        _send_inputs([_make_mouse_input(0, 0, _MOUSEEVENTF_WHEEL, mouse_data=delta)])
        return {"action": "scroll", "delta": delta}

    if action == "type_text":
        text = str(params.get("text", ""))
        if len(text) > 4096:
            raise DesktopError(ERR_BAD_REQUEST, "type_text exceeds 4096 char limit")
        units = _send_unicode_text(text)
        return {"action": "type_text", "code_units": units}

    # hotkey or single key
    assert norm_keys is not None
    vks = [_key_to_vk(k) for k in norm_keys]
    downs = [_make_key_input(vk=vk, flags=0) for vk in vks]
    ups = [_make_key_input(vk=vk, flags=_KEYEVENTF_KEYUP) for vk in reversed(vks)]
    _send_inputs(downs + ups)
    return {"action": action, "keys": norm_keys}


def clipboard_get(params: Dict[str, Any], policy_ctx: Dict[str, Any]) -> Dict[str, Any]:
    """Read text from the Windows clipboard (requires explicit L2 allow_clipboard)."""
    if not bool(policy_ctx.get("allow_clipboard")):
        raise DesktopError(
            ERR_POLICY_DENIED,
            "读取剪贴板属于 L2 敏感操作，需经 6 位动态码专项授权（allow_clipboard）",
        )
    if sys.platform != "win32":
        raise DesktopError(ERR_UNAVAILABLE, "clipboard_get requires Windows")

    CF_UNICODETEXT = 13
    user32 = ctypes.windll.user32
    kernel32 = ctypes.windll.kernel32
    kernel32.GlobalLock.argtypes = [wt.HGLOBAL]
    kernel32.GlobalLock.restype = ctypes.c_void_p
    kernel32.GlobalUnlock.argtypes = [wt.HGLOBAL]
    kernel32.GlobalUnlock.restype = wt.BOOL
    user32.GetClipboardData.argtypes = [wt.UINT]
    user32.GetClipboardData.restype = wt.HANDLE

    if not user32.OpenClipboard(0):
        raise DesktopError(ERR_INTERNAL, "OpenClipboard failed")
    try:
        hdata = user32.GetClipboardData(CF_UNICODETEXT)
        if not hdata:
            return {"text": "", "truncated": False}
        ptr = kernel32.GlobalLock(hdata)
        if not ptr:
            return {"text": "", "truncated": False}
        try:
            text = ctypes.wstring_at(ptr)
        finally:
            kernel32.GlobalUnlock(hdata)
    finally:
        user32.CloseClipboard()

    max_chars = 65536
    return {
        "text": text[:max_chars],
        "truncated": len(text) > max_chars,
    }


__all__ = [
    "L2_GUI_RESTRICTED_PROCESSES",
    "L1_BLOCKED_LAUNCH_PROCESSES",
    "L1_BLOCKED_SCRIPT_EXTENSIONS",
    "get_foreground_window_info",
    "assert_foreground_safe",
    "assert_target_window_safe",
    "normalize_hotkey",
    "validate_hotkey",
    "sanitize_uia_node",
    "window_list",
    "window_focus",
    "app_launch",
    "ui_tree",
    "ui_invoke",
    "ui_set_value",
    "ui_input",
    "clipboard_get",
]

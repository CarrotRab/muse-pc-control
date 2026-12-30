"""HD static screenshot capture with DPI awareness, lock-screen detection,
and mandatory L3 window blackout redaction.

NOTE: Strictly static PNG screenshots ONLY — NO video recording is implemented.
"""

from __future__ import annotations

import base64
import ctypes
import ctypes.wintypes as wt
import io
import os
import sys
from typing import Any, Dict, List, Optional, Sequence, Tuple

from PIL import Image, ImageDraw

from . import (
    ERR_BAD_REQUEST,
    ERR_DESKTOP_LOCKED,
    ERR_INTERNAL,
    DesktopError,
    check_l3_process,
    check_l3_window_title,
)
from .fs_tools import validate_safe_path

_dpi_initialized = False


# ---------------------------------------------------------------------------
# DPI awareness & Lock-screen detection
# ---------------------------------------------------------------------------


def ensure_dpi_awareness() -> str:
    """Enable PER_MONITOR_AWARE_V2 so 125%/150% Windows scaling never crops."""
    global _dpi_initialized
    if sys.platform != "win32":
        _dpi_initialized = True
        return "non_windows"
    if _dpi_initialized:
        return "already_initialized"

    # DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = (DPI_AWARENESS_CONTEXT)-4
    try:
        user32 = ctypes.windll.user32
        user32.SetProcessDpiAwarenessContext.argtypes = [ctypes.c_void_p]
        user32.SetProcessDpiAwarenessContext.restype = wt.BOOL
        if user32.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4)):
            _dpi_initialized = True
            return "per_monitor_v2"
    except Exception:
        pass

    try:
        shcore = ctypes.windll.shcore
        if shcore.SetProcessDpiAwareness(2) == 0:
            _dpi_initialized = True
            return "per_monitor_v1"
    except Exception:
        pass

    try:
        ctypes.windll.user32.SetProcessDPIAware()
        _dpi_initialized = True
        return "system_dpi_aware"
    except Exception:
        return "unknown"


def get_system_dpi() -> int:
    """Return current system DPI (e.g. 96=100%, 120=125%, 144=150%)."""
    if sys.platform != "win32":
        return 96
    try:
        user32 = ctypes.windll.user32
        user32.GetDpiForSystem.restype = wt.UINT
        dpi = int(user32.GetDpiForSystem())
        if dpi > 0:
            return dpi
    except Exception:
        pass
    try:
        dc = ctypes.windll.user32.GetDC(0)
        if dc:
            try:
                dpi = int(ctypes.windll.gdi32.GetDeviceCaps(dc, 88))  # LOGPIXELSX
                if dpi > 0:
                    return dpi
            finally:
                ctypes.windll.user32.ReleaseDC(0, dc)
    except Exception:
        pass
    return 96


def is_desktop_locked() -> bool:
    """Detect Windows lock screen / Winlogon / UAC secure desktop."""
    if sys.platform != "win32":
        return False

    user32 = ctypes.windll.user32
    DESKTOP_READOBJECTS = 0x0001
    UOI_NAME = 2

    user32.OpenInputDesktop.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
    user32.OpenInputDesktop.restype = wt.HANDLE
    user32.CloseDesktop.argtypes = [wt.HANDLE]
    user32.CloseDesktop.restype = wt.BOOL
    user32.GetUserObjectInformationW.argtypes = [
        wt.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wt.DWORD,
        ctypes.POINTER(wt.DWORD),
    ]
    user32.GetUserObjectInformationW.restype = wt.BOOL

    hdesk = user32.OpenInputDesktop(0, False, DESKTOP_READOBJECTS)
    if not hdesk:
        return True
    try:
        needed = wt.DWORD(0)
        buf = ctypes.create_unicode_buffer(256)
        ok = user32.GetUserObjectInformationW(
            hdesk, UOI_NAME, buf, ctypes.sizeof(buf), ctypes.byref(needed)
        )
        if not ok:
            return True
        name = buf.value.strip().lower()
        return name != "default"
    finally:
        user32.CloseDesktop(hdesk)


# ---------------------------------------------------------------------------
# Visible window enumeration & L3 classification
# ---------------------------------------------------------------------------


def _query_process_image_path(pid: int) -> str:
    if sys.platform != "win32" or pid <= 0:
        return ""
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    kernel32 = ctypes.windll.kernel32
    kernel32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
    kernel32.OpenProcess.restype = wt.HANDLE
    kernel32.CloseHandle.argtypes = [wt.HANDLE]
    kernel32.CloseHandle.restype = wt.BOOL
    kernel32.QueryFullProcessImageNameW.argtypes = [
        wt.HANDLE,
        wt.DWORD,
        wt.LPWSTR,
        ctypes.POINTER(wt.DWORD),
    ]
    kernel32.QueryFullProcessImageNameW.restype = wt.BOOL

    hproc = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not hproc:
        return ""
    try:
        size = wt.DWORD(1024)
        buf = ctypes.create_unicode_buffer(size.value)
        if kernel32.QueryFullProcessImageNameW(hproc, 0, buf, ctypes.byref(size)):
            return buf.value
        return ""
    finally:
        kernel32.CloseHandle(hproc)


def get_window_info(hwnd: int) -> Dict[str, Any]:
    """Inspect a single HWND for PID, exe path, title, rect, and L3 status."""
    if sys.platform != "win32" or not hwnd:
        return {
            "hwnd": hwnd,
            "pid": 0,
            "exe": "",
            "title": "",
            "rect": (0, 0, 0, 0),
            "is_l3": False,
            "l3_reason": "",
        }

    user32 = ctypes.windll.user32
    pid = wt.DWORD(0)
    user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
    exe = _query_process_image_path(pid.value)

    length = user32.GetWindowTextLengthW(hwnd)
    if length > 0:
        tbuf = ctypes.create_unicode_buffer(length + 1)
        user32.GetWindowTextW(hwnd, tbuf, length + 1)
        title = tbuf.value
    else:
        title = ""

    rect = wt.RECT()
    got_rect = False
    try:
        dwmapi = ctypes.windll.dwmapi
        DWMWA_EXTENDED_FRAME_BOUNDS = 9
        hr = dwmapi.DwmGetWindowAttribute(
            hwnd,
            DWMWA_EXTENDED_FRAME_BOUNDS,
            ctypes.byref(rect),
            ctypes.sizeof(rect),
        )
        if hr == 0:
            got_rect = True
    except Exception:
        pass
    if not got_rect:
        user32.GetWindowRect(hwnd, ctypes.byref(rect))

    l3_proc, reason_proc = check_l3_process(exe)
    l3_title, reason_title = check_l3_window_title(title)
    is_l3 = l3_proc or l3_title
    reason = reason_proc or reason_title

    return {
        "hwnd": int(hwnd),
        "pid": int(pid.value),
        "exe": exe,
        "title": title,
        "rect": (int(rect.left), int(rect.top), int(rect.right), int(rect.bottom)),
        "is_l3": is_l3,
        "l3_reason": reason,
    }


def _is_window_cloaked(hwnd: int) -> bool:
    try:
        dwmapi = ctypes.windll.dwmapi
        DWMWA_CLOAKED = 14
        cloaked = wt.DWORD(0)
        hr = dwmapi.DwmGetWindowAttribute(
            hwnd, DWMWA_CLOAKED, ctypes.byref(cloaked), ctypes.sizeof(cloaked)
        )
        return hr == 0 and cloaked.value != 0
    except Exception:
        return False


def enumerate_visible_windows() -> List[Dict[str, Any]]:
    """Enumerate all visible, non-minimized, non-cloaked top-level windows."""
    if sys.platform != "win32":
        return []

    ensure_dpi_awareness()
    user32 = ctypes.windll.user32
    windows: List[Dict[str, Any]] = []

    WNDENUMPROC = ctypes.WINFUNCTYPE(wt.BOOL, wt.HWND, wt.LPARAM)

    def _cb(hwnd: int, _lparam: int) -> bool:
        if not user32.IsWindowVisible(hwnd) or user32.IsIconic(hwnd):
            return True
        if _is_window_cloaked(hwnd):
            return True
        info = get_window_info(hwnd)
        left, top, right, bottom = info["rect"]
        if (right - left) <= 1 or (bottom - top) <= 1:
            return True
        windows.append(info)
        return True

    user32.EnumWindows(WNDENUMPROC(_cb), 0)
    return windows


# ---------------------------------------------------------------------------
# Pure redaction logic (directly unit-testable with synthetic Pillow images)
# ---------------------------------------------------------------------------


def redact_image_for_windows(
    image: Image.Image,
    monitor_rect: Tuple[int, int, int, int],
    windows: Sequence[Dict[str, Any]],
) -> Tuple[Image.Image, List[Dict[str, Any]]]:
    """Paint solid black boxes over every visible L3 window intersecting ``monitor_rect``.

    Returns ``(redacted_image, redacted_windows_summary)`` where summaries never
    include sensitive L3 window titles.
    """
    mon_left, mon_top, mon_right, mon_bottom = monitor_rect
    img = image.copy()
    draw = ImageDraw.Draw(img)
    redacted: List[Dict[str, Any]] = []

    img_w, img_h = img.size
    mon_w = max(1, mon_right - mon_left)
    mon_h = max(1, mon_bottom - mon_top)
    scale_x = img_w / float(mon_w)
    scale_y = img_h / float(mon_h)

    for win in windows:
        is_l3 = bool(win.get("is_l3", False))
        reason = str(win.get("l3_reason", ""))
        if not is_l3:
            p_blk, p_rsn = check_l3_process(str(win.get("exe", "")))
            t_blk, t_rsn = check_l3_window_title(str(win.get("title", "")))
            is_l3 = p_blk or t_blk
            reason = p_rsn or t_rsn
        if not is_l3:
            continue

        rect = win.get("rect")
        if not rect or len(rect) != 4:
            continue
        w_left, w_top, w_right, w_bottom = (int(rect[0]), int(rect[1]), int(rect[2]), int(rect[3]))

        # Intersect with captured monitor region
        ix1 = max(mon_left, w_left)
        iy1 = max(mon_top, w_top)
        ix2 = min(mon_right, w_right)
        iy2 = min(mon_bottom, w_bottom)
        if ix2 <= ix1 or iy2 <= iy1:
            continue

        px1 = max(0, int(round((ix1 - mon_left) * scale_x)))
        py1 = max(0, int(round((iy1 - mon_top) * scale_y)))
        px2 = min(img_w - 1, int(round((ix2 - mon_left) * scale_x)))
        py2 = min(img_h - 1, int(round((iy2 - mon_top) * scale_y)))
        if px2 <= px1 or py2 <= py1:
            continue

        draw.rectangle([px1, py1, px2, py2], fill=(0, 0, 0))
        redacted.append(
            {
                "exe": os.path.basename(str(win.get("exe", ""))) or "unknown",
                "reason": reason or "l3_window",
                "rect": [px1, py1, px2, py2],
            }
        )

    return img, redacted


# ---------------------------------------------------------------------------
# Monitor enumeration & Capture backends (mss -> Win32 GDI BitBlt fallback)
# ---------------------------------------------------------------------------


def list_monitors() -> List[Tuple[int, int, int, int]]:
    """Return monitor bounding rects, index 0 = primary monitor first."""
    if sys.platform != "win32":
        return [(0, 0, 1920, 1080)]
    ensure_dpi_awareness()
    user32 = ctypes.windll.user32

    class _MONITORINFO(ctypes.Structure):
        _fields_ = [
            ("cbSize", wt.DWORD),
            ("rcMonitor", wt.RECT),
            ("rcWork", wt.RECT),
            ("dwFlags", wt.DWORD),
        ]

    MONITORINFOF_PRIMARY = 1
    primary: List[Tuple[int, int, int, int]] = []
    others: List[Tuple[int, int, int, int]] = []

    MONITORENUMPROC = ctypes.WINFUNCTYPE(
        wt.BOOL, wt.HMONITOR, wt.HDC, ctypes.POINTER(wt.RECT), wt.LPARAM
    )

    def _cb(hmon: int, _hdc: int, _lprect: Any, _lparam: int) -> bool:
        mi = _MONITORINFO()
        mi.cbSize = ctypes.sizeof(_MONITORINFO)
        if user32.GetMonitorInfoW(hmon, ctypes.byref(mi)):
            r = (
                int(mi.rcMonitor.left),
                int(mi.rcMonitor.top),
                int(mi.rcMonitor.right),
                int(mi.rcMonitor.bottom),
            )
            if mi.dwFlags & MONITORINFOF_PRIMARY:
                primary.append(r)
            else:
                others.append(r)
        return True

    user32.EnumDisplayMonitors(0, 0, MONITORENUMPROC(_cb), 0)
    monitors = primary + others
    if not monitors:
        w = user32.GetSystemMetrics(0)
        h = user32.GetSystemMetrics(1)
        monitors = [(0, 0, int(w), int(h))]
    return monitors


def _capture_region_gdi(rect: Tuple[int, int, int, int]) -> Image.Image:
    """Pure-ctypes Win32 GDI BitBlt screen capture."""
    left, top, right, bottom = rect
    width = right - left
    height = bottom - top
    if width <= 0 or height <= 0:
        raise DesktopError(ERR_INTERNAL, f"invalid capture rect: {rect}")

    user32 = ctypes.windll.user32
    gdi32 = ctypes.windll.gdi32
    SRCCOPY = 0x00CC0020
    CAPTUREBLT = 0x40000000
    DIB_RGB_COLORS = 0

    class _BITMAPINFOHEADER(ctypes.Structure):
        _fields_ = [
            ("biSize", wt.DWORD),
            ("biWidth", wt.LONG),
            ("biHeight", wt.LONG),
            ("biPlanes", wt.WORD),
            ("biBitCount", wt.WORD),
            ("biCompression", wt.DWORD),
            ("biSizeImage", wt.DWORD),
            ("biXPelsPerMeter", wt.LONG),
            ("biYPelsPerMeter", wt.LONG),
            ("biClrUsed", wt.DWORD),
            ("biClrImportant", wt.DWORD),
        ]

    class _BITMAPINFO(ctypes.Structure):
        _fields_ = [
            ("bmiHeader", _BITMAPINFOHEADER),
            ("bmiColors", wt.DWORD * 3),
        ]

    hdc_screen = user32.GetDC(0)
    if not hdc_screen:
        raise DesktopError(ERR_INTERNAL, "GetDC(0) failed")
    hdc_mem = None
    hbmp = None
    old_obj = None
    try:
        hdc_mem = gdi32.CreateCompatibleDC(hdc_screen)
        hbmp = gdi32.CreateCompatibleBitmap(hdc_screen, width, height)
        if not hdc_mem or not hbmp:
            raise DesktopError(ERR_INTERNAL, "CreateCompatibleDC/Bitmap failed")
        old_obj = gdi32.SelectObject(hdc_mem, hbmp)
        ok = gdi32.BitBlt(
            hdc_mem, 0, 0, width, height, hdc_screen, left, top, SRCCOPY | CAPTUREBLT
        )
        if not ok:
            raise DesktopError(ERR_INTERNAL, "BitBlt failed")

        bmi = _BITMAPINFO()
        bmi.bmiHeader.biSize = ctypes.sizeof(_BITMAPINFOHEADER)
        bmi.bmiHeader.biWidth = width
        bmi.bmiHeader.biHeight = -height  # top-down DIB
        bmi.bmiHeader.biPlanes = 1
        bmi.bmiHeader.biBitCount = 32
        bmi.bmiHeader.biCompression = 0  # BI_RGB

        buf = ctypes.create_string_buffer(width * height * 4)
        lines = gdi32.GetDIBits(
            hdc_mem, hbmp, 0, height, buf, ctypes.byref(bmi), DIB_RGB_COLORS
        )
        if lines == 0:
            raise DesktopError(ERR_INTERNAL, "GetDIBits failed")
        return Image.frombuffer("RGB", (width, height), buf.raw, "raw", "BGRX", 0, 1).copy()
    finally:
        if old_obj and hdc_mem:
            gdi32.SelectObject(hdc_mem, old_obj)
        if hbmp:
            gdi32.DeleteObject(hbmp)
        if hdc_mem:
            gdi32.DeleteDC(hdc_mem)
        user32.ReleaseDC(0, hdc_screen)


def _capture_monitor(monitor_index: int) -> Tuple[Image.Image, Tuple[int, int, int, int]]:
    """Capture monitor (1=primary, 0=virtual all-monitors, 2+=secondary)."""
    ensure_dpi_awareness()
    monitors = list_monitors()
    if monitor_index == 0:
        left = min(m[0] for m in monitors)
        top = min(m[1] for m in monitors)
        right = max(m[2] for m in monitors)
        bottom = max(m[3] for m in monitors)
        rect = (left, top, right, bottom)
    elif 1 <= monitor_index <= len(monitors):
        rect = monitors[monitor_index - 1]
    else:
        raise DesktopError(
            ERR_BAD_REQUEST,
            f"monitor {monitor_index} out of range (1..{len(monitors)})",
        )

    try:
        import mss  # type: ignore

        with mss.mss() as sct:
            region = {
                "left": rect[0],
                "top": rect[1],
                "width": rect[2] - rect[0],
                "height": rect[3] - rect[1],
            }
            raw = sct.grab(region)
            img = Image.frombytes("RGB", raw.size, raw.bgra, "raw", "BGRX")
            return img, rect
    except ImportError:
        return _capture_region_gdi(rect), rect


# ---------------------------------------------------------------------------
# Public tool handler: ui.screenshot
# ---------------------------------------------------------------------------


def ui_screenshot(
    params: Dict[str, Any],
    policy_ctx: Dict[str, Any],
    *,
    _capture_fn: Any = None,
    _windows_fn: Any = None,
    _locked_fn: Any = None,
) -> Dict[str, Any]:
    """Capture a static HD screenshot with mandatory L3 blackout redaction."""
    ensure_dpi_awareness()

    locked_check = _locked_fn if _locked_fn is not None else is_desktop_locked
    if locked_check():
        raise DesktopError(
            ERR_DESKTOP_LOCKED,
            "桌面当前已锁屏或处于 UAC 安全桌面，无法截屏（请通过手机 UU远程 解锁后再试）",
        )

    monitor = int(params.get("monitor", 1))
    max_width = params.get("max_width")
    save_path_raw = params.get("save_path")
    include_base64 = bool(params.get("include_base64", True))

    capture_fn = _capture_fn if _capture_fn is not None else _capture_monitor
    windows_fn = _windows_fn if _windows_fn is not None else enumerate_visible_windows

    img, mon_rect = capture_fn(monitor)
    windows = windows_fn()

    # ALWAYS redact L3 windows BEFORE resizing, saving, or encoding!
    redacted_img, redacted_windows = redact_image_for_windows(img, mon_rect, windows)

    if max_width is not None:
        mw = int(max_width)
        if mw > 0 and redacted_img.width > mw:
            ratio = mw / float(redacted_img.width)
            new_h = max(1, int(round(redacted_img.height * ratio)))
            redacted_img = redacted_img.resize((mw, new_h), Image.Resampling.LANCZOS)

    buf = io.BytesIO()
    redacted_img.save(buf, format="PNG", optimize=True)
    png_bytes = buf.getvalue()

    saved_path: Optional[str] = None
    if save_path_raw:
        saved_path = validate_safe_path(
            str(save_path_raw), policy_ctx, allow_nonexistent=True
        )
        parent = os.path.dirname(saved_path)
        if parent and not os.path.exists(parent):
            os.makedirs(parent, exist_ok=True)
        with open(saved_path, "wb") as f:
            f.write(png_bytes)

    dpi = get_system_dpi()
    result: Dict[str, Any] = {
        "width": redacted_img.width,
        "height": redacted_img.height,
        "monitor": monitor,
        "monitor_rect": list(mon_rect),
        "dpi": dpi,
        "scale_percent": int(round(dpi * 100.0 / 96.0)),
        "format": "png",
        "byte_size": len(png_bytes),
        "saved_path": saved_path,
        "redacted_windows": redacted_windows,
    }
    if include_base64:
        result["png_base64"] = base64.b64encode(png_bytes).decode("ascii")
    return result


__all__ = [
    "ensure_dpi_awareness",
    "get_system_dpi",
    "is_desktop_locked",
    "get_window_info",
    "enumerate_visible_windows",
    "redact_image_for_windows",
    "list_monitors",
    "ui_screenshot",
]

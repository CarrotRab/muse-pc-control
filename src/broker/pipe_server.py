"""Windows Named Pipe server (Plane 1 <-> Plane 2) with SDDL ACL, FIRST_PIPE_INSTANCE,
and Win32 OVERLAPPED duplex I/O.

Pure Python standard library + ctypes Win32 APIs (zero pywin32 dependency).
Uses FILE_FLAG_OVERLAPPED so concurrent ReadFile and WriteFile on the same
full-duplex pipe handle NEVER serialize/deadlock, and stop() wakes instantly.
"""

from __future__ import annotations

import ctypes
import json
import sys
import threading
import uuid
from abc import ABC, abstractmethod
from typing import Any, Callable, Dict, Optional, Tuple

from src.common.protocol import (
    DEFAULT_PIPE_NAME,
    ERR_DESKTOP_OFFLINE,
    ERR_INTERNAL,
    ERR_TIMEOUT,
    make_error,
    make_pipe_req,
)


class DesktopTransport(ABC):
    """Abstract transport interface between MuseBroker and Session-1 muse-desktopd."""

    @abstractmethod
    def is_connected(self) -> bool:
        raise NotImplementedError

    @abstractmethod
    def request(
        self,
        method: str,
        params: Dict[str, Any],
        policy_ctx: Dict[str, Any],
        timeout: float = 180.0,
    ) -> Tuple[bool, Any, Optional[Dict[str, Any]]]:
        """Send an authorized request to desktopd and return (ok, result, error)."""
        raise NotImplementedError


# ---------------------------------------------------------------------------
# Win32 Named Pipe Server (Windows-native via ctypes + FILE_FLAG_OVERLAPPED)
# ---------------------------------------------------------------------------
if sys.platform == "win32":
    from ctypes import wintypes

    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    PIPE_ACCESS_DUPLEX = 0x00000003
    FILE_FLAG_OVERLAPPED = 0x40000000
    FILE_FLAG_FIRST_PIPE_INSTANCE = 0x00080000
    PIPE_TYPE_BYTE = 0x00000000
    PIPE_READMODE_BYTE = 0x00000000
    PIPE_WAIT = 0x00000000
    PIPE_REJECT_REMOTE_CLIENTS = 0x00000008
    ERROR_PIPE_CONNECTED = 535
    ERROR_IO_PENDING = 997
    WAIT_OBJECT_0 = 0x00000000
    WAIT_TIMEOUT = 0x00000102
    INFINITE = 0xFFFFFFFF
    SDDL_REVISION_1 = 1
    TOKEN_QUERY = 0x0008
    TokenUser = 1

    class SECURITY_ATTRIBUTES(ctypes.Structure):
        _fields_ = [
            ("nLength", wintypes.DWORD),
            ("lpSecurityDescriptor", ctypes.c_void_p),
            ("bInheritHandle", wintypes.BOOL),
        ]

    class SID_AND_ATTRIBUTES(ctypes.Structure):
        _fields_ = [
            ("Sid", ctypes.c_void_p),
            ("Attributes", wintypes.DWORD),
        ]

    class OVERLAPPED(ctypes.Structure):
        _fields_ = [
            ("Internal", ctypes.c_size_t),
            ("InternalHigh", ctypes.c_size_t),
            ("Offset", wintypes.DWORD),
            ("OffsetHigh", wintypes.DWORD),
            ("hEvent", ctypes.c_void_p),
        ]

    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

    _kernel32.CreateNamedPipeW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(SECURITY_ATTRIBUTES),
    ]
    _kernel32.CreateNamedPipeW.restype = ctypes.c_void_p

    _kernel32.ConnectNamedPipe.argtypes = [ctypes.c_void_p, ctypes.POINTER(OVERLAPPED)]
    _kernel32.ConnectNamedPipe.restype = wintypes.BOOL

    _kernel32.DisconnectNamedPipe.argtypes = [ctypes.c_void_p]
    _kernel32.DisconnectNamedPipe.restype = wintypes.BOOL

    _kernel32.ReadFile.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(OVERLAPPED),
    ]
    _kernel32.ReadFile.restype = wintypes.BOOL

    _kernel32.WriteFile.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(OVERLAPPED),
    ]
    _kernel32.WriteFile.restype = wintypes.BOOL

    _kernel32.GetOverlappedResult.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(OVERLAPPED),
        ctypes.POINTER(wintypes.DWORD),
        wintypes.BOOL,
    ]
    _kernel32.GetOverlappedResult.restype = wintypes.BOOL

    _kernel32.CancelIoEx.argtypes = [ctypes.c_void_p, ctypes.POINTER(OVERLAPPED)]
    _kernel32.CancelIoEx.restype = wintypes.BOOL

    _kernel32.CreateEventW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR]
    _kernel32.CreateEventW.restype = ctypes.c_void_p

    _kernel32.SetEvent.argtypes = [ctypes.c_void_p]
    _kernel32.SetEvent.restype = wintypes.BOOL

    _kernel32.ResetEvent.argtypes = [ctypes.c_void_p]
    _kernel32.ResetEvent.restype = wintypes.BOOL

    _kernel32.WaitForMultipleObjects.argtypes = [
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
        wintypes.BOOL,
        wintypes.DWORD,
    ]
    _kernel32.WaitForMultipleObjects.restype = wintypes.DWORD

    _kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    _kernel32.CloseHandle.restype = wintypes.BOOL

    _kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    _kernel32.LocalFree.restype = ctypes.c_void_p

    _kernel32.GetCurrentProcess.argtypes = []
    _kernel32.GetCurrentProcess.restype = ctypes.c_void_p

    _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(wintypes.ULONG),
    ]
    _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL

    _advapi32.LookupAccountNameW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.DWORD),
        wintypes.LPWSTR,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(wintypes.DWORD),
    ]
    _advapi32.LookupAccountNameW.restype = wintypes.BOOL

    _advapi32.ConvertSidToStringSidW.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    _advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL

    _advapi32.OpenProcessToken.argtypes = [
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    _advapi32.OpenProcessToken.restype = wintypes.BOOL

    _advapi32.GetTokenInformation.argtypes = [
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    _advapi32.GetTokenInformation.restype = wintypes.BOOL


def lookup_account_sid_string(account_name: str) -> Optional[str]:
    """Resolve a Windows account name (e.g. 'alice' or 'NT SERVICE\\MuseBroker') to its SID string."""
    if sys.platform != "win32" or not account_name:
        return None
    cb_sid = wintypes.DWORD(0)
    cch_domain = wintypes.DWORD(0)
    pe_use = wintypes.DWORD(0)
    _advapi32.LookupAccountNameW(None, account_name, None, ctypes.byref(cb_sid), None, ctypes.byref(cch_domain), ctypes.byref(pe_use))
    if cb_sid.value == 0:
        return None
    sid_buf = ctypes.create_string_buffer(cb_sid.value)
    dom_buf = ctypes.create_unicode_buffer(max(1, cch_domain.value))
    ok = _advapi32.LookupAccountNameW(
        None,
        account_name,
        sid_buf,
        ctypes.byref(cb_sid),
        dom_buf,
        ctypes.byref(cch_domain),
        ctypes.byref(pe_use),
    )
    if not ok:
        return None
    str_sid_ptr = ctypes.c_void_p()
    if not _advapi32.ConvertSidToStringSidW(sid_buf, ctypes.byref(str_sid_ptr)):
        return None
    try:
        return ctypes.wstring_at(str_sid_ptr.value)
    finally:
        _kernel32.LocalFree(str_sid_ptr)


def current_process_sid_string() -> Optional[str]:
    """Return the SID string of the user/service running the current process."""
    if sys.platform != "win32":
        return None
    token = ctypes.c_void_p()
    if not _advapi32.OpenProcessToken(_kernel32.GetCurrentProcess(), TOKEN_QUERY, ctypes.byref(token)):
        return None
    try:
        needed = wintypes.DWORD(0)
        _advapi32.GetTokenInformation(token, TokenUser, None, 0, ctypes.byref(needed))
        if needed.value == 0:
            return None
        buf = ctypes.create_string_buffer(needed.value)
        if not _advapi32.GetTokenInformation(token, TokenUser, buf, needed.value, ctypes.byref(needed)):
            return None
        tu = SID_AND_ATTRIBUTES.from_buffer(buf)
        str_sid_ptr = ctypes.c_void_p()
        if not _advapi32.ConvertSidToStringSidW(tu.Sid, ctypes.byref(str_sid_ptr)):
            return None
        try:
            return ctypes.wstring_at(str_sid_ptr.value)
        finally:
            _kernel32.LocalFree(str_sid_ptr)
    finally:
        _kernel32.CloseHandle(token)


def build_pipe_sddl(
    *,
    owner_sid: str = "",
    owner_username: str = "",
    service_account: str = r"NT SERVICE\MuseBroker",
) -> str:
    """Build a protected Windows SDDL restricting the Named Pipe to SYSTEM, Admins,
    NT SERVICE\\MuseBroker, and the interactive owner account.
    """
    aces = ["(A;;GA;;;SY)", "(A;;GA;;;BA)"]
    seen_sids = {"SY", "BA"}

    svc_sid = lookup_account_sid_string(service_account)
    if svc_sid and svc_sid not in seen_sids:
        aces.append(f"(A;;GA;;;{svc_sid})")
        seen_sids.add(svc_sid)

    cur_sid = current_process_sid_string()
    if cur_sid and cur_sid not in seen_sids:
        aces.append(f"(A;;GA;;;{cur_sid})")
        seen_sids.add(cur_sid)

    resolved_owner = owner_sid.strip() if owner_sid else (lookup_account_sid_string(owner_username) or "")
    if resolved_owner and resolved_owner not in seen_sids:
        aces.append(f"(A;;GRGW;;;{resolved_owner})")
        seen_sids.add(resolved_owner)

    return "D:P" + "".join(aces)


class WindowsNamedPipeServer(DesktopTransport):
    """Single-instance hardened Windows Named Pipe server (OVERLAPPED duplex I/O)."""

    def __init__(
        self,
        pipe_name: str = DEFAULT_PIPE_NAME,
        *,
        owner_sid: str = "",
        owner_username: str = "",
        service_account: str = r"NT SERVICE\MuseBroker",
        on_lockdown: Optional[Callable[[str], None]] = None,
        on_owner_command: Optional[Callable[[str, Dict[str, Any]], Dict[str, Any]]] = None,
    ) -> None:
        self._pipe_name = pipe_name
        self._sddl = build_pipe_sddl(
            owner_sid=owner_sid,
            owner_username=owner_username,
            service_account=service_account,
        )
        self._on_lockdown = on_lockdown
        self._on_owner_command = on_owner_command

        self._stop_event = threading.Event()
        self._win_stop_event: Optional[int] = None
        self._thread: Optional[threading.Thread] = None
        self._conn_lock = threading.Lock()
        self._write_lock = threading.Lock()
        self._active_handle: Optional[int] = None
        self._connected = False

        self._pending_lock = threading.Lock()
        self._pending: Dict[str, Tuple[threading.Event, Dict[str, Any]]] = {}

    @property
    def sddl(self) -> str:
        return self._sddl

    @property
    def pipe_name(self) -> str:
        return self._pipe_name

    def is_connected(self) -> bool:
        with self._conn_lock:
            return self._connected and self._active_handle is not None

    def start(self) -> None:
        if sys.platform != "win32":
            raise RuntimeError("WindowsNamedPipeServer is only supported on Windows")
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        ev = _kernel32.CreateEventW(None, True, False, None)
        if not ev:
            raise OSError(f"CreateEventW failed: {ctypes.get_last_error()}")
        self._win_stop_event = int(ev)
        self._thread = threading.Thread(target=self._serve_loop, name="MusePipeServer", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if sys.platform == "win32" and self._win_stop_event:
            _kernel32.SetEvent(self._win_stop_event)
        with self._conn_lock:
            if self._active_handle is not None:
                try:
                    _kernel32.CancelIoEx(self._active_handle, None)
                except Exception:
                    pass
        if self._thread is not None:
            self._thread.join(timeout=3.0)
        if sys.platform == "win32" and self._win_stop_event:
            _kernel32.CloseHandle(self._win_stop_event)
            self._win_stop_event = None
        self._fail_all_pending(make_error(ERR_DESKTOP_OFFLINE, "Broker 管道服务已停止"))

    def _create_pipe_instance(self) -> int:
        sd_ptr = ctypes.c_void_p()
        ok = _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            self._sddl,
            SDDL_REVISION_1,
            ctypes.byref(sd_ptr),
            None,
        )
        if not ok:
            raise OSError(f"ConvertStringSecurityDescriptorToSecurityDescriptorW failed: {ctypes.get_last_error()}")
        try:
            sa = SECURITY_ATTRIBUTES()
            sa.nLength = ctypes.sizeof(SECURITY_ATTRIBUTES)
            sa.lpSecurityDescriptor = sd_ptr
            sa.bInheritHandle = False

            handle = _kernel32.CreateNamedPipeW(
                self._pipe_name,
                PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,  # nMaxInstances = 1 (single trusted desktopd)
                65536,
                65536,
                5000,
                ctypes.byref(sa),
            )
            if not handle or handle == INVALID_HANDLE_VALUE:
                err = ctypes.get_last_error()
                raise OSError(f"CreateNamedPipeW({self._pipe_name}) failed: WinError {err}")
            return int(handle)
        finally:
            _kernel32.LocalFree(sd_ptr)

    def _wait_overlapped(self, handle: int, ov: OVERLAPPED, io_event: int, timeout_ms: int = INFINITE) -> Tuple[bool, int]:
        """Wait for an OVERLAPPED operation or the server stop event."""
        handles = (ctypes.c_void_p * 2)(io_event, self._win_stop_event or io_event)
        count = 2 if self._win_stop_event else 1
        res = _kernel32.WaitForMultipleObjects(count, handles, False, timeout_ms)
        if res == WAIT_OBJECT_0:
            transferred = wintypes.DWORD(0)
            ok = _kernel32.GetOverlappedResult(handle, ctypes.byref(ov), ctypes.byref(transferred), False)
            return bool(ok), int(transferred.value)
        # Stopped or timed out: cancel pending I/O cleanly before releasing OVERLAPPED!
        _kernel32.CancelIoEx(handle, ctypes.byref(ov))
        transferred = wintypes.DWORD(0)
        _kernel32.GetOverlappedResult(handle, ctypes.byref(ov), ctypes.byref(transferred), True)
        return False, 0

    def _serve_loop(self) -> None:
        io_event = _kernel32.CreateEventW(None, True, False, None)
        if not io_event:
            return
        try:
            while not self._stop_event.is_set():
                handle: Optional[int] = None
                try:
                    handle = self._create_pipe_instance()
                    _kernel32.ResetEvent(io_event)
                    ov = OVERLAPPED()
                    ov.hEvent = io_event
                    connected = _kernel32.ConnectNamedPipe(handle, ctypes.byref(ov))
                    if not connected:
                        err = ctypes.get_last_error()
                        if err == ERROR_IO_PENDING:
                            ok_wait, _ = self._wait_overlapped(handle, ov, int(io_event))
                            if not ok_wait or self._stop_event.is_set():
                                continue
                        elif err != ERROR_PIPE_CONNECTED:
                            continue

                    if self._stop_event.is_set():
                        break

                    with self._conn_lock:
                        self._active_handle = handle
                        self._connected = True

                    self._read_loop(handle, int(io_event))
                except Exception:
                    if self._stop_event.is_set():
                        break
                    self._stop_event.wait(0.25)
                finally:
                    with self._conn_lock:
                        if handle is not None and self._active_handle == handle:
                            self._active_handle = None
                            self._connected = False
                    if handle is not None:
                        try:
                            _kernel32.DisconnectNamedPipe(handle)
                            _kernel32.CloseHandle(handle)
                        except Exception:
                            pass
                    self._fail_all_pending(make_error(ERR_DESKTOP_OFFLINE, "桌面小助手已断开连接"))
        finally:
            _kernel32.CloseHandle(io_event)

    def _read_loop(self, handle: int, io_event: int) -> None:
        buf = ctypes.create_string_buffer(65536)
        pending_bytes = b""

        while not self._stop_event.is_set():
            _kernel32.ResetEvent(io_event)
            ov = OVERLAPPED()
            ov.hEvent = io_event
            bytes_read = wintypes.DWORD(0)

            ok = _kernel32.ReadFile(handle, buf, 65536, ctypes.byref(bytes_read), ctypes.byref(ov))
            if not ok:
                err = ctypes.get_last_error()
                if err == ERROR_IO_PENDING:
                    ok_wait, n = self._wait_overlapped(handle, ov, io_event)
                    if not ok_wait or n == 0:
                        break
                    chunk = buf.raw[:n]
                else:
                    break
            else:
                if bytes_read.value == 0:
                    break
                chunk = buf.raw[: bytes_read.value]

            pending_bytes += chunk
            while b"\n" in pending_bytes:
                line, pending_bytes = pending_bytes.split(b"\n", 1)
                raw = line.strip()
                if not raw:
                    continue
                self._handle_frame(raw)

    def _write_overlapped(self, handle: int, payload: bytes, timeout_ms: int = 10000) -> None:
        w_event = _kernel32.CreateEventW(None, True, False, None)
        if not w_event:
            raise OSError(f"CreateEventW(write) failed: {ctypes.get_last_error()}")
        try:
            view = payload
            while view:
                _kernel32.ResetEvent(w_event)
                ov = OVERLAPPED()
                ov.hEvent = w_event
                written = wintypes.DWORD(0)
                ok = _kernel32.WriteFile(handle, view, len(view), ctypes.byref(written), ctypes.byref(ov))
                if not ok:
                    err = ctypes.get_last_error()
                    if err == ERROR_IO_PENDING:
                        ok_wait, n = self._wait_overlapped(handle, ov, int(w_event), timeout_ms=timeout_ms)
                        if not ok_wait or n <= 0:
                            raise OSError("Overlapped WriteFile failed or timed out")
                        view = view[n:]
                    else:
                        raise OSError(f"WriteFile failed: WinError {err}")
                else:
                    if written.value <= 0:
                        raise OSError("WriteFile wrote 0 bytes")
                    view = view[written.value :]
        finally:
            _kernel32.CloseHandle(w_event)

    def _handle_frame(self, raw_line: bytes) -> None:
        try:
            frame = json.loads(raw_line.decode("utf-8"))
        except Exception:
            return
        if not isinstance(frame, dict):
            return

        ftype = frame.get("type")
        if ftype == "event":
            event_name = frame.get("event")
            if event_name == "lockdown" and self._on_lockdown is not None:
                reason = str(frame.get("reason") or "desktopd_lockdown")
                try:
                    self._on_lockdown(reason)
                except Exception:
                    pass
            return

        if ftype == "owner_req":
            cmd_id = str(frame.get("id") or "")
            action = str(frame.get("action") or "")
            params = frame.get("params") if isinstance(frame.get("params"), dict) else {}
            threading.Thread(
                target=self._dispatch_owner_req,
                args=(cmd_id, action, params),
                name=f"MuseOwnerReq-{cmd_id[:8]}",
                daemon=True,
            ).start()
            return

        if ftype == "res":
            req_id = str(frame.get("id") or "")
            with self._pending_lock:
                slot = self._pending.pop(req_id, None)
            if slot is not None:
                evt, holder = slot
                holder["frame"] = frame
                evt.set()

    def _dispatch_owner_req(self, cmd_id: str, action: str, params: Dict[str, Any]) -> None:
        """Execute an owner dashboard command off the reader thread and write owner_res."""
        if self._on_owner_command is None:
            out_frame: Dict[str, Any] = {
                "type": "owner_res",
                "id": cmd_id,
                "ok": False,
                "result": None,
                "error": make_error(ERR_INTERNAL, "Broker 未注册控制台处理回调"),
            }
        else:
            try:
                resp = self._on_owner_command(action, params)
                if isinstance(resp, dict) and "ok" in resp:
                    out_frame = {
                        "type": "owner_res",
                        "id": cmd_id,
                        "ok": bool(resp.get("ok")),
                        "result": resp.get("result"),
                        "error": resp.get("error"),
                    }
                else:
                    out_frame = {
                        "type": "owner_res",
                        "id": cmd_id,
                        "ok": True,
                        "result": resp,
                        "error": None,
                    }
            except Exception as exc:
                out_frame = {
                    "type": "owner_res",
                    "id": cmd_id,
                    "ok": False,
                    "result": None,
                    "error": make_error(ERR_INTERNAL, f"控制台指令执行异常: {exc}"),
                }

        payload = (json.dumps(out_frame, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
        with self._conn_lock:
            handle = self._active_handle
            connected = self._connected
        if not connected or handle is None:
            return
        try:
            with self._write_lock:
                self._write_overlapped(handle, payload)
        except Exception:
            pass

    def _fail_all_pending(self, error: Dict[str, Any]) -> None:
        with self._pending_lock:
            items = list(self._pending.items())
            self._pending.clear()
        for req_id, (evt, holder) in items:
            holder["frame"] = {"type": "res", "id": req_id, "ok": False, "result": None, "error": error}
            evt.set()

    def request(
        self,
        method: str,
        params: Dict[str, Any],
        policy_ctx: Dict[str, Any],
        timeout: float = 180.0,
    ) -> Tuple[bool, Any, Optional[Dict[str, Any]]]:
        with self._conn_lock:
            handle = self._active_handle
            connected = self._connected
        if not connected or handle is None:
            return False, None, make_error(ERR_DESKTOP_OFFLINE, "桌面小助手 (muse-desktopd) 未连接，请确认电脑已登录且托盘程序运行中")

        req_id = uuid.uuid4().hex
        frame = make_pipe_req(req_id=req_id, method=method, params=params, policy_ctx=policy_ctx)
        payload = (json.dumps(frame, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")

        evt = threading.Event()
        holder: Dict[str, Any] = {}
        with self._pending_lock:
            self._pending[req_id] = (evt, holder)

        try:
            with self._write_lock:
                self._write_overlapped(handle, payload)
        except Exception as exc:
            with self._pending_lock:
                self._pending.pop(req_id, None)
            return False, None, make_error(ERR_DESKTOP_OFFLINE, f"发送请求到桌面小助手失败: {exc}")

        if not evt.wait(timeout=timeout):
            with self._pending_lock:
                self._pending.pop(req_id, None)
            return False, None, make_error(ERR_TIMEOUT, f"桌面操作超时（>{int(timeout)}s）")

        res = holder.get("frame") or {}
        if res.get("ok"):
            return True, res.get("result"), None
        err = res.get("error")
        if not isinstance(err, dict):
            err = make_error(ERR_INTERNAL, "桌面小助手返回了未知错误")
        return False, None, err

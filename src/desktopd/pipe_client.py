"""Persistent reconnecting Named Pipe client for ``muse-desktopd``.

Wire framing: newline-delimited UTF-8 JSON frames.
- Broker -> desktopd request:
  ``{"type":"req","id":...,"method":...,"params":...,"policy_ctx":...}``
- desktopd -> Broker response:
  ``{"type":"res","id":...,"ok":true|false,"result":...,"error":...}``
- desktopd -> Broker unsolicited event (lockdown / heartbeat / ready):
  ``{"type":"event","event":"lockdown","reason":"tray_red_button"}``

Uses Win32 ``CreateFileW`` with ``FILE_FLAG_OVERLAPPED`` via ``ctypes`` so
concurrent reads and emergency lockdown writes never deadlock, and exposes
a clean ``PipeTransport`` interface for deterministic unit tests.
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import json
import logging
import queue
import sys
import threading
import time
import uuid
from typing import Any, Callable, Dict, Optional, Tuple

from . import (
    ERR_BAD_REQUEST,
    ERR_DESKTOP_OFFLINE,
    ERR_INTERNAL,
    ERR_TIMEOUT,
    PIPE_NAME,
    PROTOCOL_VERSION,
    DesktopError,
)

logger = logging.getLogger("muse.desktopd.pipe")

MAX_FRAME_BYTES = 16 * 1024 * 1024  # 16 MiB (accommodates HD PNG base64)

RequestHandler = Callable[
    [str, Dict[str, Any], Dict[str, Any]],
    Any,
]


class PipeTransportError(OSError):
    """Raised when the underlying pipe connection fails or closes."""


class PipeTransport:
    """Abstract newline-delimited JSON transport."""

    def connect(self, timeout: float = 2.0) -> None:
        raise NotImplementedError

    def read_frame(self, timeout: Optional[float] = None) -> Optional[Dict[str, Any]]:
        raise NotImplementedError

    def write_frame(self, frame: Dict[str, Any]) -> None:
        raise NotImplementedError

    def close(self) -> None:
        raise NotImplementedError

    @property
    def is_connected(self) -> bool:
        raise NotImplementedError


class InMemoryPipeTransport(PipeTransport):
    """Bidirectional in-memory transport for unit testing without Admin/Win32."""

    def __init__(self) -> None:
        self.inbound: "queue.Queue[Optional[bytes]]" = queue.Queue()
        self.outbound: "queue.Queue[bytes]" = queue.Queue()
        self._connected = False
        self._closed = False
        self._write_lock = threading.Lock()

    def connect(self, timeout: float = 2.0) -> None:
        self._closed = False
        self._connected = True

    def push_server_frame(self, frame: Dict[str, Any]) -> None:
        raw = (json.dumps(frame, ensure_ascii=False) + "\n").encode("utf-8")
        self.inbound.put(raw)

    def push_eof(self) -> None:
        self.inbound.put(None)

    def pop_client_frame(self, timeout: float = 2.0) -> Dict[str, Any]:
        raw = self.outbound.get(timeout=timeout)
        return json.loads(raw.decode("utf-8"))

    def read_frame(self, timeout: Optional[float] = None) -> Optional[Dict[str, Any]]:
        if not self._connected:
            raise PipeTransportError("not connected")
        try:
            raw = self.inbound.get(timeout=timeout)
        except queue.Empty:
            return None
        if raw is None:
            self._connected = False
            raise PipeTransportError("pipe closed by peer")
        return json.loads(raw.decode("utf-8"))

    def write_frame(self, frame: Dict[str, Any]) -> None:
        if not self._connected:
            raise PipeTransportError("not connected")
        raw = (json.dumps(frame, ensure_ascii=False) + "\n").encode("utf-8")
        if len(raw) > MAX_FRAME_BYTES:
            raise PipeTransportError("frame exceeds MAX_FRAME_BYTES")
        with self._write_lock:
            self.outbound.put(raw)

    def close(self) -> None:
        self._connected = False
        self._closed = True
        self.inbound.put(None)

    @property
    def is_connected(self) -> bool:
        return self._connected


# ---------------------------------------------------------------------------
# Pure-ctypes Win32 Overlapped Named Pipe client
# ---------------------------------------------------------------------------

if sys.platform == "win32":
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    _GENERIC_READ = 0x80000000
    _GENERIC_WRITE = 0x40000000
    _OPEN_EXISTING = 3
    _FILE_FLAG_OVERLAPPED = 0x40000000
    _SECURITY_SQOS_PRESENT = 0x00100000
    _SECURITY_IDENTIFICATION = 0x00010000  # Do not grant server impersonation rights
    _INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    _ERROR_IO_PENDING = 997
    _ERROR_PIPE_BUSY = 231
    _ERROR_BROKEN_PIPE = 109
    _WAIT_OBJECT_0 = 0
    _WAIT_TIMEOUT = 0x00000102
    _INFINITE = 0xFFFFFFFF

    class _OVERLAPPED(ctypes.Structure):
        _fields_ = [
            ("Internal", ctypes.c_void_p),
            ("InternalHigh", ctypes.c_void_p),
            ("Offset", wt.DWORD),
            ("OffsetHigh", wt.DWORD),
            ("hEvent", wt.HANDLE),
        ]

    _kernel32.CreateFileW.argtypes = [
        wt.LPCWSTR,
        wt.DWORD,
        wt.DWORD,
        ctypes.c_void_p,
        wt.DWORD,
        wt.DWORD,
        wt.HANDLE,
    ]
    _kernel32.CreateFileW.restype = wt.HANDLE

    _kernel32.WaitNamedPipeW.argtypes = [wt.LPCWSTR, wt.DWORD]
    _kernel32.WaitNamedPipeW.restype = wt.BOOL

    _kernel32.CreateEventW.argtypes = [ctypes.c_void_p, wt.BOOL, wt.BOOL, wt.LPCWSTR]
    _kernel32.CreateEventW.restype = wt.HANDLE

    _kernel32.ResetEvent.argtypes = [wt.HANDLE]
    _kernel32.ResetEvent.restype = wt.BOOL

    _kernel32.ReadFile.argtypes = [
        wt.HANDLE,
        ctypes.c_void_p,
        wt.DWORD,
        ctypes.POINTER(wt.DWORD),
        ctypes.POINTER(_OVERLAPPED),
    ]
    _kernel32.ReadFile.restype = wt.BOOL

    _kernel32.WriteFile.argtypes = [
        wt.HANDLE,
        ctypes.c_void_p,
        wt.DWORD,
        ctypes.POINTER(wt.DWORD),
        ctypes.POINTER(_OVERLAPPED),
    ]
    _kernel32.WriteFile.restype = wt.BOOL

    _kernel32.GetOverlappedResult.argtypes = [
        wt.HANDLE,
        ctypes.POINTER(_OVERLAPPED),
        ctypes.POINTER(wt.DWORD),
        wt.BOOL,
    ]
    _kernel32.GetOverlappedResult.restype = wt.BOOL

    _kernel32.WaitForSingleObject.argtypes = [wt.HANDLE, wt.DWORD]
    _kernel32.WaitForSingleObject.restype = wt.DWORD

    _kernel32.CancelIoEx.argtypes = [wt.HANDLE, ctypes.POINTER(_OVERLAPPED)]
    _kernel32.CancelIoEx.restype = wt.BOOL

    _kernel32.CloseHandle.argtypes = [wt.HANDLE]
    _kernel32.CloseHandle.restype = wt.BOOL


class Win32NamedPipeTransport(PipeTransport):
    """Overlapped Win32 Named Pipe transport using pure ``ctypes``."""

    def __init__(self, pipe_name: str = PIPE_NAME) -> None:
        self.pipe_name = pipe_name
        self._handle: Optional[int] = None
        self._read_event: Optional[int] = None
        self._write_event: Optional[int] = None
        self._write_lock = threading.Lock()
        self._buffer = bytearray()

    @property
    def is_connected(self) -> bool:
        return self._handle is not None

    def connect(self, timeout: float = 2.0) -> None:
        if sys.platform != "win32":
            raise PipeTransportError("Win32NamedPipeTransport requires Windows")
        self.close()
        deadline = time.monotonic() + max(timeout, 0.1)
        flags = _FILE_FLAG_OVERLAPPED | _SECURITY_SQOS_PRESENT | _SECURITY_IDENTIFICATION

        while True:
            handle = _kernel32.CreateFileW(
                self.pipe_name,
                _GENERIC_READ | _GENERIC_WRITE,
                0,
                None,
                _OPEN_EXISTING,
                flags,
                None,
            )
            if handle != _INVALID_HANDLE_VALUE and handle != 0:
                self._handle = handle
                self._read_event = _kernel32.CreateEventW(None, True, False, None)
                self._write_event = _kernel32.CreateEventW(None, True, False, None)
                self._buffer.clear()
                return

            err = ctypes.get_last_error()
            remaining_ms = int((deadline - time.monotonic()) * 1000)
            if err == _ERROR_PIPE_BUSY and remaining_ms > 0:
                _kernel32.WaitNamedPipeW(self.pipe_name, min(remaining_ms, 500))
                continue
            raise PipeTransportError(
                f"CreateFileW failed for {self.pipe_name} (winerr={err})"
            )

    def _read_chunk(self, timeout: Optional[float]) -> bytes:
        handle = self._handle
        ev = self._read_event
        if handle is None or ev is None:
            raise PipeTransportError("pipe not connected")

        _kernel32.ResetEvent(ev)
        ov = _OVERLAPPED()
        ov.hEvent = ev
        buf = ctypes.create_string_buffer(65536)
        nread = wt.DWORD(0)

        ok = _kernel32.ReadFile(handle, buf, len(buf), ctypes.byref(nread), ctypes.byref(ov))
        if not ok:
            err = ctypes.get_last_error()
            if err != _ERROR_IO_PENDING:
                raise PipeTransportError(f"ReadFile failed (winerr={err})")
            wait_ms = _INFINITE if timeout is None else max(1, int(timeout * 1000))
            wait_res = _kernel32.WaitForSingleObject(ev, wait_ms)
            if wait_res == _WAIT_TIMEOUT:
                _kernel32.CancelIoEx(handle, ctypes.byref(ov))
                # Wait briefly for cancellation to complete
                _kernel32.GetOverlappedResult(handle, ctypes.byref(ov), ctypes.byref(nread), True)
                return b""
            if wait_res != _WAIT_OBJECT_0:
                raise PipeTransportError(f"WaitForSingleObject failed (res={wait_res})")
            if not _kernel32.GetOverlappedResult(handle, ctypes.byref(ov), ctypes.byref(nread), False):
                err2 = ctypes.get_last_error()
                raise PipeTransportError(f"GetOverlappedResult(read) failed (winerr={err2})")

        if nread.value == 0:
            raise PipeTransportError("EOF on Named Pipe")
        return buf.raw[: nread.value]

    def read_frame(self, timeout: Optional[float] = None) -> Optional[Dict[str, Any]]:
        deadline = None if timeout is None else time.monotonic() + timeout
        while True:
            nl = self._buffer.find(b"\n")
            if nl != -1:
                line = bytes(self._buffer[:nl])
                del self._buffer[: nl + 1]
                if not line.strip():
                    continue
                return json.loads(line.decode("utf-8"))

            if len(self._buffer) > MAX_FRAME_BYTES:
                self._buffer.clear()
                raise PipeTransportError("incoming frame exceeded MAX_FRAME_BYTES")

            rem = None
            if deadline is not None:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    return None
            chunk = self._read_chunk(rem)
            if not chunk:
                return None
            self._buffer.extend(chunk)

    def write_frame(self, frame: Dict[str, Any]) -> None:
        raw = (json.dumps(frame, ensure_ascii=False) + "\n").encode("utf-8")
        if len(raw) > MAX_FRAME_BYTES:
            raise PipeTransportError("outgoing frame exceeds MAX_FRAME_BYTES")
        with self._write_lock:
            handle = self._handle
            ev = self._write_event
            if handle is None or ev is None:
                raise PipeTransportError("pipe not connected")

            view = memoryview(raw)
            offset = 0
            while offset < len(raw):
                chunk = bytes(view[offset:])
                _kernel32.ResetEvent(ev)
                ov = _OVERLAPPED()
                ov.hEvent = ev
                nwritten = wt.DWORD(0)
                ok = _kernel32.WriteFile(
                    handle, chunk, len(chunk), ctypes.byref(nwritten), ctypes.byref(ov)
                )
                if not ok:
                    err = ctypes.get_last_error()
                    if err != _ERROR_IO_PENDING:
                        raise PipeTransportError(f"WriteFile failed (winerr={err})")
                    wait_res = _kernel32.WaitForSingleObject(ev, 5000)
                    if wait_res != _WAIT_OBJECT_0:
                        _kernel32.CancelIoEx(handle, ctypes.byref(ov))
                        raise PipeTransportError(f"WriteFile timed out (res={wait_res})")
                    if not _kernel32.GetOverlappedResult(
                        handle, ctypes.byref(ov), ctypes.byref(nwritten), False
                    ):
                        err2 = ctypes.get_last_error()
                        raise PipeTransportError(
                            f"GetOverlappedResult(write) failed (winerr={err2})"
                        )
                offset += nwritten.value

    def close(self) -> None:
        handle = self._handle
        self._handle = None
        if handle is not None and sys.platform == "win32":
            try:
                _kernel32.CancelIoEx(handle, None)
            except Exception:
                pass
            try:
                _kernel32.CloseHandle(handle)
            except Exception:
                pass
        for attr in ("_read_event", "_write_event"):
            ev = getattr(self, attr, None)
            setattr(self, attr, None)
            if ev is not None and sys.platform == "win32":
                try:
                    _kernel32.CloseHandle(ev)
                except Exception:
                    pass
        self._buffer.clear()


class PipeClient:
    """Reconnecting Named Pipe client with heartbeat & instant lockdown event."""

    def __init__(
        self,
        handler: RequestHandler,
        pipe_name: str = PIPE_NAME,
        transport: Optional[PipeTransport] = None,
        heartbeat_interval: float = 15.0,
        on_connection_change: Optional[Callable[[bool], None]] = None,
    ) -> None:
        self.handler = handler
        self.pipe_name = pipe_name
        self.transport: PipeTransport = (
            transport if transport is not None else Win32NamedPipeTransport(pipe_name)
        )
        self.heartbeat_interval = heartbeat_interval
        self.on_connection_change = on_connection_change
        self._stop_event = threading.Event()
        self._connected = False
        self._thread: Optional[threading.Thread] = None
        self._heartbeat_thread: Optional[threading.Thread] = None
        self._owner_lock = threading.Lock()
        self._owner_pending: Dict[str, Tuple[threading.Event, Dict[str, Any]]] = {}

    @property
    def connected(self) -> bool:
        return self._connected and self.transport.is_connected

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._run_loop, name="muse-pipe-client", daemon=True
        )
        self._thread.start()
        if self.heartbeat_interval > 0:
            self._heartbeat_thread = threading.Thread(
                target=self._heartbeat_loop, name="muse-pipe-heartbeat", daemon=True
            )
            self._heartbeat_thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        try:
            self.transport.close()
        except Exception:
            pass
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=3.0)
        if self._heartbeat_thread is not None and self._heartbeat_thread.is_alive():
            self._heartbeat_thread.join(timeout=1.5)
        self._set_connected(False)

    def send_event(self, event_name: str, **payload: Any) -> bool:
        """Send an unsolicited event frame to the Broker."""
        frame: Dict[str, Any] = {
            "type": "event",
            "event": event_name,
            "ts": int(time.time()),
        }
        frame.update(payload)
        try:
            self.transport.write_frame(frame)
            return True
        except Exception as exc:
            logger.debug("send_event(%s) failed: %s", event_name, exc)
            return False

    def send_lockdown(self, reason: str = "tray_red_button") -> bool:
        """Immediately notify Broker to enter lockdown mode."""
        return self.send_event("lockdown", reason=reason)

    def send_owner_command(
        self,
        action: str,
        params: Optional[Dict[str, Any]] = None,
        timeout: float = 5.0,
    ) -> Dict[str, Any]:
        """Send an owner control command over the Named Pipe and await ``owner_res``."""
        if not self.connected:
            raise DesktopError(ERR_DESKTOP_OFFLINE, "未连接到安全门卫 (MuseBroker)")

        cmd_id = f"owner-{uuid.uuid4().hex}"
        ev = threading.Event()
        holder: Dict[str, Any] = {}
        with self._owner_lock:
            self._owner_pending[cmd_id] = (ev, holder)

        frame: Dict[str, Any] = {
            "type": "owner_req",
            "id": cmd_id,
            "action": str(action),
            "params": params if isinstance(params, dict) else {},
        }
        try:
            try:
                self.transport.write_frame(frame)
            except Exception as exc:
                raise DesktopError(
                    ERR_DESKTOP_OFFLINE, f"发送管理指令失败: {exc}"
                ) from exc

            if not ev.wait(timeout=max(0.1, float(timeout))):
                raise DesktopError(
                    ERR_TIMEOUT, f"等待安全门卫响应超时 ({action})"
                )

            resp = holder.get("frame")
            if not isinstance(resp, dict):
                raise DesktopError(ERR_DESKTOP_OFFLINE, "安全门卫连接已断开")
            return {
                "ok": bool(resp.get("ok")),
                "result": resp.get("result"),
                "error": resp.get("error"),
            }
        finally:
            with self._owner_lock:
                self._owner_pending.pop(cmd_id, None)

    def _fail_all_owner_pending(self) -> None:
        with self._owner_lock:
            pending = list(self._owner_pending.values())
            self._owner_pending.clear()
        for ev, holder in pending:
            holder["frame"] = {
                "type": "owner_res",
                "ok": False,
                "result": None,
                "error": {"code": ERR_DESKTOP_OFFLINE, "message": "安全门卫连接已断开"},
            }
            ev.set()

    def _set_connected(self, state: bool) -> None:
        if self._connected != state:
            self._connected = state
            if self.on_connection_change is not None:
                try:
                    self.on_connection_change(state)
                except Exception:
                    pass

    def _heartbeat_loop(self) -> None:
        while not self._stop_event.wait(self.heartbeat_interval):
            if self.connected:
                self.send_event("heartbeat", version=PROTOCOL_VERSION)

    def _run_loop(self) -> None:
        backoff = 0.5
        while not self._stop_event.is_set():
            try:
                self.transport.connect(timeout=2.0)
                backoff = 0.5
                self.send_event("ready", version=PROTOCOL_VERSION)
                self._set_connected(True)
                self._read_loop()
            except PipeTransportError as exc:
                logger.debug("Pipe disconnected: %s", exc)
            except Exception as exc:
                logger.warning("Unexpected pipe error: %s", exc)
            finally:
                self._set_connected(False)
                self._fail_all_owner_pending()
                try:
                    self.transport.close()
                except Exception:
                    pass
            if not self._stop_event.is_set():
                self._stop_event.wait(backoff)
                backoff = min(backoff * 2.0, 5.0)

    def _read_loop(self) -> None:
        while not self._stop_event.is_set():
            frame = self.transport.read_frame(timeout=0.5)
            if frame is None:
                continue
            msg_type = frame.get("type")
            if msg_type == "req":
                # Execute request in a worker thread so lockdown/heartbeat never block
                worker = threading.Thread(
                    target=self._handle_request_frame,
                    args=(frame,),
                    name=f"muse-req-{frame.get('id', 'anon')}",
                    daemon=True,
                )
                worker.start()
            elif msg_type == "owner_res":
                cmd_id = frame.get("id")
                if isinstance(cmd_id, str):
                    with self._owner_lock:
                        entry = self._owner_pending.get(cmd_id)
                    if entry is not None:
                        ev, holder = entry
                        holder["frame"] = frame
                        ev.set()
            elif msg_type == "event" and frame.get("event") == "lockdown":
                # Broker-initiated lockdown broadcast
                worker = threading.Thread(
                    target=self._dispatch_broker_event,
                    args=(frame,),
                    daemon=True,
                )
                worker.start()

    def _dispatch_broker_event(self, frame: Dict[str, Any]) -> None:
        try:
            self.handler("desktop.lockdown", frame, {})
        except Exception as exc:
            logger.warning("Error handling broker event: %s", exc)

    def _handle_request_frame(self, frame: Dict[str, Any]) -> None:
        req_id = frame.get("id")
        method = frame.get("method")
        params = frame.get("params")
        policy_ctx = frame.get("policy_ctx")

        if not isinstance(method, str) or not method:
            self._send_response(
                req_id,
                ok=False,
                error=DesktopError(ERR_BAD_REQUEST, "Missing or invalid method").to_dict(),
            )
            return
        if params is None:
            params = {}
        if policy_ctx is None:
            policy_ctx = {}
        if not isinstance(params, dict) or not isinstance(policy_ctx, dict):
            self._send_response(
                req_id,
                ok=False,
                error=DesktopError(ERR_BAD_REQUEST, "params and policy_ctx must be objects").to_dict(),
            )
            return

        try:
            result = self.handler(method, params, policy_ctx)
            self._send_response(req_id, ok=True, result=result)
        except DesktopError as exc:
            self._send_response(req_id, ok=False, error=exc.to_dict())
        except Exception as exc:
            logger.exception("Unhandled error in method %s", method)
            self._send_response(
                req_id,
                ok=False,
                error={"code": ERR_INTERNAL, "message": str(exc)},
            )

    def _send_response(
        self,
        req_id: Any,
        *,
        ok: bool,
        result: Any = None,
        error: Optional[Dict[str, Any]] = None,
    ) -> None:
        resp = {
            "type": "res",
            "id": req_id,
            "ok": ok,
            "result": result if ok else None,
            "error": None if ok else error,
        }
        try:
            self.transport.write_frame(resp)
        except Exception as exc:
            logger.warning("Failed to write response for id=%s: %s", req_id, exc)

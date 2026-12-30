"""Filesystem tools for ``muse-desktopd`` with defense-in-depth L3 enforcement.

Supported methods:
- ``fs.list``
- ``fs.read``
- ``fs.write``
- ``fs.move``
- ``fs.trash`` (Recycle Bin via ``send2trash`` or pure-ctypes ``SHFileOperationW``)
- ``fs.search``
- ``fs.delete_permanent`` (requires explicit L2 authorization in ``policy_ctx``)
"""

from __future__ import annotations

import base64
import ctypes
import ctypes.wintypes as wt
import fnmatch
import os
import shutil
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from . import (
    ERR_BAD_REQUEST,
    ERR_L3_BLOCKED,
    ERR_POLICY_DENIED,
    DesktopError,
    canonicalize_path_safe,
    check_l3_path,
)

MAX_READ_BYTES = 2 * 1024 * 1024  # 2 MiB
MAX_WRITE_BYTES = 10 * 1024 * 1024  # 10 MiB
MAX_LIST_ENTRIES = 500
MAX_SEARCH_RESULTS = 200

_FILE_ATTRIBUTE_REPARSE_POINT = 0x0400


def _default_allowed_roots() -> List[str]:
    roots: List[str] = []
    if os.name == "nt":
        for code in range(ord("D"), ord("Z") + 1):
            drv = f"{chr(code)}:\\"
            if os.path.isdir(drv):
                roots.append(drv)
    user_home = os.path.expanduser("~")
    if user_home and os.path.isdir(user_home):
        roots.append(user_home)
    return roots


def _has_ntfs_ads(raw_path: str) -> bool:
    s = raw_path
    if s.startswith("\\\\?\\") or s.startswith("\\\\.\\"):
        s = s[4:]
    if len(s) >= 2 and s[0].isalpha() and s[1] == ":":
        s = s[2:]
    return ":" in s


def _is_unc_or_device(raw_path: str) -> bool:
    s = raw_path.replace("/", "\\")
    if s.startswith("\\\\.\\") or s.lower().startswith("\\\\?\\unc\\"):
        return True
    if s.startswith("\\\\") and not s.startswith("\\\\?\\"):
        return True
    return False


def _has_parent_traversal(raw_path: str) -> bool:
    parts = raw_path.replace("/", "\\").split("\\")
    return any(part == ".." for part in parts)


def _is_reparse_point(path_str: str) -> bool:
    if os.path.islink(path_str):
        return True
    if sys.platform == "win32":
        try:
            attrs = ctypes.windll.kernel32.GetFileAttributesW(path_str)
            if attrs != 0xFFFFFFFF and (attrs & _FILE_ATTRIBUTE_REPARSE_POINT):
                return True
        except Exception:
            pass
    return False


def _has_symlink_or_junction_component(path_str: str) -> bool:
    """Walk every existing ancestor of ``path_str`` and reject symlinks/junctions."""
    norm = os.path.abspath(path_str)
    drive, tail = os.path.splitdrive(norm)
    parts = [p for p in tail.replace("/", "\\").split("\\") if p]
    current = drive + "\\" if drive else os.sep
    for part in parts:
        current = os.path.join(current, part)
        if os.path.lexists(current) and _is_reparse_point(current):
            return True
    return False


def _is_within_roots(canonical_path: str, allowed_roots: Sequence[str]) -> bool:
    target = os.path.normcase(os.path.normpath(canonical_path))
    for root in allowed_roots:
        if not root:
            continue
        norm_root = os.path.normcase(os.path.normpath(os.path.realpath(root)))
        try:
            if os.path.commonpath([target, norm_root]) == norm_root:
                return True
        except ValueError:
            # Different drive letters
            continue
    return False


def validate_safe_path(
    raw_path: str,
    policy_ctx: Optional[Dict[str, Any]] = None,
    *,
    allow_nonexistent: bool = False,
    access: str = "write",
) -> str:
    """Canonicalize and validate ``raw_path`` against L3 & root boundaries."""
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise DesktopError(ERR_BAD_REQUEST, "path must be a non-empty string")
    raw_path = raw_path.strip()

    if "\x00" in raw_path:
        raise DesktopError(ERR_L3_BLOCKED, "null byte in path is blocked")
    if _is_unc_or_device(raw_path):
        raise DesktopError(ERR_L3_BLOCKED, f"UNC/device path blocked: {raw_path}")
    if _has_ntfs_ads(raw_path):
        raise DesktopError(ERR_L3_BLOCKED, f"NTFS ADS path blocked: {raw_path}")
    if _has_parent_traversal(raw_path):
        raise DesktopError(ERR_L3_BLOCKED, f"path traversal '..' blocked: {raw_path}")

    # Check raw input against L3 first
    blocked, reason = check_l3_path(raw_path)
    if blocked:
        raise DesktopError(ERR_L3_BLOCKED, f"L3 path blocked ({reason})")

    # Strip extended-length prefix if user passed \\?\C:\...
    clean = raw_path[4:] if raw_path.startswith("\\\\?\\") else raw_path
    abs_path = os.path.abspath(clean)

    # Reject symlinks / NTFS junctions anywhere along path
    if _has_symlink_or_junction_component(abs_path):
        raise DesktopError(
            ERR_L3_BLOCKED, f"symlink or NTFS junction blocked: {raw_path}"
        )

    canon, reject_reason = canonicalize_path_safe(abs_path)
    if reject_reason or not canon:
        raise DesktopError(
            ERR_L3_BLOCKED, f"path canonicalization rejected ({reject_reason})"
        )

    real_path = os.path.realpath(canon)
    blocked_real, reason_real = check_l3_path(real_path)
    if blocked_real:
        raise DesktopError(ERR_L3_BLOCKED, f"L3 canonical path blocked ({reason_real})")

    # Enforce allowed roots from Broker policy_ctx (read vs write) or broad L1 default
    ctx = policy_ctx or {}
    root_key = "allowed_read_roots" if access == "read" else "allowed_write_roots"
    if ctx.get(root_key) is not None:
        roots = ctx[root_key]
    elif ctx.get("allowed_roots") is not None:
        roots = ctx["allowed_roots"]
    else:
        roots = _default_allowed_roots()

    if roots and not _is_within_roots(real_path, roots):
        raise DesktopError(
            ERR_POLICY_DENIED,
            f"path outside allowed roots: {real_path}",
            {"path": real_path},
        )

    if not allow_nonexistent and not os.path.exists(real_path):
        raise DesktopError(ERR_BAD_REQUEST, f"path does not exist: {real_path}")

    return real_path


def _send_to_recycle_bin_win32(path_str: str) -> None:
    """Pure-ctypes Win32 ``SHFileOperationW`` Recycle Bin deletion."""
    if sys.platform != "win32":
        raise DesktopError(
            ERR_POLICY_DENIED, "Recycle Bin fallback is only available on Windows"
        )

    class _SHFILEOPSTRUCTW(ctypes.Structure):
        _fields_ = [
            ("hwnd", wt.HWND),
            ("wFunc", wt.UINT),
            ("pFrom", wt.LPCWSTR),
            ("pTo", wt.LPCWSTR),
            ("fFlags", wt.WORD),
            ("fAnyOperationsAborted", wt.BOOL),
            ("hNameMappings", ctypes.c_void_p),
            ("lpszProgressTitle", wt.LPCWSTR),
        ]

    FO_DELETE = 3
    FOF_SILENT = 0x0004
    FOF_NOCONFIRMATION = 0x0010
    FOF_ALLOWUNDO = 0x0040
    FOF_NOERRORUI = 0x0400

    p_from = ctypes.create_unicode_buffer(path_str + "\0\0")
    op = _SHFILEOPSTRUCTW()
    op.hwnd = None
    op.wFunc = FO_DELETE
    op.pFrom = ctypes.cast(p_from, wt.LPCWSTR)
    op.pTo = None
    op.fFlags = FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_SILENT | FOF_NOERRORUI
    op.fAnyOperationsAborted = False

    shell32 = ctypes.windll.shell32
    shell32.SHFileOperationW.argtypes = [ctypes.POINTER(_SHFILEOPSTRUCTW)]
    shell32.SHFileOperationW.restype = ctypes.c_int

    rc = shell32.SHFileOperationW(ctypes.byref(op))
    if rc != 0 or op.fAnyOperationsAborted:
        raise DesktopError(
            ERR_BAD_REQUEST,
            f"SHFileOperationW trash failed (rc={rc}, aborted={bool(op.fAnyOperationsAborted)})",
        )


def _trash_path(path_str: str) -> str:
    try:
        import send2trash  # type: ignore

        send2trash.send2trash(path_str)
        return "send2trash"
    except ImportError:
        _send_to_recycle_bin_win32(path_str)
        return "win32_shfileoperation"


# ---------------------------------------------------------------------------
# Public tool handlers
# ---------------------------------------------------------------------------


def fs_list(params: Dict[str, Any], policy_ctx: Dict[str, Any]) -> Dict[str, Any]:
    path = validate_safe_path(params.get("path", ""), policy_ctx, access="read")
    if not os.path.isdir(path):
        raise DesktopError(ERR_BAD_REQUEST, f"not a directory: {path}")

    raw_limit = params.get("limit")
    if raw_limit is None:
        raw_limit = params.get("max_entries", MAX_LIST_ENTRIES)
    limit = min(int(raw_limit), MAX_LIST_ENTRIES)
    include_hidden = bool(params.get("include_hidden", False))

    entries: List[Dict[str, Any]] = []
    truncated = False
    with os.scandir(path) as it:
        for entry in it:
            if not include_hidden and entry.name.startswith("."):
                continue
            full = entry.path
            blocked, _ = check_l3_path(full)
            if blocked:
                continue
            if len(entries) >= limit:
                truncated = True
                break
            try:
                is_link = entry.is_symlink() or _is_reparse_point(full)
                st = entry.stat(follow_symlinks=False)
                entries.append(
                    {
                        "name": entry.name,
                        "path": full,
                        "is_dir": entry.is_dir(follow_symlinks=False),
                        "is_symlink": is_link,
                        "size": st.st_size,
                        "mtime": int(st.st_mtime),
                    }
                )
            except OSError:
                continue

    entries.sort(key=lambda e: (not e["is_dir"], e["name"].lower()))
    return {
        "path": path,
        "count": len(entries),
        "truncated": truncated,
        "entries": entries,
    }


def fs_read(params: Dict[str, Any], policy_ctx: Dict[str, Any]) -> Dict[str, Any]:
    path = validate_safe_path(params.get("path", ""), policy_ctx, access="read")
    if not os.path.isfile(path):
        raise DesktopError(ERR_BAD_REQUEST, f"not a regular file: {path}")

    max_bytes = min(int(params.get("max_bytes", MAX_READ_BYTES)), MAX_READ_BYTES)
    as_base64 = bool(params.get("base64", False))
    encoding = str(params.get("encoding", "utf-8"))

    size = os.path.getsize(path)
    if size > max_bytes and not params.get("truncate", False):
        raise DesktopError(
            ERR_BAD_REQUEST,
            f"file size ({size} bytes) exceeds max_bytes ({max_bytes})",
            {"size": size, "max_bytes": max_bytes},
        )

    with open(path, "rb") as f:
        data = f.read(max_bytes)

    truncated = size > len(data)
    if as_base64:
        return {
            "path": path,
            "size": size,
            "truncated": truncated,
            "encoding": "base64",
            "content": base64.b64encode(data).decode("ascii"),
        }

    text = data.decode(encoding, errors="replace")
    return {
        "path": path,
        "size": size,
        "truncated": truncated,
        "encoding": encoding,
        "content": text,
    }


def fs_write(params: Dict[str, Any], policy_ctx: Dict[str, Any]) -> Dict[str, Any]:
    path = validate_safe_path(params.get("path", ""), policy_ctx, allow_nonexistent=True)
    as_base64 = bool(params.get("base64", False))
    append = bool(params.get("append", False))
    create_parents = bool(params.get("create_parents", True))
    encoding = str(params.get("encoding", "utf-8"))

    if "content" not in params:
        raise DesktopError(ERR_BAD_REQUEST, "missing required parameter: content")

    if as_base64:
        try:
            raw = base64.b64decode(str(params["content"]), validate=True)
        except Exception as exc:
            raise DesktopError(ERR_BAD_REQUEST, f"invalid base64 content: {exc}")
    else:
        raw = str(params["content"]).encode(encoding)

    if len(raw) > MAX_WRITE_BYTES:
        raise DesktopError(
            ERR_BAD_REQUEST,
            f"write size ({len(raw)} bytes) exceeds limit ({MAX_WRITE_BYTES})",
        )

    parent = os.path.dirname(path)
    if parent and not os.path.exists(parent):
        if not create_parents:
            raise DesktopError(ERR_BAD_REQUEST, f"parent directory does not exist: {parent}")
        os.makedirs(parent, exist_ok=True)

    # Re-verify no symlink was swapped in right before open
    if os.path.lexists(path) and _is_reparse_point(path):
        raise DesktopError(ERR_L3_BLOCKED, f"refusing to write through symlink: {path}")

    mode = "ab" if append else "wb"
    with open(path, mode) as f:
        f.write(raw)

    return {
        "path": path,
        "bytes_written": len(raw),
        "append": append,
    }


def fs_move(params: Dict[str, Any], policy_ctx: Dict[str, Any]) -> Dict[str, Any]:
    src = validate_safe_path(params.get("src", ""), policy_ctx)
    dst = validate_safe_path(params.get("dst", ""), policy_ctx, allow_nonexistent=True)
    overwrite = bool(params.get("overwrite", False))

    if os.path.exists(dst) and not overwrite:
        raise DesktopError(
            ERR_BAD_REQUEST, f"destination already exists and overwrite=False: {dst}"
        )

    parent = os.path.dirname(dst)
    if parent and not os.path.exists(parent):
        os.makedirs(parent, exist_ok=True)

    if os.path.exists(dst) and overwrite:
        if os.path.isdir(dst) and not os.path.isdir(src):
            raise DesktopError(ERR_BAD_REQUEST, "cannot overwrite directory with file")
        if os.path.isfile(dst):
            _trash_path(dst)

    shutil.move(src, dst)
    return {"src": src, "dst": dst}


def fs_trash(params: Dict[str, Any], policy_ctx: Dict[str, Any]) -> Dict[str, Any]:
    path = validate_safe_path(params.get("path", ""), policy_ctx)
    backend = _trash_path(path)
    return {"path": path, "trashed": True, "backend": backend}


def fs_delete_permanent(
    params: Dict[str, Any], policy_ctx: Dict[str, Any]
) -> Dict[str, Any]:
    if not bool(policy_ctx.get("allow_permanent_delete")):
        raise DesktopError(
            ERR_POLICY_DENIED,
            "永久删除需要 L2 专项授权（allow_permanent_delete）；L1 默认请使用 fs.trash 移入回收站",
        )
    path = validate_safe_path(params.get("path", ""), policy_ctx)
    if os.path.isdir(path):
        shutil.rmtree(path)
    else:
        os.remove(path)
    return {"path": path, "deleted_permanently": True}


def fs_search(params: Dict[str, Any], policy_ctx: Dict[str, Any]) -> Dict[str, Any]:
    root_raw = params.get("path") or params.get("root") or ""
    root = validate_safe_path(root_raw, policy_ctx, access="read")
    if not os.path.isdir(root):
        raise DesktopError(ERR_BAD_REQUEST, f"search root is not a directory: {root}")

    pattern = str(params.get("pattern", "*"))
    max_depth = min(int(params.get("max_depth", 5)), 12)
    raw_limit = params.get("limit")
    if raw_limit is None:
        raw_limit = params.get("max_results", MAX_SEARCH_RESULTS)
    limit = min(int(raw_limit), MAX_SEARCH_RESULTS)
    case_sensitive = bool(params.get("case_sensitive", False))

    matches: List[Dict[str, Any]] = []
    truncated = False
    root_depth = len(Path(root).parts)
    norm_pattern = pattern if case_sensitive else pattern.lower()

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        cur_depth = len(Path(dirpath).parts) - root_depth
        # Prune L3 and symlink subdirectories before descending
        kept_dirs: List[str] = []
        for d in dirnames:
            full_d = os.path.join(dirpath, d)
            blocked, _ = check_l3_path(full_d)
            if blocked or _is_reparse_point(full_d):
                continue
            if cur_depth < max_depth:
                kept_dirs.append(d)
        dirnames[:] = kept_dirs

        for name in filenames + dirnames:
            full = os.path.join(dirpath, name)
            blocked, _ = check_l3_path(full)
            if blocked:
                continue
            cmp_name = name if case_sensitive else name.lower()
            if fnmatch.fnmatch(cmp_name, norm_pattern):
                if len(matches) >= limit:
                    truncated = True
                    break
                matches.append(
                    {
                        "name": name,
                        "path": full,
                        "is_dir": os.path.isdir(full),
                    }
                )
        if truncated:
            break

    return {
        "root": root,
        "pattern": pattern,
        "count": len(matches),
        "truncated": truncated,
        "matches": matches,
    }


__all__ = [
    "MAX_READ_BYTES",
    "MAX_WRITE_BYTES",
    "validate_safe_path",
    "fs_list",
    "fs_read",
    "fs_write",
    "fs_move",
    "fs_trash",
    "fs_search",
    "fs_delete_permanent",
]

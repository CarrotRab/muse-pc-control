"""Sandboxed ``agy`` / ``codex`` task runner and gated ``shell.run``.

Critical security invariants:
1. Codex is ALWAYS invoked with ``--ignore-user-config --ignore-rules
   -c windows.sandbox="elevated" --sandbox workspace-write -C <project_dir> -``
   (prompt via stdin) so the owner's personal ``.codex/config.toml`` plugins
   (Chrome/Gmail/computer-use) are NEVER exposed.
2. Antigravity CLI (``agy``) is ALWAYS invoked with ``--mode auto --sandbox
   --output-format json`` and NEVER with ``--dangerously-skip-permissions``.
3. Git operations ALWAYS inject ``-c core.hooksPath=NUL -c core.fsmonitor=false
   -c core.sshCommand=false``, automatically isolate changes onto a
   ``muse/<YYYYMMDD-HHMMSS>-<slug>`` branch, and never force-push or push to main.
4. Local Clash proxy env (``127.0.0.1:7897``) is injected ONLY when the port
   is actively listening.
5. L1 ``shell.run`` allows ONLY read-only ``git`` inspection (no ``pytest``/``npm``/
   arbitrary scripts in L1); L2 ``shell.run`` still requires ``shell=False`` and
   blocks all L3 binaries and paths.
"""

from __future__ import annotations

import datetime
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

from . import (
    ERR_BAD_REQUEST,
    ERR_L3_BLOCKED,
    ERR_POLICY_DENIED,
    ERR_TIMEOUT,
    ERR_UNAVAILABLE,
    DesktopError,
    check_l3_path,
    check_l3_process,
)
from .fs_tools import validate_safe_path

SAFE_GIT_FLAGS: Tuple[str, ...] = (
    "-c",
    "core.hooksPath=NUL",
    "-c",
    "core.fsmonitor=false",
    "-c",
    "core.sshCommand=false",
)

L1_SAFE_GIT_SUBCOMMANDS = frozenset(
    {"status", "diff", "log", "branch", "rev-parse", "show"}
)

L2_BLOCKED_SHELL_BINARIES = frozenset(
    {
        "reg",
        "reg.exe",
        "regedit",
        "regedit.exe",
        "netsh",
        "netsh.exe",
        "icacls",
        "icacls.exe",
        "takeown",
        "takeown.exe",
        "sc",
        "sc.exe",
        "schtasks",
        "schtasks.exe",
        "wevtutil",
        "wevtutil.exe",
        "bcdedit",
        "bcdedit.exe",
        "vssadmin",
        "vssadmin.exe",
        "wbadmin",
        "wbadmin.exe",
        "cipher",
        "cipher.exe",
        "runas",
        "runas.exe",
        "cmdkey",
        "cmdkey.exe",
        "vaultcmd",
        "vaultcmd.exe",
        "diskpart",
        "diskpart.exe",
        "format",
        "format.com",
        "net",
        "net.exe",
        "net1",
        "net1.exe",
    }
)

MAX_OUTPUT_BYTES = 256 * 1024  # 256 KiB per stream
DEFAULT_AGENT_TIMEOUT = 300
MAX_AGENT_TIMEOUT = 1800
DEFAULT_SHELL_TIMEOUT = 60
MAX_SHELL_TIMEOUT = 600

LOCAL_PROXY_HOST = "127.0.0.1"
LOCAL_PROXY_PORT = 7897


class ActiveProcessRegistry:
    """Tracks live child subprocesses so emergency lockdown kills them instantly."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._procs: Set[subprocess.Popen[Any]] = set()

    def register(self, proc: subprocess.Popen[Any]) -> None:
        with self._lock:
            self._procs.add(proc)

    def unregister(self, proc: subprocess.Popen[Any]) -> None:
        with self._lock:
            self._procs.discard(proc)

    def active_pids(self) -> List[int]:
        with self._lock:
            return [p.pid for p in self._procs if p.poll() is None]

    def kill_all(self) -> List[int]:
        """Force-terminate all tracked process trees immediately."""
        with self._lock:
            procs = list(self._procs)
        killed: List[int] = []
        for proc in procs:
            if proc.poll() is not None:
                continue
            pid = proc.pid
            killed.append(pid)
            if sys.platform == "win32":
                try:
                    subprocess.run(
                        ["taskkill", "/F", "/T", "/PID", str(pid)],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        timeout=5,
                        check=False,
                    )
                except Exception:
                    pass
            try:
                proc.kill()
            except Exception:
                pass
        return killed


_DEFAULT_REGISTRY = ActiveProcessRegistry()


# ---------------------------------------------------------------------------
# Binary discovery & proxy probe
# ---------------------------------------------------------------------------


def resolve_codex_binary(
    *,
    _which: Callable[[str], Optional[str]] = shutil.which,
    _appx_query: Optional[Callable[[], Optional[str]]] = None,
) -> Optional[str]:
    """Locate ``codex`` dynamically without hardcoding MSIX version paths."""
    for name in ("codex", "codex.exe", "codex.cmd"):
        found = _which(name)
        if found:
            return found

    if _appx_query is not None:
        install_loc = _appx_query()
    else:
        install_loc = _query_codex_appx_install_location()

    if install_loc:
        candidate = os.path.join(install_loc, "app", "resources", "codex.exe")
        if os.path.isfile(candidate):
            return candidate
    return None


def _query_codex_appx_install_location() -> Optional[str]:
    if sys.platform != "win32":
        return None
    try:
        completed = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "(Get-AppxPackage -Name 'OpenAI.Codex' | Select-Object -First 1 -ExpandProperty InstallLocation)",
            ],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        loc = completed.stdout.strip()
        return loc if loc and os.path.isdir(loc) else None
    except Exception:
        return None


def resolve_agy_binary(
    *,
    _which: Callable[[str], Optional[str]] = shutil.which,
) -> Optional[str]:
    """Locate standalone Antigravity CLI (``agy``)."""
    for name in ("agy", "agy.exe", "agy.cmd"):
        found = _which(name)
        if found:
            return found
    local_app_data = os.environ.get("LOCALAPPDATA", "")
    if local_app_data:
        candidate = os.path.join(local_app_data, "agy", "bin", "agy.exe")
        if os.path.isfile(candidate):
            return candidate
    return None


def detect_local_proxy(
    host: str = LOCAL_PROXY_HOST,
    port: int = LOCAL_PROXY_PORT,
    timeout: float = 0.15,
) -> bool:
    """Return True strictly if ``host:port`` is actively accepting TCP connections."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def build_agent_env(
    *,
    proxy_listening: Optional[bool] = None,
    base_env: Optional[Dict[str, str]] = None,
) -> Dict[str, str]:
    """Build subprocess environment with optional local Clash proxy pass-through."""
    env = dict(os.environ if base_env is None else base_env)
    use_proxy = detect_local_proxy() if proxy_listening is None else proxy_listening
    if use_proxy:
        proxy_url = f"http://{LOCAL_PROXY_HOST}:{LOCAL_PROXY_PORT}"
        env["HTTP_PROXY"] = proxy_url
        env["HTTPS_PROXY"] = proxy_url
        env["http_proxy"] = proxy_url
        env["https_proxy"] = proxy_url
        env["NO_PROXY"] = "127.0.0.1,localhost,100.64.0.0/10"
        env["no_proxy"] = "127.0.0.1,localhost,100.64.0.0/10"
    else:
        for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
            env.pop(k, None)
    return env


# ---------------------------------------------------------------------------
# Exact argv builders (hardened & unit-testable)
# ---------------------------------------------------------------------------


def build_codex_command(
    binary: str,
    project_dir: str,
    *,
    model: Optional[str] = None,
) -> List[str]:
    """Build isolated, sandboxed ``codex exec`` argv (prompt passed via stdin)."""
    if not binary:
        raise DesktopError(ERR_UNAVAILABLE, "codex binary not found")
    argv = [
        binary,
        "exec",
        "--ignore-user-config",
        "--ignore-rules",
        "--skip-git-repo-check",
        "-c",
        'windows.sandbox="elevated"',
        "--sandbox",
        "workspace-write",
        "-C",
        str(project_dir),
    ]
    if model:
        argv.extend(["--model", str(model)])
    argv.append("-")  # Read prompt strictly from stdin
    return argv


def build_agy_command(
    binary: str,
    project_dir: str,
    prompt: str,
    *,
    model: Optional[str] = None,
) -> List[str]:
    """Build sandboxed headless ``agy`` argv (NEVER uses --dangerously-skip-permissions)."""
    if not binary:
        raise DesktopError(ERR_UNAVAILABLE, "agy CLI binary not found")
    if not prompt or not prompt.strip():
        raise DesktopError(ERR_BAD_REQUEST, "prompt must be non-empty")
    # Note: agy CLI 1.6.6 uses process cwd=project_dir as workspace directory;
    # --project refers to a named/remote project ID, NOT a local filesystem path.
    _ = project_dir
    argv = [
        binary,
        "-p",
        prompt,
        "--mode",
        "auto",
        "--sandbox",
        "--disable-slash-commands",
        "--output-format",
        "json",
    ]
    if model:
        argv.extend(["--model", str(model)])
    return argv


# ---------------------------------------------------------------------------
# Safe Git branch isolation
# ---------------------------------------------------------------------------


def _slugify(text: str, max_len: int = 24) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9]+", "-", text.lower()).strip("-")
    if not cleaned:
        return "task"
    return cleaned[:max_len].strip("-") or "task"


def build_safe_git_command(project_dir: str, git_args: Sequence[str]) -> List[str]:
    """Wrap git invocation with mandatory hook/fsmonitor/sshCommand neutralizers."""
    git_bin = shutil.which("git") or "git"
    return [git_bin, *SAFE_GIT_FLAGS, "-C", str(project_dir), *git_args]


def prepare_git_branch(
    project_dir: str,
    *,
    slug_hint: str = "task",
    _run_fn: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> Optional[str]:
    """If ``project_dir`` is a Git repo, ensure active branch is isolated ``muse/*``."""
    check_cmd = build_safe_git_command(
        project_dir, ["rev-parse", "--is-inside-work-tree"]
    )
    try:
        res = _run_fn(
            check_cmd,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except OSError:
        return None
    if res.returncode != 0 or res.stdout.strip().lower() != "true":
        return None

    cur_cmd = build_safe_git_command(
        project_dir, ["rev-parse", "--abbrev-ref", "HEAD"]
    )
    cur_res = _run_fn(cur_cmd, capture_output=True, text=True, timeout=10, check=False)
    current = cur_res.stdout.strip() if cur_res.returncode == 0 else ""
    if current.startswith("muse/"):
        return current

    ts = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    branch = f"muse/{ts}-{_slugify(slug_hint)}"
    co_cmd = build_safe_git_command(project_dir, ["checkout", "-b", branch])
    co_res = _run_fn(co_cmd, capture_output=True, text=True, timeout=15, check=False)
    if co_res.returncode != 0:
        raise DesktopError(
            ERR_BAD_REQUEST,
            f"failed to create isolated git branch {branch}: {co_res.stderr.strip()}",
        )
    return branch


# ---------------------------------------------------------------------------
# Subprocess execution with bounded output & kill-switch tracking
# ---------------------------------------------------------------------------


def _run_tracked_process(
    argv: List[str],
    *,
    cwd: str,
    env: Dict[str, str],
    stdin_text: Optional[str],
    timeout: int,
    registry: ActiveProcessRegistry,
) -> Dict[str, Any]:
    start = time.monotonic()
    proc = subprocess.Popen(
        argv,
        cwd=cwd,
        env=env,
        stdin=subprocess.PIPE if stdin_text is not None else subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        shell=False,
    )
    registry.register(proc)
    try:
        try:
            in_bytes = stdin_text.encode("utf-8") if stdin_text is not None else None
            out_bytes, err_bytes = proc.communicate(input=in_bytes, timeout=timeout)
        except subprocess.TimeoutExpired:
            if sys.platform == "win32":
                subprocess.run(
                    ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=5,
                    check=False,
                )
            proc.kill()
            proc.communicate()
            raise DesktopError(
                ERR_TIMEOUT,
                f"command timed out after {timeout}s",
                {"timeout": timeout},
            )
    finally:
        registry.unregister(proc)

    elapsed = round(time.monotonic() - start, 3)
    out_truncated = len(out_bytes) > MAX_OUTPUT_BYTES
    err_truncated = len(err_bytes) > MAX_OUTPUT_BYTES
    return {
        "returncode": int(proc.returncode),
        "stdout": out_bytes[:MAX_OUTPUT_BYTES].decode("utf-8", errors="replace"),
        "stderr": err_bytes[:MAX_OUTPUT_BYTES].decode("utf-8", errors="replace"),
        "stdout_truncated": out_truncated,
        "stderr_truncated": err_truncated,
        "duration_sec": elapsed,
    }


# ---------------------------------------------------------------------------
# Public tool handlers: agent.run & shell.run
# ---------------------------------------------------------------------------


def agent_run(
    params: Dict[str, Any],
    policy_ctx: Dict[str, Any],
    *,
    registry: Optional[ActiveProcessRegistry] = None,
    _exec_fn: Optional[Callable[..., Dict[str, Any]]] = None,
    _prepare_branch_fn: Any = None,
    _resolve_codex: Any = None,
    _resolve_agy: Any = None,
    _proxy_check: Optional[Callable[[], bool]] = None,
) -> Dict[str, Any]:
    """Dispatch a sandboxed coding task to ``agy`` or ``codex``."""
    agent = str(params.get("agent") or params.get("tool") or "").strip().lower()
    if agent not in ("codex", "agy"):
        raise DesktopError(ERR_BAD_REQUEST, "agent must be 'codex' or 'agy'")

    prompt = str(params.get("prompt", "")).strip()
    if not prompt:
        raise DesktopError(ERR_BAD_REQUEST, "prompt must be non-empty")

    project_dir = validate_safe_path(
        params.get("project_dir") or params.get("cwd") or "", policy_ctx
    )
    if not os.path.isdir(project_dir):
        raise DesktopError(ERR_BAD_REQUEST, f"project_dir is not a directory: {project_dir}")

    model = params.get("model")
    timeout = min(
        max(10, int(params.get("timeout", DEFAULT_AGENT_TIMEOUT))),
        MAX_AGENT_TIMEOUT,
    )
    git_isolate = bool(params.get("git_isolate", True))

    branch_fn = _prepare_branch_fn if _prepare_branch_fn is not None else prepare_git_branch
    git_branch = (
        branch_fn(project_dir, slug_hint=str(params.get("branch_slug", prompt[:32])))
        if git_isolate
        else None
    )

    if agent == "codex":
        binary = (_resolve_codex or resolve_codex_binary)()
        if not binary:
            raise DesktopError(
                ERR_UNAVAILABLE,
                "未找到 codex 可执行文件（请安装 @openai/codex 或确认 OpenAI.Codex 应用已安装）",
            )
        argv = build_codex_command(binary, project_dir, model=model)
        stdin_text: Optional[str] = prompt
    else:
        binary = (_resolve_agy or resolve_agy_binary)()
        if not binary:
            raise DesktopError(
                ERR_UNAVAILABLE,
                "未找到 agy 独立 CLI（请先运行官方脚本安装 agy 并完成 agy login）",
            )
        argv = build_agy_command(binary, project_dir, prompt, model=model)
        stdin_text = None

    proxy_on = _proxy_check() if _proxy_check is not None else detect_local_proxy()
    env = build_agent_env(proxy_listening=proxy_on)
    reg = registry if registry is not None else _DEFAULT_REGISTRY

    if _exec_fn is not None:
        exec_result = _exec_fn(
            argv=argv,
            cwd=project_dir,
            env=env,
            stdin_text=stdin_text,
            timeout=timeout,
            registry=reg,
        )
    else:
        exec_result = _run_tracked_process(
            argv,
            cwd=project_dir,
            env=env,
            stdin_text=stdin_text,
            timeout=timeout,
            registry=reg,
        )

    return {
        "agent": agent,
        "binary": binary,
        "project_dir": project_dir,
        "git_branch": git_branch,
        "proxy_injected": proxy_on,
        "argv": argv,
        **exec_result,
    }


def _validate_shell_command(
    argv: Sequence[str], policy_ctx: Dict[str, Any]
) -> List[str]:
    if not isinstance(argv, (list, tuple)) or not argv:
        raise DesktopError(ERR_BAD_REQUEST, "argv must be a non-empty list of strings")
    parts = [str(a) for a in argv]
    if any("\x00" in p for p in parts):
        raise DesktopError(ERR_L3_BLOCKED, "null byte in argv blocked")

    prog_raw = parts[0].strip()
    prog_base = os.path.basename(prog_raw.replace("/", "\\")).lower()
    is_l2 = bool(policy_ctx.get("allow_l2_shell"))

    # Always block L3 processes & security-critical admin tools
    l3_proc, reason = check_l3_process(prog_raw)
    if l3_proc or prog_base in L2_BLOCKED_SHELL_BINARIES:
        raise DesktopError(
            ERR_L3_BLOCKED, f"shell binary permanently blocked ({reason or prog_base})"
        )

    # Scan arguments for L3 path references
    for arg in parts[1:]:
        if ("\\" in arg or "/" in arg or ":" in arg) and not arg.startswith("-"):
            blk, rsn = check_l3_path(arg)
            if blk:
                raise DesktopError(ERR_L3_BLOCKED, f"L3 path in shell args blocked ({rsn})")
        low = arg.lower()
        if "musebroker" in low or "totp.key" in low or "broker_hmac" in low:
            raise DesktopError(ERR_L3_BLOCKED, "reference to MuseBroker internals blocked")

    if not is_l2:
        # Strict L1: read-only git inspection ONLY (no pytest/npm/python/powershell/cmd!)
        if prog_base not in ("git", "git.exe"):
            raise DesktopError(
                ERR_POLICY_DENIED,
                f"L1 仅允许只读 git 查询；执行 {prog_base} 需要 L2 临时授权（或改用沙箱版 agent.run）",
            )
        rest = parts[1:]
        if not rest:
            raise DesktopError(ERR_BAD_REQUEST, "git subcommand required")
        # Reject any user-supplied -c / external diff / config override flags
        for tok in rest:
            if (
                tok in ("-c", "--config-env", "--ext-diff", "--textconv")
                or tok.startswith("--exec-path")
                or tok.startswith("--git-dir")
                or tok.startswith("--work-tree")
            ):
                raise DesktopError(
                    ERR_POLICY_DENIED, f"disallowed git flag in L1: {tok}"
                )
        subcmd = rest[0].lower()
        if subcmd not in L1_SAFE_GIT_SUBCOMMANDS:
            raise DesktopError(
                ERR_POLICY_DENIED,
                f"git subcommand '{subcmd}' not allowed in L1 (allowed: {sorted(L1_SAFE_GIT_SUBCOMMANDS)})",
            )
        # Reject mutating branch flags like -D / -d / -m in L1
        if subcmd == "branch" and any(
            t in ("-d", "-D", "-m", "-M", "-f", "--delete", "--move", "--force")
            for t in rest[1:]
        ):
            raise DesktopError(ERR_POLICY_DENIED, "mutating git branch flags require L2")
        git_bin = shutil.which("git") or "git"
        return [git_bin, *SAFE_GIT_FLAGS, *rest]

    return parts


def shell_run(
    params: Dict[str, Any],
    policy_ctx: Dict[str, Any],
    *,
    registry: Optional[ActiveProcessRegistry] = None,
    _exec_fn: Optional[Callable[..., Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Execute a strictly validated ``shell=False`` command."""
    raw_argv = params.get("argv")
    if raw_argv is None and isinstance(params.get("cmd"), list):
        raw_argv = params["cmd"]
    elif raw_argv is None and isinstance(params.get("command"), list):
        raw_argv = params["command"]
    elif raw_argv is None and params.get("mode") == "git_readonly" and params.get("subcommand"):
        extra = params.get("args") if isinstance(params.get("args"), list) else []
        raw_argv = ["git", str(params["subcommand"]), *[str(x) for x in extra]]
    elif raw_argv is None and ("command" in params or "cmd" in params):
        raise DesktopError(
            ERR_BAD_REQUEST, "raw shell command strings are forbidden; pass argv list"
        )
    argv = _validate_shell_command(raw_argv or [], policy_ctx)
    cwd_raw = params.get("cwd") or params.get("project_dir") or os.path.expanduser("~")
    is_l2 = bool(policy_ctx.get("allow_l2_shell"))
    cwd = validate_safe_path(
        str(cwd_raw), policy_ctx, access=("write" if is_l2 else "read")
    )
    if not os.path.isdir(cwd):
        raise DesktopError(ERR_BAD_REQUEST, f"cwd is not a directory: {cwd}")

    timeout = min(
        max(5, int(params.get("timeout", DEFAULT_SHELL_TIMEOUT))),
        MAX_SHELL_TIMEOUT,
    )
    reg = registry if registry is not None else _DEFAULT_REGISTRY
    env = dict(os.environ)

    if _exec_fn is not None:
        exec_result = _exec_fn(
            argv=argv, cwd=cwd, env=env, stdin_text=None, timeout=timeout, registry=reg
        )
    else:
        exec_result = _run_tracked_process(
            argv, cwd=cwd, env=env, stdin_text=None, timeout=timeout, registry=reg
        )

    return {"argv": argv, "cwd": cwd, **exec_result}


__all__ = [
    "SAFE_GIT_FLAGS",
    "L1_SAFE_GIT_SUBCOMMANDS",
    "ActiveProcessRegistry",
    "resolve_codex_binary",
    "resolve_agy_binary",
    "detect_local_proxy",
    "build_agent_env",
    "build_codex_command",
    "build_agy_command",
    "build_safe_git_command",
    "prepare_git_branch",
    "agent_run",
    "shell_run",
]

"""Comprehensive unit tests for ``src.desktopd`` (strictly read-only / temp dirs)."""

from __future__ import annotations

import base64
import ctypes
import http.client
import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from PIL import Image

from src.common import protocol
from src.desktopd import (
    DEFAULT_PIPE_NAME,
    ERR_BAD_REQUEST,
    ERR_DESKTOP_LOCKED,
    ERR_L3_BLOCKED,
    ERR_LOCKDOWN,
    ERR_POLICY_DENIED,
    ERR_TOTP_INVALID,
    PROTOCOL_VERSION,
    DesktopError,
)
from src.desktopd import agent_runner, dashboard, fs_tools, screen_tools, system_tools, ui_tools
from src.desktopd.dashboard import LocalDashboardServer, open_dashboard_window
from src.desktopd.main import DesktopDaemon
from src.desktopd.pipe_client import InMemoryPipeTransport
from src.desktopd.tray import TrayController, render_status_icon


class TestProtocolAlignment(unittest.TestCase):
    def test_constants_and_all_desktop_methods_routed(self) -> None:
        self.assertEqual(DEFAULT_PIPE_NAME, protocol.DEFAULT_PIPE_NAME)
        self.assertEqual(PROTOCOL_VERSION, protocol.PROTOCOL_VERSION)
        daemon = DesktopDaemon(
            transport=InMemoryPipeTransport(),
            headless=True,
            enable_hotkey=False,
            heartbeat_interval=0,
        )
        missing = set(protocol.DESKTOP_METHODS) - set(daemon._routes.keys())
        self.assertEqual(missing, set(), f"Unrouted DESKTOP_METHODS: {missing}")


class TestFsTools(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = os.path.realpath(self._tmp.name)
        self.ctx = {"allowed_roots": [self.root]}

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_l3_paths_hard_blocked(self) -> None:
        l3_samples = [
            r"C:\ProgramData\MuseBroker\secrets\totp.key",
            r"C:\ProgramData\MuseBroker\state\policy.json",
            r"C:\Users\alice\.ssh\id_ed25519",
            r"C:\Users\alice\.aws\credentials",
            r"C:\Users\alice\.gnupg\secring.gpg",
            r"C:\Users\alice\.kube\config",
            r"C:\Users\alice\.codex\auth.json",
            r"C:\Users\alice\.gemini\antigravity\mcp_oauth_tokens.json",
            r"C:\Users\alice\AppData\Local\Google\Chrome\User Data\Default\Login Data",
            r"C:\Users\alice\AppData\Local\Microsoft\Edge\User Data\Default\Cookies",
            r"D:\WeChat Files\wxid_abc\Msg\MSG0.db",
            r"D:\xwechat_files\wxid_abc\db_storage",
            r"C:\Users\alice\AppData\Local\GameViewer\config.ini",
            r"C:\PROGRA~3\MuseBroker\secrets\totp.key",
        ]
        for sample in l3_samples:
            with self.subTest(path=sample):
                with self.assertRaises(DesktopError) as cm:
                    fs_tools.validate_safe_path(
                        sample,
                        {"allowed_roots": ["C:\\", "D:\\"]},
                        allow_nonexistent=True,
                    )
                self.assertEqual(cm.exception.code, ERR_L3_BLOCKED)

    def test_ads_unc_device_and_traversal_blocked(self) -> None:
        bad_paths = [
            os.path.join(self.root, "note.txt:hidden_stream"),
            os.path.join(self.root, "note.txt::$DATA"),
            r"\\evil-server\share\secret.txt",
            r"\\?\UNC\evil-server\share\secret.txt",
            r"\\.\PhysicalDrive0",
            r"\??\C:\Windows\System32\cmd.exe",
            os.path.join(self.root, "..", "outside.txt"),
            os.path.join(self.root, "a\x00b.txt"),
        ]
        for bad in bad_paths:
            with self.subTest(path=bad):
                with self.assertRaises(DesktopError) as cm:
                    fs_tools.validate_safe_path(bad, self.ctx, allow_nonexistent=True)
                self.assertEqual(cm.exception.code, ERR_L3_BLOCKED)

    def test_symlink_or_junction_blocked(self) -> None:
        target = os.path.join(self.root, "link_entry.txt")
        with mock.patch.object(fs_tools, "_is_reparse_point", return_value=True):
            with mock.patch("os.path.lexists", return_value=True):
                with self.assertRaises(DesktopError) as cm:
                    fs_tools.validate_safe_path(target, self.ctx, allow_nonexistent=True)
                self.assertEqual(cm.exception.code, ERR_L3_BLOCKED)

    def test_crud_and_safe_trash_vs_permanent_delete(self) -> None:
        file_a = os.path.join(self.root, "sub", "hello.txt")
        wres = fs_tools.fs_write({"path": file_a, "content": "你好 Muse!\nline2"}, self.ctx)
        self.assertGreater(wres["bytes_written"], 0)

        rres = fs_tools.fs_read({"path": file_a}, self.ctx)
        self.assertEqual(rres["content"], "你好 Muse!\nline2")
        self.assertFalse(rres["truncated"])

        lres = fs_tools.fs_list({"path": os.path.join(self.root, "sub")}, self.ctx)
        self.assertEqual(lres["count"], 1)
        self.assertEqual(lres["entries"][0]["name"], "hello.txt")

        sres = fs_tools.fs_search({"path": self.root, "pattern": "*.txt"}, self.ctx)
        self.assertEqual(sres["count"], 1)

        file_b = os.path.join(self.root, "moved.txt")
        fs_tools.fs_move({"src": file_a, "dst": file_b}, self.ctx)
        self.assertTrue(os.path.isfile(file_b))
        self.assertFalse(os.path.exists(file_a))

        # Permanent delete MUST be denied in L1 AND in narrow L2 (tier="L2" without allow_permanent_delete)
        with self.assertRaises(DesktopError) as cm:
            fs_tools.fs_delete_permanent({"path": file_b}, self.ctx)
        self.assertEqual(cm.exception.code, ERR_POLICY_DENIED)

        narrow_l2_ctx = {**self.ctx, "tier": "L2", "allow_permanent_delete": False}
        with self.assertRaises(DesktopError) as cm:
            fs_tools.fs_delete_permanent({"path": file_b}, narrow_l2_ctx)
        self.assertEqual(cm.exception.code, ERR_POLICY_DENIED)

        # Compatibility aliases: max_entries on fs_list, root + max_results on fs_search
        lres_alias = fs_tools.fs_list({"path": self.root, "max_entries": 10}, self.ctx)
        self.assertGreaterEqual(lres_alias["count"], 1)
        sres_alias = fs_tools.fs_search({"root": self.root, "pattern": "*.txt", "max_results": 5}, self.ctx)
        self.assertEqual(sres_alias["count"], 1)

        # fs.trash delegates to Recycle Bin backend (mocked here to avoid polluting user bin)
        with mock.patch.object(fs_tools, "_trash_path", return_value="mock_recycle_bin") as m_trash:
            tres = fs_tools.fs_trash({"path": file_b}, self.ctx)
            self.assertTrue(tres["trashed"])
            self.assertEqual(tres["backend"], "mock_recycle_bin")
            m_trash.assert_called_once_with(file_b)

        # Permanent delete succeeds ONLY when explicit L2 flag is granted
        l2_ctx = {**self.ctx, "allow_permanent_delete": True}
        dres = fs_tools.fs_delete_permanent({"path": file_b}, l2_ctx)
        self.assertTrue(dres["deleted_permanently"])
        self.assertFalse(os.path.exists(file_b))

    def test_outside_allowed_roots_rejected(self) -> None:
        other = os.path.join(os.path.dirname(self.root), "not_allowed.txt")
        with self.assertRaises(DesktopError) as cm:
            fs_tools.validate_safe_path(other, self.ctx, allow_nonexistent=True)
        self.assertEqual(cm.exception.code, ERR_POLICY_DENIED)


class TestAgentRunner(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.project_dir = os.path.realpath(self._tmp.name)
        self.ctx = {"allowed_roots": [self.project_dir]}

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_codex_exact_sandboxed_argv_and_stdin(self) -> None:
        argv = agent_runner.build_codex_command(
            r"C:\Apps\codex.exe", self.project_dir, model="gpt-6.3-astra"
        )
        self.assertEqual(argv[0], r"C:\Apps\codex.exe")
        self.assertEqual(argv[1], "exec")
        self.assertIn("--ignore-user-config", argv)
        self.assertIn("--ignore-rules", argv)
        self.assertIn("--skip-git-repo-check", argv)
        self.assertIn("-c", argv)
        self.assertIn('windows.sandbox="elevated"', argv)
        self.assertIn("--sandbox", argv)
        self.assertIn("workspace-write", argv)
        self.assertIn("-C", argv)
        self.assertIn(self.project_dir, argv)
        self.assertEqual(argv[-1], "-")
        self.assertNotIn("--dangerously-bypass-approvals-and-sandbox", argv)

    def test_agy_exact_sandboxed_argv_no_dangerous_skip(self) -> None:
        argv = agent_runner.build_agy_command(
            r"C:\Users\alice\AppData\Local\agy\bin\agy.exe",
            self.project_dir,
            "Fix failing test",
            model="Gemini 4 Neon",
        )
        self.assertIn("-p", argv)
        self.assertIn("Fix failing test", argv)
        self.assertNotIn("--project", argv)
        self.assertIn("--mode", argv)
        self.assertIn("auto", argv)
        self.assertIn("--sandbox", argv)
        self.assertIn("--disable-slash-commands", argv)
        self.assertIn("--output-format", argv)
        self.assertIn("json", argv)
        self.assertNotIn("--dangerously-skip-permissions", argv)

    def test_safe_git_flags_and_branch_isolation(self) -> None:
        recorded_cmds: list[list[str]] = []

        def fake_run(cmd, **kwargs):
            recorded_cmds.append(list(cmd))
            if "rev-parse" in cmd and "--is-inside-work-tree" in cmd:
                return subprocess.CompletedProcess(cmd, 0, stdout="true\n", stderr="")
            if "rev-parse" in cmd and "--abbrev-ref" in cmd:
                return subprocess.CompletedProcess(cmd, 0, stdout="main\n", stderr="")
            if "checkout" in cmd and "-b" in cmd:
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
            raise AssertionError(f"Unexpected git cmd: {cmd}")

        branch = agent_runner.prepare_git_branch(
            self.project_dir, slug_hint="Fix Bug #42", _run_fn=fake_run
        )
        self.assertIsNotNone(branch)
        assert branch is not None
        self.assertTrue(branch.startswith("muse/"))
        self.assertTrue(branch.endswith("-fix-bug-42"))
        self.assertEqual(len(recorded_cmds), 3)
        for cmd in recorded_cmds:
            joined = " ".join(cmd)
            self.assertIn("-c core.hooksPath=NUL", joined)
            self.assertIn("-c core.fsmonitor=false", joined)
            self.assertIn("-c core.sshCommand=false", joined)

    def test_codex_dynamic_appx_resolution(self) -> None:
        fake_appx = os.path.join(self.project_dir, "OpenAI.Codex_dynamic")
        res_dir = os.path.join(fake_appx, "app", "resources")
        os.makedirs(res_dir, exist_ok=True)
        fake_exe = os.path.join(res_dir, "codex.exe")
        with open(fake_exe, "wb") as f:
            f.write(b"MZ")

        found = agent_runner.resolve_codex_binary(
            _which=lambda _name: None,
            _appx_query=lambda: fake_appx,
        )
        self.assertEqual(found, fake_exe)

    def test_agent_run_proxy_injection_and_stdin(self) -> None:
        captured: dict = {}

        def fake_exec(**kwargs):
            captured.update(kwargs)
            return {
                "returncode": 0,
                "stdout": '{"ok": true}',
                "stderr": "",
                "stdout_truncated": False,
                "stderr_truncated": False,
                "duration_sec": 0.1,
            }

        res = agent_runner.agent_run(
            {
                "agent": "codex",
                "project_dir": self.project_dir,
                "prompt": "Refactor helper",
                "git_isolate": False,
            },
            self.ctx,
            _exec_fn=fake_exec,
            _resolve_codex=lambda: r"C:\Apps\codex.exe",
            _proxy_check=lambda: True,
        )
        self.assertTrue(res["proxy_injected"])
        self.assertEqual(captured["stdin_text"], "Refactor helper")
        self.assertEqual(captured["env"]["HTTP_PROXY"], "http://127.0.0.1:7897")
        self.assertEqual(captured["env"]["HTTPS_PROXY"], "http://127.0.0.1:7897")

        # When proxy is NOT listening, HTTP_PROXY / HTTPS_PROXY must NOT be set
        captured.clear()
        res2 = agent_runner.agent_run(
            {
                "agent": "agy",
                "project_dir": self.project_dir,
                "prompt": "Summarize repo",
                "git_isolate": False,
            },
            self.ctx,
            _exec_fn=fake_exec,
            _resolve_agy=lambda: r"C:\Apps\agy.exe",
            _proxy_check=lambda: False,
        )
        self.assertFalse(res2["proxy_injected"])
        self.assertIsNone(captured["stdin_text"])
        self.assertNotIn("HTTP_PROXY", captured["env"])
        self.assertNotIn("HTTPS_PROXY", captured["env"])

    def test_shell_run_l1_strict_git_only_and_l2_blocks_l3(self) -> None:
        captured_argv: list[str] = []

        def fake_exec(**kwargs):
            captured_argv.extend(kwargs["argv"])
            return {
                "returncode": 0,
                "stdout": "On branch muse/test\n",
                "stderr": "",
                "stdout_truncated": False,
                "stderr_truncated": False,
                "duration_sec": 0.01,
            }

        # L1 allows read-only git status and injects safe flags
        res = agent_runner.shell_run(
            {"argv": ["git", "status"], "cwd": self.project_dir},
            self.ctx,
            _exec_fn=fake_exec,
        )
        self.assertEqual(res["returncode"], 0)
        joined = " ".join(captured_argv)
        self.assertIn("-c core.hooksPath=NUL", joined)
        self.assertIn("-c core.fsmonitor=false", joined)
        self.assertIn("-c core.sshCommand=false", joined)

        # L1 MUST block pytest, npm, python, powershell, git -c, git push, raw command string
        for forbidden in (
            ["pytest"],
            ["npm", "test"],
            ["python", "-c", "print(1)"],
            ["powershell.exe", "-Command", "ls"],
            ["git", "-c", "core.sshCommand=calc", "status"],
            ["git", "push", "origin", "main"],
            ["git", "branch", "-D", "main"],
        ):
            with self.subTest(argv=forbidden):
                with self.assertRaises(DesktopError) as cm:
                    agent_runner.shell_run(
                        {"argv": forbidden, "cwd": self.project_dir},
                        self.ctx,
                        _exec_fn=fake_exec,
                    )
                self.assertEqual(cm.exception.code, ERR_POLICY_DENIED)

        with self.assertRaises(DesktopError) as cm:
            agent_runner.shell_run(
                {"command": "dir", "cwd": self.project_dir}, self.ctx, _exec_fn=fake_exec
            )
        self.assertEqual(cm.exception.code, ERR_BAD_REQUEST)

        # Even in L2, L3 binaries and L3 path args MUST remain hard-blocked
        l2_ctx = {**self.ctx, "tier": "L2", "allow_l2_shell": True}
        for l3_cmd in (
            ["reg.exe", "query", "HKCU"],
            ["icacls.exe", r"C:\ProgramData\MuseBroker"],
            ["schtasks.exe", "/query"],
            ["python", r"C:\Users\alice\.ssh\id_ed25519"],
            ["WeChat.exe"],
        ):
            with self.subTest(l2_blocked=l3_cmd):
                with self.assertRaises(DesktopError) as cm:
                    agent_runner.shell_run(
                        {"argv": l3_cmd, "cwd": self.project_dir},
                        l2_ctx,
                        _exec_fn=fake_exec,
                    )
                self.assertEqual(cm.exception.code, ERR_L3_BLOCKED)

        # Narrow L2 lease (tier="L2" WITHOUT allow_l2_shell) MUST NOT unlock shell_run
        narrow_l2 = {**self.ctx, "tier": "L2", "allow_l2_shell": False}
        with self.assertRaises(DesktopError) as cm:
            agent_runner.shell_run(
                {"argv": ["python", "-c", "print(1)"], "cwd": self.project_dir},
                narrow_l2,
                _exec_fn=fake_exec,
            )
        self.assertEqual(cm.exception.code, ERR_POLICY_DENIED)

        # Git --ext-diff / --textconv blocked in L1
        for bad_git in (["git", "diff", "--ext-diff"], ["git", "show", "--textconv", "HEAD"]):
            with self.assertRaises(DesktopError) as cm:
                agent_runner.shell_run(
                    {"argv": bad_git, "cwd": self.project_dir},
                    self.ctx,
                    _exec_fn=fake_exec,
                )
            self.assertEqual(cm.exception.code, ERR_POLICY_DENIED)

    def test_agent_run_accepts_tool_alias(self) -> None:
        res = agent_runner.agent_run(
            {
                "tool": "codex",
                "project_dir": self.project_dir,
                "prompt": "Check",
                "git_isolate": False,
            },
            self.ctx,
            _exec_fn=lambda **kw: {
                "returncode": 0,
                "stdout": "ok",
                "stderr": "",
                "stdout_truncated": False,
                "stderr_truncated": False,
                "duration_sec": 0.01,
            },
            _resolve_codex=lambda: r"C:\Apps\codex.exe",
            _proxy_check=lambda: False,
        )
        self.assertEqual(res["agent"], "codex")


class TestScreenTools(unittest.TestCase):
    def test_l3_window_blackbox_redaction_and_title_hiding(self) -> None:
        base_img = Image.new("RGB", (1000, 600), (255, 255, 255))
        mon_rect = (0, 0, 1000, 600)
        windows = [
            {
                "hwnd": 1,
                "pid": 1001,
                "exe": r"C:\Program Files\Tencent\WeChat\WeChat.exe",
                "title": "微信 - 私密聊天",
                "rect": (100, 100, 400, 300),
                "is_l3": True,
                "l3_reason": "l3_process:wechat.exe",
            },
            {
                "hwnd": 2,
                "pid": 1002,
                "exe": r"C:\Program Files\KeePass\KeePass.exe",
                "title": "Vault.kdbx - KeePass",
                "rect": (500, 50, 700, 200),
                "is_l3": True,
                "l3_reason": "l3_process:keepass.exe",
            },
            {
                "hwnd": 3,
                "pid": 1003,
                "exe": r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                "title": "招商银行网上银行 - 转账确认",
                "rect": (50, 400, 300, 550),
                "is_l3": False,  # Caught dynamically by title check!
                "l3_reason": "",
            },
            {
                "hwnd": 4,
                "pid": 1004,
                "exe": r"C:\Windows\System32\notepad.exe",
                "title": "notes.txt - Notepad",
                "rect": (750, 350, 950, 550),
                "is_l3": False,
                "l3_reason": "",
            },
        ]

        res = screen_tools.ui_screenshot(
            {"monitor": 1},
            {},
            _capture_fn=lambda _m: (base_img, mon_rect),
            _windows_fn=lambda: windows,
            _locked_fn=lambda: False,
        )
        self.assertEqual(res["width"], 1000)
        self.assertEqual(res["height"], 600)
        self.assertEqual(len(res["redacted_windows"]), 3)

        # Ensure sensitive titles NEVER leak in metadata
        serialized = json.dumps(res["redacted_windows"], ensure_ascii=False)
        self.assertNotIn("私密聊天", serialized)
        self.assertNotIn("Vault.kdbx", serialized)
        self.assertNotIn("招商银行", serialized)

        # Decode returned PNG and verify solid black boxes vs preserved white non-L3 region
        decoded = Image.open(io.BytesIO(base64.b64decode(res["png_base64"])))
        self.assertEqual(decoded.getpixel((250, 200)), (0, 0, 0))  # WeChat
        self.assertEqual(decoded.getpixel((600, 120)), (0, 0, 0))  # KeePass
        self.assertEqual(decoded.getpixel((150, 450)), (0, 0, 0))  # Banking title
        self.assertEqual(decoded.getpixel((850, 450)), (255, 255, 255))  # Notepad intact

    def test_lock_screen_returns_err_desktop_locked(self) -> None:
        with self.assertRaises(DesktopError) as cm:
            screen_tools.ui_screenshot({}, {}, _locked_fn=lambda: True)
        self.assertEqual(cm.exception.code, ERR_DESKTOP_LOCKED)

    def test_dpi_awareness_and_live_readonly_sanity(self) -> None:
        mode = screen_tools.ensure_dpi_awareness()
        self.assertTrue(bool(mode))
        dpi = screen_tools.get_system_dpi()
        self.assertGreaterEqual(dpi, 96)
        # Live read-only capture sanity check if running on unlocked interactive desktop
        if sys.platform == "win32" and not screen_tools.is_desktop_locked():
            res = screen_tools.ui_screenshot({"monitor": 1, "max_width": 640}, {})
            self.assertEqual(res["format"], "png")
            self.assertGreater(res["byte_size"], 100)
            self.assertGreaterEqual(res["monitor_rect"][2] - res["monitor_rect"][0], 640)


class TestUiTools(unittest.TestCase):
    def test_anti_toctou_blocks_l3_foreground_and_ide_in_l1(self) -> None:
        l3_fgs = [
            {"hwnd": 10, "pid": 42, "exe": r"C:\Tencent\WeChat.exe", "title": "微信", "is_l3": True},
            {"hwnd": 11, "pid": 43, "exe": r"C:\UU\GameViewer.exe", "title": "UU远程", "is_l3": True},
            {"hwnd": 12, "pid": 44, "exe": r"C:\Chrome\chrome.exe", "title": "支付宝收银台", "is_l3": False},
        ]
        for fg in l3_fgs:
            with self.subTest(fg=fg["exe"]):
                with self.assertRaises(DesktopError) as cm:
                    ui_tools.ui_input(
                        {"action": "click", "x": 100, "y": 100},
                        {},
                        _foreground_fn=lambda f=fg: f,
                        _locked_fn=lambda: False,
                        _send_fn=lambda a, p: {"ok": True},
                    )
                self.assertEqual(cm.exception.code, ERR_L3_BLOCKED)

        # IDE / Terminal in L1 must be blocked with ERR_POLICY_DENIED
        for restricted_exe in (r"C:\VSCode\Code.exe", r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"):
            fg = {"hwnd": 20, "pid": 99, "exe": restricted_exe, "title": "Dev", "is_l3": False}
            with self.assertRaises(DesktopError) as cm:
                ui_tools.ui_input(
                    {"action": "type_text", "text": "hi"},
                    {},
                    _foreground_fn=lambda f=fg: f,
                    _locked_fn=lambda: False,
                    _send_fn=lambda a, p: {"ok": True},
                )
            self.assertEqual(cm.exception.code, ERR_POLICY_DENIED)

        # Expected PID mismatch catches window-switch TOCTOU
        safe_fg = {"hwnd": 30, "pid": 200, "exe": r"C:\Windows\System32\notepad.exe", "title": "Note", "is_l3": False}
        with self.assertRaises(DesktopError) as cm:
            ui_tools.ui_input(
                {"action": "click", "x": 10, "y": 10, "expected_pid": 100},
                {},
                _foreground_fn=lambda: safe_fg,
                _locked_fn=lambda: False,
                _send_fn=lambda a, p: {"ok": True},
            )
        self.assertEqual(cm.exception.code, ERR_POLICY_DENIED)

    def test_dangerous_hotkeys_blocked_in_l1(self) -> None:
        safe_fg = {"hwnd": 30, "pid": 200, "exe": r"C:\Windows\System32\notepad.exe", "title": "Note", "is_l3": False}
        for combo in (["Win", "R"], ["Win", "X"], ["Ctrl", "Shift", "Esc"], ["Win", "L"]):
            with self.subTest(combo=combo):
                with self.assertRaises(DesktopError) as cm:
                    ui_tools.ui_input(
                        {"action": "hotkey", "keys": combo},
                        {},
                        _foreground_fn=lambda: safe_fg,
                        _locked_fn=lambda: False,
                        _send_fn=lambda a, p: {"sent": True},
                    )
                self.assertEqual(cm.exception.code, ERR_POLICY_DENIED)

        # Ctrl+Alt+Del ALWAYS L3-blocked even in L2
        with self.assertRaises(DesktopError) as cm:
            ui_tools.validate_hotkey(["Ctrl", "Alt", "Delete"], {"tier": "L2", "allow_system_hotkeys": True})
        self.assertEqual(cm.exception.code, ERR_L3_BLOCKED)

        # Normal hotkey Ctrl+S succeeds on safe foreground
        res = ui_tools.ui_input(
            {"action": "hotkey", "keys": ["ctrl", "s"]},
            {},
            _foreground_fn=lambda: safe_fg,
            _locked_fn=lambda: False,
            _send_fn=lambda a, p: {"sent": True, "keys": p["keys"]},
        )
        self.assertTrue(res["sent"])
        self.assertEqual(res["keys"], ["ctrl", "s"])

    def test_uia_is_password_redaction(self) -> None:
        safe_fg = {"hwnd": 31, "pid": 201, "exe": r"C:\Apps\DemoApp.exe", "title": "Sign In", "is_l3": False}
        raw_tree = {
            "name": "Sign In",
            "control_type": "WindowControl",
            "is_password": False,
            "value": "",
            "children": [
                {
                    "name": "Username",
                    "control_type": "EditControl",
                    "automation_id": "userBox",
                    "is_password": False,
                    "value": "alice",
                },
                {
                    "name": "Password",
                    "control_type": "EditControl",
                    "automation_id": "pwdBox",
                    "is_password": True,
                    "value": "SuperSecret123!",
                },
                {
                    "name": "输入登录密码",
                    "control_type": "EditControl",
                    "automation_id": "input2",
                    "is_password": False,
                    "value": "ImplicitSecret456!",
                },
            ],
        }
        res = ui_tools.ui_tree(
            {},
            {},
            _foreground_fn=lambda: safe_fg,
            _locked_fn=lambda: False,
            _raw_tree_fn=lambda _fg, _d, _n: raw_tree,
        )
        dumped = json.dumps(res, ensure_ascii=False)
        self.assertNotIn("SuperSecret123!", dumped)
        self.assertNotIn("ImplicitSecret456!", dumped)
        self.assertEqual(res["tree"]["children"][0]["value"], "alice")
        self.assertEqual(res["tree"]["children"][1]["value"], "[REDACTED_PASSWORD]")
        self.assertEqual(res["tree"]["children"][2]["value"], "[REDACTED_PASSWORD]")

    def test_clipboard_denied_in_l1_and_window_list_redacts_l3(self) -> None:
        with self.assertRaises(DesktopError) as cm:
            ui_tools.clipboard_get({}, {})
        self.assertEqual(cm.exception.code, ERR_POLICY_DENIED)

        # Existing test also verifies L3 window hides real hwnd (hwnd is None)
        wres = ui_tools.window_list(
            {},
            {},
            _windows_fn=lambda: [
                {"hwnd": 1, "pid": 10, "exe": r"C:\WeChat\WeChat.exe", "title": "微信", "rect": (0, 0, 100, 100), "is_l3": True},
                {"hwnd": 2, "pid": 20, "exe": r"C:\Windows\notepad.exe", "title": "Readme", "rect": (0, 0, 200, 200), "is_l3": False},
            ],
        )
        self.assertTrue(wres["windows"][0]["l3_redacted"])
        self.assertIsNone(wres["windows"][0]["hwnd"])
        self.assertEqual(wres["windows"][0]["title"], "[L3 REDACTED]")
        self.assertEqual(wres["windows"][1]["hwnd"], 2)
        self.assertEqual(wres["windows"][1]["title"], "Readme")

    def test_app_launch_blocks_l3_and_l1_terminals(self) -> None:
        with self.assertRaises(DesktopError) as cm:
            ui_tools.app_launch({"exe": "WeChat.exe"}, {}, _spawn_fn=mock.MagicMock())
        self.assertEqual(cm.exception.code, ERR_L3_BLOCKED)

        with self.assertRaises(DesktopError) as cm:
            ui_tools.app_launch({"exe": "GameViewer.exe"}, {}, _spawn_fn=mock.MagicMock())
        self.assertEqual(cm.exception.code, ERR_L3_BLOCKED)

        with self.assertRaises(DesktopError) as cm:
            ui_tools.app_launch({"exe": "powershell.exe"}, {}, _spawn_fn=mock.MagicMock())
        self.assertEqual(cm.exception.code, ERR_POLICY_DENIED)

    def test_win32_sendinput_struct_size_64bit(self) -> None:
        if sys.platform == "win32" and ctypes.sizeof(ctypes.c_void_p) == 8:
            self.assertEqual(ctypes.sizeof(ui_tools._INPUT), 40)

    def test_background_hwnd_l3_and_ide_blocked_even_with_safe_foreground(self) -> None:
        """Background hwnd pointing to L3 or L1-restricted IDE MUST be blocked."""
        safe_fg = {"hwnd": 30, "pid": 200, "exe": r"C:\Windows\notepad.exe", "title": "Note", "is_l3": False}
        bg_map = {
            999: {"hwnd": 999, "pid": 500, "exe": r"C:\Tencent\WeChat.exe", "title": "微信", "is_l3": True},
            888: {"hwnd": 888, "pid": 501, "exe": r"C:\VSCode\Code.exe", "title": "VS Code", "is_l3": False},
        }
        info_fn = lambda h: bg_map[h]

        for fn, extra in (
            (ui_tools.ui_tree, {"_raw_tree_fn": lambda _t, _d, _n: {"name": "x"}}),
            (ui_tools.ui_invoke, {"name": "Send"}),
            (ui_tools.ui_set_value, {"name": "Input", "value": "pwned"}),
        ):
            with self.subTest(fn=fn.__name__, target="L3"):
                with self.assertRaises(DesktopError) as cm:
                    fn(
                        {"hwnd": 999, **{k: v for k, v in extra.items() if not k.startswith("_")}},
                        {},
                        _foreground_fn=lambda: safe_fg,
                        _window_info_fn=info_fn,
                        _locked_fn=lambda: False,
                        **{k: v for k, v in extra.items() if k.startswith("_")},
                    )
                self.assertEqual(cm.exception.code, ERR_L3_BLOCKED)

            with self.subTest(fn=fn.__name__, target="L1_IDE"):
                with self.assertRaises(DesktopError) as cm:
                    fn(
                        {"hwnd": 888, **{k: v for k, v in extra.items() if not k.startswith("_")}},
                        {},
                        _foreground_fn=lambda: safe_fg,
                        _window_info_fn=info_fn,
                        _locked_fn=lambda: False,
                        **{k: v for k, v in extra.items() if k.startswith("_")},
                    )
                self.assertEqual(cm.exception.code, ERR_POLICY_DENIED)

    def test_narrow_l2_lease_does_not_unlock_unrelated_capabilities(self) -> None:
        """tier=='L2' alone (from a narrow lease) MUST NOT unlock L2 caps."""
        narrow_l2 = {"tier": "L2", "mode": "dev"}

        with self.assertRaises(DesktopError) as cm:
            ui_tools.clipboard_get({}, narrow_l2)
        self.assertEqual(cm.exception.code, ERR_POLICY_DENIED)

        with self.assertRaises(DesktopError) as cm:
            ui_tools.validate_hotkey(["Win", "R"], narrow_l2)
        self.assertEqual(cm.exception.code, ERR_POLICY_DENIED)

        code_fg = {"hwnd": 20, "pid": 99, "exe": r"C:\VSCode\Code.exe", "title": "VS Code", "is_l3": False}
        with self.assertRaises(DesktopError) as cm:
            ui_tools.ui_input(
                {"action": "type_text", "text": "hi"},
                narrow_l2,
                _foreground_fn=lambda: code_fg,
                _locked_fn=lambda: False,
                _send_fn=lambda a, p: {"ok": True},
            )
        self.assertEqual(cm.exception.code, ERR_POLICY_DENIED)

        with self.assertRaises(DesktopError) as cm:
            ui_tools.app_launch({"exe": "powershell.exe"}, narrow_l2, _spawn_fn=mock.MagicMock())
        self.assertEqual(cm.exception.code, ERR_POLICY_DENIED)

    def test_app_launch_blocks_interpreters_lolbins_and_scripts_in_l1(self) -> None:
        blocked_launchers = [
            "python",
            "python.exe",
            "python3.13.exe",
            "pythonw.exe",
            "py.exe",
            "node.exe",
            "npm.cmd",
            "npx.cmd",
            "bash.exe",
            "sh.exe",
            "wsl.exe",
            "rundll32.exe",
            "regsvr32.exe",
            "msiexec.exe",
            "certutil.exe",
            "bitsadmin.exe",
            "curl.exe",
            r"D:\work\run.bat",
            r"D:\work\build.cmd",
            r"D:\work\script.ps1",
            r"D:\work\macro.vbs",
            r"D:\work\app.js",
            r"D:\work\ui.hta",
            r"D:\work\snap.msc",
        ]
        for target in blocked_launchers:
            with self.subTest(target=target):
                with self.assertRaises(DesktopError) as cm:
                    ui_tools.app_launch({"exe": target}, {}, _spawn_fn=mock.MagicMock())
                self.assertEqual(cm.exception.code, ERR_POLICY_DENIED)

        # Explicit allowed_extra_apps unlocks a non-L3 launcher, never L3
        spawn = mock.MagicMock()
        ui_tools.app_launch(
            {"exe": "python.exe", "args": ["--version"]},
            {"allowed_extra_apps": ["python.exe"]},
            _spawn_fn=spawn,
        )
        spawn.assert_called_once()

        with self.assertRaises(DesktopError) as cm:
            ui_tools.app_launch(
                {"exe": "WeChat.exe"},
                {"allow_l2_gui": True, "allow_l2_shell": True, "allowed_extra_apps": ["WeChat.exe"]},
                _spawn_fn=mock.MagicMock(),
            )
        self.assertEqual(cm.exception.code, ERR_L3_BLOCKED)

    def test_window_focus_ignores_zero_hwnd_and_ui_tree_resolves_title(self) -> None:
        mock_wins = [
            {"hwnd": 11, "pid": 100, "exe": r"C:\WeChat\WeChat.exe", "title": "微信", "rect": (0, 0, 100, 100), "is_l3": True},
            {"hwnd": 22, "pid": 200, "exe": r"C:\JianyingPro\JianyingPro.exe", "title": "剪映专业版 - Demo", "rect": (0, 0, 800, 600), "is_l3": False},
        ]
        with mock.patch("ctypes.windll.user32.IsIconic", return_value=0), mock.patch(
            "ctypes.windll.user32.SetForegroundWindow", return_value=1
        ):
            fres = ui_tools.window_focus(
                {"hwnd": 0, "title": "剪映"},
                {},
                _windows_fn=lambda: mock_wins,
            )
            self.assertEqual(fres["hwnd"], 22)

        # ui_tree with hwnd=0 + title resolves matching visible window
        tres = ui_tools.ui_tree(
            {"hwnd": 0, "title": "剪映"},
            {},
            _windows_fn=lambda: mock_wins,
            _locked_fn=lambda: False,
            _raw_tree_fn=lambda tgt, _d, _n: {"name": tgt["title"], "children": []},
        )
        self.assertEqual(tres["window"]["hwnd"], 22)
        self.assertEqual(tres["tree"]["name"], "剪映专业版 - Demo")

        # ui_tree matching L3 title MUST be blocked
        with self.assertRaises(DesktopError) as cm:
            ui_tools.ui_tree(
                {"title": "微信"},
                {},
                _windows_fn=lambda: mock_wins,
                _locked_fn=lambda: False,
                _raw_tree_fn=lambda tgt, _d, _n: {"name": "leak"},
            )
        self.assertEqual(cm.exception.code, ERR_L3_BLOCKED)


class TestSystemAndDaemonPipeIntegration(unittest.TestCase):
    def test_system_info_redacts_l3_foreground(self) -> None:
        info = system_tools.system_info(
            {},
            {},
            _foreground_fn=lambda: {
                "hwnd": 99,
                "pid": 555,
                "exe": r"C:\Tencent\WeChat.exe",
                "title": "微信聊天记录",
                "is_l3": True,
            },
        )
        self.assertEqual(info["protocol_version"], PROTOCOL_VERSION)
        self.assertTrue(info["foreground_window"]["l3_redacted"])
        self.assertEqual(info["foreground_window"]["title"], "[L3 REDACTED]")
        self.assertGreaterEqual(info["display"]["dpi"], 96)

    def test_pipe_roundtrip_and_emergency_lockdown_event(self) -> None:
        transport = InMemoryPipeTransport()
        daemon = DesktopDaemon(
            transport=transport,
            headless=True,
            enable_hotkey=False,
            heartbeat_interval=0,
        )
        daemon.start()
        try:
            # First frame should be ready event
            ready = transport.pop_client_frame(timeout=2.0)
            self.assertEqual(ready["type"], "event")
            self.assertEqual(ready["event"], "ready")

            # Send ping request
            transport.push_server_frame(
                {"type": "req", "id": "req-1", "method": "ping", "params": {}, "policy_ctx": {}}
            )
            resp = transport.pop_client_frame(timeout=2.0)
            self.assertEqual(resp["type"], "res")
            self.assertEqual(resp["id"], "req-1")
            self.assertTrue(resp["ok"])
            self.assertEqual(resp["result"]["pong"], True)

            # Trigger red tray button lockdown -> immediate unsolicited event + kills active procs
            fake_proc = mock.MagicMock()
            fake_proc.poll.return_value = None
            fake_proc.pid = 999999  # non-existent dummy pid
            daemon.registry.register(fake_proc)

            with mock.patch("subprocess.run"):
                lk = daemon.trigger_lockdown("tray_red_button")

            self.assertTrue(lk["locked_down"])
            self.assertTrue(lk["broker_notified"])
            fake_proc.kill.assert_called_once()
            self.assertEqual(daemon.tray.state, "lockdown")

            ev = transport.pop_client_frame(timeout=2.0)
            self.assertEqual(ev["type"], "event")
            self.assertEqual(ev["event"], "lockdown")
            self.assertEqual(ev["reason"], "tray_red_button")

            # Subsequent tool request MUST be rejected with ERR_LOCKDOWN
            transport.push_server_frame(
                {
                    "type": "req",
                    "id": "req-2",
                    "method": "fs.list",
                    "params": {"path": "D:\\"},
                    "policy_ctx": {},
                }
            )
            resp2 = transport.pop_client_frame(timeout=2.0)
            self.assertFalse(resp2["ok"])
            self.assertEqual(resp2["error"]["code"], ERR_LOCKDOWN)
        finally:
            daemon.stop()

    def test_tray_icon_renders_all_states(self) -> None:
        for state in ("connected", "observe", "busy", "lockdown", "disconnected"):
            img = render_status_icon(state)
            self.assertEqual(img.size, (64, 64))

    def test_tray_default_left_click_and_app_window_launcher(self) -> None:
        opened: list[str] = []
        tray = TrayController(
            on_lockdown=lambda _r: None,
            on_open_dashboard=lambda: opened.append("dashboard"),
            headless=True,
        )
        spec = tray.build_menu_spec()
        defaults = [item for item in spec if item.get("default") is True]
        self.assertEqual(len(defaults), 1)
        self.assertEqual(defaults[0]["label"], "打开 Muse 控制台")
        self.assertEqual(defaults[0]["action"], "open_dashboard")

        tray.trigger_default_click()
        self.assertEqual(opened, ["dashboard"])

        # Edge/Chrome --app mode launcher
        spawn_mock = mock.MagicMock()
        mode = open_dashboard_window(
            "http://127.0.0.1:12345/?token=abc",
            _find_browser_fn=lambda: r"C:\Program Files\Edge\msedge.exe",
            _spawn_fn=spawn_mock,
            _open_browser_fn=mock.MagicMock(),
        )
        self.assertEqual(mode, "app_window")
        argv = spawn_mock.call_args[0][0]
        self.assertEqual(argv[0], r"C:\Program Files\Edge\msedge.exe")
        self.assertIn("--app=http://127.0.0.1:12345/?token=abc", argv)
        self.assertIn("--window-size=980,780", argv)

        # Fallback to webbrowser.open when no Chromium browser found
        wb_mock = mock.MagicMock()
        mode2 = open_dashboard_window(
            "http://127.0.0.1:12345/?token=abc",
            _find_browser_fn=lambda: None,
            _spawn_fn=mock.MagicMock(),
            _open_browser_fn=wb_mock,
        )
        self.assertEqual(mode2, "webbrowser")
        wb_mock.assert_called_once_with("http://127.0.0.1:12345/?token=abc")


class TestLocalDashboardControlCenter(unittest.TestCase):
    def _http_req(
        self,
        port: int,
        method: str,
        path: str,
        *,
        headers: dict | None = None,
        body: bytes | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            hdrs = dict(headers or {})
            if body is not None and "Content-Length" not in hdrs:
                hdrs["Content-Length"] = str(len(body))
            conn.request(method, path, body=body, headers=hdrs)
            resp = conn.getresponse()
            raw = resp.read()
            return resp.status, {k.lower(): v for k, v in resp.getheaders()}, raw
        finally:
            conn.close()

    def test_dashboard_security_token_host_origin_csrf_and_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            state_dir = Path(tmpdir) / "state"
            audit_dir = Path(tmpdir) / "audit"
            state_dir.mkdir(parents=True)
            audit_dir.mkdir(parents=True)
            (state_dir / "policy.json").write_text(
                json.dumps({"mode": "observe", "allowed_roots": [r"D:\\"]}),
                encoding="utf-8",
            )
            (state_dir / "leases.json").write_text("[]", encoding="utf-8")

            daemon = DesktopDaemon(
                transport=InMemoryPipeTransport(),
                headless=True,
                enable_hotkey=False,
                heartbeat_interval=0,
            )
            opened_dirs: list[str] = []
            dash = LocalDashboardServer(
                daemon,
                data_dir=tmpdir,
                workspace_dir=tmpdir,
                _startfile_fn=lambda p: opened_dirs.append(p),
                _tailscale_fn=lambda: {
                    "installed": True,
                    "ip": "100.64.0.10",
                    "backend_state": "Running",
                    "muse_peer": {"hostname": "muse-1", "online": True, "ip": "100.64.0.20"},
                },
                _health_fn=lambda _u: True,
            )
            dash.start()
            try:
                port = dash.port
                self.assertGreater(port, 0)
                self.assertEqual(dash._httpd.server_address[0], "127.0.0.1")  # type: ignore[union-attr]

                # 1) Missing or wrong query token on GET / -> 403
                st, _, _ = self._http_req(port, "GET", "/")
                self.assertEqual(st, 403)
                st, _, _ = self._http_req(port, "GET", "/?token=wrong-token")
                self.assertEqual(st, 403)

                # 2) Valid token on GET / -> 200 + strict security headers + HttpOnly SameSite=Strict F5 cookie
                st, hdrs, raw = self._http_req(port, "GET", f"/?token={dash.token}")
                self.assertEqual(st, 200)
                html = raw.decode("utf-8")
                self.assertIn("Muse 电脑控制台", html)
                self.assertEqual(hdrs.get("referrer-policy"), "no-referrer")
                self.assertEqual(hdrs.get("x-frame-options"), "DENY")
                self.assertEqual(hdrs.get("x-content-type-options"), "nosniff")
                self.assertEqual(hdrs.get("cache-control"), "no-store")
                self.assertIn("default-src 'self'", hdrs.get("content-security-policy", ""))

                # Regression #3 (F5 refresh cookie): distinct from DASH_TOKEN, HttpOnly + SameSite=Strict
                set_cookie = hdrs.get("set-cookie", "")
                self.assertIn("muse_dash_sid=", set_cookie)
                self.assertIn("HttpOnly", set_cookie)
                self.assertIn("SameSite=Strict", set_cookie)
                self.assertNotEqual(dash.session_cookie, dash.token)

                # F5 refresh GET / (no ?token) with valid cookie -> 200 OK
                st, _, raw_f5 = self._http_req(
                    port,
                    "GET",
                    "/",
                    headers={"Cookie": f"muse_dash_sid={dash.session_cookie}"},
                )
                self.assertEqual(st, 200)
                self.assertIn("Muse 电脑控制台", raw_f5.decode("utf-8"))

                # Wrong cookie on GET / -> 403
                st, _, _ = self._http_req(
                    port,
                    "GET",
                    "/",
                    headers={"Cookie": "muse_dash_sid=forged-cookie"},
                )
                self.assertEqual(st, 403)

                # Cookie ALONE (without X-Muse-Dash-Token) MUST NOT authorize /api/status
                st, _, _ = self._http_req(
                    port,
                    "GET",
                    "/api/status",
                    headers={"Cookie": f"muse_dash_sid={dash.session_cookie}"},
                )
                self.assertEqual(st, 403)

                # Regression #1 (Stored XSS hardening) & #4 (Lease diff rendering):
                self.assertIn(".replace(/'/g, \"&#39;\")", html)
                self.assertIn("${esc(fmtTime(", html)
                self.assertNotIn("${fmtTime(e.ts", html)
                self.assertNotIn("onclick=", html)
                self.assertIn("data-lease-id=\"${lid}\"", html)
                self.assertIn('document.getElementById("leaseList").addEventListener("click"', html)
                for diff_key in (
                    "formatLeaseScope",
                    "add_paths_read",
                    "add_paths_write",
                    "add_apps",
                    "add_capabilities",
                    "ls.reason",
                ):
                    self.assertIn(diff_key, html)

                # 3) DNS rebinding Host header -> 403
                st, _, _ = self._http_req(
                    port,
                    "GET",
                    "/api/status",
                    headers={
                        "Host": f"evil.rebind.test:{port}",
                        "X-Muse-Dash-Token": dash.token,
                    },
                )
                self.assertEqual(st, 403)

                # 4) Missing / invalid X-Muse-Dash-Token on /api/status -> 403
                st, _, _ = self._http_req(port, "GET", "/api/status")
                self.assertEqual(st, 403)
                st, _, _ = self._http_req(
                    port, "GET", "/api/status", headers={"X-Muse-Dash-Token": "bad"}
                )
                self.assertEqual(st, 403)

                # 5) CSRF Origin mismatch & cross-site Sec-Fetch-Site on POST /api/action -> 403
                post_body = json.dumps({"action": "open_logs"}).encode("utf-8")
                st, _, _ = self._http_req(
                    port,
                    "POST",
                    "/api/action",
                    headers={
                        "X-Muse-Dash-Token": dash.token,
                        "Origin": "https://evil.example",
                    },
                    body=post_body,
                )
                self.assertEqual(st, 403)

                st, _, _ = self._http_req(
                    port,
                    "POST",
                    "/api/action",
                    headers={
                        "X-Muse-Dash-Token": dash.token,
                        "Sec-Fetch-Site": "cross-site",
                    },
                    body=post_body,
                )
                self.assertEqual(st, 403)

                # 6) Valid GET /api/status falls back cleanly when pipe is disconnected
                st, _, raw = self._http_req(
                    port, "GET", "/api/status", headers={"X-Muse-Dash-Token": dash.token}
                )
                self.assertEqual(st, 200)
                status_data = json.loads(raw.decode("utf-8"))
                self.assertTrue(status_data["ok"])
                self.assertFalse(status_data["broker_live"])
                self.assertTrue(status_data["broker_health_ok"])
                self.assertEqual(status_data["policy"]["mode"], "observe")
                self.assertEqual(status_data["system"]["tailscale"]["ip"], "100.64.0.10")

                # 7) Valid POST /api/action open_logs & open_workspace with matching Origin
                for act in ("open_logs", "open_workspace"):
                    st, _, raw = self._http_req(
                        port,
                        "POST",
                        "/api/action",
                        headers={
                            "X-Muse-Dash-Token": dash.token,
                            "Origin": dash.base_url,
                            "Content-Type": "application/json",
                        },
                        body=json.dumps({"action": act}).encode("utf-8"),
                    )
                    self.assertEqual(st, 200)
                    self.assertTrue(json.loads(raw.decode("utf-8"))["ok"])
                self.assertEqual(len(opened_dirs), 2)
            finally:
                dash.stop()

    def test_live_dashboard_to_broker_owner_pipe_full_lifecycle(self) -> None:
        """Live 3-layer E2E: Dashboard HTTP -> DesktopDaemon Pipe -> BrokerApp + TOTP."""
        if sys.platform != "win32":
            self.skipTest("Windows only")

        from src.broker.audit import AuditLogger
        from src.broker.http_server import BrokerApp
        from src.broker.pipe_server import WindowsNamedPipeServer
        from src.broker.policy import PolicyEngine
        from src.broker.totp_auth import (
            TOTPAuthenticator,
            compute_totp,
            generate_totp_secret,
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            base = Path(tmpdir)
            totp_secret = generate_totp_secret()
            totp = TOTPAuthenticator(
                secret=totp_secret,
                state_path=base / "state" / "totp_state.json",
            )
            policy = PolicyEngine(
                policy_path=base / "state" / "policy.json",
                leases_path=base / "state" / "leases.json",
                totp=totp,
            )
            audit = AuditLogger(base / "audit" / "audit.jsonl")

            ephemeral_pipe = rf"\\.\pipe\muse-dash-e2e-{os.getpid()}-{int(time.time() * 1000)}"
            app_holder: list[BrokerApp] = []

            server = WindowsNamedPipeServer(
                pipe_name=ephemeral_pipe,
                on_lockdown=lambda r: app_holder[0].handle_desktop_lockdown_event(r),
                on_owner_command=lambda a, p: app_holder[0].handle_owner_command(a, p),
            )
            broker_app = BrokerApp(
                hmac_secret=b"test-secret-key-32bytes-minimum!",
                policy=policy,
                audit=audit,
                desktop_transport=server,
            )
            app_holder.append(broker_app)

            daemon = DesktopDaemon(
                pipe_name=ephemeral_pipe,
                headless=True,
                enable_hotkey=False,
                heartbeat_interval=0,
            )
            dash = LocalDashboardServer(
                daemon,
                data_dir=tmpdir,
                _tailscale_fn=lambda: {"installed": False, "ip": None, "backend_state": None, "muse_peer": None},
                _health_fn=lambda _u: True,
            )

            server.start()
            daemon.start()
            dash.start()
            try:
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline and not (
                    server.is_connected() and daemon.pipe_client.connected
                ):
                    time.sleep(0.05)
                self.assertTrue(server.is_connected())
                self.assertTrue(daemon.pipe_client.connected)

                hdrs = {
                    "X-Muse-Dash-Token": dash.token,
                    "Origin": dash.base_url,
                    "Content-Type": "application/json",
                }

                # 1) GET /api/status live over Overlapped Named Pipe
                st, _, raw = self._http_req(dash.port, "GET", "/api/status", headers=hdrs)
                self.assertEqual(st, 200)
                s0 = json.loads(raw.decode("utf-8"))
                self.assertTrue(s0["broker_live"])
                self.assertTrue(s0["pipe_connected"])
                self.assertEqual(s0["policy"]["effective_mode"], "dev")
                self.assertTrue(s0["audit_chain"]["valid"])

                # 2) POST set_observe -> switches Broker to L0 & tray to cyan observe
                st, _, raw = self._http_req(
                    dash.port,
                    "POST",
                    "/api/action",
                    headers=hdrs,
                    body=json.dumps({"action": "set_observe"}).encode("utf-8"),
                )
                self.assertEqual(st, 200)
                r_obs = json.loads(raw.decode("utf-8"))
                self.assertTrue(r_obs["ok"])
                self.assertEqual(daemon.tray.state, "observe")
                self.assertEqual(policy.status()["effective_mode"], "observe")

                # 3) POST lockdown -> locks BOTH Broker and DesktopDaemon immediately
                st, _, raw = self._http_req(
                    dash.port,
                    "POST",
                    "/api/action",
                    headers=hdrs,
                    body=json.dumps({"action": "lockdown"}).encode("utf-8"),
                )
                self.assertEqual(st, 200)
                self.assertTrue(json.loads(raw.decode("utf-8"))["ok"])
                self.assertTrue(daemon.locked_down)
                self.assertEqual(daemon.tray.state, "lockdown")
                self.assertEqual(policy.status()["effective_mode"], "lockdown")

                # 4) POST set_observe while in lockdown MUST fail with ERR_LOCKDOWN
                st, _, raw = self._http_req(
                    dash.port,
                    "POST",
                    "/api/action",
                    headers=hdrs,
                    body=json.dumps({"action": "set_observe"}).encode("utf-8"),
                )
                self.assertEqual(st, 400)
                r_deny = json.loads(raw.decode("utf-8"))
                self.assertFalse(r_deny["ok"])
                self.assertEqual(r_deny["error"]["code"], ERR_LOCKDOWN)

                # 5) POST unlock_totp with wrong code -> rejected, stays locked
                st, _, raw = self._http_req(
                    dash.port,
                    "POST",
                    "/api/action",
                    headers=hdrs,
                    body=json.dumps({"action": "unlock_totp", "params": {"totp_code": "000000"}}).encode("utf-8"),
                )
                self.assertEqual(st, 400)
                r_bad = json.loads(raw.decode("utf-8"))
                self.assertFalse(r_bad["ok"])
                self.assertEqual(r_bad["error"]["code"], ERR_TOTP_INVALID)
                self.assertTrue(daemon.locked_down)

                # 6) POST unlock_totp with valid live RFC 6238 code -> unlocks & turns tray green!
                valid_code = compute_totp(totp_secret)
                st, _, raw = self._http_req(
                    dash.port,
                    "POST",
                    "/api/action",
                    headers=hdrs,
                    body=json.dumps({"action": "unlock_totp", "params": {"totp_code": valid_code}}).encode("utf-8"),
                )
                self.assertEqual(st, 200)
                r_ok = json.loads(raw.decode("utf-8"))
                self.assertTrue(r_ok["ok"])
                self.assertTrue(r_ok["result"]["unlocked"])
                self.assertFalse(daemon.locked_down)
                self.assertEqual(daemon.tray.state, "connected")
                self.assertEqual(policy.status()["effective_mode"], "dev")

                # 7) POST revoke all -> succeeds
                st, _, raw = self._http_req(
                    dash.port,
                    "POST",
                    "/api/action",
                    headers=hdrs,
                    body=json.dumps({"action": "revoke", "params": {"all": True}}).encode("utf-8"),
                )
                self.assertEqual(st, 200)
                self.assertTrue(json.loads(raw.decode("utf-8"))["ok"])

                # 8) Verify audit chain integrity & that raw TOTP never leaked into audit.jsonl
                st, _, raw = self._http_req(dash.port, "GET", "/api/status", headers=hdrs)
                s_end = json.loads(raw.decode("utf-8"))
                self.assertTrue(s_end["audit_chain"]["valid"])
                self.assertGreaterEqual(s_end["audit_chain"]["count"], 5)
                audit_text = (base / "audit" / "audit.jsonl").read_text(encoding="utf-8")
                self.assertNotIn(valid_code, audit_text)
            finally:
                dash.stop()
                daemon.stop()
                server.stop()

    def test_offline_lockdown_preserved_on_reconnect_and_lease_diff_visible(self) -> None:
        """Regression #2 & #4: offline emergency stop pushes lockdown to Broker on reconnect
        (never silently overwritten by Broker's stale 'dev'), remote WeChat unlock recovers
        cleanly when no pending offline stop exists, and active L2 lease diff is exposed."""
        if sys.platform != "win32":
            self.skipTest("Windows only")

        from src.broker.audit import AuditLogger
        from src.broker.http_server import BrokerApp
        from src.broker.pipe_server import WindowsNamedPipeServer
        from src.broker.policy import PolicyEngine
        from src.broker.totp_auth import (
            TOTPAuthenticator,
            compute_totp,
            generate_totp_secret,
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            base = Path(tmpdir)
            totp_secret = generate_totp_secret()
            totp = TOTPAuthenticator(
                secret=totp_secret,
                state_path=base / "state" / "totp_state.json",
            )
            policy = PolicyEngine(
                policy_path=base / "state" / "policy.json",
                leases_path=base / "state" / "leases.json",
                totp=totp,
            )
            audit = AuditLogger(base / "audit" / "audit.jsonl")
            ephemeral_pipe = rf"\\.\pipe\muse-offline-lk-{os.getpid()}-{int(time.time() * 1000)}"
            app_holder: list[BrokerApp] = []

            # Start daemon FIRST while Broker server is OFFLINE
            daemon = DesktopDaemon(
                pipe_name=ephemeral_pipe,
                headless=True,
                enable_hotkey=False,
                heartbeat_interval=0,
            )
            dash = LocalDashboardServer(
                daemon,
                data_dir=tmpdir,
                _tailscale_fn=lambda: {"installed": False, "ip": None, "backend_state": None, "muse_peer": None},
                _health_fn=lambda _u: True,
            )
            daemon.start()
            dash.start()
            try:
                # 1) Trigger offline emergency lockdown while pipe is disconnected
                lk = daemon.trigger_lockdown("offline_tray_stop")
                self.assertTrue(lk["locked_down"])
                self.assertFalse(lk["broker_notified"])
                self.assertEqual(daemon.pending_lockdown_reason, "offline_tray_stop")

                # 2) Now bring up Broker (whose persisted mode is still stale 'dev'!)
                server = WindowsNamedPipeServer(
                    pipe_name=ephemeral_pipe,
                    on_lockdown=lambda r: app_holder[0].handle_desktop_lockdown_event(r),
                    on_owner_command=lambda a, p: app_holder[0].handle_owner_command(a, p),
                )
                broker_app = BrokerApp(
                    hmac_secret=b"test-secret-key-32bytes-minimum!",
                    policy=policy,
                    audit=audit,
                    desktop_transport=server,
                )
                app_holder.append(broker_app)
                server.start()
                try:
                    deadline = time.monotonic() + 5.0
                    while time.monotonic() < deadline and not (
                        server.is_connected()
                        and daemon.pipe_client.connected
                        and policy.status()["effective_mode"] == "lockdown"
                        and daemon.pending_lockdown_reason is None
                    ):
                        time.sleep(0.05)

                    # Offline stop MUST have locked Broker and NEVER been overwritten by stale 'dev'
                    self.assertTrue(daemon.locked_down)
                    self.assertEqual(daemon.tray.state, "lockdown")
                    self.assertEqual(policy.status()["effective_mode"], "lockdown")
                    self.assertIsNone(daemon.pending_lockdown_reason)

                    # 3) Simulate remote WeChat TOTP unlock on Broker with dropped desktop.resume:
                    now_ts = time.time()
                    unlock_code = compute_totp(totp_secret, timestamp=now_ts)
                    u_res = policy.unlock_to_dev(unlock_code, reason="wechat_remote_unlock", now=now_ts)
                    self.assertTrue(u_res["ok"])
                    # Still locally locked until next status poll (simulating dropped desktop.resume)
                    self.assertTrue(daemon.locked_down)

                    # Next dashboard /api/status poll reconciles cleanly because no pending offline stop
                    hdrs = {"X-Muse-Dash-Token": dash.token}
                    st, _, raw = self._http_req(dash.port, "GET", "/api/status", headers=hdrs)
                    self.assertEqual(st, 200)
                    s_rec = json.loads(raw.decode("utf-8"))
                    self.assertEqual(s_rec["policy"]["effective_mode"], "dev")
                    self.assertFalse(daemon.locked_down)
                    self.assertEqual(daemon.tray.state, "connected")

                    # 4) Grant a scoped L2 lease and verify real diff + reason surface in /api/status
                    prop_ok, prop_res, prop_err = policy.propose(
                        {
                            "add_paths_write": [tmpdir],
                            "add_apps": ["python.exe"],
                            "add_capabilities": ["clipboard_read"],
                            "ttl_minutes": 30,
                            "reason": "剪辑导出测试",
                        },
                        now=now_ts + 35,
                    )
                    self.assertTrue(prop_ok, f"propose failed: {prop_err}")
                    assert prop_res is not None
                    lease_code = compute_totp(totp_secret, timestamp=now_ts + 35)
                    app_ok, app_res, app_err = policy.approve(
                        proposal_id=prop_res["proposal_id"],
                        totp_code=lease_code,
                        now=now_ts + 35,
                    )
                    self.assertTrue(app_ok, f"approve failed: {app_err}")

                    st, _, raw = self._http_req(dash.port, "GET", "/api/status", headers=hdrs)
                    self.assertEqual(st, 200)
                    s_lease = json.loads(raw.decode("utf-8"))
                    leases = s_lease["policy"]["active_leases"]
                    self.assertEqual(len(leases), 1)
                    self.assertEqual(leases[0]["reason"], "剪辑导出测试")
                    self.assertIn("clipboard_read", leases[0]["diff"]["add_capabilities"])
                    self.assertIn("python.exe", leases[0]["diff"]["add_apps"])
                finally:
                    server.stop()
            finally:
                dash.stop()
                daemon.stop()

    def test_live_win32_overlapped_pipe_broker_desktopd_e2e(self) -> None:
        """Real Windows Overlapped Named Pipe E2E between Broker pipe_server & desktopd."""
        if sys.platform != "win32":
            self.skipTest("Windows only")
        from src.broker.pipe_server import WindowsNamedPipeServer

        ephemeral_pipe = rf"\\.\pipe\muse-desktopd-e2e-{os.getpid()}-{int(time.time() * 1000)}"
        lockdown_events: list[str] = []
        lockdown_sig = threading.Event()

        def on_lockdown(reason: str) -> None:
            lockdown_events.append(reason)
            lockdown_sig.set()

        server = WindowsNamedPipeServer(
            pipe_name=ephemeral_pipe,
            on_lockdown=on_lockdown,
        )
        daemon = DesktopDaemon(
            pipe_name=ephemeral_pipe,
            headless=True,
            enable_hotkey=False,
            heartbeat_interval=0,
        )
        server.start()
        daemon.start()
        try:
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline and not (
                server.is_connected() and daemon.pipe_client.connected
            ):
                time.sleep(0.05)
            self.assertTrue(server.is_connected(), "Broker pipe server did not accept desktopd")
            self.assertTrue(daemon.pipe_client.connected, "desktopd did not connect to Broker")

            # Live RPC over real Win32 Overlapped Named Pipe
            ok, result, err = server.request("ping", {}, {"mode": "dev", "tier": "L1"}, timeout=5.0)
            self.assertTrue(ok, f"ping failed: {err}")
            self.assertEqual(result["pong"], True)
            self.assertEqual(result["version"], PROTOCOL_VERSION)

            # Live unsolicited lockdown event from desktopd while server is waiting in overlapped read
            lk = daemon.trigger_lockdown("tray_red_button_e2e")
            self.assertTrue(lk["broker_notified"])
            self.assertTrue(
                lockdown_sig.wait(timeout=3.0),
                "Broker pipe server did not receive unsolicited lockdown event",
            )
            self.assertEqual(lockdown_events, ["tray_red_button_e2e"])
        finally:
            daemon.stop()
            server.stop()


if __name__ == "__main__":
    unittest.main()

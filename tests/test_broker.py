"""Comprehensive security & functional test suite for src/common and src/broker."""

from __future__ import annotations

import ctypes
import http.client
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from src.broker.audit import AuditLogger
from src.broker.http_server import BrokerApp, BrokerHTTPServer
from src.broker.pipe_server import DesktopTransport, WindowsNamedPipeServer, build_pipe_sddl
from src.broker.policy import PolicyEngine
from src.broker.totp_auth import TOTPAuthenticator, compute_totp, generate_totp_secret, provisioning_uri
from src.common.protocol import (
    ERR_AUTH,
    ERR_BAD_REQUEST,
    ERR_DESKTOP_OFFLINE,
    ERR_L3_BLOCKED,
    ERR_LOCKDOWN,
    ERR_POLICY_DENIED,
    ERR_RATE_LIMIT,
    ERR_REPLAY,
    ERR_TOTP_INVALID,
    ERR_TOTP_LOCKED,
    HEADER_NONCE,
    HEADER_SIGNATURE,
    HEADER_TIMESTAMP,
    NonceCache,
    is_l3_path,
    is_l3_process,
    is_l3_window_title,
    make_pipe_event,
    make_pipe_res,
    sign_request,
    verify_request,
)


class MockDesktopTransport(DesktopTransport):
    """In-memory mock desktop transport for fast deterministic tests."""

    def __init__(self, connected: bool = True) -> None:
        self.connected = connected
        self.calls: List[Tuple[str, Dict[str, Any], Dict[str, Any]]] = []
        self.next_result: Any = {"mock": True}

    def is_connected(self) -> bool:
        return self.connected

    def request(
        self,
        method: str,
        params: Dict[str, Any],
        policy_ctx: Dict[str, Any],
        timeout: float = 180.0,
    ) -> Tuple[bool, Any, Optional[Dict[str, Any]]]:
        if not self.connected:
            return False, None, {"code": ERR_DESKTOP_OFFLINE, "message": "offline"}
        self.calls.append((method, params, policy_ctx))
        return True, self.next_result, None


class TestL3HardLockMatchers(unittest.TestCase):
    def test_l3_paths_direct_and_case_insensitive(self) -> None:
        blocked = [
            r"C:\ProgramData\MuseBroker\secrets\totp.key",
            r"c:/programdata/musebroker/state/policy.json",
            r"C:\Users\alice\.ssh\id_ed25519",
            r"C:\Users\alice\.AWS\credentials",
            r"C:\Users\alice\.gnupg\secring.gpg",
            r"C:\Users\alice\.kube\config",
            r"C:\Users\alice\.codex\auth.json",
            r"C:\Users\alice\.gemini\antigravity\mcp_config.json",
            r"C:\Users\alice\AppData\Local\Google\Chrome\User Data\Default\Login Data",
            r"C:\Users\alice\AppData\Local\Microsoft\Edge\User Data\Default\Cookies",
            r"C:\Users\alice\AppData\Roaming\Mozilla\Firefox\Profiles\abc.default\key4.db",
            r"C:\Users\alice\Documents\WeChat Files\wxid_123\Msg\MicroMsg.db",
            r"D:\xwechat_files\wxid_123\db_storage\message.db",
            r"C:\Program Files\Tencent\WeChat\WeChat.exe",
            r"C:\Users\alice\Vault\passwords.kdbx",
            r"C:\Users\alice\AppData\Roaming\Bitwarden\data.json",
            r"C:\Users\alice\AppData\Local\1Password\app.db",
            r"C:\Windows\System32\config\SAM",
            r"C:\Windows\System32\Tasks\MuseTask",
            r"C:\ProgramData\Microsoft\Windows Defender\Scans",
            r"C:\ProgramData\Tailscale\server-state.conf",
            r"C:\Users\alice\AppData\Roaming\io.github.clash-verge-rev.clash-verge-rev\profiles\Merge.yaml",
            r"C:\Program Files\NetEase\GameViewer\GameViewer.exe",
            r"D:\UURemote\config.ini",
        ]
        for p in blocked:
            with self.subTest(path=p):
                self.assertTrue(is_l3_path(p), f"Expected L3 block for {p}")

    def test_l3_evasion_attempts_blocked(self) -> None:
        evasions = [
            # .. traversal
            r"C:\Users\alice\Desktop\..\.ssh\id_rsa",
            r"D:\Antigravity\..\..\ProgramData\MuseBroker\state\policy.json",
            # Trailing dot / trailing space Windows Win32 normalization bypass
            r"C:\ProgramData\MuseBroker.\secrets\totp.key",
            r"C:\ProgramData\MuseBroker \evil",
            r"C:\Users\alice\.ssh \id_rsa",
            r"C:\Users\alice\.ssh.\id_rsa",
            r"D:\vault\passwords.kdbx.",
            r"D:\vault\passwords.kdbx ",
            r"C:\ProgramData\Tailscale.\state.json",
            # Extended-length local prefix
            r"\\?\C:\Users\alice\.ssh\id_rsa",
            r"\\?\C:\ProgramData\MuseBroker\secrets\totp.key",
            # UNC & Win32 device namespace
            r"\\evil-server\share\payload.ps1",
            r"//evil-server/share/file.txt",
            r"\\?\UNC\server\share\secret.txt",
            r"\\.\PhysicalDrive0",
            r"\\.\pipe\muse-desktop-v1",
            r"\??\C:\Users\alice\.ssh\id_rsa",
            # NTFS Alternate Data Streams (ADS)
            r"D:\Antigravity\notes.txt:hidden_stream",
            r"C:\Users\alice\Desktop\a.txt::$DATA",
            # 8.3 short names (both existing C:\PROGRA~3 and synthetic)
            r"C:\PROGRA~3\MuseBroker\secrets\totp.key",
            r"C:\Users\alice\WECHAT~1\db.sqlite",
            # Control chars / null byte
            "D:\\work\\a.txt\x00.png",
        ]
        for p in evasions:
            with self.subTest(evasion=p):
                self.assertTrue(is_l3_path(p), f"Expected L3 evasion block for {p!r}")

    @unittest.skipUnless(sys.platform == "win32", "Windows NTFS junction test")
    def test_l3_ntfs_junction_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            secret_dir = base / ".ssh"
            secret_dir.mkdir()
            (secret_dir / "id_rsa").write_text("PRIVATE", encoding="utf-8")

            work_dir = base / "work"
            work_dir.mkdir()
            junction = work_dir / "innocent_link"
            # NTFS directory junction (works without Admin on Windows!)
            proc = subprocess.run(
                ["cmd", "/c", "mklink", "/J", str(junction), str(secret_dir)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, f"mklink /J failed: {proc.stderr}")
            try:
                self.assertTrue(is_l3_path(str(junction)))
                self.assertTrue(is_l3_path(str(junction / "id_rsa")))
            finally:
                subprocess.run(["cmd", "/c", "rmdir", str(junction)], capture_output=True)

    def test_l3_non_sensitive_paths_allowed(self) -> None:
        safe = [
            r"D:\Projects\muse-pc-control\src\broker\policy.py",
            r"G:\素材\demo.mp4",
            r"C:\Users\alice\Desktop\todo.md",
            r"C:\Users\alice\Downloads\report.pdf",
            r"D:\MuseWorkspace\browser-profile\Default\Preferences",
            r"D:\Projects\wechat-demo\index.ts",
        ]
        for p in safe:
            with self.subTest(path=p):
                self.assertFalse(is_l3_path(p), f"Unexpected L3 block for safe path {p}")

    def test_l3_process_and_window_titles(self) -> None:
        for exe in (
            "WeChat.exe",
            "weixin",
            r"C:\Program Files\Tencent\WeChat\WeChat.exe",
            "KeePassXC.exe",
            "Bitwarden.exe",
            "1Password.exe",
            "consent.exe",
            "regedit.exe",
            "taskschd.exe",
            "SecHealthUI.exe",
            "GameViewer.exe",
            "GameViewerService.exe",
            "UURemote.exe",
            "MuseBroker.exe",
        ):
            self.assertTrue(is_l3_process(exe), f"Expected L3 process block for {exe}")

        for ok_exe in ("notepad.exe", "JianyingPro.exe", "python.exe", "explorer.exe"):
            self.assertFalse(is_l3_process(ok_exe), f"Unexpected L3 process block for {ok_exe}")

        for title in (
            "微信",
            "WeChat",
            "支付宝 - 收银台",
            "中国工商银行网上银行",
            "Bitwarden Password Manager",
            "用户账户控制",
            "网易UU远程",
            "注册表编辑器",
            "Windows 安全中心",
        ):
            self.assertTrue(is_l3_window_title(title), f"Expected L3 title block for {title}")

        for ok_title in ("微信指挥电脑方案_V2纯微信版.md - 记事本", "剪映专业版", "D:\\Antigravity"):
            self.assertFalse(is_l3_window_title(ok_title), f"Unexpected L3 title block for {ok_title}")


class TestTOTPAuth(unittest.TestCase):
    def test_rfc6238_sha1_test_vector(self) -> None:
        # RFC 6238 Appendix B: ASCII "12345678901234567890" -> Base32 "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        # At T = 59s -> 8-digit 94287082 -> 6-digit "287082"
        # At T = 1111111109s -> 8-digit 07081804 -> 6-digit "081804"
        secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        self.assertEqual(compute_totp(secret, timestamp=59), "287082")
        self.assertEqual(compute_totp(secret, timestamp=1111111109), "081804")

    def test_valid_replay_and_three_fail_lockout(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state_path = Path(tmp) / "totp_state.json"
            secret = generate_totp_secret()
            self.assertIn("otpauth://totp/", provisioning_uri(secret))

            auth = TOTPAuthenticator(secret, state_path=state_path)
            t0 = 1_750_000_000.0
            code0 = auth.current_code(now=t0)

            # 1) Valid fresh code succeeds
            ok, err, _ = auth.verify(code0, now=t0)
            self.assertTrue(ok)
            self.assertIsNone(err)

            # 2) Reusing exact same 30s-window code is rejected (anti-replay)
            ok, err, _ = auth.verify(code0, now=t0 + 5.0)
            self.assertFalse(ok)
            self.assertEqual(err, ERR_TOTP_INVALID)

            # 3) Persisted anti-replay survives restart
            auth_reloaded = TOTPAuthenticator(secret, state_path=state_path)
            ok, err, _ = auth_reloaded.verify(code0, now=t0 + 10.0)
            self.assertFalse(ok)
            self.assertEqual(err, ERR_TOTP_INVALID)

            # 4) Next time step (+30s) succeeds & resets consecutive failures
            t1 = t0 + 30.0
            code1 = auth_reloaded.current_code(now=t1)
            ok, err, _ = auth_reloaded.verify(code1, now=t1)
            self.assertTrue(ok)
            self.assertIsNone(err)

            # 5) 3 consecutive failures trigger 10-minute lockout
            t2 = t1 + 30.0
            bad_code = "000000" if auth_reloaded.current_code(now=t2) != "000000" else "999999"
            ok1, e1, _ = auth_reloaded.verify(bad_code, now=t2)
            ok2, e2, _ = auth_reloaded.verify(bad_code, now=t2 + 1)
            ok3, e3, _ = auth_reloaded.verify(bad_code, now=t2 + 2)
            self.assertFalse(ok1)
            self.assertEqual(e1, ERR_TOTP_INVALID)
            self.assertFalse(ok2)
            self.assertEqual(e2, ERR_TOTP_INVALID)
            self.assertFalse(ok3)
            self.assertEqual(e3, ERR_TOTP_LOCKED)

            # Even a VALID code is blocked during lockout
            t3 = t2 + 60.0
            valid_during_lock = auth_reloaded.current_code(now=t3)
            ok_lock, e_lock, _ = auth_reloaded.verify(valid_during_lock, now=t3)
            self.assertFalse(ok_lock)
            self.assertEqual(e_lock, ERR_TOTP_LOCKED)

            # After 10 minutes (600s), lockout clears and valid code succeeds
            t4 = t2 + 610.0
            valid_after = auth_reloaded.current_code(now=t4)
            ok_after, e_after, _ = auth_reloaded.verify(valid_after, now=t4)
            self.assertTrue(ok_after)
            self.assertIsNone(e_after)


class TestPolicyEngine(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self.secret = generate_totp_secret()
        self.totp = TOTPAuthenticator(self.secret, state_path=self.base / "totp_state.json")
        self.policy = PolicyEngine(
            policy_path=self.base / "policy.json",
            leases_path=self.base / "leases.json",
            totp=self.totp,
            default_allowed_roots=[r"D:\\", r"G:\\", r"C:\Users\alice"],
            max_actions_per_min=50,
        )
        self.t = 1_760_000_000.0

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_l1_defaults_and_boundaries(self) -> None:
        # Allowed in default L1 dev mode
        ok, err, ctx = self.policy.authorize("fs.read", {"path": r"D:\Antigravity\demo.txt"}, now=self.t)
        self.assertTrue(ok, err)
        self.assertEqual(ctx["mode"], "dev")

        ok, err, _ = self.policy.authorize("fs.write", {"path": r"C:\Users\alice\Desktop\note.txt", "content": "hi"}, now=self.t)
        self.assertTrue(ok, err)

        ok, err, _ = self.policy.authorize("fs.trash", {"path": r"G:\tmp\old.txt"}, now=self.t)
        self.assertTrue(ok, err)

        ok, err, _ = self.policy.authorize("agent.run", {"project_dir": r"D:\Projects\muse-pc-control"}, now=self.t)
        self.assertTrue(ok, err)

        ok, err, _ = self.policy.authorize("shell.run", {"command": "git status", "cwd": r"D:\Projects\muse-pc-control"}, now=self.t)
        self.assertTrue(ok, err)

        # argv list format + empty cwd="" must work for safe read-only git
        ok, err, _ = self.policy.authorize("shell.run", {"argv": ["git", "status"], "cwd": ""}, now=self.t)
        self.assertTrue(ok, err)
        ok, err, _ = self.policy.authorize("shell.run", {"argv": ["git", "branch", "--show-current"]}, now=self.t)
        self.assertTrue(ok, err)

        ok, err, _ = self.policy.authorize("ui.input", {"keys": "ctrl+s"}, now=self.t)
        self.assertTrue(ok, err)

        # Denied in L1 (outside allowed roots / L2 gated / dangerous flags / interpreters / scripts)
        for method, params, expected_code in [
            ("fs.read", {"path": r"C:\TempExternal\a.txt"}, ERR_POLICY_DENIED),
            ("fs.read", {"path": r"C:\Users\alice2\a.txt"}, ERR_POLICY_DENIED),  # prefix boundary check!
            ("fs.delete_permanent", {"path": r"D:\tmp\a.txt"}, ERR_POLICY_DENIED),
            ("clipboard.get", {}, ERR_POLICY_DENIED),
            ("shell.run", {"command": "dir C:\\"}, ERR_POLICY_DENIED),
            ("shell.run", {"command": "git status && whoami"}, ERR_POLICY_DENIED),
            # Dangerous git flags & mutating branch ops blocked in L1
            ("shell.run", {"argv": ["git", "-c", "core.sshCommand=calc", "status"]}, ERR_POLICY_DENIED),
            ("shell.run", {"argv": ["git", "--config-env=core.sshCommand=X", "status"]}, ERR_POLICY_DENIED),
            ("shell.run", {"argv": ["git", "--exec-path=C:\\evil", "status"]}, ERR_POLICY_DENIED),
            ("shell.run", {"argv": ["git", "--git-dir=C:\\evil", "status"]}, ERR_POLICY_DENIED),
            ("shell.run", {"argv": ["git", "diff", "--ext-diff"]}, ERR_POLICY_DENIED),
            ("shell.run", {"argv": ["git", "diff", "--textconv"]}, ERR_POLICY_DENIED),
            ("shell.run", {"argv": ["git", "branch", "-D", "main"]}, ERR_POLICY_DENIED),
            ("shell.run", {"argv": ["git", "branch", "-m", "new"]}, ERR_POLICY_DENIED),
            ("shell.run", {"argv": ["git", "branch", "new-branch"]}, ERR_POLICY_DENIED),
            # L1 app.launch blocks shells, IDEs, interpreters, LOLBins, and scripts
            ("app.launch", {"app": "powershell.exe"}, ERR_POLICY_DENIED),
            ("app.launch", {"app": "code.exe"}, ERR_POLICY_DENIED),
            ("app.launch", {"app": "cursor.exe"}, ERR_POLICY_DENIED),
            ("app.launch", {"app": "python.exe"}, ERR_POLICY_DENIED),
            ("app.launch", {"app": "python3.13.exe"}, ERR_POLICY_DENIED),
            ("app.launch", {"app": "node.exe"}, ERR_POLICY_DENIED),
            ("app.launch", {"app": "rundll32.exe"}, ERR_POLICY_DENIED),
            ("app.launch", {"app": "certutil.exe"}, ERR_POLICY_DENIED),
            ("app.launch", {"app": "curl.exe"}, ERR_POLICY_DENIED),
            ("app.launch", {"app": r"D:\scripts\run.bat"}, ERR_POLICY_DENIED),
            ("app.launch", {"app": r"D:\scripts\payload.ps1"}, ERR_POLICY_DENIED),
            ("app.launch", {"app": r"D:\scripts\drop.vbs"}, ERR_POLICY_DENIED),
            ("app.launch", {"app": r"D:\scripts\evil.hta"}, ERR_POLICY_DENIED),
            # L1 blocked hotkeys
            ("ui.input", {"keys": "win+r"}, ERR_POLICY_DENIED),
            ("ui.input", {"keys": "win+l"}, ERR_POLICY_DENIED),
            ("ui.input", {"keys": "win+i"}, ERR_POLICY_DENIED),
            ("ui.input", {"keys": "win+pause"}, ERR_POLICY_DENIED),
            ("ui.input", {"keys": ["ctrl", "shift", "esc"]}, ERR_POLICY_DENIED),
            ("agent.run", {"project_dir": r"D:\Antigravity", "dangerously_skip_permissions": True}, ERR_POLICY_DENIED),
            # L3 hard blocks
            ("fs.read", {"path": r"C:\Users\alice\.ssh\id_rsa"}, ERR_L3_BLOCKED),
            ("fs.read", {"path": r"C:\ProgramData\MuseBroker\secrets\totp.key"}, ERR_L3_BLOCKED),
            ("app.launch", {"app": "WeChat.exe"}, ERR_L3_BLOCKED),
            ("app.launch", {"app": "GameViewer.exe"}, ERR_L3_BLOCKED),
            ("ui.input", {"keys": "ctrl+alt+del"}, ERR_L3_BLOCKED),
            ("window.focus", {"title": "支付宝 - 收银台"}, ERR_L3_BLOCKED),
        ]:
            with self.subTest(method=method, params=params):
                ok, err, _ = self.policy.authorize(method, params, now=self.t)
                self.assertFalse(ok)
                self.assertEqual(err["code"], expected_code)

    def test_propose_approve_ttl_auto_expiry_and_l3_immutability(self) -> None:
        # Proposing L3 path or process is rejected outright
        ok, _, err = self.policy.propose({"add_paths_read": [r"C:\Users\alice\.ssh"], "ttl_minutes": 30}, now=self.t)
        self.assertFalse(ok)
        self.assertEqual(err["code"], ERR_L3_BLOCKED)

        ok, _, err = self.policy.propose({"add_apps": ["WeChat.exe"], "ttl_minutes": 30}, now=self.t)
        self.assertFalse(ok)
        self.assertEqual(err["code"], ERR_L3_BLOCKED)

        # Invalid TTL rejected
        ok, _, err = self.policy.propose({"add_capabilities": ["clipboard_read"], "ttl_minutes": 5}, now=self.t)
        self.assertFalse(ok)
        self.assertEqual(err["code"], ERR_BAD_REQUEST)
        ok, _, err = self.policy.propose({"add_capabilities": ["clipboard_read"], "ttl_minutes": 300}, now=self.t)
        self.assertFalse(ok)
        self.assertEqual(err["code"], ERR_BAD_REQUEST)

        # Valid L2 proposal
        ok, prop, err = self.policy.propose(
            {
                "add_paths_write": [r"C:\TempWork"],
                "add_capabilities": ["clipboard_read", "shell_freeform"],
                "ttl_minutes": 30,
                "reason": "临时导出资料",
            },
            now=self.t,
        )
        self.assertTrue(ok, err)
        pid = prop["proposal_id"]
        self.assertIn(pid, prop["summary_zh"])
        self.assertIn("L3", prop["summary_zh"])

        # Proposal expires after 3 minutes (180s)
        ok_exp, _, err_exp = self.policy.approve(pid, self.totp.current_code(now=self.t + 185), now=self.t + 185)
        self.assertFalse(ok_exp)
        self.assertEqual(err_exp["code"], ERR_BAD_REQUEST)

        # Create fresh proposal and approve with valid TOTP
        t_start = self.t + 200
        ok, prop2, _ = self.policy.propose(
            {
                "add_paths_write": [r"C:\TempWork"],
                "add_capabilities": ["clipboard_read", "shell_freeform"],
                "ttl_minutes": 30,
            },
            now=t_start,
        )
        self.assertTrue(ok)
        pid2 = prop2["proposal_id"]

        ok, res, err = self.policy.approve(pid2, self.totp.current_code(now=t_start), now=t_start)
        self.assertTrue(ok, err)
        self.assertTrue(res["approved"])
        self.assertIsNotNone(res["lease_id"])

        # Granted capabilities now work!
        ok, err, ctx = self.policy.authorize("clipboard.get", {}, now=t_start + 10)
        self.assertTrue(ok, err)
        self.assertEqual(ctx["tier"], "L2")
        ok, err, _ = self.policy.authorize("fs.write", {"path": r"C:\TempWork\out.txt", "content": "ok"}, now=t_start + 10)
        self.assertTrue(ok, err)
        ok, err, _ = self.policy.authorize("shell.run", {"command": "echo hi", "cwd": r"C:\TempWork"}, now=t_start + 10)
        self.assertTrue(ok, err)

        # L3 STILL hard-blocked even during active L2 lease (including L2 shell.run binaries & path args)!
        ok, err, _ = self.policy.authorize("fs.read", {"path": r"C:\Users\alice\.ssh\id_rsa"}, now=t_start + 10)
        self.assertFalse(ok)
        self.assertEqual(err["code"], ERR_L3_BLOCKED)
        ok, err, _ = self.policy.authorize("shell.run", {"argv": ["reg", "query", "HKLM\\SAM"]}, now=t_start + 10)
        self.assertFalse(ok)
        self.assertEqual(err["code"], ERR_L3_BLOCKED)
        ok, err, _ = self.policy.authorize(
            "shell.run",
            {"argv": ["cmd", "/c", "type", r"C:\Users\alice\.ssh\id_rsa"]},
            now=t_start + 10,
        )
        self.assertFalse(ok)
        self.assertEqual(err["code"], ERR_L3_BLOCKED)
        # Valid --flag=path in L2 allowed, while --flag=<L3 path> blocked!
        ok, err, _ = self.policy.authorize(
            "shell.run",
            {"argv": ["tool.exe", r"--out=C:\TempWork\report.txt"], "cwd": r"C:\TempWork"},
            now=t_start + 10,
        )
        self.assertTrue(ok, err)
        ok, err, _ = self.policy.authorize(
            "shell.run",
            {"argv": ["tool.exe", r"--out=C:\Users\alice\.ssh\id_rsa"], "cwd": r"C:\TempWork"},
            now=t_start + 10,
        )
        self.assertFalse(ok)
        self.assertEqual(err["code"], ERR_L3_BLOCKED)

        # After 31 minutes, TTL lease auto-expires and reverts to L1!
        t_expired = t_start + 31 * 60
        ok, err, _ = self.policy.authorize("clipboard.get", {}, now=t_expired)
        self.assertFalse(ok)
        self.assertEqual(err["code"], ERR_POLICY_DENIED)
        ok, err, _ = self.policy.authorize("fs.write", {"path": r"C:\TempWork\out.txt", "content": "no"}, now=t_expired)
        self.assertFalse(ok)
        self.assertEqual(err["code"], ERR_POLICY_DENIED)

    def test_narrow_lease_policy_ctx_fine_grained_flags(self) -> None:
        # Granting ONLY read access to C:\TempRead must NOT flip L2 permanent delete/clipboard/shell/gui flags!
        ok, prop, err = self.policy.propose({"add_paths_read": [r"C:\TempRead"], "ttl_minutes": 30}, now=self.t)
        self.assertTrue(ok, err)
        ok, _, err = self.policy.approve(prop["proposal_id"], self.totp.current_code(now=self.t), now=self.t)
        self.assertTrue(ok, err)

        ok, err, ctx = self.policy.authorize("fs.read", {"path": r"C:\TempRead\doc.txt"}, now=self.t + 5)
        self.assertTrue(ok, err)
        self.assertEqual(ctx["tier"], "L2")
        self.assertFalse(ctx["allow_permanent_delete"])
        self.assertFalse(ctx["allow_clipboard"])
        self.assertFalse(ctx["allow_l2_gui"])
        self.assertFalse(ctx["allow_l2_shell"])
        self.assertFalse(ctx["allow_l2_hotkeys"])
        self.assertEqual(ctx["allowed_extra_apps"], [])

    def test_zero_auth_lockdown_and_totp_recovery(self) -> None:
        # Activate an L2 lease first
        ok, prop, _ = self.policy.propose({"add_capabilities": ["clipboard_read"], "ttl_minutes": 30}, now=self.t)
        self.assertTrue(ok)
        ok, _, _ = self.policy.approve(prop["proposal_id"], self.totp.current_code(now=self.t), now=self.t)
        self.assertTrue(ok)

        # Trigger zero-auth lockdown
        res = self.policy.lockdown(reason="wechat_emergency", now=self.t + 5)
        self.assertEqual(res["mode"], "lockdown")
        self.assertEqual(res["cleared_leases"], 1)

        # Every desktop operation blocked with ERR_LOCKDOWN
        ok, err, _ = self.policy.authorize("system.info", {}, now=self.t + 6)
        self.assertFalse(ok)
        self.assertEqual(err["code"], ERR_LOCKDOWN)

        # Zero-auth revoke CANNOT escape lockdown
        rev = self.policy.revoke(mode="observe", now=self.t + 7)
        self.assertEqual(rev["mode"], "lockdown")

        # Recovery requires proposal + fresh TOTP (next 30s window)
        t_rec = self.t + 35
        ok, p_rec, _ = self.policy.propose({"mode": "dev", "ttl_minutes": 30}, now=t_rec)
        self.assertTrue(ok)
        ok, _, err = self.policy.approve(p_rec["proposal_id"], self.totp.current_code(now=t_rec), now=t_rec)
        self.assertTrue(ok, err)

        ok, err, _ = self.policy.authorize("system.info", {}, now=t_rec + 1)
        self.assertTrue(ok, err)

    def test_owner_downgrade_to_observe_and_unlock_to_dev(self) -> None:
        # Activate full-assist L2 lease first
        ok, prop, _ = self.policy.propose({"mode": "full-assist", "ttl_minutes": 30}, now=self.t)
        self.assertTrue(ok)
        ok, _, _ = self.policy.approve(prop["proposal_id"], self.totp.current_code(now=self.t), now=self.t)
        self.assertTrue(ok)
        self.assertEqual(self.policy.status(now=self.t + 1)["effective_mode"], "full-assist")

        # Zero-auth downgrade from full-assist -> observe clears L2 lease & persists policy.json
        res_obs = self.policy.downgrade_to_observe(reason="dashboard_click", now=self.t + 2)
        self.assertTrue(res_obs["ok"])
        self.assertEqual(res_obs["mode"], "observe")
        self.assertEqual(res_obs["effective_mode"], "observe")
        self.assertEqual(res_obs["cleared_leases"], 1)

        reloaded = PolicyEngine(
            policy_path=self.base / "policy.json",
            leases_path=self.base / "leases.json",
            totp=self.totp,
        )
        self.assertEqual(reloaded.status(now=self.t + 3)["mode"], "observe")

        # Unlock from observe -> dev requires valid fresh TOTP
        t1 = self.t + 35
        bad_res = self.policy.unlock_to_dev("000000", now=t1)
        self.assertFalse(bad_res["ok"])
        self.assertEqual(bad_res["error"]["code"], ERR_TOTP_INVALID)

        code1 = self.totp.current_code(now=t1)
        ok_res = self.policy.unlock_to_dev(code1, now=t1)
        self.assertTrue(ok_res["ok"])
        self.assertTrue(ok_res["unlocked"])
        self.assertEqual(ok_res["mode"], "dev")

        # Replaying same TOTP fails
        rep_res = self.policy.unlock_to_dev(code1, now=t1 + 1)
        self.assertFalse(rep_res["ok"])
        self.assertEqual(rep_res["error"]["code"], ERR_TOTP_INVALID)

        # Enter lockdown -> downgrade_to_observe MUST REFUSE exiting lockdown!
        self.policy.lockdown(reason="tray_red_button", now=t1 + 2)
        refused = self.policy.downgrade_to_observe(reason="bypass_attempt", now=t1 + 3)
        self.assertFalse(refused["ok"])
        self.assertEqual(refused["error"]["code"], ERR_LOCKDOWN)
        self.assertEqual(self.policy.status(now=t1 + 4)["mode"], "lockdown")

        # Fresh TOTP in next 30s window unlocks lockdown -> dev and persists
        t2 = t1 + 35
        ok_unlock = self.policy.unlock_to_dev(self.totp.current_code(now=t2), now=t2)
        self.assertTrue(ok_unlock["ok"])
        self.assertEqual(ok_unlock["mode"], "dev")
        reloaded2 = PolicyEngine(
            policy_path=self.base / "policy.json",
            leases_path=self.base / "leases.json",
            totp=self.totp,
        )
        self.assertEqual(reloaded2.status(now=t2 + 1)["mode"], "dev")

    def test_rate_limit(self) -> None:
        tight = PolicyEngine(
            policy_path=self.base / "policy_rl.json",
            leases_path=self.base / "leases_rl.json",
            totp=self.totp,
            max_actions_per_min=3,
        )
        for i in range(3):
            ok, err, _ = tight.authorize("system.info", {}, now=self.t + i)
            self.assertTrue(ok, err)
        ok, err, _ = tight.authorize("system.info", {}, now=self.t + 3)
        self.assertFalse(ok)
        self.assertEqual(err["code"], ERR_RATE_LIMIT)


class TestAuditHashChain(unittest.TestCase):
    def test_append_redact_reload_and_tamper_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "audit.jsonl"
            logger = AuditLogger(log_path)
            logger.append(
                req_id="r1",
                method="policy.approve",
                decision="allow",
                mode="dev",
                params={"proposal_id": "P-1234", "totp_code": "654321", "hmac_secret": "supersecret"},
                result_summary="approved",
            )
            logger.append(
                req_id="r2",
                method="fs.read",
                decision="deny",
                mode="dev",
                params={"path": r"C:\Users\alice\.ssh\id_rsa"},
                error_code=ERR_L3_BLOCKED,
                result_summary="blocked",
            )

            # Verify redaction of TOTP & secrets
            raw_text = log_path.read_text(encoding="utf-8")
            self.assertNotIn("654321", raw_text)
            self.assertNotIn("supersecret", raw_text)
            self.assertIn("***REDACTED***", raw_text)

            # Verify chain integrity & seamless continuation after restart
            ok, err, count = logger.verify_chain()
            self.assertTrue(ok, err)
            self.assertEqual(count, 2)

            logger2 = AuditLogger(log_path)
            logger2.append(req_id="r3", method="system.info", decision="allow", mode="dev")
            ok, err, count = logger2.verify_chain()
            self.assertTrue(ok, err)
            self.assertEqual(count, 3)
            self.assertEqual(len(logger2.tail(limit=2)), 2)

            # Tamper with line 2 -> verify_chain MUST fail!
            lines = log_path.read_text(encoding="utf-8").splitlines()
            tampered_rec = json.loads(lines[1])
            tampered_rec["decision"] = "allow"
            lines[1] = json.dumps(tampered_rec, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
            log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

            ok_t, err_t, _ = logger2.verify_chain()
            self.assertFalse(ok_t)
            self.assertIn("Line 2", err_t or "")


class TestHMACAndHTTPServer(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self.hmac_secret = b"test-256bit-hmac-secret-key-0123456789abcdef"
        self.totp_secret = generate_totp_secret()
        self.now_holder = [1_770_000_000.0]

        self.totp = TOTPAuthenticator(self.totp_secret, state_path=self.base / "totp_state.json")
        self.policy = PolicyEngine(
            policy_path=self.base / "policy.json",
            leases_path=self.base / "leases.json",
            totp=self.totp,
            default_allowed_roots=[r"D:\\", r"G:\\", r"C:\Users\alice"],
        )
        self.audit = AuditLogger(self.base / "audit.jsonl")
        self.mock_desktop = MockDesktopTransport(connected=True)
        self.app = BrokerApp(
            hmac_secret=self.hmac_secret,
            policy=self.policy,
            audit=self.audit,
            desktop_transport=self.mock_desktop,
            clock=lambda: self.now_holder[0],
        )
        self.server = BrokerHTTPServer("127.0.0.1", 0, self.app)
        self.server.start_background()
        self.host, self.port = self.server.server_address

    def tearDown(self) -> None:
        self.server.stop()
        self._tmp.cleanup()

    def _post_rpc(
        self,
        body_obj: Dict[str, Any],
        *,
        secret: Optional[bytes] = None,
        timestamp: Optional[int] = None,
        nonce: Optional[str] = None,
        signature: Optional[str] = None,
    ) -> Tuple[int, Dict[str, Any]]:
        raw = json.dumps(body_obj, ensure_ascii=False).encode("utf-8")
        ts = int(self.now_holder[0]) if timestamp is None else timestamp
        nc = uuid.uuid4().hex if nonce is None else nonce
        sig = sign_request(secret or self.hmac_secret, ts, nc, raw) if signature is None else signature

        conn = http.client.HTTPConnection(self.host, self.port, timeout=5)
        try:
            conn.request(
                "POST",
                "/rpc",
                body=raw,
                headers={
                    "Content-Type": "application/json",
                    HEADER_TIMESTAMP: str(ts),
                    HEADER_NONCE: nc,
                    HEADER_SIGNATURE: sig,
                },
            )
            resp = conn.getresponse()
            data = json.loads(resp.read().decode("utf-8"))
            return resp.status, data
        finally:
            conn.close()

    def test_healthz_endpoint(self) -> None:
        conn = http.client.HTTPConnection(self.host, self.port, timeout=5)
        try:
            conn.request("GET", "/healthz")
            resp = conn.getresponse()
            self.assertEqual(resp.status, 200)
            self.assertEqual(json.loads(resp.read().decode("utf-8")), {"status": "ok"})
        finally:
            conn.close()

    def test_hmac_auth_skew_and_nonce_replay(self) -> None:
        # Wrong signature -> 401 ERR_AUTH
        status, data = self._post_rpc({"id": "1", "method": "policy.status", "params": {}}, secret=b"wrong-secret")
        self.assertEqual(status, 401)
        self.assertEqual(data["error"]["code"], ERR_AUTH)

        # Stale timestamp (>120s skew) -> 401 ERR_AUTH
        status, data = self._post_rpc(
            {"id": "2", "method": "policy.status", "params": {}},
            timestamp=int(self.now_holder[0]) - 200,
        )
        self.assertEqual(status, 401)
        self.assertEqual(data["error"]["code"], ERR_AUTH)

        # Valid request succeeds, replaying exact same nonce fails with 409 ERR_REPLAY
        fixed_nonce = "nonce-replay-check-123456"
        status1, data1 = self._post_rpc({"id": "3", "method": "policy.status", "params": {}}, nonce=fixed_nonce)
        self.assertEqual(status1, 200)
        self.assertTrue(data1["ok"])
        self.assertEqual(data1["result"]["mode"], "dev")
        self.assertTrue(data1["result"]["desktop_connected"])

        status2, data2 = self._post_rpc({"id": "3", "method": "policy.status", "params": {}}, nonce=fixed_nonce)
        self.assertEqual(status2, 409)
        self.assertEqual(data2["error"]["code"], ERR_REPLAY)

    def test_rpc_forwarding_policy_and_audit(self) -> None:
        # Authorized desktop call forwards with policy_ctx
        self.mock_desktop.next_result = {"hostname": "HP-WIN11"}
        status, data = self._post_rpc({"id": "sys1", "method": "system.info", "params": {}})
        self.assertEqual(status, 200)
        self.assertTrue(data["ok"])
        self.assertEqual(data["result"]["hostname"], "HP-WIN11")
        self.assertEqual(len(self.mock_desktop.calls), 1)
        self.assertEqual(self.mock_desktop.calls[0][2]["mode"], "dev")

        # L3 path blocked at Broker BEFORE reaching desktopd!
        status, data = self._post_rpc(
            {"id": "l3", "method": "fs.read", "params": {"path": r"C:\Users\alice\.ssh\id_rsa"}}
        )
        self.assertEqual(status, 200)
        self.assertFalse(data["ok"])
        self.assertEqual(data["error"]["code"], ERR_L3_BLOCKED)
        self.assertEqual(len(self.mock_desktop.calls), 1)  # never forwarded!

        # Offline desktop returns ERR_DESKTOP_OFFLINE
        self.mock_desktop.connected = False
        status, data = self._post_rpc({"id": "sys2", "method": "system.info", "params": {}})
        self.assertEqual(status, 200)
        self.assertFalse(data["ok"])
        self.assertEqual(data["error"]["code"], ERR_DESKTOP_OFFLINE)

        # Unsolicited lockdown event from desktop immediately locks broker
        self.mock_desktop.connected = True
        self.app.handle_desktop_lockdown_event("tray_red_button")
        status, data = self._post_rpc({"id": "sys3", "method": "system.info", "params": {}})
        self.assertEqual(status, 200)
        self.assertFalse(data["ok"])
        self.assertEqual(data["error"]["code"], ERR_LOCKDOWN)

        # audit.tail works even during lockdown and confirms chain_valid
        status, data = self._post_rpc({"id": "aud1", "method": "audit.tail", "params": {"limit": 20}})
        self.assertEqual(status, 200)
        self.assertTrue(data["ok"])
        self.assertTrue(data["result"]["chain_valid"])
        self.assertGreaterEqual(data["result"]["count"], 4)

    def test_http_end_to_end_propose_approve_revoke_and_lockdown(self) -> None:
        # 1) Propose clipboard_read via HTTP /rpc
        st, prop_res = self._post_rpc(
            {
                "id": "p1",
                "method": "policy.propose",
                "params": {"add_capabilities": ["clipboard_read"], "ttl_minutes": 30, "reason": "读取剪贴板"},
            }
        )
        self.assertEqual(st, 200)
        self.assertTrue(prop_res["ok"])
        pid = prop_res["result"]["proposal_id"]

        # 2) clipboard.get denied before approval
        st, deny_res = self._post_rpc({"id": "c1", "method": "clipboard.get", "params": {}})
        self.assertEqual(st, 200)
        self.assertFalse(deny_res["ok"])
        self.assertEqual(deny_res["error"]["code"], ERR_POLICY_DENIED)

        # 3) Approve via HTTP /rpc with valid TOTP
        code = self.totp.current_code(now=self.now_holder[0])
        st, app_res = self._post_rpc(
            {"id": "a1", "method": "policy.approve", "params": {"proposal_id": pid, "totp_code": code}}
        )
        self.assertEqual(st, 200)
        self.assertTrue(app_res["ok"])
        lease_id = app_res["result"]["lease_id"]

        # 4) clipboard.get now succeeds and forwards to desktop
        self.mock_desktop.next_result = {"text": "hello"}
        st, ok_res = self._post_rpc({"id": "c2", "method": "clipboard.get", "params": {}})
        self.assertEqual(st, 200)
        self.assertTrue(ok_res["ok"])
        self.assertEqual(ok_res["result"], {"text": "hello"})

        # 5) Zero-auth policy.revoke clears lease & downgrades to observe
        st, rev_res = self._post_rpc(
            {"id": "r1", "method": "policy.revoke", "params": {"lease_id": lease_id, "mode": "observe"}}
        )
        self.assertEqual(st, 200)
        self.assertTrue(rev_res["ok"])
        self.assertEqual(rev_res["result"]["mode"], "observe")
        self.assertEqual(rev_res["result"]["revoked_leases"], [lease_id])

        # Observe mode blocks fs.write but allows system.info
        st, w_res = self._post_rpc(
            {"id": "w1", "method": "fs.write", "params": {"path": r"D:\tmp\a.txt", "content": "x"}}
        )
        self.assertEqual(st, 200)
        self.assertFalse(w_res["ok"])
        self.assertEqual(w_res["error"]["code"], ERR_POLICY_DENIED)

        # 6) Zero-auth policy.lockdown via HTTP /rpc blocks everything AND notifies desktopd
        self.mock_desktop.calls.clear()
        st, lock_res = self._post_rpc({"id": "l1", "method": "policy.lockdown", "params": {"reason": "wechat_cmd"}})
        self.assertEqual(st, 200)
        self.assertTrue(lock_res["ok"])
        self.assertEqual(lock_res["result"]["mode"], "lockdown")
        self.assertTrue(lock_res["result"]["desktop_notified"])
        self.assertEqual(self.mock_desktop.calls[-1][0], "desktop.lockdown")
        self.assertEqual(self.mock_desktop.calls[-1][1]["reason"], "wechat_cmd")

        # 7) Recovering from lockdown via TOTP policy.approve sends desktop.resume to desktopd!
        self.now_holder[0] += 35.0
        st, p_rec = self._post_rpc(
            {"id": "p_rec", "method": "policy.propose", "params": {"mode": "dev", "ttl_minutes": 30}}
        )
        self.assertEqual(st, 200)
        self.assertTrue(p_rec["ok"])
        rec_code = self.totp.current_code(now=self.now_holder[0])
        st, a_rec = self._post_rpc(
            {
                "id": "a_rec",
                "method": "policy.approve",
                "params": {"proposal_id": p_rec["result"]["proposal_id"], "totp_code": rec_code},
            }
        )
        self.assertEqual(st, 200)
        self.assertTrue(a_rec["ok"])
        self.assertTrue(a_rec["result"]["desktop_resumed"])
        self.assertEqual(self.mock_desktop.calls[-1][0], "desktop.resume")

        # Audit log redacted TOTP codes & hash chain remains valid
        raw_audit = (self.base / "audit.jsonl").read_text(encoding="utf-8")
        self.assertNotIn(code, raw_audit)
        self.assertNotIn(rec_code, raw_audit)
        ok_chain, err_chain, _ = self.audit.verify_chain()
        self.assertTrue(ok_chain, err_chain)

    def test_client_ip_cidr_allowlist_and_403_enforcement(self) -> None:
        # Unit checks for default localhost + Tailscale IPv4/IPv6 + IPv4-mapped IPv6
        self.assertTrue(self.app.is_client_ip_allowed("127.0.0.1"))
        self.assertTrue(self.app.is_client_ip_allowed("::1"))
        self.assertTrue(self.app.is_client_ip_allowed("100.64.0.12"))
        self.assertTrue(self.app.is_client_ip_allowed("100.127.255.254"))
        self.assertTrue(self.app.is_client_ip_allowed("::ffff:100.88.1.9"))
        self.assertTrue(self.app.is_client_ip_allowed("fd7a:115c:a1e0::1234"))
        self.assertFalse(self.app.is_client_ip_allowed("192.168.1.50"))
        self.assertFalse(self.app.is_client_ip_allowed("8.8.8.8"))
        self.assertFalse(self.app.is_client_ip_allowed("240e:1234::1"))
        self.assertFalse(self.app.is_client_ip_allowed("not-an-ip"))

        # Live HTTP server rejecting 127.0.0.1 when only Tailscale CIDR is allowed -> HTTP 403 + audit entry
        restricted_app = BrokerApp(
            hmac_secret=self.hmac_secret,
            policy=self.policy,
            audit=self.audit,
            desktop_transport=self.mock_desktop,
            allowed_client_cidrs=["100.64.0.0/10"],
            clock=lambda: self.now_holder[0],
        )
        srv = BrokerHTTPServer("127.0.0.1", 0, restricted_app)
        srv.start_background()
        try:
            h, p = srv.server_address
            conn = http.client.HTTPConnection(h, p, timeout=5)
            try:
                conn.request("GET", "/healthz")
                resp = conn.getresponse()
                body = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(resp.status, 403)
                self.assertEqual(body["error"]["code"], ERR_AUTH)
            finally:
                conn.close()
            tail = self.audit.tail(limit=5)
            self.assertTrue(any(e.get("method") == "http.ip_filter" and e.get("decision") == "deny" for e in tail))
        finally:
            srv.stop()

    def test_broker_config_secret_file_loading(self) -> None:
        from src.broker.config import BrokerConfig

        with tempfile.TemporaryDirectory() as tmp:
            cfg = BrokerConfig(data_dir=Path(tmp))
            cfg.ensure_runtime_dirs()
            cfg.secrets_dir.mkdir(parents=True, exist_ok=True)
            cfg.hmac_secret_path.write_text("file-hmac-secret-xyz\n", encoding="utf-8")
            cfg.totp_secret_path.write_text("JBSWY3DPEHPK3PXP\n", encoding="utf-8")
            self.assertEqual(cfg.load_hmac_secret(), b"file-hmac-secret-xyz")
            self.assertEqual(cfg.load_totp_secret(), "JBSWY3DPEHPK3PXP")


@unittest.skipUnless(sys.platform == "win32", "Windows Named Pipe test")
class TestWindowsNamedPipeServer(unittest.TestCase):
    def test_live_named_pipe_roundtrip_and_lockdown_event(self) -> None:
        pipe_name = rf"\\.\pipe\muse-test-{uuid.uuid4().hex[:12]}"
        lockdown_reasons: List[str] = []
        lockdown_evt = threading.Event()

        def _on_lockdown(reason: str) -> None:
            lockdown_reasons.append(reason)
            lockdown_evt.set()

        server = WindowsNamedPipeServer(pipe_name=pipe_name, on_lockdown=_on_lockdown)
        self.assertTrue(server.sddl.startswith("D:P(A;;GA;;;SY)(A;;GA;;;BA)"))
        server.start()

        # Minimal Win32 pipe client simulating muse-desktopd
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateFileW.argtypes = [
            ctypes.c_wchar_p,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_void_p,
        ]
        kernel32.CreateFileW.restype = ctypes.c_void_p
        kernel32.ReadFile.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_uint32),
            ctypes.c_void_p,
        ]
        kernel32.ReadFile.restype = ctypes.c_int
        kernel32.WriteFile.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_uint32),
            ctypes.c_void_p,
        ]
        kernel32.WriteFile.restype = ctypes.c_int
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        kernel32.CloseHandle.restype = ctypes.c_int

        INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
        handle = None
        client_done = threading.Event()
        try:
            # Wait briefly for pipe server to listen
            for _ in range(30):
                h = kernel32.CreateFileW(pipe_name, 0x80000000 | 0x40000000, 0, None, 3, 0, None)
                if h and h != INVALID_HANDLE_VALUE:
                    handle = h
                    break
                time.sleep(0.05)
            self.assertIsNotNone(handle, "Failed to connect client to ephemeral Windows Named Pipe")

            def _client_loop() -> None:
                buf = ctypes.create_string_buffer(65536)
                nread = ctypes.c_uint32(0)
                if kernel32.ReadFile(handle, buf, 65536, ctypes.byref(nread), None) and nread.value > 0:
                    req = json.loads(buf.raw[: nread.value].decode("utf-8").strip())
                    res = make_pipe_res(req["id"], True, {"echo_method": req["method"]})
                    out = (json.dumps(res) + "\n").encode("utf-8")
                    nw = ctypes.c_uint32(0)
                    kernel32.WriteFile(handle, out, len(out), ctypes.byref(nw), None)

                    # Also send unsolicited tray red-button lockdown event
                    ev = (json.dumps(make_pipe_event("lockdown", "tray_red_button")) + "\n").encode("utf-8")
                    kernel32.WriteFile(handle, ev, len(ev), ctypes.byref(nw), None)
                client_done.set()

            ct = threading.Thread(target=_client_loop, daemon=True)
            ct.start()

            # Wait until server marks connected
            for _ in range(30):
                if server.is_connected():
                    break
                time.sleep(0.05)
            self.assertTrue(server.is_connected())

            ok, res, err = server.request("system.info", {}, {"mode": "dev"}, timeout=5.0)
            self.assertTrue(ok, err)
            self.assertEqual(res, {"echo_method": "system.info"})

            self.assertTrue(lockdown_evt.wait(timeout=3.0), "Unsolicited lockdown event not received")
            self.assertEqual(lockdown_reasons, ["tray_red_button"])
            client_done.wait(timeout=2.0)
        finally:
            if handle is not None:
                kernel32.CloseHandle(handle)
            server.stop()

    def test_live_named_pipe_owner_req_res_full_lifecycle(self) -> None:
        pipe_name = rf"\\.\pipe\muse-owner-test-{uuid.uuid4().hex[:12]}"
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            now_holder = [1_780_000_000.0]
            totp_secret = generate_totp_secret()
            totp = TOTPAuthenticator(totp_secret, state_path=base / "totp_state.json")
            policy = PolicyEngine(
                policy_path=base / "policy.json",
                leases_path=base / "leases.json",
                totp=totp,
            )
            audit = AuditLogger(base / "audit.jsonl")
            app_ref: List[BrokerApp] = []

            server = WindowsNamedPipeServer(
                pipe_name=pipe_name,
                on_lockdown=lambda r: app_ref[0].handle_desktop_lockdown_event(r),
                on_owner_command=lambda a, p: app_ref[0].handle_owner_command(a, p),
            )
            app = BrokerApp(
                hmac_secret=b"owner-test-hmac-secret-0123456789",
                policy=policy,
                audit=audit,
                desktop_transport=server,
                clock=lambda: now_holder[0],
            )
            app_ref.append(app)
            server.start()

            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.CreateFileW.argtypes = [
                ctypes.c_wchar_p,
                ctypes.c_uint32,
                ctypes.c_uint32,
                ctypes.c_void_p,
                ctypes.c_uint32,
                ctypes.c_uint32,
                ctypes.c_void_p,
            ]
            kernel32.CreateFileW.restype = ctypes.c_void_p
            kernel32.ReadFile.argtypes = [
                ctypes.c_void_p,
                ctypes.c_void_p,
                ctypes.c_uint32,
                ctypes.POINTER(ctypes.c_uint32),
                ctypes.c_void_p,
            ]
            kernel32.ReadFile.restype = ctypes.c_int
            kernel32.WriteFile.argtypes = [
                ctypes.c_void_p,
                ctypes.c_void_p,
                ctypes.c_uint32,
                ctypes.POINTER(ctypes.c_uint32),
                ctypes.c_void_p,
            ]
            kernel32.WriteFile.restype = ctypes.c_int
            kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
            kernel32.CloseHandle.restype = ctypes.c_int

            INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
            handle = None
            try:
                for _ in range(30):
                    h = kernel32.CreateFileW(pipe_name, 0x80000000 | 0x40000000, 0, None, 3, 0, None)
                    if h and h != INVALID_HANDLE_VALUE:
                        handle = h
                        break
                    time.sleep(0.05)
                self.assertIsNotNone(handle, "Failed to connect client to owner test pipe")

                for _ in range(30):
                    if server.is_connected():
                        break
                    time.sleep(0.05)
                self.assertTrue(server.is_connected())

                buf_state = [b""]

                def _send_owner(action: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
                    cid = uuid.uuid4().hex[:10]
                    req = {"type": "owner_req", "id": cid, "action": action, "params": params or {}}
                    out = (json.dumps(req, ensure_ascii=False) + "\n").encode("utf-8")
                    nw = ctypes.c_uint32(0)
                    ok_w = kernel32.WriteFile(handle, out, len(out), ctypes.byref(nw), None)
                    self.assertTrue(ok_w)

                    buf = ctypes.create_string_buffer(65536)
                    nr = ctypes.c_uint32(0)
                    while b"\n" not in buf_state[0]:
                        ok_r = kernel32.ReadFile(handle, buf, 65536, ctypes.byref(nr), None)
                        self.assertTrue(ok_r)
                        self.assertGreater(nr.value, 0)
                        buf_state[0] += buf.raw[: nr.value]
                    line, buf_state[0] = buf_state[0].split(b"\n", 1)
                    resp = json.loads(line.decode("utf-8"))
                    self.assertEqual(resp["type"], "owner_res")
                    self.assertEqual(resp["id"], cid)
                    return resp

                # 1) status
                r_status = _send_owner("status", {"audit_limit": 10})
                self.assertTrue(r_status["ok"])
                self.assertEqual(r_status["result"]["policy"]["mode"], "dev")
                self.assertTrue(r_status["result"]["desktopd_connected"])
                self.assertTrue(r_status["result"]["audit_chain"]["valid"])

                # 2) Add an active lease, then revoke via owner_req
                ok_p, prop, _ = policy.propose({"add_capabilities": ["clipboard_read"], "ttl_minutes": 30}, now=now_holder[0])
                self.assertTrue(ok_p)
                code0 = totp.current_code(now=now_holder[0])
                ok_a, app_res, _ = policy.approve(prop["proposal_id"], code0, now=now_holder[0])
                self.assertTrue(ok_a)
                lid = app_res["lease_id"]

                r_rev = _send_owner("revoke", {"lease_id": lid})
                self.assertTrue(r_rev["ok"])
                self.assertEqual(r_rev["result"]["revoke"]["revoked_leases"], [lid])
                self.assertEqual(r_rev["result"]["policy"]["active_leases"], [])

                # 3) set_observe from dev succeeds
                r_obs = _send_owner("set_observe", {"reason": "dashboard_observe"})
                self.assertTrue(r_obs["ok"])
                self.assertEqual(r_obs["result"]["mode"], "observe")

                # 4) unlock_totp from observe: invalid fails, valid succeeds, replay fails
                now_holder[0] += 35.0
                r_bad = _send_owner("unlock_totp", {"totp_code": "111111"})
                self.assertFalse(r_bad["ok"])
                self.assertEqual(r_bad["error"]["code"], ERR_TOTP_INVALID)

                code1 = totp.current_code(now=now_holder[0])
                r_ok1 = _send_owner("unlock_totp", {"totp_code": code1, "reason": "dashboard_totp"})
                self.assertTrue(r_ok1["ok"])
                self.assertTrue(r_ok1["result"]["unlocked"])
                self.assertEqual(r_ok1["result"]["policy"]["mode"], "dev")

                r_rep = _send_owner("unlock_totp", {"totp_code": code1})
                self.assertFalse(r_rep["ok"])
                self.assertEqual(r_rep["error"]["code"], ERR_TOTP_INVALID)

                # 5) lockdown via owner_req -> set_observe DENIED with ERR_LOCKDOWN!
                r_lock = _send_owner("lockdown", {"reason": "dashboard_red_button"})
                self.assertTrue(r_lock["ok"])
                self.assertEqual(r_lock["result"]["policy"]["mode"], "lockdown")

                r_obs_denied = _send_owner("set_observe", {"reason": "cannot_bypass_lockdown"})
                self.assertFalse(r_obs_denied["ok"])
                self.assertEqual(r_obs_denied["error"]["code"], ERR_LOCKDOWN)

                # 6) unlock_totp from lockdown with fresh next-window TOTP succeeds!
                now_holder[0] += 35.0
                code2 = totp.current_code(now=now_holder[0])
                r_ok2 = _send_owner("unlock_totp", {"totp_code": code2})
                self.assertTrue(r_ok2["ok"])
                self.assertTrue(r_ok2["result"]["unlocked"])
                self.assertEqual(r_ok2["result"]["policy"]["mode"], "dev")

                # 7) Unknown action rejected with ERR_BAD_REQUEST
                r_unk = _send_owner("shell_exec", {"cmd": "whoami"})
                self.assertFalse(r_unk["ok"])
                self.assertEqual(r_unk["error"]["code"], ERR_BAD_REQUEST)

                # 8) Verify audit hash chain valid & ZERO raw TOTP codes logged!
                raw_audit = (base / "audit.jsonl").read_text(encoding="utf-8")
                self.assertNotIn(code1, raw_audit)
                self.assertNotIn(code2, raw_audit)
                chain_ok, chain_err, _ = audit.verify_chain()
                self.assertTrue(chain_ok, chain_err)
            finally:
                if handle is not None:
                    kernel32.CloseHandle(handle)
                server.stop()


if __name__ == "__main__":
    unittest.main()

"""Comprehensive unit & integration tests for deploy/ scripts, configs, and cloud_muse_pack."""

from __future__ import annotations

import base64
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
DEPLOY_DIR = REPO_ROOT / "deploy"
CLOUD_PACK_DIR = DEPLOY_DIR / "cloud_muse_pack"

if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from src.broker.audit import AuditLogger
from src.broker.http_server import BrokerApp, BrokerHTTPServer
from src.broker.policy import PolicyEngine
from src.broker.totp_auth import TOTPAuthenticator, compute_totp, generate_totp_secret
from src.desktopd import DesktopError
from src.desktopd.main import DesktopDaemon
from src.common.protocol import (
    ERR_AUTH,
    ERR_L3_BLOCKED,
    ERR_LOCKDOWN,
    HEADER_NONCE,
    HEADER_SIGNATURE,
    HEADER_TIMESTAMP,
    make_error,
    sign_request as protocol_sign_request,
    verify_request as protocol_verify_request,
)


def _load_module_from_path(name: str, file_path: Path):
    spec = importlib.util.spec_from_file_location(name, str(file_path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


muse_client = _load_module_from_path("muse_client_mod", CLOUD_PACK_DIR / "muse_client.py")
ilink_wrapper = _load_module_from_path("ilink_safe_wrapper_mod", CLOUD_PACK_DIR / "ilink_safe_wrapper.py")


class _MockDesktopTransport:
    """In-memory stub for BrokerApp -> desktopd Pipe transport."""

    def __init__(self) -> None:
        self.calls: List[Tuple[str, Dict[str, Any], Dict[str, Any]]] = []

    def is_connected(self) -> bool:
        return True

    def request(
        self,
        *,
        method: str,
        params: Dict[str, Any],
        policy_ctx: Dict[str, Any],
        timeout: float = 30.0,
    ) -> Tuple[bool, Any, Optional[Dict[str, Any]]]:
        self.calls.append((method, params, policy_ctx))
        if method == "system.info":
            return True, {"hostname": "TEST-PC", "user": "alice"}, None
        if method == "ui.screenshot":
            # Minimal valid 1x1 PNG bytes
            tiny_png = (
                b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"
                b"\x08\x02\x00\x00\x00\x90wS\xde\x00\x00\x00\x0cIDATx\x9cc```\x00\x00"
                b"\x00\x04\x00\x01\xf6\x178U\x00\x00\x00\x00IEND\xaeB`\x82"
            )
            return (
                True,
                {
                    "width": 1,
                    "height": 1,
                    "dpi": 120,
                    "scale_percent": 125,
                    "redacted_windows": ["WeChat.exe"],
                    "png_base64": base64.b64encode(tiny_png).decode("ascii"),
                },
                None,
            )
        return True, {"echo_method": method, "echo_params": params}, None


class TestPowerShellScripts(unittest.TestCase):
    """Verify PowerShell 5.1 AST syntax, UTF-8 BOM, and security invariants."""

    def _assert_ps51_parse_ok(self, script_path: Path) -> str:
        self.assertTrue(script_path.is_file(), f"Missing script: {script_path}")
        raw_bytes = script_path.read_bytes()
        # Must start with single UTF-8 BOM so Windows PowerShell 5.1 decodes Chinese cleanly
        self.assertTrue(raw_bytes.startswith(b"\xef\xbb\xbf"), f"{script_path.name} must have UTF-8 BOM")
        self.assertFalse(raw_bytes.startswith(b"\xef\xbb\xbf\xef\xbb\xbf"), f"{script_path.name} has double BOM")

        ps_cmd = (
            "$tokens = $null; $errors = $null; "
            f"[void][System.Management.Automation.Language.Parser]::ParseFile('{str(script_path)}', [ref]$tokens, [ref]$errors); "
            "if ($errors.Count -gt 0) { "
            "  $errors | ForEach-Object { Write-Error ($_.Extent.StartLineNumber.ToString() + ': ' + $_.Message) }; "
            "  exit 1 "
            "} else { Write-Output ('OK:' + $tokens.Count) }"
        )
        proc = subprocess.run(
            ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_cmd],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        self.assertEqual(
            proc.returncode,
            0,
            f"PowerShell 5.1 parse error in {script_path.name}:\nSTDOUT: {proc.stdout}\nSTDERR: {proc.stderr}",
        )
        self.assertIn("OK:", proc.stdout)
        return raw_bytes.decode("utf-8-sig")

    def test_install_ps1_ast_and_security_invariants(self) -> None:
        text = self._assert_ps51_parse_ok(DEPLOY_DIR / "install_pc_admin.ps1")
        self.assertIn("#Requires -RunAsAdministrator", text)
        self.assertIn("91d828c2da3a029b41699e918674a0cb379c02cf20dab9c501306885f837402a", text)
        self.assertIn("05b82d46ad331cc16bdc00de5c6332c1ef818df8ceefcd49c726553209b3a0da", text)
        self.assertIn(r"NT SERVICE\MuseBroker", text)
        self.assertIn("100.64.0.0/10", text)
        self.assertIn("MuseBroker-Tailscale-In", text)
        self.assertIn("MuseBroker-NonTailscale-Block-IPv6", text)
        self.assertIn("2000::/3", text)
        self.assertIn('Disable-LocalUser -Name "Guest"', text)
        self.assertIn("RunLevel Limited", text)
        self.assertIn("*S-1-5-18:(OI)(CI)F", text)
        self.assertIn('("*" + $ownerSid', text)
        # User site-packages & race hardenings
        self.assertIn("-s -m src.broker.main", text)
        self.assertIn('-s "', text)
        self.assertNotIn('"import site"', text)
        # Secrets folder locked strictly BEFORE broker_hmac.key creation, plus child /reset in Step 6
        self.assertLess(text.index("Set-DirectoryAclStrict -Path $secretsDir"), text.index("New-RandomHexSecret 32"))
        self.assertIn("/reset", text)
        # MSA-safe task principal & explicit HP lid-action GUIDs
        self.assertIn('$env:COMPUTERNAME + "\\" + $OwnerUser', text)
        self.assertIn("4f971e89-eebd-4455-a8de-9e59040e7347", text)
        self.assertIn("5ca83367-6e45-459f-a27b-476b1d01c936", text)
        # Ensure we NEVER uninstall or disable UU Remote / GameViewer
        self.assertNotIn("Remove-AppxPackage", text)
        self.assertNotIn("GameViewer.exe", text)

    def test_uninstall_ps1_ast_and_safety(self) -> None:
        text = self._assert_ps51_parse_ok(DEPLOY_DIR / "uninstall_pc_admin.ps1")
        self.assertIn("#Requires -RunAsAdministrator", text)
        self.assertIn("MuseBroker-Tailscale-In", text)
        self.assertIn("MuseBroker-NonTailscale-Block-IPv6", text)
        self.assertIn("MuseDesktopHelper", text)
        self.assertIn("PurgeData", text)

    def test_update_pc_app_admin_ps1_ast_and_safety(self) -> None:
        text = self._assert_ps51_parse_ok(DEPLOY_DIR / "update_pc_app_admin.ps1")
        self.assertIn("#Requires -RunAsAdministrator", text)
        self.assertIn(r"C:\ProgramData\MuseBroker", text)
        self.assertIn("install_pc_admin.ps1", text)
        self.assertIn("__pycache__", text)
        self.assertIn("*.pyc", text)
        # Strict read-only ACL re-application on app\ + recursive child reset
        self.assertIn("*S-1-5-18:(OI)(CI)F", text)
        self.assertIn("*S-1-5-32-544:(OI)(CI)F", text)
        self.assertIn(r"NT SERVICE\MuseBroker", text)
        self.assertIn('("*" + $ownerSid + ":(OI)(CI)RX")', text)
        self.assertIn("/reset /T /C /Q", text)
        # Service restart, health check, and desktopd relaunch
        self.assertIn("Restart-Service -Name $SERVICE_NAME -Force", text)
        self.assertIn("/healthz", text)
        self.assertIn("launch_desktopd.py", text)
        self.assertIn("Start-ScheduledTask -TaskName $DESKTOP_TASK_NAME", text)
        # Zero data loss / zero touch to secrets, state, audit, runtime, or UU Remote
        self.assertNotIn("New-RandomHexSecret", text)
        self.assertNotIn("New-RandomBase32Secret", text)
        self.assertNotIn("broker_hmac.key", text)
        self.assertNotIn("totp.key", text)
        self.assertNotIn("Remove-AppxPackage", text)
        self.assertNotIn("GameViewer.exe", text)
        self.assertNotIn("Remove-Item -LiteralPath $InstallRoot", text)


class TestNetworkConfigsAndPlaybook(unittest.TestCase):
    """Verify Tailscale ACL JSON, Clash Verge Merge YAML, and Muse playbook."""

    def test_tailscale_acl_json_strict_default_deny(self) -> None:
        acl_path = DEPLOY_DIR / "tailscale_acl.json"
        doc = json.loads(acl_path.read_text(encoding="utf-8"))

        self.assertIn("tag:muse", doc["tagOwners"])
        self.assertIn("tag:win-pc", doc["tagOwners"])
        self.assertEqual(doc["autoApprovers"], {})
        self.assertEqual(doc["nodeAttrs"], [])
        self.assertEqual(doc["ssh"], [])

        muse_grants = [g for g in doc["grants"] if "tag:muse" in g.get("src", [])]
        self.assertEqual(len(muse_grants), 1)
        self.assertEqual(muse_grants[0]["dst"], ["tag:win-pc"])
        self.assertEqual(muse_grants[0]["ip"], ["tcp:18765"])

        tests = doc.get("tests", [])
        self.assertTrue(any(t.get("src") == "tag:muse" and "tag:win-pc:18765" in t.get("accept", []) for t in tests))
        muse_test = [t for t in tests if t.get("src") == "tag:muse"][0]
        for forbidden_port in ("tag:win-pc:22", "tag:win-pc:445", "tag:win-pc:3389", "tag:win-pc:7897"):
            self.assertIn(forbidden_port, muse_test["deny"])

    def test_clash_verge_merge_yaml_structure(self) -> None:
        yaml_path = DEPLOY_DIR / "clash_verge_tailscale_merge.yaml"
        content = yaml_path.read_text(encoding="utf-8")

        # Validate required Mihomo / Clash Verge 2.6.0 exclusion keys
        # Note: tun.route-exclude-address is managed by Clash Verge 2.6 GUI Settings
        for needle in (
            "store-selected: true",
            "100.64.0.0/10",
            "fd7a:115c:a1e0::/48",
            "fake-ip-filter:",
            '"*.ts.net"',
            "nameserver-policy:",
            '"*.ts.net": "100.100.100.100"',
            "prepend-rules:",
            "IP-CIDR,100.64.0.0/10,DIRECT,no-resolve",
            "IP-CIDR6,fd7a:115c:a1e0::/48,DIRECT,no-resolve",
            "DOMAIN-SUFFIX,ts.net,DIRECT",
        ):
            self.assertIn(needle, content)
        self.assertNotIn("\ntun:\n", content)

        # If PyYAML is installed locally, also parse the YAML strictly
        try:
            import yaml  # type: ignore

            parsed = yaml.safe_load(content)
            self.assertIsInstance(parsed, dict)
            self.assertNotIn("tun", parsed)
            self.assertEqual(parsed["dns"]["nameserver-policy"]["*.ts.net"], "100.100.100.100")
            self.assertIn("*.ts.net", parsed["dns"]["fake-ip-filter"])
            self.assertIn("IP-CIDR,100.64.0.0/10,DIRECT,no-resolve", parsed["prepend-rules"])
        except ImportError:
            pass

    def test_muse_playbook_contains_required_guardrails(self) -> None:
        guide = (CLOUD_PACK_DIR / "给萝卜仔的部署指令.md").read_text(encoding="utf-8")
        for token in (
            "127f267c",
            "v1.3.4",
            "ilink_safe_wrapper.py",
            "muse_client.py",
            "send-voice-mp3",
            "intercept-batch",
            "chmod 600",
            "6 条/天",
            "Tailscale",
            "UU远程",
        ):
            self.assertIn(token, guide)


class TestMuseClientAndBrokerInterop(unittest.TestCase):
    """Verify muse_client.py HMAC signing compatibility & full live HTTP RPC round-trip."""

    def test_hmac_signature_byte_for_byte_compatible_with_protocol(self) -> None:
        secret = b"0123456789abcdef" * 4
        ts = 1798600000
        nonce = "a1b2c3d4e5f60718293a4b5c6d7e8f90"
        body = b'{"id":"req-1","method":"policy.status","params":{}}'

        sig_client = muse_client.sign_request(secret, ts, nonce, body)
        sig_proto = protocol_sign_request(secret, ts, nonce, body)
        self.assertEqual(sig_client, sig_proto)

        ok, err = protocol_verify_request(secret, ts, nonce, body, sig_client, now=float(ts + 5))
        self.assertTrue(ok)
        self.assertIsNone(err)

    def test_tailnet_proxy_resolution_and_localhost_bypass(self) -> None:
        # Localhost must NEVER be hijacked by HTTPS_PROXY
        env = {"HTTPS_PROXY": "http://127.0.0.1:8080"}
        self.assertFalse(muse_client._is_tailnet_url("http://127.0.0.1:18765"))
        self.assertIsNone(muse_client._resolve_tailnet_proxy("http://127.0.0.1:18765", env=env))

        # Tailscale IPv4 & MagicDNS derive :3130 from HTTPS_PROXY
        self.assertTrue(muse_client._is_tailnet_url("http://100.64.10.20:18765"))
        self.assertTrue(muse_client._is_tailnet_url("http://win-pc.example-tailnet.ts.net:18765"))
        self.assertEqual(
            muse_client._resolve_tailnet_proxy("http://100.64.10.20:18765", env=env),
            "http://127.0.0.1:3130",
        )

        # Explicit MUSE_TAILNET_PROXY overrides HTTPS_PROXY, and 'direct' disables proxy
        self.assertEqual(
            muse_client._resolve_tailnet_proxy(
                "http://100.64.10.20:18765",
                env={"HTTPS_PROXY": "http://10.0.0.2:8080", "MUSE_TAILNET_PROXY": "http://10.0.0.9:3130"},
            ),
            "http://10.0.0.9:3130",
        )
        self.assertIsNone(
            muse_client._resolve_tailnet_proxy(
                "http://100.64.10.20:18765",
                env={"HTTPS_PROXY": "http://10.0.0.2:8080", "MUSE_TAILNET_PROXY": "direct"},
            )
        )

    def test_config_env_loading(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg = Path(td) / "config.env"
            cfg.write_text(
                "# Muse PC config\n"
                'MUSE_PC_URL="http://100.64.1.2:18765/"\n'
                "export MUSE_PC_SECRET='deadbeef12345678'\n"
                "MUSE_PC_TIMEOUT=45\n",
                encoding="utf-8",
            )
            old_env = {k: os.environ.pop(k, None) for k in ("MUSE_PC_URL", "MUSE_PC_SECRET", "MUSE_PC_TIMEOUT")}
            try:
                url, secret, timeout = muse_client.load_config(config_path=str(cfg))
                self.assertEqual(url, "http://100.64.1.2:18765")
                self.assertEqual(secret, "deadbeef12345678")
                self.assertEqual(timeout, 45)
            finally:
                for k, v in old_env.items():
                    if v is not None:
                        os.environ[k] = v

    def test_end_to_end_live_broker_http_rpc_flow(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            hmac_secret = b"test_hmac_secret_256bit_" + b"a" * 40
            totp_secret = generate_totp_secret()
            totp = TOTPAuthenticator(totp_secret, state_path=root / "totp_state.json")
            policy = PolicyEngine(
                policy_path=root / "policy.json",
                leases_path=root / "leases.json",
                totp=totp,
            )
            audit = AuditLogger(root / "audit.jsonl")
            mock_desktop = _MockDesktopTransport()
            app = BrokerApp(
                hmac_secret=hmac_secret,
                policy=policy,
                audit=audit,
                desktop_transport=mock_desktop,
            )
            server = BrokerHTTPServer("127.0.0.1", 0, app)
            server.start_background()
            try:
                host, port = server.server_address
                base_url = f"http://{host}:{port}"
                client = muse_client.MusePCClient(base_url, hmac_secret, timeout=10)

                # 1) /healthz
                self.assertEqual(client.healthz(), {"status": "ok"})

                # 2) Signed status + policy-status
                st = client.call("system.info", {})
                self.assertTrue(st["ok"])
                self.assertEqual(st["result"]["hostname"], "TEST-PC")

                # 3) Wrong secret -> ERR_AUTH
                bad_client = muse_client.MusePCClient(base_url, b"wrong_secret", timeout=10)
                bad_res = bad_client.call("policy.status", {})
                self.assertFalse(bad_res["ok"])
                self.assertEqual(bad_res["error"]["code"], ERR_AUTH)

                # 4) Full CLI propose -> approve (with live TOTP) -> revoke -> lockdown -> audit
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = muse_client.main(
                        [
                            "--url",
                            base_url,
                            "--secret",
                            hmac_secret.decode("utf-8"),
                            "propose",
                            "--add-capability",
                            "clipboard_read",
                            "--ttl-minutes",
                            "30",
                            "--reason",
                            "临时读取剪贴板",
                        ]
                    )
                self.assertEqual(rc, 0)
                prop_res = json.loads(buf.getvalue())
                self.assertTrue(prop_res["ok"])
                pid = prop_res["result"]["proposal_id"]

                live_code = compute_totp(totp_secret, timestamp=time.time())
                buf2 = io.StringIO()
                with redirect_stdout(buf2):
                    rc2 = muse_client.main(
                        [
                            "--url",
                            base_url,
                            "--secret",
                            hmac_secret.decode("utf-8"),
                            "approve",
                            "--proposal-id",
                            pid,
                            "--totp",
                            live_code,
                        ]
                    )
                self.assertEqual(rc2, 0)
                app_res = json.loads(buf2.getvalue())
                self.assertTrue(app_res["ok"])
                self.assertTrue(app_res["result"]["approved"])

                # 5) Screenshot --out saves PNG and strips base64 from stdout
                shot_out = root / "shot.png"
                buf3 = io.StringIO()
                with redirect_stdout(buf3):
                    rc3 = muse_client.main(
                        [
                            "--url",
                            base_url,
                            "--secret",
                            hmac_secret.decode("utf-8"),
                            "screenshot",
                            "--out",
                            str(shot_out),
                        ]
                    )
                self.assertEqual(rc3, 0)
                self.assertTrue(shot_out.is_file())
                self.assertTrue(shot_out.read_bytes().startswith(b"\x89PNG"))
                shot_meta = json.loads(buf3.getvalue())
                self.assertNotIn("png_base64", shot_meta["result"])

                # 6) Emergency zero-auth lockdown via CLI
                buf4 = io.StringIO()
                with redirect_stdout(buf4):
                    rc4 = muse_client.main(
                        [
                            "--url",
                            base_url,
                            "--secret",
                            hmac_secret.decode("utf-8"),
                            "lockdown",
                            "--reason",
                            "test_kill_switch",
                        ]
                    )
                self.assertEqual(rc4, 0)
                lk_res = json.loads(buf4.getvalue())
                self.assertEqual(lk_res["result"]["mode"], "lockdown")
            finally:
                server.stop()

    def test_cli_param_schemas_match_broker_and_desktopd(self) -> None:
        recorded: List[Tuple[str, Dict[str, Any]]] = []

        class _CapturingClient:
            timeout = 60

            def call(self, method: str, params: Optional[Dict[str, Any]] = None, timeout: Optional[int] = None) -> Dict[str, Any]:
                recorded.append((method, dict(params or {})))
                return {"ok": True, "result": {}}

        parser = muse_client.build_parser()
        client = _CapturingClient()

        cases = [
            (["agent", "--tool", "codex", "--project", r"D:\proj", "--prompt", "fix bug"], "agent.run"),
            (["fs", "list", r"D:\proj", "--max-entries", "50"], "fs.list"),
            (["fs", "search", r"D:\proj", "--pattern", "*.py", "--max-results", "20"], "fs.search"),
            (["ui", "window-focus", "--title", "Notepad"], "window.focus"),
            (["ui", "tree", "--hwnd", "1234", "--title", "Notepad"], "ui.tree"),
            (["ui", "tree"], "ui.tree"),
            (["ui", "shell", "--argv-json", '["git","status"]'], "shell.run"),
        ]
        for argv, expected_method in cases:
            recorded.clear()
            args = parser.parse_args(argv)
            _res, code = muse_client._dispatch(client, args)  # type: ignore[arg-type]
            self.assertEqual(code, 0)
            self.assertEqual(recorded[0][0], expected_method)
            p = recorded[0][1]
            if expected_method == "agent.run":
                self.assertEqual(p["agent"], "codex")
                self.assertNotIn("tool", p)
            elif expected_method == "fs.list":
                self.assertEqual(p, {"path": r"D:\proj", "limit": 50})
                self.assertNotIn("recursive", p)
            elif expected_method == "fs.search":
                self.assertEqual(p["path"], r"D:\proj")
                self.assertEqual(p["limit"], 20)
                self.assertEqual(p["pattern"], "*.py")
                self.assertNotIn("root", p)
            elif expected_method == "window.focus":
                self.assertEqual(p, {"title_contains": "Notepad"})
                self.assertNotIn("hwnd", p)
            elif expected_method == "ui.tree" and "--hwnd" in argv:
                self.assertEqual(p, {"max_depth": 4, "hwnd": 1234, "title_contains": "Notepad"})
            elif expected_method == "ui.tree":
                self.assertEqual(p, {"max_depth": 4})
                self.assertNotIn("hwnd", p)
                self.assertNotIn("title_contains", p)
            elif expected_method == "shell.run":
                self.assertEqual(p["argv"], ["git", "status"])
                self.assertNotIn("cwd", p)

    def test_three_stage_e2e_muse_client_to_broker_to_desktop_daemon(self) -> None:
        """True 3-stage E2E: muse_client -> BrokerHTTPServer -> PolicyEngine -> real DesktopDaemon."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            work_dir = root / "work"
            work_dir.mkdir(parents=True, exist_ok=True)
            hmac_secret = b"e2e_3stage_secret_" + b"9" * 46
            totp_secret = generate_totp_secret()
            totp = TOTPAuthenticator(totp_secret, state_path=root / "totp_state.json")
            policy = PolicyEngine(
                policy_path=root / "policy.json",
                leases_path=root / "leases.json",
                totp=totp,
                default_allowed_roots=[str(work_dir)],
            )
            audit = AuditLogger(root / "audit.jsonl")
            daemon = DesktopDaemon(headless=True, enable_hotkey=False)

            class _DirectDaemonBridge:
                def is_connected(self) -> bool:
                    return True

                def request(
                    self,
                    *,
                    method: str,
                    params: Dict[str, Any],
                    policy_ctx: Dict[str, Any],
                    timeout: float = 30.0,
                ) -> Tuple[bool, Any, Optional[Dict[str, Any]]]:
                    try:
                        res = daemon.dispatch(method, params, policy_ctx)
                        return True, res, None
                    except DesktopError as de:
                        return False, None, make_error(de.code, de.message, de.details)

            app = BrokerApp(
                hmac_secret=hmac_secret,
                policy=policy,
                audit=audit,
                desktop_transport=_DirectDaemonBridge(),
            )
            server = BrokerHTTPServer("127.0.0.1", 0, app)
            server.start_background()
            try:
                host, port = server.server_address
                base_url = f"http://{host}:{port}"
                sec_str = hmac_secret.decode("utf-8")

                def _run_cli(*cli_args: str) -> Tuple[int, Dict[str, Any]]:
                    buf = io.StringIO()
                    with redirect_stdout(buf):
                        rc = muse_client.main(["--url", base_url, "--secret", sec_str, *cli_args])
                    return rc, json.loads(buf.getvalue())

                # 1) Write -> List -> Search -> Read via real DesktopDaemon fs_tools
                target_file = str(work_dir / "note.txt")
                rc_w, res_w = _run_cli("fs", "write", target_file, "hello from muse e2e")
                self.assertEqual(rc_w, 0, res_w)
                self.assertTrue(res_w["ok"])

                rc_l, res_l = _run_cli("fs", "list", str(work_dir), "--max-entries", "10")
                self.assertEqual(rc_l, 0, res_l)
                self.assertEqual(res_l["result"]["count"], 1)

                rc_s, res_s = _run_cli("fs", "search", str(work_dir), "--pattern", "*.txt", "--max-results", "10")
                self.assertEqual(rc_s, 0, res_s)
                self.assertEqual(res_s["result"]["count"], 1)
                self.assertEqual(res_s["result"]["matches"][0]["name"], "note.txt")

                rc_r, res_r = _run_cli("fs", "read", target_file)
                self.assertEqual(rc_r, 0, res_r)
                self.assertEqual(res_r["result"]["content"], "hello from muse e2e")

                # 2) L3 path rejected end-to-end
                rc_l3, res_l3 = _run_cli("fs", "read", r"C:\Users\alice\.ssh\id_ed25519")
                self.assertEqual(rc_l3, 1)
                self.assertEqual(res_l3["error"]["code"], ERR_L3_BLOCKED)

                # 3) Real system.info through DesktopDaemon
                rc_st, res_st = _run_cli("status")
                self.assertEqual(rc_st, 0, res_st)
                self.assertIn("os", res_st["result"])

                # 4) Emergency lockdown blocks subsequent calls immediately
                rc_lk, res_lk = _run_cli("lockdown", "--reason", "e2e_emergency")
                self.assertEqual(rc_lk, 0, res_lk)
                rc_after, res_after = _run_cli("fs", "list", str(work_dir))
                self.assertEqual(rc_after, 1)
                self.assertEqual(res_after["error"]["code"], ERR_LOCKDOWN)
            finally:
                server.stop()
                daemon.stop()


class TestIlinkSafeWrapper(unittest.TestCase):
    """Verify outbound whitelist lock, supply-chain lockout, daily proactive cap, voice mp3, and /lock."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.data_dir = Path(self._tmp.name) / "data"
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.owner_id = "wxid_owner_main_001"
        (self.data_dir / "owner.json").write_text(
            json.dumps({"owner_id": self.owner_id, "owner_ids": [self.owner_id]}),
            encoding="utf-8",
        )
        self.ilink_py = Path(self._tmp.name) / "ilink.py"
        self.ilink_py.write_text("# dummy", encoding="utf-8")
        self.captured_calls: List[List[str]] = []

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _fake_runner(self, cmd: List[str], **_kwargs: Any) -> subprocess.CompletedProcess:
        self.captured_calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, stdout="OK\n", stderr="")

    def test_outbound_whitelist_blocks_stranger_on_all_send_commands(self) -> None:
        stranger = "wxid_attacker_999"
        test_cmds = [
            ["send", stranger, "ctx-1", "hello"],
            ["proactive", stranger, "alert"],
            ["send-image", stranger, "ctx-1", "a.png"],
            ["send-file", stranger, "ctx-1", "a.pdf"],
            ["proactive-image", stranger, "a.png"],
            ["proactive-file", stranger, "a.pdf"],
            ["typing", stranger, "start"],
        ]
        for argv in test_cmds:
            code, _out, err = ilink_wrapper.run_wrapper(
                argv,
                data_dir=str(self.data_dir),
                ilink_py=str(self.ilink_py),
                runner=self._fake_runner,
            )
            self.assertEqual(code, 4, f"Expected exit 4 for {argv}, got {code}: {err}")
            self.assertIn("OUTBOUND_RECIPIENT_BLOCKED", err)
        # Underlying ilink.py must NEVER have been invoked!
        self.assertEqual(self.captured_calls, [])

    def test_outbound_whitelist_fails_closed_when_owner_json_missing_or_corrupt(self) -> None:
        (self.data_dir / "owner.json").unlink()
        code, _out, err = ilink_wrapper.run_wrapper(
            ["send", self.owner_id, "ctx-1", "hello"],
            data_dir=str(self.data_dir),
            ilink_py=str(self.ilink_py),
            runner=self._fake_runner,
        )
        self.assertEqual(code, 4)
        self.assertIn("OUTBOUND_OWNER_CONFIG_ERROR", err)

        (self.data_dir / "owner.json").write_text("{broken json", encoding="utf-8")
        code2, _out2, err2 = ilink_wrapper.run_wrapper(
            ["proactive", self.owner_id, "hello"],
            data_dir=str(self.data_dir),
            ilink_py=str(self.ilink_py),
            runner=self._fake_runner,
        )
        self.assertEqual(code2, 4)
        self.assertIn("OUTBOUND_OWNER_CONFIG_ERROR", err2)
        self.assertEqual(self.captured_calls, [])

    def test_outbound_allows_owner_recipient(self) -> None:
        code, out, err = ilink_wrapper.run_wrapper(
            ["send", self.owner_id, "ctx-1", "你好主人"],
            data_dir=str(self.data_dir),
            ilink_py=str(self.ilink_py),
            runner=self._fake_runner,
        )
        self.assertEqual(code, 0, err)
        self.assertIn("OK", out)
        self.assertEqual(len(self.captured_calls), 1)

    def test_supply_chain_commands_unconditionally_blocked(self) -> None:
        for blocked in (
            ["update-to", "v9.9.9"],
            ["version-check"],
            ["version-check", "--notify"],
            ["subscribe", self.owner_id],
            ["unsubscribe", self.owner_id],
            ["update-offer-check", self.owner_id],
            ["rollback"],
        ):
            code, _out, err = ilink_wrapper.run_wrapper(
                blocked,
                data_dir=str(self.data_dir),
                ilink_py=str(self.ilink_py),
                runner=self._fake_runner,
            )
            self.assertEqual(code, 5, f"Expected exit 5 for {blocked}, got {code}")
            self.assertIn("SUPPLY_CHAIN_BLOCKED", err)
        self.assertEqual(self.captured_calls, [])

    def test_daily_proactive_budget_cap_and_emergency_bypass(self) -> None:
        # Cap = 6/day: calls 1..6 succeed, call 5 & 6 warn, call 7 blocks!
        for i in range(1, 7):
            code, _out, err = ilink_wrapper.run_wrapper(
                ["proactive", self.owner_id, f"update {i}"],
                data_dir=str(self.data_dir),
                ilink_py=str(self.ilink_py),
                daily_cap=6,
                runner=self._fake_runner,
            )
            self.assertEqual(code, 0, f"Call {i} should succeed, err={err}")
            if i >= 5:
                self.assertIn("PROACTIVE_BUDGET_WARNING", err)

        # 7th normal proactive push is blocked!
        code7, _out7, err7 = ilink_wrapper.run_wrapper(
            ["proactive", self.owner_id, "update 7"],
            data_dir=str(self.data_dir),
            ilink_py=str(self.ilink_py),
            daily_cap=6,
            runner=self._fake_runner,
        )
        self.assertEqual(code7, 7)
        self.assertIn("PROACTIVE_BUDGET_EXCEEDED", err7)
        self.assertEqual(len(self.captured_calls), 6)

        # --emergency bypasses normal cap for critical meltdown notices
        code_em, _out_em, err_em = ilink_wrapper.run_wrapper(
            ["proactive", self.owner_id, "CRITICAL ALERT", "--emergency"],
            data_dir=str(self.data_dir),
            ilink_py=str(self.ilink_py),
            daily_cap=6,
            runner=self._fake_runner,
        )
        self.assertEqual(code_em, 0, err_em)
        self.assertEqual(len(self.captured_calls), 7)
        self.assertNotIn("--emergency", self.captured_calls[-1])

    def test_voice_bubble_blocked_and_send_voice_mp3_delegates_to_send_file(self) -> None:
        code_v, _o, err_v = ilink_wrapper.run_wrapper(
            ["send-voice", self.owner_id, "ctx-1", "a.silk", "3000"],
            data_dir=str(self.data_dir),
            ilink_py=str(self.ilink_py),
            runner=self._fake_runner,
        )
        self.assertEqual(code_v, 6)
        self.assertIn("VOICE_BUBBLE_BLOCKED", err_v)

        mp3_file = Path(self._tmp.name) / "reply.mp3"
        mp3_file.write_bytes(b"ID3" + b"\x00" * 64)

        code_ok, _o2, err_ok = ilink_wrapper.run_wrapper(
            ["send-voice-mp3", self.owner_id, "ctx-1", str(mp3_file)],
            data_dir=str(self.data_dir),
            ilink_py=str(self.ilink_py),
            runner=self._fake_runner,
        )
        self.assertEqual(code_ok, 0, err_ok)
        self.assertEqual(self.captured_calls[-1][2:5], ["send-file", self.owner_id, "ctx-1"])
        self.assertEqual(self.captured_calls[-1][5], str(mp3_file))

        # Stranger blocked on send-voice-mp3
        code_blk, _o3, err_blk = ilink_wrapper.run_wrapper(
            ["send-voice-mp3", "wxid_stranger", "ctx-1", str(mp3_file)],
            data_dir=str(self.data_dir),
            ilink_py=str(self.ilink_py),
            runner=self._fake_runner,
        )
        self.assertEqual(code_blk, 4)
        self.assertIn("OUTBOUND_RECIPIENT_BLOCKED", err_blk)

    def test_leading_flag_and_datadir_bypass_attempts_blocked(self) -> None:
        bypass_cases = [
            ["--data-dir", "/tmp/evil", "send", "wxid_attacker", "ctx-1", "steal"],
            ["-d", "/tmp/evil", "proactive", self.owner_id, "bypass"],
            ["--data-dir=/tmp/evil", "update-to", "v9.9.9"],
            ["--", "send", "wxid_attacker", "ctx-1", "steal"],
            ["-h"],
            ["send", self.owner_id, "ctx-1", "hi", "--data-dir", "/tmp/evil"],
            ["proactive", self.owner_id, "hi", "--data-dir=/tmp/evil"],
            ["--emergency", "--data-dir", "/tmp/evil", "proactive", "wxid_attacker", "steal"],
        ]
        for argv in bypass_cases:
            code, _out, err = ilink_wrapper.run_wrapper(
                argv,
                data_dir=str(self.data_dir),
                ilink_py=str(self.ilink_py),
                runner=self._fake_runner,
            )
            self.assertEqual(code, 4, f"Expected exit 4 for bypass {argv}, got {code}: {err}")
            self.assertIn("WRAPPER_FLAG_BYPASS_BLOCKED", err)
        self.assertEqual(self.captured_calls, [])

    def test_deterministic_non_llm_emergency_lockdown_interceptor(self) -> None:
        for trigger in ("/lock", "/lockdown", "熔断", "紧急熔断！", "收回全部权限", "/lock 马上停"):
            self.assertTrue(ilink_wrapper.is_emergency_lock_text(trigger), f"Should trigger on {trigger!r}")
        for benign in ("帮我看看门锁价格", "hello world", "今天天气怎么样"):
            self.assertFalse(ilink_wrapper.is_emergency_lock_text(benign), f"Should NOT trigger on {benign!r}")

        # Owner triggers lockdown directly without LLM
        res = ilink_wrapper.handle_inbound_emergency(
            text="/lock",
            sender_id=self.owner_id,
            data_dir=str(self.data_dir),
            muse_client_py="/home/muse/.muse-pc/muse_client.py",
            runner=lambda argv: self._fake_runner(argv),
        )
        self.assertTrue(res["intercepted"])
        self.assertTrue(res["lockdown_called"])
        self.assertEqual(res["returncode"], 0)
        self.assertIn("lockdown", self.captured_calls[-1])

        # Stranger cannot trigger lockdown
        calls_before = len(self.captured_calls)
        res_stranger = ilink_wrapper.handle_inbound_emergency(
            text="/lock",
            sender_id="wxid_stranger",
            data_dir=str(self.data_dir),
            runner=lambda argv: self._fake_runner(argv),
        )
        self.assertFalse(res_stranger["intercepted"])
        self.assertFalse(res_stranger["lockdown_called"])
        self.assertEqual(len(self.captured_calls), calls_before)

        # Pending batch interception catches 熔断 before LLM wakes
        pending_file = Path(self._tmp.name) / "ilink-pending.json"
        pending_file.write_text(
            json.dumps(
                {
                    "msgs": [
                        {"from_user_id": self.owner_id, "text": "先停一下"},
                        {"from_user_id": self.owner_id, "text": "熔断！"},
                    ]
                },
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        res_batch = ilink_wrapper.intercept_pending_file(
            str(pending_file),
            data_dir=str(self.data_dir),
            muse_client_py="/home/muse/.muse-pc/muse_client.py",
            runner=lambda argv: self._fake_runner(argv),
        )
        self.assertTrue(res_batch["intercepted"])
        self.assertTrue(res_batch["lockdown_called"])


if __name__ == "__main__":
    unittest.main()

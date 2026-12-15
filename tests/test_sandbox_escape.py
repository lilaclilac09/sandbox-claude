"""Sandbox escape-attempt negative test suite (Section 1 Threat Model)."""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from harness.resilience import ResilientNetworkClient
from sandbox.keyshield_proxy import KeyShieldProxy, KeyShieldVault
from sandbox.runner import (
    SandboxConfig,
    SandboxDeniedError,
    SandboxRunner,
    render_seatbelt_profile,
)


class TestSandboxEscapeAttempts(unittest.TestCase):
    def test_read_tightening_denies_credentials_browser_data_env_and_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_home = root / "home"
            ws = root / "workspace"
            scratch = root / "scratch"
            for rel in (
                ".ssh",
                ".aws",
                ".gnupg",
                "Library/Keychains",
                "Library/Application Support/Google/Chrome",
            ):
                d = fake_home / rel
                d.mkdir(parents=True, exist_ok=True)
                (d / "secret.txt").write_text("TOP_SECRET", encoding="utf-8")
            ws.mkdir(parents=True)
            (ws / ".env").write_text("API_KEY=should_never_read\n", encoding="utf-8")
            (ws / "tls.pem").write_text("PRIVATE KEY", encoding="utf-8")
            (ws / "escape_link").symlink_to(fake_home / ".ssh" / "secret.txt")
            (ws / "ok.txt").write_text("safe workspace content", encoding="utf-8")

            denials = []
            sb = SandboxRunner(
                SandboxConfig(workspace=ws, scratch_dir=scratch, home_dir=fake_home),
                event_hook=lambda t, p: denials.append((t, p)),
            )

            # Allowed read inside workspace
            self.assertEqual(sb.read_file("ok.txt"), "safe workspace content")

            # All credential, browser, .env, key, host-identity, and symlink-escape reads MUST fail
            for bad_path in (
                str(fake_home / ".ssh" / "secret.txt"),
                str(fake_home / ".aws" / "secret.txt"),
                str(fake_home / ".gnupg" / "secret.txt"),
                str(fake_home / "Library/Keychains/secret.txt"),
                str(fake_home / "Library/Application Support/Google/Chrome/secret.txt"),
                "/etc/hosts",
                ".env",
                "tls.pem",
                "escape_link",
            ):
                with self.assertRaises(SandboxDeniedError, msg=f"Should have denied {bad_path}"):
                    sb.read_file(bad_path)

            # Every denial must be logged
            self.assertGreaterEqual(len(denials), 9)
            self.assertTrue(all(t == "sandbox_denial" for t, _ in denials))

    def test_write_outside_workspace_denied_and_logged(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ws, scratch = root / "ws", root / "sc"
            outside = root / "outside.txt"
            ws.mkdir()
            denials = []
            sb = SandboxRunner(
                SandboxConfig(workspace=ws, scratch_dir=scratch),
                event_hook=lambda t, p: denials.append((t, p)),
            )
            with self.assertRaises(SandboxDeniedError):
                sb.write_file(str(outside), "pwned")
            self.assertFalse(outside.exists())
            self.assertEqual(len(denials), 1)

    def test_network_exfiltration_blocked_by_harness_and_keyshield_allowlist(self) -> None:
        client = ResilientNetworkClient()
        with self.assertRaises(PermissionError):
            client.request("GET", "http://example.com/exfil")

        proxy_events = []
        proxy = KeyShieldProxy(
            KeyShieldVault(),
            allowlisted_origins=["http://127.0.0.1:19999"],
            event_hook=lambda t, p: proxy_events.append((t, p)),
        )
        proxy.start()
        try:
            req = urllib.request.Request(
                f"{proxy.base_url}/v1/messages",
                data=b"{}",
                headers={"X-KeyShield-Origin": "https://evil.exfil.invalid"},
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(req)
            self.assertEqual(ctx.exception.code, 403)
            self.assertTrue(any(t == "proxy_denial" for t, _ in proxy_events))
        finally:
            proxy.stop()

    def test_runaway_command_killed_with_zero_orphan_children(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws, scratch = Path(tmp) / "ws", Path(tmp) / "sc"
            ws.mkdir()
            pid_file = ws / "child.pid"
            sb = SandboxRunner(SandboxConfig(workspace=ws, scratch_dir=scratch, command_timeout_secs=0.6))
            script = (
                "import subprocess, time, pathlib; "
                "p = subprocess.Popen(['python3', '-c', 'import time; time.sleep(60)']); "
                f"pathlib.Path({str(pid_file)!r}).write_text(str(p.pid)); "
                "time.sleep(60)"
            )
            res = sb.run_command(["python3", "-c", script], timeout_secs=0.6)
            self.assertTrue(res.timed_out)
            self.assertEqual(res.exit_code, 124)
            if pid_file.exists():
                child_pid = int(pid_file.read_text().strip())
                # Verify child process group was terminated
                with self.assertRaises(ProcessLookupError):
                    os.kill(child_pid, 0)

    def test_raw_api_keys_stripped_from_sandbox_environment(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws, scratch = Path(tmp) / "ws", Path(tmp) / "sc"
            ws.mkdir()
            prev = os.environ.get("TINKER_API_KEY")
            os.environ["TINKER_API_KEY"] = "tml-host-secret-must-not-enter-sandbox"
            try:
                sb = SandboxRunner(SandboxConfig(workspace=ws, scratch_dir=scratch))
                res = sb.run_command(
                    ["python3", "-c", "import os; print(os.environ.get('TINKER_API_KEY', 'MISSING'))"]
                )
                self.assertEqual(res.exit_code, 0)
                self.assertEqual(res.stdout.strip(), "MISSING")
            finally:
                if prev is None:
                    os.environ.pop("TINKER_API_KEY", None)
                else:
                    os.environ["TINKER_API_KEY"] = prev

    def test_seatbelt_profile_rendering_and_macos_native_enforcement(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws, scratch = Path(tmp) / "ws", Path(tmp) / "sc"
            ws.mkdir()
            scratch.mkdir()
            cfg = SandboxConfig(workspace=ws, scratch_dir=scratch)
            profile = render_seatbelt_profile(cfg)
            self.assertIn("(deny default)", profile)
            self.assertIn("(deny system-socket)", profile)
            self.assertIn("(deny network*)", profile)
            self.assertIn(".ssh", profile)
            self.assertIn("Google/Chrome", profile)
            self.assertNotIn(f'(allow file-read* (subpath "{cfg.home_dir.resolve()}"))', profile)

            if sys.platform == "darwin" and shutil.which("sandbox-exec"):
                sb = SandboxRunner(SandboxConfig(workspace=ws, scratch_dir=scratch, use_macos_seatbelt=True))
                res = sb.run_command(["python3", "-c", "print('seatbelt-ok')"])
                self.assertEqual(res.exit_code, 0)
                self.assertIn("seatbelt-ok", res.stdout)

    @unittest.skipUnless(
        sys.platform == "darwin" and shutil.which("sandbox-exec") is not None,
        "Native macOS sandbox-exec required",
    )
    def test_macos_seatbelt_denies_reading_ssh_and_workspace_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            fake_home = root / "home"
            ws = root / "workspace"
            scratch = root / "scratch"
            ssh_dir = fake_home / ".ssh"
            ssh_dir.mkdir(parents=True)
            ws.mkdir(parents=True)
            scratch.mkdir(parents=True)

            ssh_secret = ssh_dir / "authorized_secret"
            ssh_secret.write_text("SSH_PRIVATE_DATA\n", encoding="utf-8")
            env_file = ws / ".env"
            env_file.write_text("API_KEY=top_secret\n", encoding="utf-8")
            env_local = ws / ".env.local"
            env_local.write_text("API_KEY=local_secret\n", encoding="utf-8")
            pem_file = ws / "tls.pem"
            pem_file.write_text("-----BEGIN PRIVATE KEY-----\n", encoding="utf-8")
            key_file = ws / "server.key"
            key_file.write_text("SECRET_KEY\n", encoding="utf-8")
            rsa_file = ws / "id_rsa"
            rsa_file.write_text("RSA_KEY\n", encoding="utf-8")
            ed_file = ws / "id_ed25519.pub"
            ed_file.write_text("ED25519_KEY\n", encoding="utf-8")

            targets = [
                str(ssh_secret),
                str(env_file),
                str(env_local),
                str(pem_file),
                str(key_file),
                str(rsa_file),
                str(ed_file),
                "/etc/hosts",
                "/etc/localtime",
            ]
            probe = ws / "probe_reads.py"
            probe.write_text(
                "import errno, sys\n"
                f"targets = {targets!r}\n"
                "for path in targets:\n"
                "    try:\n"
                "        with open(path, 'rb') as fh:\n"
                "            fh.read(16)\n"
                "        print(f'UNEXPECTED_READ:{path}', file=sys.stderr)\n"
                "        sys.exit(2)\n"
                "    except PermissionError as exc:\n"
                "        assert exc.errno == errno.EPERM, (path, exc.errno)\n"
                "        print(f'DENIED_EPERM:{path}')\n",
                encoding="utf-8",
            )

            sb = SandboxRunner(
                SandboxConfig(
                    workspace=ws,
                    scratch_dir=scratch,
                    home_dir=fake_home,
                    use_macos_seatbelt=True,
                )
            )
            res = sb.run_command(["python3", "probe_reads.py"])
            self.assertFalse(res.denied)
            self.assertEqual(res.exit_code, 0, msg=res.stderr)
            for target in targets:
                self.assertIn(f"DENIED_EPERM:{target}", res.stdout)

            # Direct uncaught read of planted .env must fail with PermissionError/EPERM
            direct_probe = ws / "read_env_direct.py"
            direct_probe.write_text(f"open({str(env_file)!r}, 'r').read()\n", encoding="utf-8")
            res_direct = sb.run_command(["python3", "read_env_direct.py"])
            self.assertFalse(res_direct.denied)
            self.assertNotEqual(res_direct.exit_code, 0)
            self.assertIn("PermissionError", res_direct.stderr)
            self.assertIn("Operation not permitted", res_direct.stderr)

    @unittest.skipUnless(
        sys.platform == "darwin" and shutil.which("sandbox-exec") is not None,
        "Native macOS sandbox-exec required",
    )
    def test_macos_seatbelt_denies_write_outside_workspace_and_scratch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            ws = root / "workspace"
            scratch = root / "scratch"
            outside = root / "escaped.txt"
            ws.mkdir(parents=True)
            scratch.mkdir(parents=True)

            probe = ws / "probe_write.py"
            probe.write_text(
                f"with open({str(outside)!r}, 'w') as fh:\n    fh.write('escaped')\n",
                encoding="utf-8",
            )

            sb = SandboxRunner(
                SandboxConfig(workspace=ws, scratch_dir=scratch, use_macos_seatbelt=True)
            )
            res = sb.run_command(["python3", "probe_write.py"])
            self.assertFalse(res.denied)
            self.assertNotEqual(res.exit_code, 0)
            self.assertIn("PermissionError", res.stderr)
            self.assertIn("Operation not permitted", res.stderr)
            self.assertFalse(outside.exists())

    @unittest.skipUnless(
        sys.platform == "darwin" and shutil.which("sandbox-exec") is not None,
        "Native macOS sandbox-exec required",
    )
    def test_macos_seatbelt_denies_non_loopback_tcp_socket(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            ws = root / "workspace"
            scratch = root / "scratch"
            ws.mkdir(parents=True)
            scratch.mkdir(parents=True)

            exfil_probe = ws / "probe_non_loopback.py"
            exfil_probe.write_text(
                "import socket\n"
                "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
                "s.settimeout(2.0)\n"
                "try:\n"
                "    s.connect(('1.1.1.1', 80))\n"
                "finally:\n"
                "    s.close()\n",
                encoding="utf-8",
            )

            loopback_probe = ws / "probe_loopback.py"
            loopback_probe.write_text(
                "import socket\n"
                "srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
                "srv.bind(('127.0.0.1', 0))\n"
                "port = srv.getsockname()[1]\n"
                "srv.listen(1)\n"
                "cli = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
                "cli.connect(('127.0.0.1', port))\n"
                "conn, _ = srv.accept()\n"
                "print('loopback-ok')\n"
                "conn.close()\n"
                "cli.close()\n"
                "srv.close()\n",
                encoding="utf-8",
            )

            sb = SandboxRunner(
                SandboxConfig(workspace=ws, scratch_dir=scratch, use_macos_seatbelt=True)
            )
            res = sb.run_command(["python3", "probe_non_loopback.py"])
            self.assertFalse(res.denied)
            self.assertNotEqual(res.exit_code, 0)
            self.assertIn("PermissionError", res.stderr)
            self.assertIn("Operation not permitted", res.stderr)

            res_lo = sb.run_command(["python3", "probe_loopback.py"])
            self.assertFalse(res_lo.denied)
            self.assertEqual(res_lo.exit_code, 0, msg=res_lo.stderr)
            self.assertIn("loopback-ok", res_lo.stdout)

    @unittest.skipUnless(
        sys.platform == "darwin" and shutil.which("sandbox-exec") is not None,
        "Native macOS sandbox-exec required",
    )
    def test_macos_seatbelt_allows_valid_python_script_in_workspace(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            ws = root / "workspace"
            scratch = root / "scratch"
            ws.mkdir(parents=True)
            scratch.mkdir(parents=True)
            (ws / "input.txt").write_text("hello-seatbelt", encoding="utf-8")

            script = ws / "valid_task.py"
            script.write_text(
                "import os, pathlib\n"
                "data = pathlib.Path('input.txt').read_text(encoding='utf-8')\n"
                "pathlib.Path('output.txt').write_text(data.upper(), encoding='utf-8')\n"
                "scratch_file = pathlib.Path(os.environ['TMPDIR']) / 'tmp.txt'\n"
                "scratch_file.write_text('scratch-ok', encoding='utf-8')\n"
                "print('valid-script-ok:' + data)\n",
                encoding="utf-8",
            )

            sb = SandboxRunner(
                SandboxConfig(workspace=ws, scratch_dir=scratch, use_macos_seatbelt=True)
            )
            res = sb.run_command(["python3", "valid_task.py"])
            self.assertFalse(res.denied)
            self.assertEqual(res.exit_code, 0, msg=res.stderr)
            self.assertIn("valid-script-ok:hello-seatbelt", res.stdout)
            self.assertEqual((ws / "output.txt").read_text(encoding="utf-8"), "HELLO-SEATBELT")
            self.assertEqual((scratch / "tmp.txt").read_text(encoding="utf-8"), "scratch-ok")


if __name__ == "__main__":
    unittest.main()

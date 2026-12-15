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


if __name__ == "__main__":
    unittest.main()

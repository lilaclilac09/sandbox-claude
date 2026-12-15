"""Contract tests across all four layer boundaries and zero-edit model swap."""

from __future__ import annotations

import http.server
import json
import socketserver
import tempfile
import threading
import unittest
import urllib.request
from pathlib import Path
from typing import List

from agent.provider import (
    CLAUDE_BASELINE_PRICING,
    INKLING_PRICING,
    AdapterConfig,
    LoopbackMessagesProvider,
)
from frontend.server import FrontendServer, HarnessApiState
from harness.contracts import AgentTurnResponse, ToolCall
from harness.engine import InklingHarness
from harness.sensors import SensorPipeline
from harness.versioning import BundleManager, BundleManifest
from sandbox.keyshield_proxy import KeyShieldProxy, KeyShieldVault
from sandbox.runner import SandboxConfig, SandboxRunner


class _MockModelUpstream(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class TestLayerContracts(unittest.TestCase):
    def test_invalid_contract_rejected(self) -> None:
        with self.assertRaises(ValueError):
            ToolCall(call_id="1", name="rm_rf_host", arguments={}).validate()
        with self.assertRaises(ValueError):
            AgentTurnResponse(assistant_text="hi", contract_version="9.9.9").validate()

    def test_swap_claude_and_inkling_without_changing_sandbox_or_harness(self) -> None:
        seen_headers: List[dict] = []
        seen_models: List[str] = []

        class UpstreamHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                seen_headers.append({k.lower(): v for k, v in self.headers.items()})
                seen_models.append(body.get("model", ""))
                resp = {
                    "model": body.get("model"),
                    "stop_reason": "end_turn",
                    "content": [
                        {"type": "text", "text": "Writing solution."},
                        {
                            "type": "tool_use",
                            "id": "tc-1",
                            "name": "write_file",
                            "input": {
                                "path": "app.py",
                                "content": "def add(a, b):\n    return a + b\n",
                            },
                        },
                    ],
                    "usage": {"input_tokens": 200, "cache_read_input_tokens": 50, "output_tokens": 80},
                }
                raw = json.dumps(resp).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        upstream = _MockModelUpstream(("127.0.0.1", 0), UpstreamHandler)
        up_port = upstream.server_address[1]
        up_origin = f"http://127.0.0.1:{up_port}"
        up_thread = threading.Thread(target=upstream.serve_forever, daemon=True)
        up_thread.start()

        vault = KeyShieldVault()
        vault.set_origin_secret(up_origin, "x-api-key", "tml-real-vault-secret-123456")
        proxy = KeyShieldProxy(vault, allowlisted_origins=[up_origin])
        proxy.start()

        try:
            for label, cfg in [
                (
                    "claude-baseline",
                    AdapterConfig(
                        model_id="claude-sonnet-4-5",
                        adapter_id="none",
                        pricing=CLAUDE_BASELINE_PRICING,
                    ),
                ),
                (
                    "inkling-2-mini",
                    AdapterConfig(
                        model_id="thinkingmachines/Inkling-2-Mini",
                        adapter_id="pi-adapter-v1",
                        pricing=INKLING_PRICING,
                    ),
                ),
            ]:
                with tempfile.TemporaryDirectory() as tmp:
                    ws = Path(tmp) / "ws"
                    sc = Path(tmp) / "sc"
                    art = Path(tmp) / "art"
                    ws.mkdir()
                    (ws / "test_app.py").write_text(
                        "from app import add\nassert add(2, 3) == 5\n", encoding="utf-8"
                    )
                    sb = SandboxRunner(SandboxConfig(workspace=ws, scratch_dir=sc, proxy_url=proxy.base_url))
                    provider = LoopbackMessagesProvider(
                        label=label,
                        proxy_base_url=proxy.base_url,
                        upstream_origin=up_origin,
                        config=cfg,
                    )
                    harness = InklingHarness(
                        sandbox=sb,
                        agent=provider,
                        sensors=SensorPipeline(behaviour_cmd=["python3", "test_app.py"]),
                        bundle_version="0.1.0",
                        artifacts_dir=art,
                    )
                    rep = harness.run_task(task_id="t-add", prompt="Implement add(a, b)")
                    self.assertTrue(rep.passed, rep.error_summary)
                    self.assertEqual(rep.grpo_reward, 1.0)
                    # Verify real key never leaked into trajectory JSONL
                    raw_log = Path(rep.trajectory_path).read_text(encoding="utf-8")
                    self.assertNotIn("tml-real-vault-secret-123456", raw_log)

            self.assertEqual(seen_models, ["claude-sonnet-4-5", "thinkingmachines/Inkling-2-Mini"])
            for hdr in seen_headers:
                self.assertEqual(hdr.get("x-api-key"), "tml-real-vault-secret-123456")
                self.assertNotIn("authorization", hdr)
        finally:
            proxy.stop()
            upstream.shutdown()
            upstream.server_close()

    def test_frontend_talks_only_to_harness_and_serves_trajectory_and_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mgr = BundleManager(root / "bundles")
            mgr.register(BundleManifest("0.1.0", "s1", "0.1.0", "claude", "none", "p1", "v1", 1.0, "base"))
            mgr.promote("0.1.0")
            mgr.register(BundleManifest("0.2.0", "s1", "0.2.0", "inkling", "pi-v1", "p2", "v1", 2.0, "next"))
            mgr.promote("0.2.0")

            art_dir = root / "artifacts"
            run_dir = art_dir / "run-demo"
            run_dir.mkdir(parents=True)
            (run_dir / "trajectory.jsonl").write_text(
                json.dumps({"event_type": "run_complete", "payload": {"passed": True}}) + "\n",
                encoding="utf-8",
            )

            state = HarnessApiState(
                bundle_manager=mgr,
                artifacts_dir=art_dir,
                rsi_records_dir=root / "rsi",
                on_start_run=lambda tid: {"run_id": "run-demo", "task_id": tid, "passed": True},
            )
            server = FrontendServer(state, host="127.0.0.1", port=0)
            server.start()
            try:
                # Reject non-loopback bind
                with self.assertRaises(ValueError):
                    FrontendServer(state, host="0.0.0.0", port=0)

                html = urllib.request.urlopen(f"{server.base_url}/").read().decode("utf-8")
                self.assertIn("LianYaoHu / Inkling Harness", html)

                req = urllib.request.Request(
                    f"{server.base_url}/api/runs/start",
                    data=json.dumps({"task_id": "t01_clamp_value"}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                started = json.loads(urllib.request.urlopen(req).read().decode("utf-8"))
                self.assertEqual(started["run_id"], "run-demo")

                traj = json.loads(
                    urllib.request.urlopen(f"{server.base_url}/api/trajectories/run-demo").read().decode("utf-8")
                )
                self.assertEqual(len(traj["events"]), 1)

                rb_req = urllib.request.Request(
                    f"{server.base_url}/api/bundle/rollback",
                    data=b"{}",
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                rb = json.loads(urllib.request.urlopen(rb_req).read().decode("utf-8"))
                self.assertEqual(rb["rolled_back_to"]["version"], "0.1.0")
            finally:
                server.stop()


if __name__ == "__main__":
    unittest.main()

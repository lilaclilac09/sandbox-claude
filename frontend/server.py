"""Local loopback web frontend (Layer 4).

Invariants:
- Binds strictly to loopback (127.0.0.1 / localhost).
- Talks only to the harness state/API; never contacts any model endpoint directly.
- Never executes any file from the agent workspace.
"""

from __future__ import annotations

import http.server
import json
import socketserver
import threading
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from harness.versioning import BundleManager


STATIC_DIR = Path(__file__).with_name("static")


class HarnessApiState:
    """In-memory + disk-backed state exposed by the harness to the frontend."""

    def __init__(
        self,
        *,
        bundle_manager: BundleManager,
        artifacts_dir: Path,
        rsi_records_dir: Path,
        on_start_run: Optional[Callable[[str], Dict[str, Any]]] = None,
        on_rsi_decision: Optional[Callable[[str, bool, str], Dict[str, Any]]] = None,
    ) -> None:
        self.bundle_manager = bundle_manager
        self.artifacts_dir = artifacts_dir
        self.rsi_records_dir = rsi_records_dir
        self._on_start_run = on_start_run
        self._on_rsi_decision = on_rsi_decision
        self._runs: List[Dict[str, Any]] = []
        self._lock = threading.Lock()

    def record_run(self, report_dict: Dict[str, Any]) -> None:
        with self._lock:
            self._runs.append(report_dict)

    def list_runs(self) -> List[Dict[str, Any]]:
        with self._lock:
            return list(self._runs)

    def get_trajectory(self, run_id: str) -> List[Dict[str, Any]]:
        path = self.artifacts_dir / run_id / "trajectory.jsonl"
        if not path.exists():
            raise FileNotFoundError(f"Trajectory not found for {run_id}")
        events: List[Dict[str, Any]] = []
        with path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    events.append(json.loads(line))
        return events

    def list_rsi_records(self) -> List[Dict[str, Any]]:
        if not self.rsi_records_dir.exists():
            return []
        records: List[Dict[str, Any]] = []
        for path in sorted(self.rsi_records_dir.glob("*.json")):
            records.append(json.loads(path.read_text(encoding="utf-8")))
        return records

    def start_run(self, task_id: str) -> Dict[str, Any]:
        if self._on_start_run is None:
            raise RuntimeError("No run launcher wired to HarnessApiState")
        result = self._on_start_run(task_id)
        self.record_run(result)
        return result

    def decide_rsi(self, candidate_id: str, approved: bool, note: str) -> Dict[str, Any]:
        if self._on_rsi_decision is None:
            raise RuntimeError("No RSI approval handler wired to HarnessApiState")
        return self._on_rsi_decision(candidate_id, approved, note)


class _ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class FrontendServer:
    """Loopback HTTP server serving the operator UI and harness JSON endpoints."""

    def __init__(
        self,
        state: HarnessApiState,
        *,
        host: str = "127.0.0.1",
        port: int = 8780,
    ) -> None:
        if host not in ("127.0.0.1", "localhost", "::1"):
            raise ValueError("FrontendServer must bind strictly to loopback")
        self.state = state
        self._server = _ThreadedHTTPServer((host, port), self._make_handler())
        self.host, self.port = self._server.server_address[:2]
        self._thread: Optional[threading.Thread] = None

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def start(self) -> None:
        if self._thread is not None:
            return
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None

    def _make_handler(self) -> type[http.server.BaseHTTPRequestHandler]:
        state = self.state

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return

            def _send_json(self, status: int, obj: Any) -> None:
                raw = json.dumps(obj, indent=2).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:
                if self.path == "/" or self.path == "/index.html":
                    html = (STATIC_DIR / "index.html").read_bytes()
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(html)))
                    self.end_headers()
                    self.wfile.write(html)
                    return
                if self.path == "/api/status":
                    active = state.bundle_manager.active()
                    self._send_json(
                        200,
                        {
                            "active_bundle": active.to_dict() if active else None,
                            "bundle_history": state.bundle_manager.history(),
                            "run_count": len(state.list_runs()),
                        },
                    )
                    return
                if self.path == "/api/runs":
                    self._send_json(200, {"runs": state.list_runs()})
                    return
                if self.path.startswith("/api/trajectories/"):
                    run_id = self.path.split("/api/trajectories/", 1)[1].strip("/")
                    try:
                        events = state.get_trajectory(run_id)
                        self._send_json(200, {"run_id": run_id, "events": events})
                    except FileNotFoundError:
                        self._send_json(404, {"error": f"trajectory not found: {run_id}"})
                    return
                if self.path == "/api/rsi":
                    self._send_json(200, {"records": state.list_rsi_records()})
                    return
                self._send_json(404, {"error": "not found"})

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0") or "0")
                body = self.rfile.read(length) if length > 0 else b"{}"
                try:
                    data = json.loads(body.decode("utf-8") or "{}")
                except json.JSONDecodeError:
                    self._send_json(400, {"error": "invalid JSON"})
                    return

                if self.path == "/api/runs/start":
                    task_id = str(data.get("task_id", "")).strip()
                    if not task_id:
                        self._send_json(400, {"error": "task_id required"})
                        return
                    try:
                        res = state.start_run(task_id)
                        self._send_json(200, res)
                    except Exception as exc:
                        self._send_json(500, {"error": str(exc)})
                    return

                if self.path == "/api/bundle/rollback":
                    try:
                        prev = state.bundle_manager.rollback()
                        self._send_json(200, {"rolled_back_to": prev.to_dict()})
                    except Exception as exc:
                        self._send_json(409, {"error": str(exc)})
                    return

                if self.path == "/api/rsi/decision":
                    cid = str(data.get("candidate_id", "")).strip()
                    approved = bool(data.get("approved", False))
                    note = str(data.get("note", ""))
                    if not cid:
                        self._send_json(400, {"error": "candidate_id required"})
                        return
                    try:
                        res = state.decide_rsi(cid, approved, note)
                        self._send_json(200, res)
                    except Exception as exc:
                        self._send_json(400, {"error": str(exc)})
                    return

                self._send_json(404, {"error": "not found"})

        return Handler

"""KeyShield-style host-side loopback secret proxy.

Runs strictly outside the Seatbelt boundary:
- Enforces an explicit origin allowlist (blocks arbitrary network exfiltration).
- Strips dummy sandbox auth headers and injects real credentials from the vault.
- Optionally rewrites model IDs (e.g., for Inkling 2 Mini on Tinker or llama-server).
"""

from __future__ import annotations

import http.server
import json
import socketserver
import threading
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Callable, Dict, Iterable, Optional, Set, Tuple


@dataclass
class KeyShieldVault:
    """In-memory host-side credential store (never serialized into sandbox)."""

    _secrets: Dict[str, Tuple[str, str]] = field(default_factory=dict)

    def set_origin_secret(self, origin: str, header_name: str, secret_value: str) -> None:
        self._secrets[origin.rstrip("/")] = (header_name, secret_value)

    def get_origin_secret(self, origin: str) -> Optional[Tuple[str, str]]:
        return self._secrets.get(origin.rstrip("/"))

    def secret_values(self) -> Set[str]:
        return {v for _, v in self._secrets.values() if v}


class _ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class KeyShieldProxy:
    """Loopback HTTP proxy injecting vault secrets only for allowlisted origins."""

    def __init__(
        self,
        vault: KeyShieldVault,
        allowlisted_origins: Iterable[str],
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        model_rewrite: Optional[str] = None,
        event_hook: Optional[Callable[[str, Dict[str, object]], None]] = None,
    ) -> None:
        if host not in ("127.0.0.1", "localhost", "::1"):
            raise ValueError("KeyShieldProxy must bind to loopback only")
        self.vault = vault
        self.allowlisted_origins: Set[str] = {o.rstrip("/") for o in allowlisted_origins}
        self.model_rewrite = model_rewrite
        self._event_hook = event_hook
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

    def _emit(self, event_type: str, payload: Dict[str, object]) -> None:
        if self._event_hook is not None:
            self._event_hook(event_type, payload)

    def _make_handler(self) -> type[http.server.BaseHTTPRequestHandler]:
        proxy = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return

            def do_POST(self) -> None:
                self._forward("POST")

            def do_GET(self) -> None:
                self._forward("GET")

            def _forward(self, method: str) -> None:
                upstream_origin = self.headers.get("X-KeyShield-Origin", "").rstrip("/")
                if not upstream_origin and len(proxy.allowlisted_origins) == 1:
                    upstream_origin = next(iter(proxy.allowlisted_origins))

                if upstream_origin not in proxy.allowlisted_origins:
                    proxy._emit(
                        "proxy_denial",
                        {"origin": upstream_origin or "<missing>", "path": self.path},
                    )
                    self.send_response(403)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(
                        json.dumps({"error": "origin not in KeyShield allowlist"}).encode()
                    )
                    return

                length = int(self.headers.get("Content-Length", "0") or "0")
                body = self.rfile.read(length) if length > 0 else b""

                if method == "POST" and proxy.model_rewrite and body:
                    try:
                        parsed = json.loads(body.decode("utf-8"))
                        if isinstance(parsed, dict) and "model" in parsed:
                            parsed["model"] = proxy.model_rewrite
                            body = json.dumps(parsed).encode("utf-8")
                    except (UnicodeDecodeError, json.JSONDecodeError):
                        pass

                out_headers: Dict[str, str] = {}
                for k, v in self.headers.items():
                    kl = k.lower()
                    if kl in (
                        "host",
                        "content-length",
                        "authorization",
                        "x-api-key",
                        "x-keyshield-origin",
                        "connection",
                        "accept-encoding",
                    ):
                        continue
                    out_headers[k] = v

                # Use a standard User-Agent so upstream CDNs (e.g., Cloudflare/Tinker) do not reject urllib
                out_headers.setdefault("User-Agent", "curl/8.5.0")

                cred = proxy.vault.get_origin_secret(upstream_origin)
                if cred is not None:
                    hdr_name, secret_val = cred
                    out_headers[hdr_name] = secret_val

                target_url = f"{upstream_origin}{self.path}"
                req = urllib.request.Request(
                    target_url,
                    data=body if method == "POST" else None,
                    headers=out_headers,
                    method=method,
                )
                try:
                    with urllib.request.urlopen(req, timeout=120.0) as resp:
                        resp_body = resp.read()
                        self.send_response(resp.status)
                        self.send_header(
                            "Content-Type", resp.headers.get("Content-Type", "application/json")
                        )
                        self.send_header("Content-Length", str(len(resp_body)))
                        self.end_headers()
                        self.wfile.write(resp_body)
                except urllib.error.HTTPError as exc:
                    err_body = exc.read()
                    self.send_response(exc.code)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(err_body)))
                    self.end_headers()
                    self.wfile.write(err_body)
                except Exception as exc:
                    proxy._emit("proxy_upstream_error", {"origin": upstream_origin, "error": str(exc)})
                    msg = json.dumps({"error": f"upstream error: {exc}"}).encode()
                    self.send_response(502)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(msg)))
                    self.end_headers()
                    self.wfile.write(msg)

        return Handler

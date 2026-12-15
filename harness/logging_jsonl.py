"""Append-only structured JSONL logger with mandatory secret redaction."""

from __future__ import annotations

import json
import re
import threading
import time
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set


DEFAULT_SECRET_PATTERNS = (
    re.compile(r"sk-[A-Za-z0-9_\-]{12,}"),
    re.compile(r"tml-[A-Za-z0-9_\-]{12,}"),
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
)


class Redactor:
    """Scrubs known secret patterns and registered canary values before disk write."""

    def __init__(self, extra_literals: Optional[Iterable[str]] = None) -> None:
        self._literals: Set[str] = {s for s in (extra_literals or []) if s}

    def add_literal(self, secret: str) -> None:
        if secret:
            self._literals.add(secret)

    def redact_text(self, text: str) -> str:
        out = text
        for literal in self._literals:
            if literal in out:
                out = out.replace(literal, "[REDACTED]")
        for pat in DEFAULT_SECRET_PATTERNS:
            out = pat.sub("[REDACTED]", out)
        return out

    def redact_obj(self, value: Any) -> Any:
        if isinstance(value, str):
            return self.redact_text(value)
        if isinstance(value, dict):
            return {str(k): self.redact_obj(v) for k, v in value.items()}
        if isinstance(value, list):
            return [self.redact_obj(v) for v in value]
        if isinstance(value, tuple):
            return [self.redact_obj(v) for v in value]
        return value


class JsonlEventLogger:
    """Thread-safe, append-only redacted JSONL event log."""

    def __init__(
        self,
        log_path: Path,
        *,
        run_id: str,
        bundle_version: str,
        redactor: Optional[Redactor] = None,
    ) -> None:
        self.log_path = log_path
        self.run_id = run_id
        self.bundle_version = bundle_version
        self.redactor = redactor or Redactor()
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._start_mono = time.monotonic()

    def emit(
        self,
        layer: str,
        event_type: str,
        payload: Dict[str, Any],
        *,
        turn_index: int = 0,
    ) -> Dict[str, Any]:
        record = {
            "ts_mono_ms": round((time.monotonic() - self._start_mono) * 1000.0, 2),
            "ts_wall": round(time.time(), 3),
            "run_id": self.run_id,
            "bundle_version": self.bundle_version,
            "turn_index": turn_index,
            "layer": layer,
            "event_type": event_type,
            "payload": self.redactor.redact_obj(payload),
        }
        line = json.dumps(record, sort_keys=True)
        with self._lock:
            with self.log_path.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")
                fh.flush()
        return record

    def read_events(self) -> List[Dict[str, Any]]:
        if not self.log_path.exists():
            return []
        events: List[Dict[str, Any]] = []
        with self.log_path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    events.append(json.loads(line))
        return events

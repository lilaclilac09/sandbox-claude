"""Pinned semantic-version bundle manifests, read-only enforcement, and one-command rollback."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, List, Optional


class ReadOnlyBundleError(PermissionError):
    """Raised if runtime code attempts to mutate the active production bundle."""


@dataclass(frozen=True)
class BundleManifest:
    version: str
    seatbelt_profile_sha256: str
    harness_version: str
    model_id: str
    adapter_id: str
    prompt_policy_sha256: str
    task_set_version: str
    created_at: float
    changelog: str

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, object]) -> "BundleManifest":
        return cls(
            version=str(data["version"]),
            seatbelt_profile_sha256=str(data["seatbelt_profile_sha256"]),
            harness_version=str(data["harness_version"]),
            model_id=str(data["model_id"]),
            adapter_id=str(data["adapter_id"]),
            prompt_policy_sha256=str(data["prompt_policy_sha256"]),
            task_set_version=str(data["task_set_version"]),
            created_at=float(data["created_at"]),
            changelog=str(data["changelog"]),
        )


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    h.update(path.read_bytes())
    return h.hexdigest()


class BundleManager:
    """Manages versioned immutable bundles, promotion, and one-command atomic rollback."""

    def __init__(self, root_dir: Path) -> None:
        self.root_dir = root_dir
        self.manifests_dir = root_dir / "manifests"
        self.active_file = root_dir / "active.json"
        self.history_file = root_dir / "history.json"
        self.manifests_dir.mkdir(parents=True, exist_ok=True)

    def _manifest_path(self, version: str) -> Path:
        return self.manifests_dir / f"{version}.json"

    def register(self, manifest: BundleManifest) -> Path:
        path = self._manifest_path(manifest.version)
        if path.exists():
            raise FileExistsError(f"Bundle version {manifest.version} already exists and is immutable")
        path.write_text(json.dumps(manifest.to_dict(), indent=2, sort_keys=True) + "\n", encoding="utf-8")
        # Mark manifest file read-only (0o444) so production runtime cannot mutate it
        os.chmod(path, stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
        return path

    def get(self, version: str) -> BundleManifest:
        path = self._manifest_path(version)
        if not path.exists():
            raise FileNotFoundError(f"Unknown bundle version: {version}")
        return BundleManifest.from_dict(json.loads(path.read_text(encoding="utf-8")))

    def active(self) -> Optional[BundleManifest]:
        if not self.active_file.exists():
            return None
        data = json.loads(self.active_file.read_text(encoding="utf-8"))
        return self.get(str(data["version"]))

    def history(self) -> List[str]:
        if not self.history_file.exists():
            return []
        return list(json.loads(self.history_file.read_text(encoding="utf-8")))

    def _write_pointer(self, version: str) -> None:
        if self.active_file.exists():
            os.chmod(self.active_file, stat.S_IRUSR | stat.S_IWUSR)
        tmp = self.root_dir / ".active.json.tmp"
        tmp.write_text(
            json.dumps({"version": version, "updated_at": time.time()}, indent=2) + "\n",
            encoding="utf-8",
        )
        os.replace(tmp, self.active_file)
        os.chmod(self.active_file, stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)

    def promote(self, version: str) -> BundleManifest:
        manifest = self.get(version)
        hist = self.history()
        current = self.active()
        if current is not None and (not hist or hist[-1] != current.version):
            hist.append(current.version)
        hist.append(version)
        self.history_file.write_text(json.dumps(hist, indent=2) + "\n", encoding="utf-8")
        self._write_pointer(version)
        return manifest

    def rollback(self) -> BundleManifest:
        """Atomically revert to the previous known-good bundle in one command."""
        hist = self.history()
        if len(hist) < 2:
            raise RuntimeError("No previous bundle version available for rollback")
        hist.pop()  # remove current
        previous_version = hist[-1]
        self.history_file.write_text(json.dumps(hist, indent=2) + "\n", encoding="utf-8")
        self._write_pointer(previous_version)
        return self.get(previous_version)

    def assert_read_only_runtime(self) -> None:
        """Verifies active bundle pointer and manifest are non-writable by runtime."""
        current = self.active()
        if current is None:
            raise ReadOnlyBundleError("No active bundle registered")
        for target in (self.active_file, self._manifest_path(current.version)):
            mode = stat.S_IMODE(target.stat().st_mode)
            if mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH):
                raise ReadOnlyBundleError(f"Active bundle file is writable: {target}")

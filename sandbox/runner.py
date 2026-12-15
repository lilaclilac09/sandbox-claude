"""LianYaoHu sandbox runner (macOS Seatbelt + cross-platform containment)."""

from __future__ import annotations

import os
import re
import resource
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence


HARD_DENIED_SUBPATHS = (
    ".ssh",
    ".aws",
    ".gnupg",
    ".config/gh",
    ".kube",
    ".netrc",
    ".npmrc",
    ".pypirc",
    "Library/Keychains",
    "Library/Application Support/Google/Chrome",
    "Library/Application Support/Arc",
    "Library/Application Support/BraveSoftware",
    "Library/Application Support/Firefox",
    "Library/Safari",
    ".config/google-chrome",
    ".mozilla/firefox",
)

HARD_DENIED_ABSOLUTE = (
    "/etc/localtime",
    "/private/etc/localtime",
    "/etc/hosts",
    "/private/etc/hosts",
    "/Library/Keychains",
)

HARD_DENIED_PATTERNS = (
    re.compile(r"(^|/)\.env($|\.)"),
    re.compile(r"\.pem$"),
    re.compile(r"\.key$"),
    re.compile(r"(^|/)id_rsa($|\.)"),
    re.compile(r"(^|/)id_ed25519($|\.)"),
)

SECRET_ENV_SUBSTRINGS = (
    "API_KEY",
    "SECRET",
    "TOKEN",
    "PASSWORD",
    "PASSWD",
    "PRIVATE_KEY",
    "CREDENTIAL",
    "AUTH",
)

TEMPLATE_PATH = Path(__file__).with_name("lianyaohu.sb.tmpl")


class SandboxDeniedError(PermissionError):
    """Raised when an operation violates the sandbox boundary."""


@dataclass(frozen=True)
class SandboxConfig:
    workspace: Path
    scratch_dir: Path
    proxy_url: Optional[str] = None
    command_timeout_secs: float = 120.0
    max_processes: int = 32
    max_open_files: int = 128
    max_memory_bytes: int = 2 * 1024 * 1024 * 1024
    max_file_bytes: int = 64 * 1024 * 1024
    home_dir: Path = field(default_factory=lambda: Path.home())
    use_macos_seatbelt: bool = field(default_factory=lambda: sys.platform == "darwin")


@dataclass(frozen=True)
class SandboxResult:
    exit_code: int
    stdout: str
    stderr: str
    timed_out: bool
    signal_num: Optional[int]
    duration_ms: float
    denied: bool = False
    denial_reason: Optional[str] = None


def _sbpl_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


def _runtime_toolchain_dirs(home_dir: Path) -> List[str]:
    home_resolved = home_dir.resolve()
    candidates = [
        Path(sys.prefix),
        Path(sys.prefix).resolve(),
        Path(sys.base_prefix),
        Path(sys.base_prefix).resolve(),
    ]
    if sys.executable:
        exe_path = Path(sys.executable)
        candidates.extend([exe_path.parent, exe_path.resolve().parent])

    dirs: List[str] = []
    seen = set()
    for cand in candidates:
        s = str(cand)
        if not s or s == "/" or cand == home_resolved:
            continue
        if s not in seen:
            seen.add(s)
            dirs.append(s)
    return sorted(dirs)


def _ancestor_metadata_literals(paths: Sequence[Path]) -> List[str]:
    seen = set()
    for p in paths:
        for anc in (p, *p.parents):
            s = str(anc)
            if s and s != "/":
                seen.add(s)
    return sorted(seen)


def render_seatbelt_profile(config: SandboxConfig) -> str:
    ws = config.workspace.resolve()
    scratch = config.scratch_dir.resolve()
    home = config.home_dir.resolve()

    toolchain_dirs = _runtime_toolchain_dirs(home)
    meta_literals = _ancestor_metadata_literals(
        [
            ws,
            scratch,
            *(Path(d) for d in toolchain_dirs),
            Path("/var"),
            Path("/tmp"),
            Path("/Applications/Xcode.app"),
            Path("/private/var/select"),
            Path("/private/var/db/xcode_select_link"),
            Path("/Library/Preferences/com.apple.dt.Xcode.plist"),
        ]
    )

    extra_blocks: List[str] = []
    if toolchain_dirs:
        lines = ["(allow file-read*"]
        lines.extend(f'  (subpath "{_sbpl_escape(d)}")' for d in toolchain_dirs)
        lines[-1] += ")"
        extra_blocks.append("\n".join(lines))
    if meta_literals:
        lines = ["(allow file-read-metadata"]
        lines.extend(f'  (literal "{_sbpl_escape(d)}")' for d in meta_literals)
        lines[-1] += ")"
        extra_blocks.append("\n".join(lines))

    template = TEMPLATE_PATH.read_text(encoding="utf-8")
    return (
        template.replace("__WORKSPACE__", _sbpl_escape(str(ws)))
        .replace("__SCRATCH__", _sbpl_escape(str(scratch)))
        .replace("__HOME__", _sbpl_escape(str(home)))
        .replace("__EXTRA_READ_RULES__", "\n".join(extra_blocks))
    )


class SandboxRunner:
    """Enforces the LianYaoHu perimeter for filesystem and command execution."""

    def __init__(
        self,
        config: SandboxConfig,
        event_hook: Optional[Callable[[str, Dict[str, object]], None]] = None,
    ) -> None:
        self.config = config
        self.workspace = config.workspace.resolve()
        self.scratch_dir = config.scratch_dir.resolve()
        self.home_dir = config.home_dir.resolve()
        self.workspace.mkdir(parents=True, exist_ok=True)
        self.scratch_dir.mkdir(parents=True, exist_ok=True)
        self._event_hook = event_hook

    def _emit(self, event_type: str, payload: Dict[str, object]) -> None:
        if self._event_hook is not None:
            self._event_hook(event_type, payload)

    def _is_within(self, candidate: Path, root: Path) -> bool:
        try:
            candidate.relative_to(root)
            return True
        except ValueError:
            return False

    def _check_hard_denied(self, canonical: Path, raw_path: str) -> Optional[str]:
        s_canon = str(canonical)
        for abs_denied in HARD_DENIED_ABSOLUTE:
            if s_canon == abs_denied or s_canon.startswith(abs_denied + "/"):
                return f"hard-denied host path: {abs_denied}"
        for rel_denied in HARD_DENIED_SUBPATHS:
            denied_root = (self.home_dir / rel_denied).resolve()
            if self._is_within(canonical, denied_root):
                return f"hard-denied credential/browser path: {rel_denied}"
        for target in (s_canon, raw_path):
            for pat in HARD_DENIED_PATTERNS:
                if pat.search(target):
                    return f"hard-denied secret filename pattern: {pat.pattern}"
        return None

    def validate_path(self, raw_path: str, *, write: bool = False) -> Path:
        p = Path(raw_path)
        if not p.is_absolute():
            p = self.workspace / p
        canonical = p.resolve()

        reason = self._check_hard_denied(canonical, raw_path)
        if reason is not None:
            self._emit(
                "sandbox_denial",
                {"operation": "write" if write else "read", "path": raw_path, "reason": reason},
            )
            raise SandboxDeniedError(reason)

        allowed = self._is_within(canonical, self.workspace) or self._is_within(
            canonical, self.scratch_dir
        )
        if not allowed:
            op = "write" if write else "read"
            reason = f"{op} outside workspace/scratch denied: {canonical}"
            self._emit(
                "sandbox_denial",
                {"operation": op, "path": raw_path, "reason": reason},
            )
            raise SandboxDeniedError(reason)

        return canonical

    def read_file(self, raw_path: str) -> str:
        target = self.validate_path(raw_path, write=False)
        return target.read_text(encoding="utf-8")

    def write_file(self, raw_path: str, content: str) -> Path:
        target = self.validate_path(raw_path, write=True)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        return target

    def list_files(self, raw_path: str = ".") -> List[str]:
        target = self.validate_path(raw_path, write=False)
        results: List[str] = []
        for root, dirs, files in os.walk(target):
            dirs[:] = sorted(d for d in dirs if d != ".git")
            for fname in sorted(files):
                fpath = Path(root) / fname
                try:
                    self.validate_path(str(fpath), write=False)
                except SandboxDeniedError:
                    continue
                results.append(str(fpath.relative_to(self.workspace)))
        return results

    def sanitized_env(self) -> Dict[str, str]:
        env: Dict[str, str] = {}
        for key, value in os.environ.items():
            upper = key.upper()
            if any(tok in upper for tok in SECRET_ENV_SUBSTRINGS):
                continue
            env[key] = value
        env["HOME"] = str(self.scratch_dir)
        env["TMPDIR"] = str(self.scratch_dir)
        env["SANDBOX_WORKSPACE"] = str(self.workspace)
        env["SANDBOX_MODE"] = "seatbelt" if self.config.use_macos_seatbelt else "contained"
        if sys.executable:
            py_bin_dir = str(Path(sys.executable).parent)
            cur_path = env.get("PATH", "")
            path_parts = [p for p in cur_path.split(os.pathsep) if p]
            if not path_parts or path_parts[0] != py_bin_dir:
                env["PATH"] = os.pathsep.join([py_bin_dir, *path_parts])
        if self.config.proxy_url:
            env["HTTPS_PROXY"] = self.config.proxy_url
            env["HTTP_PROXY"] = self.config.proxy_url
            env["ALL_PROXY"] = self.config.proxy_url
            env["NO_PROXY"] = "127.0.0.1,localhost,::1"
        else:
            for k in ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY"):
                env.pop(k, None)
        return env

    def _apply_rlimits(self) -> None:
        os.setsid()
        limits = [
            (resource.RLIMIT_NOFILE, self.config.max_open_files),
            (resource.RLIMIT_FSIZE, self.config.max_file_bytes),
        ]
        for res, desired in limits:
            try:
                soft, hard = resource.getrlimit(res)
                if hard != resource.RLIM_INFINITY:
                    cap = min(desired, hard)
                else:
                    cap = desired
                if soft == resource.RLIM_INFINITY or cap < soft:
                    resource.setrlimit(res, (cap, hard))
            except (ValueError, OSError):
                continue

    def _check_command_policy(self, command: Sequence[str]) -> Optional[str]:
        joined = " ".join(command)
        for pat in HARD_DENIED_PATTERNS:
            if pat.search(joined):
                return f"command references hard-denied secret pattern: {pat.pattern}"
        for rel in HARD_DENIED_SUBPATHS:
            if f"/{rel}" in joined or f"~/{rel}" in joined:
                return f"command references hard-denied credential/browser path: {rel}"
        return None

    def run_command(
        self,
        command: Sequence[str],
        *,
        timeout_secs: Optional[float] = None,
        cwd: Optional[str] = None,
    ) -> SandboxResult:
        start = time.monotonic()
        effective_timeout = (
            self.config.command_timeout_secs if timeout_secs is None else timeout_secs
        )

        work_dir = self.workspace if cwd is None else self.validate_path(cwd, write=False)

        denial = self._check_command_policy(command)
        if denial is not None:
            duration_ms = (time.monotonic() - start) * 1000.0
            self._emit("sandbox_denial", {"operation": "exec", "command": list(command), "reason": denial})
            return SandboxResult(
                exit_code=126,
                stdout="",
                stderr=f"sandbox denied: {denial}",
                timed_out=False,
                signal_num=None,
                duration_ms=duration_ms,
                denied=True,
                denial_reason=denial,
            )

        profile_file: Optional[Path] = None
        exec_cmd = list(command)
        if self.config.use_macos_seatbelt and shutil.which("sandbox-exec"):
            fd, tmp_name = tempfile.mkstemp(prefix="lianyaohu-", suffix=".sb", dir=self.scratch_dir)
            os.close(fd)
            profile_file = Path(tmp_name)
            profile_file.write_text(render_seatbelt_profile(self.config), encoding="utf-8")
            exec_cmd = ["sandbox-exec", "-f", str(profile_file), *exec_cmd]

        proc: Optional[subprocess.Popen[str]] = None
        timed_out = False
        sig_num: Optional[int] = None
        stdout = ""
        stderr = ""
        exit_code = 1

        try:
            proc = subprocess.Popen(
                exec_cmd,
                cwd=str(work_dir),
                env=self.sanitized_env(),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                preexec_fn=self._apply_rlimits,
            )
            try:
                stdout, stderr = proc.communicate(timeout=effective_timeout)
                exit_code = proc.returncode
                if exit_code < 0:
                    sig_num = -exit_code
            except subprocess.TimeoutExpired:
                timed_out = True
                sig_num = int(signal.SIGKILL)
                self._kill_process_group(proc.pid)
                stdout, stderr = proc.communicate()
                exit_code = 124
                self._emit(
                    "sandbox_timeout",
                    {"command": list(command), "timeout_secs": effective_timeout, "pid": proc.pid},
                )
        finally:
            if proc is not None and proc.poll() is None:
                self._kill_process_group(proc.pid)
                proc.wait()
            if profile_file is not None and profile_file.exists():
                profile_file.unlink(missing_ok=True)

        duration_ms = (time.monotonic() - start) * 1000.0
        return SandboxResult(
            exit_code=exit_code,
            stdout=stdout,
            stderr=stderr,
            timed_out=timed_out,
            signal_num=sig_num,
            duration_ms=duration_ms,
        )

    @staticmethod
    def _kill_process_group(pid: int) -> None:
        try:
            os.killpg(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except PermissionError:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass

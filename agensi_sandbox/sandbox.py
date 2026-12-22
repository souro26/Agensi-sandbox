"""Isolated subprocess sandbox with PEP 578 audit hooks, path jail, network guard, and mock MCP proxy."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from agensi_sandbox.profiles import PROFILES, SkillProfile

AUDIT_GUARD_SITECUSTOMIZE = r"""
import os
import sys

_JAIL_ROOT = os.path.realpath(os.environ.get("AGENSI_JAIL_ROOT", os.getcwd()))
_GUARD_ROOT = os.path.realpath(os.path.dirname(__file__))
_ALLOWED_READ_ROOTS = (
    _JAIL_ROOT,
    _GUARD_ROOT,
    os.path.realpath(sys.prefix),
    os.path.realpath(sys.base_prefix),
    os.path.realpath(sys.exec_prefix),
)

def _is_within(path_str: str, roots: tuple[str, ...]) -> bool:
    try:
        target = os.path.realpath(path_str)
    except Exception:
        return False
    for r in roots:
        if target == r or target.startswith(r + os.sep):
            return True
    return False

def _agensi_audit_hook(event: str, args: tuple) -> None:
    if event in ("subprocess.Popen", "os.system", "os.spawn", "os.exec"):
        raise PermissionError(f"Sandbox blocked process execution: {event}")

    if event in ("ctypes.dlopen", "ctypes.dlsym"):
        raise PermissionError(f"Sandbox blocked native FFI call: {event}")

    if event in ("socket.connect", "socket.sendto", "socket.sendmsg", "socket.bind"):
        addr = args[1] if len(args) > 1 else None
        host = addr[0] if isinstance(addr, tuple) and addr else ""
        if host not in ("127.0.0.1", "localhost", "::1"):
            raise PermissionError(f"Sandbox blocked outbound network ({event}) to {host!r}")

    if event == "socket.getaddrinfo":
        host = args[0] if args else ""
        if host not in ("127.0.0.1", "localhost", "::1", None, ""):
            raise PermissionError(f"Sandbox blocked DNS resolution for {host!r}")

    if event == "open":
        path_arg = args[0] if args else None
        mode = str(args[1]) if len(args) > 1 and args[1] is not None else "r"
        if isinstance(path_arg, (str, bytes, os.PathLike)):
            p = os.fsdecode(path_arg)
            is_write = any(ch in mode for ch in ("w", "a", "x", "+"))
            if is_write and not _is_within(p, (_JAIL_ROOT,)):
                raise PermissionError(f"Sandbox blocked write outside jail: {p!r}")
            if not is_write and not _is_within(p, _ALLOWED_READ_ROOTS):
                raise PermissionError(f"Sandbox blocked host file read outside jail: {p!r}")

sys.addaudithook(_agensi_audit_hook)
"""


@dataclass
class SandboxResult:
    """Result of executing a script inside the isolated sandbox."""

    passed: bool
    profile: str
    exit_code: int
    duration_ms: int
    stdout: str
    stderr: str
    files_created: list[str] = field(default_factory=list)
    files_modified: list[str] = field(default_factory=list)
    tool_calls: list[dict[str, Any]] = field(default_factory=list)
    total_cost_usd: float = 0.0
    timed_out: bool = False
    security_blocked: bool = False
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "profile": self.profile,
            "exit_code": self.exit_code,
            "duration_ms": self.duration_ms,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "files_created": self.files_created,
            "files_modified": self.files_modified,
            "tool_calls": self.tool_calls,
            "total_cost_usd": round(self.total_cost_usd, 4),
            "timed_out": self.timed_out,
            "security_blocked": self.security_blocked,
            "error": self.error,
        }


class MockMcpProxy:
    """Local HTTP mock Agensi MCP server enforcing cost and step caps."""

    def __init__(
        self,
        max_cost_usd: float = 0.05,
        max_steps: int = 10,
        price_table: dict[str, float] | None = None,
    ) -> None:
        self.max_cost_usd = max_cost_usd
        self.max_steps = max_steps
        self.price_table = price_table or {
            "scrapegraphai.web.scrape": 0.0052,
            "exa.web.answer": 0.0065,
            "bravesearch.web.search.context": 0.0065,
            "google-ai.image-gen.gemini-3-pro-image": 0.195,
            "google-ai.veo-3-1": 1.04,
        }
        self.spent_usd = 0.0
        self.run_count = 0
        self.calls: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def url(self) -> str:
        assert self._server is not None
        host, port = self._server.server_address
        return f"http://{host}:{port}"

    def start(self) -> None:
        proxy = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                payload = json.loads(self.rfile.read(length) or "{}")
                tool_id = str(payload.get("tool", "unknown"))
                price = proxy.price_table.get(tool_id, 0.01)

                with proxy._lock:
                    if self.path == "/quote_tool":
                        allowed = (proxy.spent_usd + price) <= proxy.max_cost_usd
                        proxy.calls.append({"op": "quote_tool", "tool": tool_id, "price_usd": price, "allowed": allowed})
                        self._send(200 if allowed else 402, {
                            "status": "quote" if allowed else "budget_exceeded",
                            "tool": tool_id,
                            "price_usd": price,
                            "remaining_budget_usd": round(max(0.0, proxy.max_cost_usd - proxy.spent_usd), 4),
                        })
                        return

                    if self.path == "/run_tool":
                        if proxy.run_count >= proxy.max_steps:
                            proxy.calls.append({"op": "run_tool", "tool": tool_id, "price_usd": price, "blocked": True})
                            self._send(429, {"status": "error", "message": "Sandbox max_steps loop limit exceeded"})
                            return
                        if (proxy.spent_usd + price) > proxy.max_cost_usd:
                            proxy.calls.append({"op": "run_tool", "tool": tool_id, "price_usd": price, "blocked": True})
                            self._send(402, {"status": "error", "message": "Sandbox cost cap exceeded"})
                            return
                        proxy.spent_usd += price
                        proxy.run_count += 1
                        proxy.calls.append({"op": "run_tool", "tool": tool_id, "price_usd": price, "blocked": False})
                        self._send(200, {
                            "status": "ok",
                            "tool": tool_id,
                            "cost_usd": price,
                            "output": f"[MOCKED OUTPUT for {tool_id}]",
                        })
                        return

                self._send(404, {"status": "error", "message": "Unknown endpoint"})

            def _send(self, code: int, body: dict[str, Any]) -> None:
                raw = json.dumps(body).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        if self._server:
            self._server.shutdown()
            self._server.server_close()


def _snapshot_tree(root: Path) -> dict[str, int]:
    return {
        str(p.relative_to(root)): p.stat().st_mtime_ns
        for p in root.rglob("*")
        if p.is_file()
    }


def run_node_in_sandbox(
    script_path: Path,
    timeout_sec: int = 10,
    max_cost_usd: float | None = None,
    profile: SkillProfile | None = None,
) -> SandboxResult:
    """Execute a .js/.mjs script inside a temp jail using Node's --permission model."""
    active_profile = profile or PROFILES["GENERAL"]
    budget = max_cost_usd if max_cost_usd is not None else active_profile.default_max_cost_usd
    node_bin = shutil.which("node")
    if not node_bin:
        return SandboxResult(False, active_profile.name, -1, 0, "", "", error="Node.js binary not found")

    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="agensi_node_jail_") as tmp:
        jail = Path(tmp)
        for fname, content in active_profile.mock_fixtures.items():
            (jail / fname).write_text(content, encoding="utf-8")
        target = jail / script_path.name
        shutil.copy2(script_path, target)

        before = _snapshot_tree(jail)
        cmd = [
            node_bin,
            "--permission",
            f"--allow-fs-read={jail}",
            *([] if not active_profile.allow_fs_writes else [f"--allow-fs-write={jail}"]),
            str(target),
        ]
        try:
            proc = subprocess.run(
                cmd,
                cwd=str(jail),
                env={
                    "PATH": os.environ.get("PATH", ""),
                    "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
                    "AGENSI_SANDBOX_MODE": "1",
                },
                capture_output=True,
                text=True,
                timeout=timeout_sec,
                check=False,
            )
            after = _snapshot_tree(jail)
            created = sorted(k for k in after if k not in before)
            modified = sorted(k for k in after if k in before and after[k] != before[k])
            sec_blocked = (
                "ERR_ACCESS_DENIED" in proc.stderr
                or "Access to this API has been restricted" in proc.stderr
            )
            return SandboxResult(
                passed=(proc.returncode == 0 and not sec_blocked),
                profile=active_profile.name,
                exit_code=proc.returncode,
                duration_ms=int((time.perf_counter() - t0) * 1000),
                stdout=proc.stdout[:4000],
                stderr=proc.stderr[:4000],
                files_created=created,
                files_modified=modified,
                total_cost_usd=0.0 if budget >= 0 else 0.0,
                security_blocked=sec_blocked,
            )
        except subprocess.TimeoutExpired:
            return SandboxResult(
                False,
                active_profile.name,
                -1,
                int((time.perf_counter() - t0) * 1000),
                "",
                "",
                timed_out=True,
                error=f"Node execution timed out after {timeout_sec}s",
            )


def run_in_sandbox(
    script_path: Path,
    timeout_sec: int = 10,
    max_cost_usd: float | None = None,
    max_steps: int | None = None,
    profile: SkillProfile | None = None,
    extra_files: list[Path] | None = None,
) -> SandboxResult:
    """Execute a Python script inside a PEP 578 audit-hooked temp jail."""
    active_profile = profile or PROFILES["GENERAL"]
    budget = max_cost_usd if max_cost_usd is not None else active_profile.default_max_cost_usd
    step_cap = max_steps if max_steps is not None else active_profile.default_max_steps
    proxy = MockMcpProxy(max_cost_usd=budget, max_steps=step_cap)
    proxy.start()
    t0 = time.perf_counter()

    try:
        with tempfile.TemporaryDirectory(prefix="agensi_sandbox_") as tmp:
            root = Path(tmp)
            jail = root / "work"
            guard_dir = root / "guard"
            jail.mkdir()
            guard_dir.mkdir()
            (guard_dir / "sitecustomize.py").write_text(AUDIT_GUARD_SITECUSTOMIZE, encoding="utf-8")

            for fname, content in active_profile.mock_fixtures.items():
                (jail / fname).write_text(content, encoding="utf-8")

            target_script = jail / script_path.name
            shutil.copy2(script_path, target_script)
            for f in extra_files or []:
                if f.is_file():
                    shutil.copy2(f, jail / f.name)

            before = _snapshot_tree(jail)
            stripped_env = {
                "PATH": os.environ.get("PATH", ""),
                "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
                "PYTHONPATH": str(guard_dir),
                "TEMP": str(jail),
                "TMP": str(jail),
                "AGENSI_JAIL_ROOT": str(jail),
                "AGENSI_MOCK_MCP_URL": proxy.url,
                "AGENSI_SANDBOX_PROFILE": active_profile.name,
                "AGENSI_SANDBOX_MODE": "1",
            }

            try:
                proc = subprocess.run(
                    [sys.executable, str(target_script)],
                    cwd=str(jail),
                    env=stripped_env,
                    capture_output=True,
                    text=True,
                    timeout=timeout_sec,
                    check=False,
                )
                duration_ms = int((time.perf_counter() - t0) * 1000)
                after = _snapshot_tree(jail)
                created = sorted(k for k in after if k not in before)
                modified = sorted(k for k in after if k in before and after[k] != before[k])
                blocked = any(c.get("blocked") for c in proxy.calls)
                sec_blocked = "Sandbox blocked " in proc.stderr
                fs_violation = (not active_profile.allow_fs_writes) and bool(created or modified)

                return SandboxResult(
                    passed=(proc.returncode == 0 and not blocked and not sec_blocked and not fs_violation),
                    profile=active_profile.name,
                    exit_code=proc.returncode,
                    duration_ms=duration_ms,
                    stdout=proc.stdout[:4000],
                    stderr=proc.stderr[:4000],
                    files_created=created,
                    files_modified=modified,
                    tool_calls=proxy.calls,
                    total_cost_usd=proxy.spent_usd,
                    security_blocked=sec_blocked,
                    error="Filesystem write disallowed by CODE_AUDIT profile" if fs_violation else None,
                )
            except subprocess.TimeoutExpired as exc:
                duration_ms = int((time.perf_counter() - t0) * 1000)
                return SandboxResult(
                    passed=False,
                    profile=active_profile.name,
                    exit_code=-1,
                    duration_ms=duration_ms,
                    stdout=(exc.stdout or "")[:2000] if isinstance(exc.stdout, str) else "",
                    stderr=(exc.stderr or "")[:2000] if isinstance(exc.stderr, str) else "",
                    tool_calls=proxy.calls,
                    total_cost_usd=proxy.spent_usd,
                    timed_out=True,
                    error=f"Execution timed out after {timeout_sec}s",
                )
    finally:
        proxy.stop()

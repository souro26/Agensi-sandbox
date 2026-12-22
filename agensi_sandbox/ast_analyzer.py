"""Multi-language static capability analyzer (Python AST, JS/TS, Shell, and SKILL.md code blocks)."""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

NETWORK_MODULES = {"urllib", "requests", "httpx", "aiohttp", "socket", "http"}
SUBPROCESS_MODULES = {"subprocess", "pty", "shlex"}
FS_WRITE_CALLS = {"open", "write_text", "write_bytes", "mkdir", "makedirs", "unlink", "rmdir", "rmtree"}
DYNAMIC_EXEC_CALLS = {"eval", "exec", "compile", "__import__"}
ENV_ACCESS_ATTRS = {"environ", "getenv"}
OBFUSCATION_MODULES = {"base64", "codecs", "marshal", "pickle", "ctypes"}
ESCAPE_ATTRS = {"__subclasses__", "__globals__", "__builtins__", "__dict__"}
SECRET_PATTERNS = [
    ("secret_leak", "HIGH", re.compile(r"\bsk-[A-Za-z0-9]{20,}\b")),
    ("secret_leak", "HIGH", re.compile(r"\bghp_[A-Za-z0-9]{20,}\b")),
    ("secret_leak", "HIGH", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
]

JS_RISK_PATTERNS = [
    ("subprocess", "HIGH", re.compile(r"\b(child_process|execSync|spawnSync|execFile)\b")),
    ("dynamic_exec", "HIGH", re.compile(r"\b(eval|new\s+Function)\s*\(")),
    ("env_access", "HIGH", re.compile(r"\bprocess\.env\b")),
    ("network", "MEDIUM", re.compile(r"\b(fetch|axios|https?\.request|WebSocket)\b")),
    ("fs_write", "MEDIUM", re.compile(r"\b(writeFileSync|writeFile|rmSync|unlinkSync)\b")),
]

SHELL_RISK_PATTERNS = [
    ("subprocess", "HIGH", re.compile(r"curl\s+[^|]*\|\s*(sh|bash)", re.IGNORECASE)),
    ("fs_write", "HIGH", re.compile(r"\brm\s+-rf\b|\bchmod\s+777\b")),
    ("env_access", "MEDIUM", re.compile(r"\b(printenv|\.env\b|id_rsa|AWS_SECRET)")),
]

MD_CODE_BLOCK_RE = re.compile(r"```([a-zA-Z0-9_-]*)\n([\s\S]*?)```", re.MULTILINE)


@dataclass
class CapabilityFinding:
    """Single capability or risk finding extracted from static inspection."""

    category: str
    severity: str
    detail: str
    file: str
    line: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "category": self.category,
            "severity": self.severity,
            "detail": self.detail,
            "file": self.file,
            "line": self.line,
        }


@dataclass
class CapabilityManifest:
    """Structured capability summary across inspected skill files."""

    files_scanned: int = 0
    imports: set[str] = field(default_factory=set)
    findings: list[CapabilityFinding] = field(default_factory=list)
    parse_errors: list[str] = field(default_factory=list)

    @property
    def high_risk_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "HIGH")

    def to_dict(self) -> dict[str, Any]:
        return {
            "files_scanned": self.files_scanned,
            "imports": sorted(self.imports),
            "high_risk_count": self.high_risk_count,
            "findings": [f.to_dict() for f in self.findings],
            "parse_errors": self.parse_errors,
        }


class _AstVisitor(ast.NodeVisitor):
    def __init__(self, filename: str, manifest: CapabilityManifest) -> None:
        self.filename = filename
        self.manifest = manifest
        self.aliases: dict[str, str] = {}

    def _add(self, category: str, severity: str, detail: str, node: ast.AST) -> None:
        self.manifest.findings.append(
            CapabilityFinding(category, severity, detail, self.filename, getattr(node, "lineno", 0))
        )

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            root = alias.name.split(".")[0]
            local_name = alias.asname or alias.name
            self.aliases[local_name] = alias.name
            self.manifest.imports.add(alias.name)
            if root in NETWORK_MODULES:
                self._add("network", "MEDIUM", f"Imports network module '{alias.name}'", node)
            elif root in SUBPROCESS_MODULES:
                self._add("subprocess", "HIGH", f"Imports subprocess module '{alias.name}'", node)
            elif root in OBFUSCATION_MODULES:
                self._add("obfuscation", "MEDIUM", f"Imports encoding/FFI module '{alias.name}'", node)
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        mod = node.module or ""
        root = mod.split(".")[0]
        if mod:
            self.manifest.imports.add(mod)
        if root in NETWORK_MODULES:
            self._add("network", "MEDIUM", f"Imports from network module '{mod}'", node)
        elif root in SUBPROCESS_MODULES:
            self._add("subprocess", "HIGH", f"Imports from subprocess module '{mod}'", node)
        elif root in OBFUSCATION_MODULES:
            self._add("obfuscation", "MEDIUM", f"Imports from encoding module '{mod}'", node)
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        raw_name = _resolve_call_name(node.func)
        parts = raw_name.split(".")
        if parts and parts[0] in self.aliases:
            parts[0] = self.aliases[parts[0]]
        func_name = ".".join(parts)
        short_name = func_name.split(".")[-1]
        if short_name in {"eval", "exec", "__import__"} or func_name in {"compile", "builtins.compile"}:
            self._add("dynamic_exec", "HIGH", f"Calls dynamic execution '{func_name}'", node)
        elif func_name.startswith("subprocess.") or func_name in {"os.system", "os.popen", "os.execv", "os.spawnl"}:
            self._add("subprocess", "HIGH", f"Calls process execution '{func_name}'", node)
        elif short_name == "getattr":
            self._add("reflection", "MEDIUM", "Uses dynamic getattr() lookup", node)
        elif short_name in FS_WRITE_CALLS:
            if short_name == "open" and _is_write_open(node):
                self._add("fs_write", "MEDIUM", "Opens file in write/append mode", node)
            elif short_name != "open":
                self._add("fs_write", "MEDIUM", f"Calls filesystem mutation '{func_name}'", node)

        for kw in node.keywords:
            if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                self._add("subprocess", "HIGH", "Subprocess called with shell=True", node)
        self.generic_visit(node)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        if node.attr in ENV_ACCESS_ATTRS:
            self._add("env_access", "HIGH", f"Accesses environment via '.{node.attr}'", node)
        elif node.attr in ESCAPE_ATTRS:
            self._add("sandbox_escape", "HIGH", f"Accesses introspection/escape attribute '.{node.attr}'", node)
        self.generic_visit(node)


def _resolve_call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _resolve_call_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def _is_write_open(node: ast.Call) -> bool:
    mode_arg = None
    if len(node.args) >= 2 and isinstance(node.args[1], ast.Constant):
        mode_arg = str(node.args[1].value)
    for kw in node.keywords:
        if kw.arg == "mode" and isinstance(kw.value, ast.Constant):
            mode_arg = str(kw.value.value)
    return bool(mode_arg and any(ch in mode_arg for ch in ("w", "a", "x", "+")))


def analyze_python_source(source: str, filename: str = "<memory>") -> CapabilityManifest:
    """Analyze Python source code via AST."""
    manifest = CapabilityManifest(files_scanned=1)
    try:
        tree = ast.parse(source, filename=filename)
    except SyntaxError as exc:
        manifest.parse_errors.append(f"{filename}:{exc.lineno}: {exc.msg}")
        return manifest
    _AstVisitor(filename, manifest).visit(tree)
    for idx, line in enumerate(source.splitlines(), start=1):
        for cat, sev, pat in SECRET_PATTERNS:
            if pat.search(line):
                manifest.findings.append(CapabilityFinding(cat, sev, "Hardcoded secret pattern", filename, idx))
    return manifest


def _scan_regex_rules(source: str, filename: str, rules: list[tuple[str, str, re.Pattern[str]]]) -> CapabilityManifest:
    manifest = CapabilityManifest(files_scanned=1)
    for idx, line in enumerate(source.splitlines(), start=1):
        for cat, sev, pat in rules:
            if pat.search(line):
                manifest.findings.append(CapabilityFinding(cat, sev, f"Matched {pat.pattern}", filename, idx))
    return manifest


def analyze_markdown_blocks(md_text: str, filename: str = "SKILL.md") -> CapabilityManifest:
    """Extract fenced code blocks inside SKILL.md and analyze Python/JS/Shell blocks."""
    merged = CapabilityManifest(files_scanned=1)
    for idx, match in enumerate(MD_CODE_BLOCK_RE.finditer(md_text), start=1):
        lang = match.group(1).lower()
        code = match.group(2)
        tag = f"{filename}#block{idx}"
        if lang in {"py", "python"}:
            sub = analyze_python_source(code, tag)
        elif lang in {"js", "mjs", "ts", "javascript", "typescript"}:
            sub = _scan_regex_rules(code, tag, JS_RISK_PATTERNS)
        elif lang in {"sh", "bash", "zsh"}:
            sub = _scan_regex_rules(code, tag, SHELL_RISK_PATTERNS)
        else:
            continue
        merged.imports.update(sub.imports)
        merged.findings.extend(sub.findings)
        merged.parse_errors.extend(sub.parse_errors)
    return merged


def analyze_directory(root_dir: Path) -> CapabilityManifest:
    """Scan Python, JS/TS, Shell, and Markdown code blocks in a skill directory."""
    merged = CapabilityManifest()
    skip = {".venv", "__pycache__", "node_modules", ".git"}
    for path in sorted(root_dir.rglob("*")):
        if not path.is_file() or any(part in skip for part in path.parts):
            continue
        suffix = path.suffix.lower()
        if suffix == ".py":
            sub = analyze_python_source(path.read_text(encoding="utf-8"), str(path))
        elif suffix in {".js", ".mjs", ".ts"}:
            sub = _scan_regex_rules(path.read_text(encoding="utf-8"), str(path), JS_RISK_PATTERNS)
        elif suffix in {".sh", ".bash"}:
            sub = _scan_regex_rules(path.read_text(encoding="utf-8"), str(path), SHELL_RISK_PATTERNS)
        elif suffix == ".md":
            sub = analyze_markdown_blocks(path.read_text(encoding="utf-8"), str(path))
        else:
            continue
        merged.files_scanned += sub.files_scanned
        merged.imports.update(sub.imports)
        merged.findings.extend(sub.findings)
        merged.parse_errors.extend(sub.parse_errors)
    return merged

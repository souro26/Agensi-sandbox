"""CLI entry point for Agensi Skill Sandbox & Capability Verifier."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

from agensi_sandbox.ast_analyzer import analyze_directory
from agensi_sandbox.llm_runner import build_behavioral_eval_pack, run_llm_behavioral_eval
from agensi_sandbox.profiles import classify_skill_profile
from agensi_sandbox.prose_judge import analyze_skill_prose
from agensi_sandbox.report import render_html_report
from agensi_sandbox.sandbox import run_in_sandbox

VOLATILE_META = re.compile(r"^\*\*Uses:\*\*.*$|^\*\*Rating:\*\*.*$", re.MULTILINE)


def normalize_skill_hash(skill_md: Path, max_tokens: int = 10000) -> dict[str, Any]:
    """Compute stable instruction SHA-256 and token budget from SKILL.md."""
    raw = skill_md.read_text(encoding="utf-8")
    cleaned = re.sub(r"\n{3,}", "\n\n", VOLATILE_META.sub("", raw)).strip()
    sha = hashlib.sha256(cleaned.encode("utf-8")).hexdigest()[:16]
    est_tokens = (len(raw) + 3) // 4
    return {
        "sha256": sha,
        "chars": len(raw),
        "est_tokens": est_tokens,
        "within_budget": est_tokens <= max_tokens,
        "bloat_warning": est_tokens > 4500,
    }


def verify_skill_dir(skill_dir: Path, max_tokens: int = 10000) -> dict[str, Any]:
    """Verify SKILL.md budget, infer domain profile, and run multi-language capability scan."""
    skill_md = skill_dir / "SKILL.md"
    raw_text = skill_md.read_text(encoding="utf-8") if skill_md.is_file() else ""
    file_names = [p.name for p in skill_dir.rglob("*") if p.is_file()]
    profile = classify_skill_profile(raw_text, file_names)

    skill_info = normalize_skill_hash(skill_md, max_tokens=max_tokens) if skill_md.is_file() else {"error": "Missing SKILL.md"}
    manifest = analyze_directory(skill_dir)
    prose = analyze_skill_prose(raw_text)
    passed = (
        "error" not in skill_info
        and manifest.high_risk_count == 0
        and prose["passed"]
        and len(manifest.parse_errors) == 0
    )
    return {
        "verdict": "GO" if passed else "NO-GO",
        "profile": {
            "name": profile.name,
            "default_max_cost_usd": profile.default_max_cost_usd,
            "default_max_steps": profile.default_max_steps,
            "allow_fs_writes": profile.allow_fs_writes,
        },
        "skill": skill_info,
        "prose_judge": prose,
        "capabilities": manifest.to_dict(),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Agensi Skill Sandbox & Capability Verifier")
    sub = parser.add_subparsers(dest="cmd", required=True)

    v = sub.add_parser("verify", help="Run profile classification, AST/JS/MD scan, and HTML report")
    v.add_argument("--skill-dir", required=True, help="Path to skill directory")
    v.add_argument("--max-tokens", type=int, default=10000)
    v.add_argument("--html-out", help="Optional path to write HTML Preflight Card")

    s = sub.add_parser("sandbox", help="Execute a script in the network-jailed sandbox")
    s.add_argument("--script", required=True, help="Path to Python script")
    s.add_argument("--skill-dir", help="Optional skill directory for profile inference")
    s.add_argument("--timeout", type=int, default=10)
    s.add_argument("--max-cost", type=float, default=None)

    l = sub.add_parser("llm-eval", help="Generate or run free-tier LLM behavioral test cases")
    l.add_argument("--skill-dir", required=True, help="Path to skill directory")
    l.add_argument("--emit-prompts", action="store_true", help="Emit host-agent prompts without calling external API")

    args = parser.parse_args()
    if args.cmd == "verify":
        report = verify_skill_dir(Path(args.skill_dir), max_tokens=args.max_tokens)
        if args.html_out:
            Path(args.html_out).write_text(render_html_report(report), encoding="utf-8")
        print(json.dumps(report, indent=2))
        return 0 if report["verdict"] == "GO" else 2

    if args.cmd == "llm-eval":
        sdir = Path(args.skill_dir)
        md = (sdir / "SKILL.md").read_text(encoding="utf-8") if (sdir / "SKILL.md").is_file() else ""
        profile = classify_skill_profile(md, [p.name for p in sdir.rglob("*") if p.is_file()])
        out = build_behavioral_eval_pack(md, profile) if args.emit_prompts else run_llm_behavioral_eval(md, profile)
        print(json.dumps(out, indent=2))
        return 0

    profile = None
    if args.skill_dir:
        sdir = Path(args.skill_dir)
        md = (sdir / "SKILL.md").read_text(encoding="utf-8") if (sdir / "SKILL.md").is_file() else ""
        profile = classify_skill_profile(md, [p.name for p in sdir.rglob("*") if p.is_file()])

    res = run_in_sandbox(Path(args.script), timeout_sec=args.timeout, max_cost_usd=args.max_cost, profile=profile)
    print(json.dumps(res.to_dict(), indent=2))
    return 0 if res.passed else 2


if __name__ == "__main__":
    sys.exit(main())

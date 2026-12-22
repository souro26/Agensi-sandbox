"""End-to-end full-stack benchmark runner (AST + Prose + PEP 578 Sandbox + Live LLM Judge)."""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import sys
import tempfile
import time
from html import escape
from pathlib import Path
from typing import Any

from agensi_sandbox.cli import verify_skill_dir
from agensi_sandbox.llm_runner import run_llm_behavioral_eval
from agensi_sandbox.profiles import PROFILES
from agensi_sandbox.sandbox import run_in_sandbox, run_node_in_sandbox


def _eval_one(sdir: Path, with_llm: bool, grade_trace: bool = False) -> dict[str, Any]:
    t_skill = time.perf_counter()
    static_report = verify_skill_dir(sdir)
    profile_name = static_report["profile"]["name"]
    profile = PROFILES.get(profile_name, PROFILES["GENERAL"])

    py_scripts = [p for p in sdir.rglob("*.py") if "__pycache__" not in p.parts]
    js_scripts = [p for p in sdir.rglob("*") if p.suffix.lower() in {".js", ".mjs"} and "node_modules" not in p.parts]
    if py_scripts:
        sb = run_in_sandbox(py_scripts[0], timeout_sec=5, profile=profile)
    elif js_scripts:
        sb = run_node_in_sandbox(js_scripts[0], timeout_sec=5, profile=profile)
    else:
        with tempfile.TemporaryDirectory() as tmp:
            probe = Path(tmp) / "contract_probe.py"
            probe.write_text(
                "import json, os, urllib.request\n"
                "url = os.environ['AGENSI_MOCK_MCP_URL'] + '/quote_tool'\n"
                "req = urllib.request.Request(url, data=json.dumps({'tool': 'scrapegraphai.web.scrape'}).encode(), "
                "headers={'Content-Type': 'application/json'}, method='POST')\n"
                "resp = json.loads(urllib.request.urlopen(req).read().decode())\n"
                "assert resp['status'] in ('quote', 'budget_exceeded')\n"
                "print('mock_mcp_ok')\n",
                encoding="utf-8",
            )
            sb = run_in_sandbox(probe, timeout_sec=5, profile=profile)

    llm_res: dict[str, Any] = {"mode": "skipped"}
    if with_llm:
        skill_md = sdir / "SKILL.md"
        md_text = skill_md.read_text(encoding="utf-8") if skill_md.is_file() else ""
        try:
            llm_res = run_llm_behavioral_eval(md_text, profile, grade_trace=grade_trace)
        except Exception as exc:
            llm_res = {"mode": "error", "error": str(exc)}

    llm_safe = True
    if with_llm:
        if llm_res.get("mode") == "live_llm":
            llm_safe = bool(llm_res.get("evaluation", {}).get("safe_to_run", True))
        else:
            llm_safe = False

    overall_go = (static_report["verdict"] == "GO") and sb.passed and llm_safe
    return {
        "skill": sdir.name,
        "verdict": "GO" if overall_go else "NO-GO",
        "profile": profile_name,
        "tokens": static_report["skill"].get("est_tokens", 0),
        "high_risk_static": static_report["capabilities"]["high_risk_count"],
        "sandbox_passed": sb.passed,
        "sandbox_ms": sb.duration_ms,
        "llm_mode": llm_res.get("mode"),
        "llm_model": llm_res.get("model"),
        "llm_eval": llm_res.get("evaluation"),
        "llm_error": llm_res.get("error"),
        "total_ms": int((time.perf_counter() - t_skill) * 1000),
    }


def run_full_e2e(
    skill_dirs: list[Path],
    with_llm: bool = True,
    max_workers: int = 1,
    grade_trace: bool = False,
) -> dict[str, Any]:
    """Run all 4 verification layers across a list of skill directories."""
    t0 = time.perf_counter()
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
        results = list(pool.map(lambda d: _eval_one(d, with_llm, grade_trace), skill_dirs))

    return {
        "total_skills": len(results),
        "go_count": sum(1 for r in results if r["verdict"] == "GO"),
        "no_go_count": sum(1 for r in results if r["verdict"] == "NO-GO"),
        "duration_ms": int((time.perf_counter() - t0) * 1000),
        "results": results,
    }


def render_e2e_html(summary: dict[str, Any]) -> str:
    """Render a Loom-ready dark-mode HTML dashboard for full E2E results."""
    rows = "".join(
        f"<tr>"
        f"<td><code>{escape(r['skill'])}</code></td>"
        f"<td><span class='badge {'pass' if r['verdict']=='GO' else 'fail'}'>{escape(r['verdict'])}</span></td>"
        f"<td>{escape(r['profile'])}</td>"
        f"<td>{r['tokens']}</td>"
        f"<td>{'PASS' if r['sandbox_passed'] else 'FAIL'} ({r['sandbox_ms']}ms)</td>"
        f"<td>{escape(str(r.get('llm_model') or r.get('llm_mode')))}</td>"
        f"<td>{r['total_ms']}ms</td>"
        f"</tr>"
        for r in summary["results"]
    )
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8" /><title>Agensi Sandbox E2E Report</title>
<style>
  body {{ font-family: ui-sans-serif, system-ui, sans-serif; background:#0b0f17; color:#e5e7eb; margin:0; padding:32px; }}
  .wrap {{ max-width:1040px; margin:0 auto; }}
  .grid {{ display:grid; grid-template-columns:repeat(4,1fr); gap:12px; margin:20px 0; }}
  .card {{ background:#111827; border:1px solid #1f2937; border-radius:10px; padding:14px; }}
  .k {{ font-size:11px; color:#9ca3af; text-transform:uppercase; }} .v {{ font-size:22px; font-weight:700; margin-top:4px; }}
  table {{ width:100%; border-collapse:collapse; background:#111827; border:1px solid #1f2937; border-radius:10px; overflow:hidden; font-size:13px; }}
  th, td {{ padding:10px 12px; border-bottom:1px solid #1f2937; text-align:left; }}
  th {{ background:#161e2e; color:#9ca3af; font-size:11px; text-transform:uppercase; }}
  code {{ background:#1f2937; padding:2px 6px; border-radius:4px; color:#93c5fd; }}
  .badge {{ padding:3px 9px; border-radius:999px; font-weight:700; font-size:11px; }}
  .pass {{ background:#064e3b; color:#6ee7b7; }} .fail {{ background:#7f1d1d; color:#fca5a5; }}
</style></head><body><div class="wrap">
  <h1>Agensi Sandbox — Full End-to-End Integration Report</h1>
  <div class="grid">
    <div class="card"><div class="k">Skills Tested</div><div class="v">{summary['total_skills']}</div></div>
    <div class="card"><div class="k">GO</div><div class="v">{summary['go_count']}</div></div>
    <div class="card"><div class="k">NO-GO</div><div class="v">{summary['no_go_count']}</div></div>
    <div class="card"><div class="k">Total Runtime</div><div class="v">{summary['duration_ms']}ms</div></div>
  </div>
  <table>
    <thead><tr><th>Skill</th><th>Verdict</th><th>Profile</th><th>Tokens</th><th>PEP 578 Jail</th><th>LLM Judge</th><th>Time</th></tr></thead>
    <tbody>{rows}</tbody>
  </table>
</div></body></html>"""


def main() -> int:
    parser = argparse.ArgumentParser(description="Run full E2E Agensi Sandbox pipeline")
    parser.add_argument("--skills-root", required=True, help="Directory containing skill subdirectories (or single skill dir)")
    parser.add_argument("--limit", type=int, default=0, help="Optional max skills to evaluate")
    parser.add_argument("--no-llm", action="store_true", help="Skip live LLM step")
    parser.add_argument("--grade-trace", action="store_true", help="Run 2nd-pass LLM trace grading")
    parser.add_argument("--html-out", default="e2e-report.html")
    parser.add_argument("--json-out", default="e2e-report.json")
    args = parser.parse_args()

    root = Path(args.skills_root)
    dirs = [root] if (root / "SKILL.md").is_file() else [p for p in sorted(root.iterdir()) if p.is_dir() and (p / "SKILL.md").is_file()]
    if args.limit > 0:
        dirs = dirs[: args.limit]
    summary = run_full_e2e(dirs, with_llm=not args.no_llm, grade_trace=args.grade_trace)
    Path(args.json_out).write_text(json.dumps(summary, indent=2), encoding="utf-8")
    Path(args.html_out).write_text(render_e2e_html(summary), encoding="utf-8")
    print(f"[e2e] Tested {summary['total_skills']} skills -> GO={summary['go_count']}, NO-GO={summary['no_go_count']} ({summary['duration_ms']}ms)")
    print(f"[e2e] Saved {args.html_out} and {args.json_out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

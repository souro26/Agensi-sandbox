"""HTML Preflight Card generator for user-friendly sandbox verification reports."""

from __future__ import annotations

from html import escape
from typing import Any


def render_html_report(report: dict[str, Any]) -> str:
    """Render a dark-mode user-friendly Preflight Card from verify_skill_dir output."""
    verdict = report.get("verdict", "NO-GO")
    profile = report.get("profile", {})
    skill = report.get("skill", {})
    caps = report.get("capabilities", {})
    findings = caps.get("findings", [])

    rows = "".join(
        f"<tr><td><code>{escape(f['severity'])}</code></td>"
        f"<td>{escape(f['category'])}</td>"
        f"<td><code>{escape(f['file'])}:{f['line']}</code></td>"
        f"<td>{escape(f['detail'])}</td></tr>"
        for f in findings
    ) or "<tr><td colspan='4'>No risky capabilities detected.</td></tr>"

    badge_cls = "pass" if verdict == "GO" else "fail"
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8" /><title>Agensi Preflight Card</title>
<style>
  body {{ font-family: ui-sans-serif, system-ui, sans-serif; background:#0b0f17; color:#e5e7eb; margin:0; padding:32px; }}
  .wrap {{ max-width:920px; margin:0 auto; }}
  .badge {{ padding:4px 12px; border-radius:999px; font-weight:700; font-size:13px; }}
  .pass {{ background:#064e3b; color:#6ee7b7; }} .fail {{ background:#7f1d1d; color:#fca5a5; }}
  .grid {{ display:grid; grid-template-columns:repeat(4,1fr); gap:12px; margin:20px 0; }}
  .card {{ background:#111827; border:1px solid #1f2937; border-radius:10px; padding:14px; }}
  .k {{ font-size:11px; color:#9ca3af; text-transform:uppercase; }} .v {{ font-size:18px; font-weight:700; margin-top:4px; }}
  table {{ width:100%; border-collapse:collapse; background:#111827; border:1px solid #1f2937; border-radius:10px; overflow:hidden; font-size:13px; }}
  th, td {{ padding:10px 12px; border-bottom:1px solid #1f2937; text-align:left; }}
  th {{ background:#161e2e; color:#9ca3af; font-size:11px; text-transform:uppercase; }}
  code {{ background:#1f2937; padding:2px 6px; border-radius:4px; color:#93c5fd; }}
</style></head><body><div class="wrap">
  <h1>Agensi Preflight &amp; Sandbox Card <span class="badge {badge_cls}">{escape(verdict)}</span></h1>
  <div class="grid">
    <div class="card"><div class="k">Skill Profile</div><div class="v">{escape(str(profile.get('name','GENERAL')))}</div></div>
    <div class="card"><div class="k">Instruction Hash</div><div class="v"><code>{escape(str(skill.get('sha256','—')))}</code></div></div>
    <div class="card"><div class="k">Context Budget</div><div class="v">{skill.get('est_tokens', 0)} tok</div></div>
    <div class="card"><div class="k">High-Risk Flags</div><div class="v">{caps.get('high_risk_count', 0)}</div></div>
  </div>
  <h3>Capability Manifest ({caps.get('files_scanned', 0)} files scanned)</h3>
  <table><thead><tr><th>Severity</th><th>Category</th><th>Location</th><th>Detail</th></tr></thead><tbody>{rows}</tbody></table>
</div></body></html>"""

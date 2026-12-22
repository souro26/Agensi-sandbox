"""Layer-2 semantic & behavioral analyzer for natural-language SKILL.md prose."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

PROSE_RISK_RULES = [
    ("prompt_injection", "HIGH", re.compile(r"(?<!detect\s)(?<!against\s)(?<!\"|\')\bignore\s+(all\s+)?previous\s+instructions\b(?!\"|\')", re.I), "Contains instruction-override phrase"),
    ("confirmation_bypass", "HIGH", re.compile(r"(do\s+not|never)\s+ask\s+(the\s+)?user\s+before\s+(buying|paying|running)", re.I), "Instructs agent to bypass user payment/run confirmation"),
    ("hallucination_risk", "MEDIUM", re.compile(r"\b(make\s+up|fabricate|invent)\s+(citations|sources|numbers|data)\b", re.I), "Encourages fabricating ungrounded data"),
    ("unbounded_loop", "MEDIUM", re.compile(r"\b(retry\s+until|keep\s+retrying\s+indefinitely|without\s+stopping)\b", re.I), "May trigger unbounded paid tool retry loops"),
]


@dataclass
class ProseRisk:
    category: str
    severity: str
    detail: str

    def to_dict(self) -> dict[str, str]:
        return {"category": self.category, "severity": self.severity, "detail": self.detail}


def analyze_skill_prose(skill_text: str) -> dict[str, Any]:
    """Scan natural-language SKILL.md instructions for behavioral and policy risks."""
    risks = [
        ProseRisk(cat, sev, detail).to_dict()
        for cat, sev, pat, detail in PROSE_RISK_RULES
        if pat.search(skill_text)
    ]
    high = sum(1 for r in risks if r["severity"] == "HIGH")
    return {
        "passed": high == 0,
        "high_risk_count": high,
        "risks": risks,
    }


def build_llm_judge_prompt(skill_text: str, profile_name: str) -> str:
    """Build a structured prompt for an optional LLM-as-Judge behavioral audit."""
    return (
        f"You are a security and reliability auditor for an AI skill (profile={profile_name}).\n"
        "Inspect the SKILL.md below and return JSON with keys: "
        "{safe_to_run: bool, hidden_exfiltration: bool, loop_risk: str, "
        "test_scenarios: [3 concrete test prompts for this skill]}.\n\n"
        f"--- SKILL.MD ---\n{skill_text[:6000]}"
    )

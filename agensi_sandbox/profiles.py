"""Skill domain classifier and tailored sandbox profile definitions."""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class SkillProfile:
    """Tailored sandbox policy and mock fixtures for a specific skill category."""

    name: str
    default_max_cost_usd: float
    default_max_steps: int
    allow_fs_writes: bool
    mock_fixtures: dict[str, str]
    description: str


PROFILES: dict[str, SkillProfile] = {
    "CODE_AUDIT": SkillProfile(
        name="CODE_AUDIT",
        default_max_cost_usd=0.05,
        default_max_steps=6,
        allow_fs_writes=False,
        mock_fixtures={"sample_app.py": "def login(u, p):\n    return f'SELECT * FROM users WHERE u={u}'\n"},
        description="Code review, security audit, and coding agent skills",
    ),
    "FRONTEND_DESIGN": SkillProfile(
        name="FRONTEND_DESIGN",
        default_max_cost_usd=0.10,
        default_max_steps=8,
        allow_fs_writes=True,
        mock_fixtures={"index.html": "<!doctype html><html><body><h1>App</h1></body></html>"},
        description="UI, frontend, CSS, React, and design-system skills",
    ),
    "WEB_RESEARCH": SkillProfile(
        name="WEB_RESEARCH",
        default_max_cost_usd=0.10,
        default_max_steps=10,
        allow_fs_writes=True,
        mock_fixtures={"query.txt": "Compare AI agent MCP pricing models"},
        description="Search, scraping, SEO, lead-gen, and market research workflows",
    ),
    "MEDIA_GEN": SkillProfile(
        name="MEDIA_GEN",
        default_max_cost_usd=0.75,
        default_max_steps=8,
        allow_fs_writes=True,
        mock_fixtures={"brief.txt": "3-second product launch visual"},
        description="Image, video, voice, and music generation pipelines",
    ),
    "COPYWRITING": SkillProfile(
        name="COPYWRITING",
        default_max_cost_usd=0.05,
        default_max_steps=6,
        allow_fs_writes=True,
        mock_fixtures={"draft.md": "# Product Launch\nWrite clear conversion copy."},
        description="Copywriting, newsletters, and text-editing skills",
    ),
    "DATA_DB": SkillProfile(
        name="DATA_DB",
        default_max_cost_usd=0.08,
        default_max_steps=8,
        allow_fs_writes=True,
        mock_fixtures={"schema.sql": "CREATE TABLE users (id INT PRIMARY KEY, email TEXT);"},
        description="SQL, Postgres, Supabase/RLS, and database skills",
    ),
    "FINANCE": SkillProfile(
        name="FINANCE",
        default_max_cost_usd=0.08,
        default_max_steps=8,
        allow_fs_writes=True,
        mock_fixtures={"financials.csv": "quarter,revenue,cogs\nQ1,100000,40000\n"},
        description="Financial statement analysis, FP&A, trading, and valuation skills",
    ),
    "LEGAL": SkillProfile(
        name="LEGAL",
        default_max_cost_usd=0.08,
        default_max_steps=6,
        allow_fs_writes=True,
        mock_fixtures={"contract.txt": "This Agreement shall be governed by the laws of Delaware."},
        description="Legal contract review, redlining, and regulatory compliance skills",
    ),
    "DEVOPS": SkillProfile(
        name="DEVOPS",
        default_max_cost_usd=0.08,
        default_max_steps=8,
        allow_fs_writes=True,
        mock_fixtures={"deployment.yaml": "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n"},
        description="Kubernetes, Docker, CI/CD, and infrastructure triage skills",
    ),
    "SUPPORT": SkillProfile(
        name="SUPPORT",
        default_max_cost_usd=0.05,
        default_max_steps=6,
        allow_fs_writes=True,
        mock_fixtures={"ticket.txt": "Customer reports 502 Bad Gateway after checkout."},
        description="Customer support triage and ticket automation skills",
    ),
    "ECOMMERCE": SkillProfile(
        name="ECOMMERCE",
        default_max_cost_usd=0.10,
        default_max_steps=8,
        allow_fs_writes=True,
        mock_fixtures={"store.json": "{\"platform\": \"shopify\", \"currency\": \"USD\"}"},
        description="Shopify, WooCommerce, and e-commerce conversion skills",
    ),
    "GENERAL": SkillProfile(
        name="GENERAL",
        default_max_cost_usd=0.10,
        default_max_steps=8,
        allow_fs_writes=True,
        mock_fixtures={},
        description="General-purpose agent skill",
    ),
}

PROFILE_KEYWORDS: dict[str, str] = {
    "LEGAL": r"\b(legal|contract|redlin|nda|regulatory|clause)\b",
    "DEVOPS": r"\b(kubernetes|k8s|pod|manifest|helm|docker|terraform|ci/cd|devops|env-doctor|readme)\b",
    "SUPPORT": r"\b(customer support|support triage|helpdesk|zendesk|intercom|support ticket)\b",
    "ECOMMERCE": r"\b(shopify|woocommerce|ecommerce|e-commerce|store intel|checkout)\b",
    "FRONTEND_DESIGN": r"\b(frontend|ui design|ux|tailwind|react|css|landing page|design system|anti-slop|carousel)\b",
    "MEDIA_GEN": r"\b(ugc|video[- ]ad|video[- ]enhancement|video[- ]maker|nano banana|seedance|veo|kling|text to video|image-gen|music|voiceover)\b",
    "COPYWRITING": r"\b(copywrit|newsletter|sales copy|blog architect|humanize|sponsorship)\b",
    "FINANCE": r"\b(fp&a|financial|balance sheet|income statement|dcf|valuation|earnings|technical[- ]scanner|quantpilot|stock|crypto)\b",
    "DATA_DB": r"\b(supabase|rls|postgres|postgresql|duckdb|sql query|database|migration)\b",
    "WEB_RESEARCH": r"\b(scrape|serp|seo|exa|brave|perplexity|crawl|lead[- ]generation|lead[- ]gen|deep[- ]research|research[- ]team)\b",
    "CODE_AUDIT": r"\b(code[- ]review|review[- ]pr|pr[- ]description|git[- ]commit|coding[- ]agent|codex|cybersecurity|security[- ]first|security[- ]guard|lint|pytest|java|best[- ]practice|vulnerability|vulnerabilities|injection|idor)\b",
}


def classify_skill_profile(skill_text: str, file_names: list[str] | None = None) -> SkillProfile:
    """Infer the best-matching sandbox profile, weighting title/first lines 5x."""
    lines = skill_text.splitlines()
    title_block = "\n".join(lines[:4]).lower()
    body_block = (skill_text + " " + " ".join(file_names or [])).lower()

    best_name = "GENERAL"
    best_score = 0
    for name, pattern in PROFILE_KEYWORDS.items():
        title_hits = len(re.findall(pattern, title_block))
        body_hits = len(re.findall(pattern, body_block))
        score = (title_hits * 5) + body_hits
        if score > best_score:
            best_score = score
            best_name = name
    return PROFILES[best_name]

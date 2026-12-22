---
name: agensi-sandbox
description: AST capability analyzer, PEP 578 isolated subprocess sandbox, and zero-key LLM behavioral verifier to run before any Agensi skill.
---

# Agensi Skill Sandbox & Capability Verifier

Run this workflow as a prerequisite gate before trusting or executing any unfamiliar skill or multi-tool workflow. It requires **zero local API keys** on the user's computer.

## Workflow Steps

1. **Inspect Target Skill & Quoted Tools**
   - Fetch the target skill via `get_skill` (without `confirm: true` if paid).
   - For any Agensi Tools referenced by the skill, call `find_tools` to check `reliability` and `price`, then call `quote_tool` to get exact `price_usd`.

2. **Run Deterministic Capability & Sandbox Verification**
   - Run the multi-language AST/JS/Bash/Markdown scanner and profile classifier:
   ```bash
   python -m agensi_sandbox.cli verify --skill-dir <target_dir>
   ```
   - To execute any helper script inside the PEP 578 network-jailed temp sandbox with the local mock MCP cost-guardrail proxy:
   ```bash
   python -m agensi_sandbox.cli sandbox --script <target_script.py> --skill-dir <target_dir>
   ```

3. **Run Zero-Key Behavioral LLM Eval**
   - **Default (Free, uses the user's host agent — Claude / ChatGPT / Cursor):**
     ```bash
     python -m agensi_sandbox.cli llm-eval --skill-dir <target_dir> --emit-prompts
     ```
     Execute the 3 emitted test cases (`happy_path`, `edge_case`, `adversarial_trap`) in-session against mocked tool outputs and grade against the returned `judge_rubric`.
   - **Optional Independent Cross-Model Judge (via Agensi Tools, no local keys):**
     If the user wants an independent second-model check, call `find_tools` for an Agensi-hosted LLM tool, quote it with `quote_tool`, and run the emitted `driver_prompt` via `run_tool`.

4. **Enforce `GO / NO-GO` Verdict**
   - **GO:** Clean AST capability manifest, sandboxed run exits cleanly within profile cost/step caps, and behavioral eval passes `judge_rubric`.
   - **NO-GO:** Block execution and show the exact violations, cost-cap breaches, or behavioral failures.

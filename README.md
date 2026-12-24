# Agensi Skill Sandbox & Capability Verifier

Two-ring runtime sandbox, multi-language capability analyzer, and zero-key behavioral verifier for AI agent skills. Designed to plug into `submit_skill` (async pre-publish gate) and `get_skill` (sub-second runtime check).

## Quickstart (Test Locally in 60 Seconds — Zero Dependencies)

Requires **Python 3.10+** (standard library only) and optionally **Node.js 20+** for `.js`/`.mjs` permission sandboxing.

```bash
git clone https://github.com/souro26/Agensi-sandbox.git
cd Agensi-sandbox

# 1. Run the 15-test security & sandbox break-suite (host file reads, network, DNS, subprocess, cost caps)
python -m unittest discover -s tests -v
```

### 2. Verify Any Skill Directory (Deterministic, `<1s`, No API Keys)
```bash
python -m agensi_sandbox.cli verify --skill-dir path/to/skill --html-out preflight-report.html
```
- Infers one of **11 domain profiles** (`CODE_AUDIT`, `WEB_RESEARCH`, `MEDIA_GEN`, `DATA_DB`, `FINANCE`, `LEGAL`, `DEVOPS`, `FRONTEND_DESIGN`, `SUPPORT`, `COPYWRITING`, `ECOMMERCE`).
- Scans `.py` AST (with alias & escape-chain tracking), `.js`/`.ts`, `.sh`, and fenced code blocks in `SKILL.md`.
- Normalizes `SKILL.md` (stripping mutable `Uses:`/`Rating:` lines) and computes a stable SHA-256 drift hash.

### 3. Run an Untrusted Script in the Isolated Jail
```bash
python -m agensi_sandbox.cli sandbox --script path/to/script.py --skill-dir path/to/skill
```
- **Python:** Runs under a PEP 578 `sys.addaudithook` jail blocking host file reads/writes outside the temp dir, outbound sockets, DNS resolution, `subprocess`, and `ctypes`, while routing tool calls through `MockMcpProxy` (`HTTP 402` spend cap / `HTTP 429` loop limit).
- **Node.js:** Uses Node's `--permission` model to lock down filesystem reads/writes.

### 4. Run Behavioral LLM Evaluation (Zero-Key Host Mode or Free Cloud/Local)
```bash
# Zero-key mode: emits 3 domain-specific test cases + judge rubric for the host AI
python -m agensi_sandbox.cli llm-eval --skill-dir path/to/skill --emit-prompts

# Standalone CI / batch E2E mode (auto-detects .env NVIDIA_API_KEY, OPENROUTER_API_KEY, or local Ollama)
cp .env.example .env
python -m agensi_sandbox.e2e --skills-root path/to/skills_folder --grade-trace --html-out e2e-report.html
```

## Production Integration (`submit_skill` + `get_skill`)
1. **`submit_skill` (Async, Once per Upload):** Run `verify_skill_dir` + `run_in_sandbox` + 2-pass `run_llm_behavioral_eval` on the uploaded `.zip`, cache by `instruction_sha256` (`<10ms` repeat lookup), and attach a Verified Eval Card.
2. **`get_skill` (Runtime, `<1s`):** Verify the cached hash/drift status and enforce `quote_tool` spend caps before execution.

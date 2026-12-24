# Agensi Skill Sandbox & Capability Verifier

Two-ring runtime sandbox, multi-language capability analyzer, and zero-key behavioral verifier for AI agent skills. Built to plug into `submit_skill` (async pre-publish gate) and `get_skill` (sub-second runtime check).

## Requirements
- **Python 3.10+** (standard library only — zero `pip install` needed)
- **Node.js 20+** *(optional, only needed to sandbox `.js`/`.mjs` skills)*

---

## Step-by-Step: How to Test It Locally (Before Integrating)

### 1. Clone and Run the Security Break-Tests (~4 seconds)
```bash
git clone https://github.com/souro26/Agensi-sandbox.git
cd Agensi-sandbox
python -m unittest discover -s tests -v
```
**What this proves:** Runs **15 automated adversarial tests**—trying to read host files outside the jail, open outbound sockets/DNS, spawn shell processes, read files from Node `--permission`, and blow past USD cost caps. Expected output: `Ran 15 tests ... OK`.

---

### 2. Scan Any Skill Folder (`<1 second`, no API keys)
You can test directly on this repo itself (`.`):
```bash
python -m agensi_sandbox.cli verify --skill-dir . --html-out preflight-report.html
```
**What this does:**
1. Classifies the skill into one of **11 domain profiles** (`CODE_AUDIT`, `WEB_RESEARCH`, `MEDIA_GEN`, `DATA_DB`, `FINANCE`, `LEGAL`, `DEVOPS`, `FRONTEND_DESIGN`, `SUPPORT`, `COPYWRITING`, `ECOMMERCE`).
2. Scans `.py` AST (aliases + escape chains), `.js`/`.ts`, `.sh`, and fenced code blocks in `SKILL.md`.
3. Computes a stable SHA-256 hash of the instructions (ignoring mutable `Uses:`/`Rating:` lines) and saves a visual **`preflight-report.html`** you can open in any browser.

---

### 3. Execute an Untrusted Script Inside the Isolated Jail
Pick any Python or JS/MJS script and run it inside the network-jailed temp directory:
```bash
python -m agensi_sandbox.cli sandbox --script path/to/script.py --skill-dir .
```
**What happens inside the jail:**
- **Python:** Runs under a PEP 578 `sys.addaudithook` jail—blocks host file reads/writes outside the temp folder, outbound sockets, DNS lookups, `subprocess`, and `ctypes`.
- **Tool Calls (`MockMcpProxy`):** Routes `/quote_tool` and `/run_tool` to a local mock proxy (`AGENSI_MOCK_MCP_URL`) that blocks spend over budget (`HTTP 402`) and loops past max steps (`HTTP 429`).
- **Node.js:** `.js`/`.mjs` scripts run under Node's `--permission` filesystem jail.

---

### 4. Run Behavioral LLM Evaluation
**Option A — Zero-Key Mode (Host AI):**
```bash
python -m agensi_sandbox.cli llm-eval --skill-dir . --emit-prompts
```
Prints 3 domain-tailored test cases (Happy Path, Edge Case, Adversarial Trap) + a grading rubric for Claude/ChatGPT/Cursor to run in-session with zero local keys.

**Option B — Automated Batch E2E Mode (Free Cloud or Local Ollama):**
```bash
cp .env.example .env
# Add NVIDIA_API_KEY (or OPENROUTER_API_KEY) to .env, or run local Ollama
python -m agensi_sandbox.e2e --skills-root path/to/skills_folder --grade-trace --html-out e2e-report.html
```
Runs all 4 layers across a folder of skills and generates `e2e-report.html` + `e2e-report.json`.

---

## Production Integration (`submit_skill` + `get_skill`)
1. **`submit_skill` (Async, Once per Upload):** Run `verify_skill_dir` + `run_in_sandbox` + 2-pass `run_llm_behavioral_eval` on the uploaded `.zip`, cache the verdict by `instruction_sha256` (`<10ms` repeat lookup), and attach a Verified Eval Card.
2. **`get_skill` (Runtime, `<1s`):** Check the cached hash for silent drift and enforce `quote_tool` spend caps before execution (wrapped in `--network=none` containers in cloud prod).

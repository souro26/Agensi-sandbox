# Agensi Skill Sandbox & Capability Verifier

AST capability analyzer, isolated subprocess sandbox, and local mock MCP cost-guardrail proxy for verifying AI agent skills before execution.

## Features
- **AST Capability Manifest (`agensi_sandbox/ast_analyzer.py`)**: Parses Python scripts via `ast` to surface network imports, subprocess calls (`shell=True`, `os.system`), filesystem mutations, environment harvesting, and obfuscated dynamic execution (`eval`, `exec`, `getattr`, `base64`).
- **Isolated Subprocess Sandbox (`agensi_sandbox/sandbox.py`)**: Runs untrusted scripts in an ephemeral temp jail with stripped host secrets, timeout enforcement, and before/after filesystem diffing.
- **Mock MCP Tool Proxy (`MockMcpProxy`)**: Local HTTP server simulating `quote_tool` and `run_tool` with hard USD budget caps (`402` block on overrun).
- **Stable Instruction Hashing (`agensi_sandbox/cli.py`)**: Strips mutable marketplace counters before hashing `SKILL.md` so drift checks only fire on real instruction edits.

## Usage
```bash
python -m unittest discover -s tests -v
python -m agensi_sandbox.cli verify --skill-dir .
python -m agensi_sandbox.cli sandbox --script path/to/script.py --max-cost 0.05
```

# Contributing to `aiguard` (`agent-quality-framework`)

Welcome! This project is developed collaboratively by a trilingual team (**English / Polish / Brazilian Portuguese**).

## Local Development Setup

```powershell
# Windows (PowerShell)
python -m pip install --editable "./cli[dev]"
ruff check cli
python -m pytest -c cli/pyproject.toml cli/tests -vv
```

```bash
# WSL / Linux / macOS
python3 -m pip install --editable "./cli[dev]"
ruff check cli
python3 -m pytest -c cli/pyproject.toml cli/tests -vv
```

## Pull Request Rules

1. **All checks must pass:** `ruff check cli` and `pytest` must pass with zero errors before merge.
2. **No lint suppressions or deleted tests:** Follow our own `aiguard` non-negotiable rules — do not add `# noqa` / `# type: ignore` or remove existing test cases to force a green build.
3. **Never commit secrets or real tokens:** When writing tests for secret scanners, split synthetic tokens via string concatenation (e.g., `"ghp_" + "..."`) so static scanners and GitHub Push Protection are not triggered.
4. **Trilingual documentation parity (`EN` / `PL` / `PT-BR`):**
   - Any architectural, policy, or CLI documentation change must update all three language editions together:
     - `README.md`, `README.pl.md`, `README.pt-BR.md`
     - `docs/FRAMEWORK_v2.1.0.en.md`, `docs/FRAMEWORK_v2.1.0.pl.md`, `docs/FRAMEWORK_v2.1.0.pt-BR.md`
   - Keep code, CLI output, YAML keys, and rule IDs (`GIS-AST-002`, `RATCHET-SUP-001`) in English.
5. **Cross-platform compatibility:** Avoid Bash-only logic in the core CLI (`cli/src/aiguard/`); everything must run cleanly on Windows PowerShell, WSL, Docker, and Linux CI.
6. **Adding a new language/stack:**
   - For simple tool wrappers, add a declarative YAML profile under `policies/profiles/<name>.yaml` (see `docs/examples/go.profile.yaml`).
   - For rich JSON/AST parsing, add a `StackRunner` subclass in `cli/src/aiguard/runners/stacks/<name>_stack.py`, register it in `cli/src/aiguard/runners/registry.py`, and add unit tests in `cli/tests/`.

> 🌐 **Language / Język / Idioma:** **English** | [Polski](README.pl.md) | [Português (BR)](README.pt-BR.md)  
> **Version:** `v2.1.0`

# AI Guard (`aiguard`) — Universal AI Agent Quality & Security Framework

A portable repository — usable as a public open-source hub or private fork (**Policy & Harness Hub**) — containing the central `aiguard` CLI, quality and security policies, static rulesets (including a GIS spatial profile), lifecycle hook adapters for **Antigravity**, **OpenAI Codex CLI**, and **Claude Code**, and an independent fail-closed **CI Release Gate**.

- Full Architecture Blueprint (`v2.1.0`): [English](docs/FRAMEWORK_v2.1.0.en.md) | [Polski](docs/FRAMEWORK_v2.1.0.pl.md) | [Português (BR)](docs/FRAMEWORK_v2.1.0.pt-BR.md)

---

## Quick Start on a New Machine

### Windows (PowerShell)
```powershell
git clone <REPO_URL> "$env:USERPROFILE\.aiguard-hub"
& "$env:USERPROFILE\.aiguard-hub\bootstrap\bootstrap.ps1"
aiguard doctor
```

*(Optional: pass `-InstallOptionalTools` to `bootstrap.ps1` to install `uv`, `ruff`, `lefthook`, `gitleaks`, and `trivy` via `winget`.)*

### WSL / Linux / Docker
```bash
git clone <REPO_URL> "$HOME/.aiguard-hub"
bash "$HOME/.aiguard-hub/bootstrap/bootstrap.sh"
aiguard doctor
```

---

## Attaching `aiguard` to a Target Project

Inside any target repository (e.g., Python + GIS):
```powershell
aiguard init --profiles python,python-gis --agents antigravity,codex,claude-code
```

Syncing updated hooks/templates from the central hub without overwriting project exceptions in `AGENT_POLICY.yaml`:
```powershell
aiguard sync
```

---

## Core `aiguard` Commands

| Command | Purpose |
| :--- | :--- |
| `aiguard list` *(alias: `stacks`)* | Lists active/detected stacks for the current project (with hints for unconfigured stacks) and all available built-in/custom stacks (`--active-only`, `--json`) |
| `aiguard help [topic\|stack]` | Guided help for commands, any stack (`aiguard help rust`, `aiguard help web`), or adding your own language (`aiguard help custom-stack`) |
| `aiguard doctor [--profiles ...\|--all]` | Verifies hub path and availability/versions of core tools + tools for the active project stacks |
| `aiguard init` | Generates `AGENT_POLICY.yaml`, thin hook adapters for selected agents, `lefthook.yml`, and the GitHub Actions CI workflow |
| `aiguard sync` | Refreshes generated hook/git templates from the current hub version while preserving user exceptions in `AGENT_POLICY.yaml` |
| `aiguard check --tier 0\|1\|2` | Runs deterministic quality, security, and architecture checks for the chosen speed tier (supports `--format agent\|json\|sarif`) |
| `aiguard hook --agent <name> --event <event>` | Entrypoint invoked by native Antigravity / Codex / Claude Code hooks (translates JSON `stdin`/`stdout`) |
| `aiguard report` | Analyzes `.aiguard/telemetry.jsonl` and generates a Markdown report on agent performance (*first-pass rate*, top violated rules, tampering attempts) |

## Built-in & Custom Stacks

Built-in language & platform plugins (6):
- `python` — `ruff` lint/format, `basedpyright`/`pyright`, `pytest`, `import-linter`, and `vulture`
- `python-gis` — Spatial CRS invariants, WGS84 buffer/area AST guards, and PostGIS checks
- `rust` — `rustfmt`, `cargo clippy`, `cargo nextest`, `cargo-deny`, `cargo-audit`, and `cargo-machete`
- `web` — Biome/Oxlint, TypeScript `strict`, ESLint, Stylelint, Markuplint, Vitest, `knip`, and Playwright
- `kotlin-android` — `ktlint`, `detekt`, Konsist architecture tests, Android Lint, and Gradle checks
- `docker-shell` — `PSScriptAnalyzer` (PowerShell), `ShellCheck` (Bash/WSL), and `Hadolint` (Dockerfile)

Built-in cross-cutting profiles (4):
- `ai-harness` — Audits steering files & skills (`AGENTS.md`, `GEMINI.md`, `CLAUDE.md`, `.cursor/rules`, `copilot-instructions.md`, `SKILL.md`), Unicode/variation-selector smuggling, multi-line & stealth prompt injection, hook command safety, MCP supply-chain security (hardcoded secrets, unpinned `npx`/`uvx`, plaintext HTTP), and context/broken-link hygiene
- `sql-db` — `sqlfluff` (PostgreSQL/PostGIS), `squawk` safe migrations, and built-in PostGIS `GIST` spatial index & blocking migration guards
- `iac-devops` — GitHub Actions script-injection guards, `actionlint`, `yamllint`, `tflint` (Terraform/OpenTofu), and `trivy config`
- `docs-i18n` — `markdownlint`, `lychee` broken link detection, and multilingual translation parity reminders (`EN` / `PL` / `PT-BR`, etc.)

Need another language (Go, PHP, C#, Java, Swift)? Add a zero-code declarative YAML profile in `<project>/.aiguard/profiles/<name>.yaml` or `policies/profiles/<name>.yaml` — see [docs/examples/go.profile.yaml](docs/examples/go.profile.yaml) or run `aiguard help custom-stack`.

---

## Repository Structure

- `bootstrap/` — machine installers for Windows (`bootstrap.ps1`) and WSL/Linux/Docker (`bootstrap.sh`)
- `cli/` — `aiguard` Python CLI package with 3-layer policies, guards (*Protected Paths*, *Command Guard*, *Diff Ratchet Guard*, *Loop Guard*, *Secret Redactor*, *Dependency Guard*), agent adapters, and runners
- `policies/` — immutable global rules (`global.non_negotiable.yaml`) and composable stack profiles (`profiles/*.yaml`)
- `rulesets/` — reusable `ruff`, `gitleaks`, and custom `semgrep` rules (security + GIS invariants)
- `docs/` — trilingual architecture & governance documentation (`v2.1.0`: EN / PL / PT-BR)

---

## Trilingual Team Convention (`v2.1.0`)

Documentation in this repository is maintained in three languages: **English** (`*.en.md`, default `README.md`), **Polish** (`*.pl.md`), and **Brazilian Portuguese** (`*.pt-BR.md`). Any architectural or policy change must update all three language versions together.

- Contributing guidelines: [CONTRIBUTING.md](CONTRIBUTING.md)
- Security reporting: [SECURITY.md](SECURITY.md)
- License: [MIT](LICENSE)

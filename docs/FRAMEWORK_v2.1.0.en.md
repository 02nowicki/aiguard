> 🌐 **Language / Język / Idioma:** **English** | [Polski](FRAMEWORK_v2.1.0.pl.md) | [Português (BR)](FRAMEWORK_v2.1.0.pt-BR.md)  
> ⬅️ [Back to README (EN)](../README.md)

# Universal AI Agent Quality & Security Framework (`v2.1.0`)

> **Version:** 2.1.0  
> **Date:** 2026-12-12  
> **Status:** MVP implemented (Stage 0–1 complete), trilingual documentation (`EN` / `PL` / `PT-BR`)  
> **Target Environment:** Windows (primary) + Docker / WSL + Linux CI  
> **Supported Agents:** Antigravity, OpenAI Codex CLI, Claude Code (and additional agents via the Adapter pattern)

---

## 1. Goal, Philosophy & Guiding Principles

The goal of this project is to build a **portable, vendor-agnostic system for enforcing code quality, security, architecture, and AI agent execution observability**, maintained in a **single private repository (Policy & Harness Hub)** and easy to deploy across machines and target repositories.

### Core Principles
1. **Determinism over soft prompts:** `AGENTS.md` / `GEMINI.md` / `CLAUDE.md` provide context, never the sole line of defense. Rules must be enforced automatically via hooks, CLI gates, and CI.
2. **Zero-Trust toward the agent:** An AI coding agent is not a trusted actor — it can hallucinate packages, bypass tests, add `# noqa`, or weaken linter configs to achieve `PASS`. The system must actively block tampering (**Anti-Tampering & Ratcheting**).
3. **Passing lints ≠ correct code:** Static analysis must be paired with tests, security scanning, architecture boundaries, and (for high-risk changes) independent functional review.
4. **Cross-platform portability & determinism:** All tools and hooks must behave consistently across **Windows (PowerShell)**, **WSL**, **Docker**, and **Linux CI** — with no Bash-only assumptions and pinned tool versions.
5. **Agent execution observability:** The framework audits not only the resulting code, but also **agent behavior** (repair loop count, frequently violated rules, tampering attempts, diff size and hygiene).

---

## 2. Portable Private Repository Architecture (“Policy & Harness Hub”)

To keep all governance rules in one private repository and roll them out seamlessly across workstations and projects, the framework follows the **Central Hub + Thin Project Attachment** model.

### 2.1. Private Repository Layout (`agent-quality-framework`)

```text
agent-quality-framework/
├── README.md                         # Project overview (EN — GitHub default)
├── README.pl.md                      # Project overview (PL)
├── README.pt-BR.md                   # Project overview (PT-BR)
├── mise.toml                         # Pinned tool versions (Windows / WSL / CI)
├── bootstrap/
│   ├── bootstrap.ps1                 # Fresh Windows setup (AIGUARD_HUB_DIR, aiguard, winget)
│   └── bootstrap.sh                  # WSL / Linux / Docker container setup
├── cli/                              # Shared CLI engine: `aiguard` (Python 3.11+ / uv)
│   ├── pyproject.toml
│   ├── src/aiguard/
│   │   ├── main.py                   # Commands: doctor, init, sync, hook, check, report
│   │   ├── hub.py                    # Hub directory resolution & safe YAML loading
│   │   ├── models.py                 # Finding, Severity, CheckResult, EffectivePolicy models
│   │   ├── policy.py                 # 3-layer policy loader & merger
│   │   ├── scaffolder.py             # Target project scaffolding (`init`, `sync`, `doctor`)
│   │   ├── state.py                  # Deterministic repair loop counter (.aiguard/state.json)
│   │   ├── guards/
│   │   │   ├── protected_paths.py    # Blocks edits to policy/CI/hook governance files
│   │   │   ├── command_guard.py      # High-risk shell command gate
│   │   │   ├── ratchet_guard.py      # Detects new #noqa, @ts-ignore, and deleted tests
│   │   │   ├── secret_redactor.py    # Tier 0 fast secret scanner + log/stdout redaction
│   │   │   └── dependency_guard.py   # Flags newly added packages (anti-slopsquatting)
│   │   ├── adapters/
│   │   │   └── dispatcher.py         # Protocol translators: Antigravity, Codex CLI, Claude Code
│   │   ├── runners/
│   │   │   ├── common.py             # Cross-platform subprocess & Git diff helpers
│   │   │   ├── engine.py             # Tier 0 / Tier 1 / Tier 2 execution engine
│   │   │   └── gis_runner.py         # Fast Python AST static guard for GIS invariants
│   │   └── telemetry/
│   │       ├── formatter.py          # Agent (compact), JSON, and SARIF 2.1.0 formatters
│   │       ├── logger.py             # Redacted JSONL telemetry (.aiguard/telemetry.jsonl)
│   │       └── report.py             # Markdown KPI report generator (`aiguard report`)
│   └── tests/
│       └── test_aiguard.py           # Unit & integration tests for guards and adapters
├── policies/
│   ├── global.non_negotiable.yaml    # Hard global boundaries projects cannot weaken
│   └── profiles/
│       ├── python.yaml
│       ├── python-gis.yaml
│       ├── rust.yaml
│       ├── web.yaml
│       ├── kotlin-android.yaml
│       ├── docker-shell.yaml
│       ├── ai-harness.yaml
│       ├── sql-db.yaml
│       ├── iac-devops.yaml
│       └── docs-i18n.yaml
├── rulesets/                         # Reusable tool presets & custom rules
│   ├── ruff/base.toml
│   ├── gitleaks/gitleaks.toml
│   └── semgrep/
│       ├── security-common.yaml
│       └── gis-invariants.yaml       # Static GIS rules (e.g., buffer on EPSG:4326)
└── docs/                             # Trilingual documentation (v2.1.0)
    ├── README.md
    ├── FRAMEWORK_v2.1.0.en.md
    ├── FRAMEWORK_v2.1.0.pl.md
    └── FRAMEWORK_v2.1.0.pt-BR.md
```

### 2.2. 3-Layer Policy Inheritance Model

| Layer | Source | Permissions |
| :--- | :--- | :--- |
| **1. Global (Non-Negotiable)** | Private hub (`global.non_negotiable.yaml`) | Defines hard security boundaries (no secrets, protected governance paths, no test deletion). **Target projects cannot weaken or disable these.** |
| **2. Stack Profiles** | Private hub (`profiles/*.yaml`) | Composable modules (e.g., `profiles: [python, python-gis, docker-shell]`). Selects linters, type-checkers, tests, and architecture checks. |
| **3. Project (`AGENT_POLICY.yaml`)** | Target repository | May **tighten** rules, set strictness (`baseline` / `strict`), and declare **audited, expiring exceptions** (`owner`, `reason`, `expires_at`). |

### 2.3. Onboarding a New Machine & Attaching a Project

**On a new workstation (Windows or WSL):**
```powershell
git clone <your-private-hub-repo-url> $env:USERPROFILE\.aiguard-hub
& "$env:USERPROFILE\.aiguard-hub\bootstrap\bootstrap.ps1"
aiguard doctor   # Verifies tool availability and versions (uv, ruff, gitleaks, trivy, lefthook...)
```

**Inside any target repository:**
```powershell
aiguard init --profiles python,python-gis --agents antigravity,codex,claude-code
```
This writes only thin project configs (`AGENT_POLICY.yaml` with pinned `hub_version`, `lefthook.yml`, agent hook configs, and the CI workflow). Pulling hub updates later takes a single command: `aiguard sync`.

**Tool version determinism:**
- Tool versions are pinned via `mise.toml` (or `uv` lockfiles for Python) inside the hub repository.
- An optional lightweight Docker image (`aiguard-runner`) ensures 100% parity between local WSL/Docker checks and CI.

---

## 3. Control Architecture: 3 Speed Tiers + Thin Agent Adapters

Instead of running heavy checks after every single file edit (which breaks multi-file refactors and burns tokens), checks are split into **3 speed tiers**:

| Tier | Trigger | Latency Budget | Check Scope |
| :--- | :--- | :--- | :--- |
| **Tier 0 (Fast Guard)** | `PreToolUse` + `PostToolUse` | `< 500 ms` | Block unsafe commands & protected path edits (`PreToolUse`); fast single-file lint/format + secret scan (`PostToolUse`). |
| **Tier 1 (Turn Gate)** | `Stop` / `PostInvocation` + `pre-commit` | `2 – 30 s` | Type checking (`pyright`/`tsc`/`cargo check`), affected unit tests, architecture rules, **Diff Ratchet Guard**, repair loop counter. |
| **Tier 2 (Release Gate)** | `pre-push` + independent **CI** | `1 – 10 min` | Full test suite (unit + integration + E2E), SAST (`Semgrep`), SCA/IaC/container scan (`Trivy`), full `Gitleaks`, advanced tests (`Hypothesis`, `mutmut`, `Playwright`), **SARIF** report. |

### 3.1. Thin Adapters for All 3 Supported Agents

Every environment invokes the exact same CLI (`aiguard hook --agent <name> --event <event>`), while the adapter layer translates each harness's JSON `stdin`/`stdout` protocol:

| Agent | Config File | Protocol Details (handled by `aiguard` adapter) |
| :--- | :--- | :--- |
| **Antigravity** | `.agents/hooks.json` (project) or `~/.gemini/config/hooks.json` (global) | Strict `protojson` (camelCase). `PreToolUse` on `run_command\|edit_file\|write_file` returns `{"decision":"deny","reason":"..."}` (exit `0`). **Key detail:** `PostToolUse` has no `additionalContext` field — Tier 0/1 findings are delivered back via `PostInvocation` (`injectSteps`) and `Stop` (`{"decision":"continue","reason":"..."}` respecting `continuationActive`). Workspace hooks fail open on script errors, so CI remains the mandatory fail-closed gate. |
| **OpenAI Codex CLI** | `.codex/hooks.json` (project, requires *trust*) or `%USERPROFILE%\.codex\hooks.json` | Matchers for `Bash`, `apply_patch`. `PreToolUse` denies via exit code `2` + JSON; `PostToolUse` runs Tier 0; `Stop` returns JSON (`continue`/`stopReason`) when Tier 1 fails. |
| **Claude Code** | `.claude/settings.json` (project) or `~/.claude/settings.json` | Matchers for `Bash`, `Edit\|Write`. `PreToolUse` returns `permissionDecision: "deny"`, `PostToolUse` injects `additionalContext`, `Stop` blocks turn completion until Tier 1 passes. |
| **Git (local)** | `lefthook.yml` | Native **Lefthook** binary (identical on Windows/WSL/Linux) invoking `aiguard check --tier 1` on `pre-commit` and `aiguard check --tier 2` on `pre-push`. |
| **CI / Release Gate** | `.github/workflows/aiguard.yml` (or GitLab CI) | Independent verification running `aiguard check --tier 2 --format sarif`. Enforces **fail-closed** regardless of local hook state. |

> **CLI Core Technology (`aiguard`):** The MVP is built in **Python 3.11+ packaged with `uv`/`pip`** (fast iteration, native YAML/JSON/AST/GIS support, uniform behavior across Windows, WSL, and Docker). Because the CLI boundary is cleanly decoupled, hot-path wrappers can be ported to a single **Rust** binary in the future without altering any adapter or policy.

---

## 4. Anti-Tampering, Ratcheting & Agent-Specific Security

### 4.1. Preventing Agents from Bypassing Gates
1. **Protected Paths (`PreToolUse`):** Agents cannot edit governance or security files:
   - `AGENT_POLICY.yaml`, `.agents/hooks.json`, `.codex/hooks.json`, `.claude/settings.json`,
   - `lefthook.yml`, `.gitleaks.toml`, `.github/workflows/*`,
   - profile-protected linter configurations.
   - Edits require direct human intervention or `AIGUARD_MAINTENANCE=1` set outside the agent session.
2. **Diff Ratchet Guard (`Stop` / `pre-commit` / CI):** Parses `git diff` additions and deletions:
   - Blocks new suppression directives unless backed by an active exception in `AGENT_POLICY.yaml -> exceptions`:
     `# noqa`, `# type: ignore`, `# pyright: ignore`, `@ts-ignore`, `@ts-expect-error`, `eslint-disable`, `biome-ignore`, `#[allow(`, `@Suppress(`, `pytest.mark.skip`, `.skip(`, `#[ignore]`.
   - Blocks net deletion of existing test cases.
3. **Deterministic Repair Loop Counter:**
   - Tracked by `aiguard` in `.aiguard/state.json` (outside the LLM context window).
   - Default cap: **max 4 automated repair attempts** per session.
   - Once exceeded, `aiguard` emits `ESCALATE_TO_HUMAN` and stops forcing retries so the agent surfaces diagnostics instead of burning tokens infinitely.

### 4.2. Code, Command & AI-Specific Security
- **Command Control & Environment Isolation:**
  - `PreToolUse` blocks destructive deletions outside the workspace, `.env`/secret access, privilege escalation, unauthorized `git push --force`, `git commit --no-verify`, and piped remote script execution (`curl | sh`, `irm | iex`).
  - Process-level isolation: native agent sandbox on Windows, and **Docker / WSL** containers with restricted network and workspace-only mounts for high-risk or untrusted repos.
- **AppSec Scanning (Zero Redundant Tooling):**
  - **Gitleaks** — repository and diff secret detection.
  - **Secret Redactor (built into `aiguard`)** — masks token/key patterns in hook outputs and telemetry logs so secrets never leak to repo or logs.
  - **Semgrep** — SAST (SQLi, XSS, unsafe deserialization, command injection) + custom domain rules (e.g., GIS).
  - **Trivy** — unified scanner for dependencies (SCA), Docker images, and IaC configs (avoiding overlap with OSV-Scanner at launch; OSV-Scanner remains an optional lightweight offline fallback).
  - **CodeQL** — optional in CI for larger or security-critical repositories.
- **AI-Agent-Specific Threats:**
  - **Dependency / Slopsquatting Gate:** flags newly added packages in `pyproject.toml`, `Cargo.toml`, `package.json`, and `build.gradle.kts`, requiring human confirmation/provenance check before installation.
  - **Harness & Prompt Injection Audit:** inspects `AGENTS.md`, `GEMINI.md`, `CLAUDE.md`, and MCP configs for conflicting rules or hidden injections.

---

## 5. Technology Profiles (Rollout Priority)

### 5.1. Profile A — Python & Python + GIS *(Priority #1 — MVP)*

**Python Core:**
- **Tier 0 (`PostToolUse`):** `ruff check` (`E, F, I, B, C4, UP, SIM, S, RUF, ASYNC, DTZ, LOG, PERF, PT`; optional `ANN`, `E501`) + `ruff format --check`. *(Ruff `S` covers most Bandit checks, preventing duplicate alerts.)*
- **Tier 1 (`Stop` / `pre-commit`):**
  - `basedpyright` or `pyright` (phased rollout to `strict`),
  - `pytest` (fast affected tests via `pytest-testmon` or diff-mapped paths),
  - `import-linter` (module layer boundaries and forbidden imports),
  - `vulture` (dead code detection for AI-generated leftovers).
- **Tier 2 (CI):** full `pytest --cov`, `Semgrep`, `Trivy`, `Gitleaks`; project-dependent: `Hypothesis` (property-based), `Schemathesis` (OpenAPI), `mutmut` (mutation testing on critical logic).

**`python-gis` Extension (Spatial Invariants):**
- **Static GIS Rules (`aiguard` AST guard + `Semgrep` rules):**
  - Flags `.buffer()`, `.area`, `.length`, `.distance()` on layers in geographic CRS (e.g., `EPSG:4326` — a classic LLM mistake causing degree-based buffers instead of meters).
  - Requires explicit `crs=` on `GeoDataFrame` construction and warns on `.to_file()` exports without visible geometry/CRS validation.
- **Data & Schema Validation:** `Pandera` (column/type contracts), `GeoPandas` + `Shapely` (runtime/test invariants), `SQLFluff` + `pgTAP` for PostgreSQL/PostGIS.
- **10 Mandatory GIS Invariants:**
  1. Explicit CRS on every spatial layer.
  2. No implicit mixing of different CRSs.
  3. Explicit CRS transformations only.
  4. Geometry validation before writing (full `is_valid` in tests/ETL, controlled in hot paths; verify geometry type after `make_valid` to avoid unexpected `GeometryCollection`).
  5. Check for `NULL` and empty geometries.
  6. Explicit measurement units (meters vs degrees).
  7. Coordinate range and study-area bounding box validation.
  8. Spatial index (`GIST`) verification in PostGIS migrations.
  9. For rasters (`rasterio`): validate `NoData`, resolution, CRS, and grid alignment.
  10. Edge-case tests for buffers, intersections, polygons with holes, and self-intersections.

---

### 5.2. Profile B — Rust *(Priority #2)*

- **Tier 0 (`PostToolUse`):** `rustfmt --check` (instant file formatting check).
- **Tier 1 (`Stop` / `pre-commit`):**
  - `cargo clippy --all-targets` with selected `deny` lints (no unjustified `unwrap()`/`expect()` in production code, mandatory `// SAFETY:` comments on every `unsafe` block, incremental `pedantic` adoption),
  - `cargo nextest run` (faster, deterministic test runner).
- **Tier 2 (CI):**
  - `cargo deny check` (licenses, crate sources, duplicates, security advisories),
  - `cargo audit` (RustSec advisories),
  - `cargo-machete` (unused dependencies added by agents),
  - optional `proptest` (property-based testing — Rust counterpart to Hypothesis).

---

### 5.3. Profile C — Webdev: HTML, CSS, JavaScript, TypeScript + Recommended *(Priority #3)*

- **Tier 0 (`PostToolUse`, < 300 ms):**
  - **Biome** (ultra-fast unified formatter + base linter for JS/TS/JSX/TSX/JSON/CSS) *or* **Oxlint** + Prettier.
- **Tier 1 (`Stop` / `pre-commit`):**
  - `tsc --noEmit` with TypeScript `strict: true`, `noUncheckedIndexedAccess: true`,
  - **ESLint + `typescript-eslint` (type-aware rules):** `no-floating-promises`, `no-misused-promises`, `no-explicit-any`, `strict-boolean-expressions`, `no-unnecessary-type-assertion`, `curly`,
  - **Stylelint** (CSS/SCSS/Tailwind consistency and invalid property checks),
  - **Markuplint** (or **HTMLHint**) — HTML semantics and baseline accessibility (`alt` attributes, heading hierarchy, valid ARIA),
  - **Vitest** (fast unit & component tests),
  - **knip** (unused files, exports, and dependencies — eliminates "AI slop"),
  - **dependency-cruiser** (circular imports and UI ↔ domain ↔ infrastructure boundaries).
- **Tier 2 (CI):**
  - **Playwright** (E2E tests) + **`@axe-core/playwright`** (automated WCAG accessibility checks),
  - **Trivy** (npm/pnpm/bun dependency scan),
  - optional bundle-size budget and **Lighthouse CI** (performance / SEO / a11y).

---

### 5.4. Profile D — Kotlin + Gradle (Android / Mobile) + Recommended *(Priority #4)*

- **Tier 0 (`PostToolUse`):**
  - **ktlint** (or `ktfmt`) on edited `.kt` / `.kts` files.
- **Tier 1 (`Stop` / `pre-commit`):**
  - **detekt** (cyclomatic complexity, `TooGenericExceptionCaught`, `MagicNumber`, `LongMethod`, coroutines/Compose rules),
  - fast JVM unit tests (`./gradlew testDebugUnitTest` with JUnit 5 + **MockK** + **Turbine** for Kotlin `Flow`),
  - **Konsist** — modern Kotlin-native architecture linter/tester (enforces MVVM/Clean Architecture boundaries, pure domain classes, and naming conventions).
- **Tier 2 (CI):**
  - `./gradlew check` as unified release gate,
  - **Android Lint** (`./gradlew lintDebug` with key rules set to `error` — `Context` leaks, permissions, `WebView`/`Intent` security, Jetpack Compose bugs, a11y),
  - UI/snapshot tests (**Paparazzi** or **Roborazzi** — fast emulator-free Compose screenshot testing + instrumented tests where needed),
  - **Gradle Dependency Verification** (artifact checksum verification against supply-chain attacks) + **Trivy** on Gradle lockfiles.

---

### 5.5. Cross-Cutting Profiles — Shell/Docker, AI Harness, SQL/PostGIS, IaC/DevOps & Docs/i18n

Automatically attached whenever relevant files are present:
- **`docker-shell` (Windows / Docker / WSL / AI Code Hygiene):**
  - **PowerShell (`.ps1`):** `PSScriptAnalyzer` (`AvoidUsingPlainTextForPassword`, `UsePSCredentialType`, `AvoidUsingInvokeExpression`, `AvoidUsingConvertToSecureStringWithPlainText`).
  - **Bash / Shell (`.sh`, WSL):** `ShellCheck` (strict on `SC2086`, `SC2046`, no unsafe `eval`).
  - **Docker (`Dockerfile`, `docker-compose.yml`):** `Hadolint` + `Trivy config/image` (no `:latest`, non-root user, no secrets in `ENV`/`ARG`).
  - **AI Code Hygiene:** `jscpd` (copy-paste duplication threshold) + diff size budget (*scope guard*).
- **`ai-harness` (AI Agent Harness & Prompt Security):**
  - Pure-Python audit across Tier 0 / 1 / 2 covering `AGENTS.md`, `GEMINI.md`, `CLAUDE.md`, `.agents/`, `.codex/`, `.claude/`, and MCP JSON files (`.mcp.json`, `mcp.json`).
  - Detects hidden Unicode / bidi spoofing (`HARNESS-INJ-001`), indirect prompt-injection & secret-exfiltration instructions (`HARNESS-INJ-002`), invalid hook/MCP JSON schemas (`HARNESS-SCHEMA-001`–`003`), and oversized context files (`HARNESS-CTX-001`).
- **`sql-db` (SQL, PostgreSQL & PostGIS):**
  - **Tier 0 / 1 / 2:** `sqlfluff` (`--dialect postgres`), `squawk` safe PostgreSQL migration checks, and built-in offline guards for missing PostGIS `GIST`/`SPGIST` spatial indexes (`SQL-GIS-001`) and blocking migrations (`SQL-MIG-001` — e.g., `CREATE INDEX` without `CONCURRENTLY`, `DROP COLUMN`, `ALTER COLUMN TYPE`, `ADD COLUMN ... NOT NULL` without `DEFAULT`).
- **`iac-devops` (IaC, GitHub Actions & DevOps):**
  - **Tier 0 / 1:** Built-in GitHub Actions script-injection guard (`IAC-GHA-001` for untrusted `${{ github.event.* }}` interpolation inside `run:`) & `write-all` permissions warning (`IAC-GHA-002`), `actionlint`, `yamllint`, and `tflint` (Terraform/OpenTofu).
  - **Tier 2 (CI):** Adds `trivy config` for IaC misconfigurations (`IAC-TRIVY-001`).
- **`docs-i18n` (Docs Quality, Link Integrity & Multilingual i18n Parity):**
  - **Tier 0 / 1 / 2:** `markdownlint-cli2` / `markdownlint` (`DOCS-MD-001`), `lychee` broken link checks (`--offline` in Tier 1, full external URLs in Tier 2, `DOCS-LINK-001`), and built-in multilingual sibling translation parity reminders (`DOCS-I18N-001` for localized families like `README.{pl,pt-BR}.md` or `docs/*.{en,pl,pt-BR}.md`).

---

## 6. Central Policy (`AGENT_POLICY.yaml`) — Schema v2

Versioned in Git, guarded by `Protected Paths`, and inheriting from the private hub:

```yaml
version: 2
framework:
  hub_version: "v0.1.0"
  profiles: ["python", "python-gis", "docker-shell"]
  strictness: "baseline"          # baseline | strict

agent:
  max_repair_attempts: 4
  escalate_on_limit: true
  max_diff_lines_warning: 600

anti_tampering:
  protected_paths:
    - "AGENT_POLICY.yaml"
    - ".agents/hooks.json"
    - ".codex/hooks.json"
    - ".claude/settings.json"
    - "lefthook.yml"
    - ".github/workflows/**"
  forbid_new_suppressions: true
  forbid_test_deletion: true
  require_dependency_approval: true

security:
  secrets_scan: required          # Gitleaks + log redaction
  sast_scan: required             # Semgrep (Tier 2)
  sca_scan: required              # Trivy (Tier 2)
  unsafe_commands: deny
  network_access: restricted

telemetry:
  enabled: true
  output_path: ".aiguard/telemetry.jsonl"
  redact_secrets: true

exceptions:
  - rule_id: "RUFF-S101"
    path: "tests/**"
    owner: "maintainer"
    reason: "pytest assertions are required inside test files"
    expires_at: null              # null permitted only for permanent test-path rules
  - rule_id: "PYRIGHT-STRICT"
    path: "src/legacy_loader.py"
    owner: "maintainer"
    reason: "Technical debt pending ETL module refactor"
    expires_at: "2027-03-01"      # Becomes ERROR automatically once expired
```

---

## 7. Reporting, Telemetry & Agent Execution Analysis

The system separates **agent feedback** from **engineering audit & CI reporting**.

### 7.1. Agent Feedback Format (Token-Efficient)
Instead of dumping hundreds of raw linter lines into the agent's context:
- `aiguard` returns **at most the top 10 highest-severity findings** (`BLOCKER` → `ERROR` → `WARNING`),
- includes the attempt counter (`attempt: 2/4`), exact `rule_id`, `file:line`, and a concise `fix_hint`,
- switches to `ESCALATE_TO_HUMAN` once the retry cap is exceeded.

```json
{
  "status": "FAIL",
  "tier": 1,
  "attempt": "2/4",
  "blocking": true,
  "truncated_count": 0,
  "findings": [
    {
      "rule_id": "GIS-AST-002",
      "severity": "ERROR",
      "file": "src/spatial/zones.py",
      "line": 42,
      "message": "Metric spatial operation `.buffer()` invoked on `wgs` which uses geographic CRS (EPSG:4326)",
      "fix_hint": "Reproject to an appropriate projected/metric CRS via `.to_crs(...)` before computing buffers, areas, or distances."
    }
  ]
}
```

### 7.2. CI Reporting & Agent Performance Observability
1. **SARIF 2.1.0** — standard CI artifact (native GitHub Code Scanning and IDE integration).
2. **Agent Telemetry Log (`.aiguard/telemetry.jsonl`)** — every hook/gate run appends a redacted structured event:
   - agent (`antigravity` / `codex` / `claude-code`), project, profile, tier, latency,
   - repair loop iterations and escalations,
   - violated rules, blocked commands, and tampering attempts (`tampering_attempt`),
   - diff hygiene metrics.
3. **`aiguard report` command** — generates a concise Markdown dashboard:
   - *First-pass rate* (% of changes passing without repair loops),
   - *Top violated rules* (actionable signal to refine `AGENTS.md` or codebase architecture),
   - *Escalation & tampering rate*.
4. **Optional Cross-Check Step (Functional Logic Audit):**
   - For larger PRs or critical changes: an independent reviewer subagent audits the diff strictly against business requirements and edge cases.

---

## 8. Implementation Roadmap

- **Stage 0 — Private Hub Foundation:** ✅ Complete (`agent-quality-framework`, `bootstrap.ps1`, `bootstrap.sh`, `mise.toml`, `aiguard` CLI).
- **Stage 1 — End-to-End MVP (Python + GIS + Antigravity/Codex/Claude + CI):** ✅ Complete & tested (guards, adapters, Tier 0/1/2, GIS AST, Semgrep rules, SARIF, telemetry, 10/10 passing tests).
- **Stage 2 — Rust Profile + Full GIS + Live Claude Code Validation:** Next (`rustfmt`, `clippy`, `nextest`, `cargo-deny`, `cargo-audit`, `Pandera`, `SQLFluff`/`pgTAP`).
- **Stage 3 — Webdev Profile (HTML, CSS, JS, TS):** Planned (`Biome`, `tsc`, `ESLint`, `Stylelint`, `Markuplint`, `Vitest`, `knip`, `dependency-cruiser`, `Playwright + axe-core`).
- **Stage 4 — Kotlin + Gradle (Android) + Advanced Analytics:** Planned (`ktlint`, `detekt`, `Konsist`, `Android Lint`, `Paparazzi/Roborazzi`, cross-agent comparison in `aiguard report`, Cross-Check Review).

---

## 9. Non-Negotiable Rules

1. Agents cannot modify policies, CI workflows, hooks, or security rules (**Protected Paths**).
2. Agents cannot add lint suppressions or delete tests just to obtain `PASS` (**Diff Ratchet Guard**).
3. The repair loop counter is enforced deterministically outside the LLM context (**Loop Guard**).
4. Agents cannot mark a task complete without passing Tier 1 (`Stop` hook / `pre-commit`).
5. CI independently verifies agent output in **fail-closed** mode with pinned tool versions.
6. Destructive actions, external network calls, and high-risk dependency additions require approval.
7. Rule exceptions must be explicit, owned, justified, and have an expiration date.
8. Secrets must never enter repositories, hook outputs, or telemetry logs.
9. Verification results must be reproducible across Windows, WSL, Docker, and CI.
10. Syntactic cleanliness and green lints never substitute for functional correctness and tests.

---

## 10. Trilingual Team Convention & Changelog (`v2.1.0`)

- **EN / PL / PT-BR Collaboration:**
  - All Markdown documentation files are maintained in parallel across three languages: **English** (`README.md`, `*.en.md`), **Polish** (`README.pl.md`, `*.pl.md`), and **Brazilian Portuguese** (`README.pt-BR.md`, `*.pt-BR.md`).
  - Source code, CLI error messages (`aiguard`), rule IDs (`GIS-AST-002`, `RATCHET-SUP-001`), and YAML keys remain in English as the shared technical contract for both the team and AI agents.
- **Changes in `v2.1.0` (2026-12-12):**
  - Added full trilingual documentation (`EN`, `PL`, `PT-BR`) with language switchers and a shared index in [docs/README.md](README.md).
  - Synced repository layout and roadmap status with the implemented `aiguard` MVP.

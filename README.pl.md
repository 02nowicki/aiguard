> 🌐 **Language / Język / Idioma:** [English](README.md) | **Polski** | [Português (BR)](README.pt-BR.md)  
> **Wersja:** `v2.1.0`

# AI Guard (`aiguard`) — Universal AI Agent Quality & Security Framework

Przenośne repozytorium — gotowe do użycia jako publiczny hub open-source lub prywatny fork (**Policy & Harness Hub**) — z centralnym CLI `aiguard`, politykami jakości i bezpieczeństwa, regułami statycznymi (w tym profilem GIS), adapterami hooków dla **Antigravity**, **OpenAI Codex CLI** i **Claude Code** oraz niezależną bramką **CI** (*fail-closed*).

- Pełny plan architektury (`v2.1.0`): [Polski](docs/FRAMEWORK_v2.1.0.pl.md) | [English](docs/FRAMEWORK_v2.1.0.en.md) | [Português (BR)](docs/FRAMEWORK_v2.1.0.pt-BR.md)

---

## Szybki start na nowym urządzeniu

### Windows (PowerShell)
```powershell
git clone <URL_REPOZYTORIUM> "$env:USERPROFILE\.aiguard-hub"
& "$env:USERPROFILE\.aiguard-hub\bootstrap\bootstrap.ps1"
aiguard doctor
```

*(Opcjonalnie: dodaj flagę `-InstallOptionalTools` do `bootstrap.ps1`, aby doinstalować `uv`, `ruff`, `lefthook`, `gitleaks` i `trivy` przez `winget`.)*

### WSL / Linux / Docker
```bash
git clone <URL_REPOZYTORIUM> "$HOME/.aiguard-hub"
bash "$HOME/.aiguard-hub/bootstrap/bootstrap.sh"
aiguard doctor
```

---

## Podpięcie `aiguard` do projektu docelowego

W katalogu dowolnego projektu (np. Python + GIS):
```powershell
aiguard init --profiles python,python-gis --agents antigravity,codex,claude-code
```

Aktualizacja szablonów hooków po zmianach w prywatnym repozytorium bez nadpisywania wyjątków w `AGENT_POLICY.yaml`:
```powershell
aiguard sync
```

---

## Główne komendy `aiguard`

| Komenda | Zastosowanie |
| :--- | :--- |
| `aiguard list` *(alias: `stacks`)* | Pokazuje aktywne/wykryte stacki w bieżącym projekcie (oraz podpowiedzi brakujących profili) i pełną listę dostępnych stacków (`--active-only`, `--json`) |
| `aiguard help [temat\|stack]` | Pomoc dla komend, dowolnego stacka (`aiguard help rust`, `aiguard help web`) oraz instrukcja dodania własnego języka (`aiguard help custom-stack`) |
| `aiguard doctor [--profiles ...\|--all]` | Sprawdza ścieżkę huba oraz dostępność narzędzi rdzenia i narzędzi wymaganych dla aktywnych stacków projektu |
| `aiguard init` | Generuje `AGENT_POLICY.yaml`, cienkie adaptery hooków dla wybranych agentów, `lefthook.yml` i workflow GitHub Actions |
| `aiguard sync` | Synchronizuje pliki wygenerowane w projekcie z bieżącą wersją huba (bez nadpisywania wyjątków użytkownika w `AGENT_POLICY.yaml`) |
| `aiguard check --tier 0\|1\|2` | Uruchamia deterministyczne bramki kontroli dla wybranego poziomu szybkości (obsługuje `--format agent\|json\|sarif`) |
| `aiguard hook --agent <nazwa> --event <zdarzenie>` | Punkt wejścia wywoływany przez natywne hooki Antigravity / Codex / Claude Code (tłumaczy JSON `stdin`/`stdout`) |
| `aiguard report` | Analizuje `.aiguard/telemetry.jsonl` i generuje raport Markdown jakości pracy agentów (*first-pass rate*, najczęstsze błędy, próby obejścia) |

## Wbudowane i własne stacki

Wbudowane pluginy językowe i platformowe (6):
- `python` — `ruff` (lint/format), `basedpyright`/`pyright`, `pytest`, `import-linter` oraz `vulture`
- `python-gis` — inwarianty przestrzenne CRS, strażniki AST dla buforów/powierzchni w WGS84 oraz kontrole PostGIS
- `rust` — `rustfmt`, `cargo clippy`, `cargo nextest`, `cargo-deny`, `cargo-audit` oraz `cargo-machete`
- `web` — Biome/Oxlint, TypeScript `strict`, ESLint, Stylelint, Markuplint, Vitest, `knip` oraz Playwright
- `kotlin-android` — `ktlint`, `detekt`, testy architektury Konsist, Android Lint oraz sprawdzenia Gradle
- `docker-shell` — `PSScriptAnalyzer` (PowerShell), `ShellCheck` (Bash/WSL) oraz `Hadolint` (Dockerfile)

Wbudowane profile przekrojowe (4):
- `ai-harness` — audyt plików sterujących i skilli (`AGENTS.md`, `GEMINI.md`, `CLAUDE.md`, `.cursor/rules`, `copilot-instructions.md`, `SKILL.md`), wykrywanie przemytu Unicode/variation-selector, wieloliniowych wstrzyknięć i ukrytych instrukcji, bezpieczeństwo komend w hookach, bezpieczeństwo łańcucha dostaw MCP (sekrety, niepinowane `npx`/`uvx`, nieszyfrowane HTTP) oraz higiena kontekstu i linków
- `sql-db` — `sqlfluff` (PostgreSQL/PostGIS), bezpieczne migracje `squawk` oraz wbudowane strażniki indeksów przestrzennych `GIST` i blokujących migracji
- `iac-devops` — strażniki wstrzykiwania skryptów w GitHub Actions, `actionlint`, `yamllint`, `tflint` (Terraform/OpenTofu) oraz `trivy config`
- `docs-i18n` — `markdownlint`, wykrywanie uszkodzonych linków `lychee` oraz przypomnienia o spójności tłumaczeń wielojęzycznych (`EN` / `PL` / `PT-BR` itd.)

Potrzebujesz innego języka (Go, PHP, C#, Java, Swift)? Dodaj deklaratywny profil YAML bez pisania kodu Pythona w `<projekt>/.aiguard/profiles/<nazwa>.yaml` lub `policies/profiles/<nazwa>.yaml` — zobacz [docs/examples/go.profile.yaml](docs/examples/go.profile.yaml) lub uruchom `aiguard help custom-stack`.

---

## Struktura repozytorium

- `bootstrap/` — instalatory na czysty Windows (`bootstrap.ps1`) oraz WSL/Linux/Docker (`bootstrap.sh`)
- `cli/` — pakiet Python (`aiguard`) z 3-warstwową polityką, strażnikami (*Protected Paths*, *Command Guard*, *Diff Ratchet Guard*, *Loop Guard*, *Secret Redactor*, *Dependency Guard*), adapterami agentów i runnerami
- `policies/` — twarde reguły globalne (`global.non_negotiable.yaml`) i składalne profile stackowe (`profiles/*.yaml`)
- `rulesets/` — bazowe konfiguracje `ruff`, `gitleaks` oraz własne reguły `semgrep` (bezpieczeństwo + inwarianty GIS)
- `docs/` — trójjęzyczna dokumentacja architektury i zasad (`v2.1.0`: EN / PL / PT-BR)

---

## Konwencja zespołu trójjęzycznego (`v2.1.0`)

Dokumentacja w tym repozytorium jest utrzymywana w trzech językach: **angielskim** (`*.en.md`, domyślny `README.md`), **polskim** (`*.pl.md`) oraz **portugalskim brazylijskim** (`*.pt-BR.md`). Każda zmiana architektury lub polityk powinna być aktualizowana równolegle we wszystkich trzech wersjach językowych.

- Zasady współpracy (PR): [CONTRIBUTING.md](CONTRIBUTING.md)
- Zgłaszanie podatności bezpieczeństwa: [SECURITY.md](SECURITY.md)
- Licencja: [MIT](LICENSE)

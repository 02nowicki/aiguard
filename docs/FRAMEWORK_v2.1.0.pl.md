> 🌐 **Language / Język / Idioma:** [English](FRAMEWORK_v2.1.0.en.md) | **Polski** | [Português (BR)](FRAMEWORK_v2.1.0.pt-BR.md)  
> ⬅️ [Powrót do README (PL)](../README.pl.md)

# Universal AI Agent Quality & Security Framework (`v2.1.0`)

> **Wersja:** 2.1.0  
> **Data:** 2026-12-12  
> **Status:** MVP wdrożone (Etap 0–1 gotowy), dokumentacja trójjęzyczna (`EN` / `PL` / `PT-BR`)  
> **Środowisko docelowe:** Windows (główne) + Docker / WSL + Linux CI  
> **Obsługiwani agenci:** Antigravity, OpenAI Codex CLI, Claude Code (oraz kolejne przez wzorzec Adaptera)

---

## 1. Cel, filozofia i zasady przewodnie

Celem projektu jest zbudowanie **przenośnego, niezależnego od dostawcy systemu egzekwowania jakości, bezpieczeństwa, architektury oraz analizy pracy agentów AI**, utrzymywanego w **jednym prywatnym repozytorium (Policy & Harness Hub)** i łatwego do wdrożenia na dowolnej maszynie oraz w dowolnym projekcie.

### Zasady fundamentalne
1. **Determinizm zamiast miękkich promptów:** `AGENTS.md` / `GEMINI.md` / `CLAUDE.md` służą do przekazywania kontekstu, nigdy jako jedyna linia obrony. Reguły muszą być egzekwowane automatycznie przez hooki, CLI i CI.
2. **Zero-Trust wobec agenta:** Agent AI nie jest zaufanym wykonawcą — może halucynować paczki, obchodzić testy, dodawać `# noqa` lub zmieniać konfigurację lintera, aby uzyskać `PASS`. System musi temu aktywnie zapobiegać (**Anti-Tampering & Ratcheting**).
3. **Przejście lintów ≠ poprawny kod:** Oprócz analizy statycznej wymagane są testy, skanowanie bezpieczeństwa, kontrola architektury i (dla zadań wysokiego ryzyka) niezależny przegląd logiczny.
4. **Przenośność i determinizm środowisk:** Wszystkie narzędzia i hooki muszą działać spójnie na **Windows (PowerShell)**, **WSL**, **Dockerze** oraz w **CI** — bez skryptów zależnych wyłącznie od Basha i bez rozjazdu wersji narzędzi.
5. **Obserwowalność pracy agenta:** System kontroluje nie tylko kod, ale też **zachowanie samego agenta** (liczba pętli naprawczych, łamane reguły, próby obejścia zabezpieczeń, rozmiar i higiena diffów).

---

## 2. Architektura prywatnego repozytorium („Policy & Harness Hub”)

Aby zestaw reguł można było trzymać w jednym prywatnym repozytorium i łatwo przenosić między urządzeniami oraz projektami, system przyjmuje model **Central Hub + Thin Project Attachment**.

### 2.1. Struktura prywatnego repozytorium (`agent-quality-framework`)

```text
agent-quality-framework/
├── README.md                         # Przegląd projektu (EN — domyślny dla GitHub)
├── README.pl.md                      # Przegląd projektu (PL)
├── README.pt-BR.md                   # Przegląd projektu (PT-BR)
├── mise.toml                         # Pinowane wersje narzędzi (Windows / WSL / CI)
├── bootstrap/
│   ├── bootstrap.ps1                 # Instalacja na nowym Windowsie (AIGUARD_HUB_DIR, aiguard, winget)
│   └── bootstrap.sh                  # Instalacja na WSL / Linux / kontenerze Docker
├── cli/                              # Wspólny silnik CLI: `aiguard` (Python 3.11+ / uv)
│   ├── pyproject.toml
│   ├── src/aiguard/
│   │   ├── main.py                   # Komendy: doctor, init, sync, hook, check, report
│   │   ├── hub.py                    # Wykrywanie katalogu huba i bezpieczne ładowanie YAML
│   │   ├── models.py                 # Modele Finding, Severity, CheckResult, EffectivePolicy
│   │   ├── policy.py                 # Ładowanie i scalanie 3 warstw polityki
│   │   ├── scaffolder.py             # Generowanie konfiguracji projektowych (`init`, `sync`, `doctor`)
│   │   ├── state.py                  # Deterministyczny licznik pętli naprawczych (.aiguard/state.json)
│   │   ├── guards/
│   │   │   ├── protected_paths.py    # Blokada edycji plików polityki/CI/hooków
│   │   │   ├── command_guard.py      # Kontrola komend wysokiego ryzyka
│   │   │   ├── ratchet_guard.py      # Wykrywanie nowych #noqa, @ts-ignore, usuwania testów
│   │   │   ├── secret_redactor.py    # Skaner sekretów Tier 0 + redakcja w logach/stdout
│   │   │   └── dependency_guard.py   # Wykrywanie nowych paczek (anti-slopsquatting)
│   │   ├── adapters/
│   │   │   └── dispatcher.py         # Translatory protokołów: Antigravity, Codex CLI, Claude Code
│   │   ├── runners/
│   │   │   ├── common.py             # Przenośne wywołania podprocesów i Git diff
│   │   │   ├── engine.py             # Silnik Tier 0 / Tier 1 / Tier 2
│   │   │   └── gis_runner.py         # Szybki statyczny strażnik AST dla inwariantów GIS
│   │   └── telemetry/
│   │       ├── formatter.py          # Format agent (compact), JSON oraz SARIF 2.1.0
│   │       ├── logger.py             # Zapis metryk (.aiguard/telemetry.jsonl) z redakcją sekretów
│   │       └── report.py             # Generator raportów Markdown (`aiguard report`)
│   └── tests/
│       └── test_aiguard.py           # Testy jednostkowe i integracyjne strażników i adapterów
├── policies/
│   ├── global.non_negotiable.yaml    # Twarde reguły niezmienialne przez projekt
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
├── rulesets/                         # Reużywalne presety konfiguracji i własne reguły
│   ├── ruff/base.toml
│   ├── gitleaks/gitleaks.toml
│   └── semgrep/
│       ├── security-common.yaml
│       └── gis-invariants.yaml       # Statyczne reguły GIS (np. buffer na EPSG:4326)
└── docs/                             # Dokumentacja trójjęzyczna (v2.1.0)
    ├── README.md
    ├── FRAMEWORK_v2.1.0.en.md
    ├── FRAMEWORK_v2.1.0.pl.md
    └── FRAMEWORK_v2.1.0.pt-BR.md
```

### 2.2. 3-warstwowy model dziedziczenia polityk

| Warstwa | Źródło | Co może robić |
| :--- | :--- | :--- |
| **1. Global (Non-Negotiable)** | Prywatne repo (`global.non_negotiable.yaml`) | Definiuje twarde granice bezpieczeństwa (zakaz sekretów, ochrona ścieżek, zakaz usuwania testów). **Projekt nie może ich wyłączyć.** |
| **2. Profile Stackowe** | Prywatne repo (`profiles/*.yaml`) | Składane modułowo (np. `profiles: [python, python-gis, docker-shell]`). Dobiera lintery, type-checkery, testy i narzędzia architektury. |
| **3. Projekt (`AGENT_POLICY.yaml`)** | Repo docelowe | Może **zaostrzać** reguły, wybierać poziom rygoru (`baseline` / `strict`) oraz dodawać **jawne, terminowe wyjątki** (`owner`, `reason`, `expires_at`). |

### 2.3. Przenoszenie na nowe urządzenie i podpinanie projektu

**Na nowej maszynie (Windows lub WSL):**
```powershell
git clone <url-twojego-prywatnego-repo> $env:USERPROFILE\.aiguard-hub
& "$env:USERPROFILE\.aiguard-hub\bootstrap\bootstrap.ps1"
aiguard doctor   # Weryfikuje obecność i wersje narzędzi (uv, ruff, gitleaks, trivy, lefthook...)
```

**W dowolnym projekcie docelowym:**
```powershell
aiguard init --profiles python,python-gis --agents antigravity,codex,claude-code
```
Komenda generuje w projekcie wyłącznie cienkie pliki konfiguracyjne (`AGENT_POLICY.yaml` z przypiętym `hub_version`, `lefthook.yml`, konfiguracje hooków dla wybranych agentów oraz workflow CI). Aktualizacja reguł w projekcie z huba to jedna komenda: `aiguard sync`.

**Determinizm wersji narzędzi:**
- Narzędzia przypięte przez `mise.toml` (lub lockfile `uv` dla ekosystemu Pythona) w repozytorium huba.
- Opcjonalny lekki obraz Docker (`aiguard-runner`) dla projektów kontenerowych i CI, gwarantujący 100% zgodności lokalnych kontroli z CI.

---

## 3. Architektura kontroli: 3 Tiery szybkości + Wzorzec Adaptera

Zamiast ciężkich sprawdzeń po każdej pojedynczej edycji pliku (co psuje refaktoryzacje wieloplikowe i marnuje tokeny), kontrole dzielą się na **3 progi szybkości**:

| Tier | Wyzwalacz | Budżet czasu | Zakres kontroli |
| :--- | :--- | :--- | :--- |
| **Tier 0 (Fast Guard)** | `PreToolUse` + `PostToolUse` | `< 500 ms` | Blokada groźnych komend i chronionych ścieżek (`PreToolUse`); szybki lint/format jednoplikowy + skan sekretów w edytowanym pliku (`PostToolUse`). |
| **Tier 1 (Turn Gate)** | `Stop` / `PostInvocation` + `pre-commit` | `2 – 30 s` | Analiza typów (`pyright`/`tsc`/`cargo check`), testy jednostkowe dla zmienionych modułów (*affected tests*), reguły architektury, **Diff Ratchet Guard**, licznik pętli naprawczej. |
| **Tier 2 (Release Gate)** | `pre-push` + niezależny **CI** | `1 – 10 min` | Pełny zestaw testów (unit + integracyjne + E2E), SAST (`Semgrep`), SCA/IaC/kontenery (`Trivy`), pełny `Gitleaks`, zaawansowane testy (`Hypothesis`, `mutmut`, `Playwright`), raport **SARIF**. |

### 3.1. Cienkie adaptery dla 3 agentów

Wszystkie 3 środowiska wołają dokładnie tę samą komendę CLI `aiguard hook --agent <nazwa> --event <zdarzenie>`, a warstwa adaptera tłumaczy ich protokoły JSON `stdin`/`stdout`:

| Agent | Plik konfiguracji | Specyfika protokołu (obsługiwana przez adapter `aiguard`) |
| :--- | :--- | :--- |
| **Antigravity** | `.agents/hooks.json` (projekt) lub `~/.gemini/config/hooks.json` (globalny) | Ścisły `protojson` (camelCase). `PreToolUse` na `run_command\|edit_file\|write_file` zwraca `{"decision":"deny","reason":"..."}` (exit `0`). **Ważne:** `PostToolUse` nie ma pola `additionalContext` — feedback z kontroli Tier 0/1 trafia do agenta przez `PostInvocation` (`injectSteps`) oraz `Stop` (`{"decision":"continue","reason":"..."}` z kontrolą `continuationActive`). Uwaga: lokalne hooki fail-open przy błędzie skryptu, więc CI pozostaje obowiązkowym fail-closed. |
| **OpenAI Codex CLI** | `.codex/hooks.json` (projekt, wymaga *trust*) lub `%USERPROFILE%\.codex\hooks.json` | Matchery na `Bash`, `apply_patch`. `PreToolUse` blokuje kodem wyjścia `2` lub JSON-em; `PostToolUse` uruchamia Tier 0; `Stop` zwraca JSON (`continue`/`stopReason`) przy niezdanych bramkach Tier 1. |
| **Claude Code** | `.claude/settings.json` (projekt) lub `~/.claude/settings.json` | Matchery na `Bash`, `Edit\|Write`. `PreToolUse` zwraca `permissionDecision: "deny"`, `PostToolUse` wstrzykuje `additionalContext`, `Stop` blokuje zakończenie tury do czasu naprawy błędów Tier 1. |
| **Git (lokalnie)** | `lefthook.yml` | Natywna binarka **Lefthook** (identyczna na Windows/WSL/Linux) uruchamiająca `aiguard check --tier 1` w `pre-commit` i `aiguard check --tier 2` w `pre-push`. |
| **CI / Release Gate** | `.github/workflows/aiguard.yml` (lub GitLab CI) | Niezależna weryfikacja `aiguard check --tier 2 --format sarif`. Działa **fail-closed**, bez względu na stan lokalnych hooków. |

> **Technologia rdzenia CLI (`aiguard`):** W MVP zastosowano **Python 3.11+ pakowany przez `uv`/`pip`** (szybki start, natywna obsługa YAML/JSON/AST/GIS, łatwy rozwój, działa identycznie na Windows, WSL i Dockerze). Dzięki wyraźnej granicy CLI, jeśli w przyszłości będzie potrzebny czas startu `<10 ms`, sam wrapper hooka można przepisać na pojedynczą binarkę w **Rust** bez zmiany żadnego adaptera ani polityki.

---

## 4. Anti-Tampering, Ratcheting i Bezpieczeństwo Agentowe

### 4.1. Ochrona przed obchodzeniem bramek przez agenta
1. **Protected Paths (`PreToolUse`):** Agent nie może modyfikować plików sterujących jakością i bezpieczeństwem:
   - `AGENT_POLICY.yaml`, `.agents/hooks.json`, `.codex/hooks.json`, `.claude/settings.json`,
   - `lefthook.yml`, `.gitleaks.toml`, `.github/workflows/*`,
   - plików konfiguracji linterów chronionych w profilu.
   - Zmiana tych plików wymaga wyłącznej edycji przez człowieka lub jawnego trybu konserwacji (`AIGUARD_MAINTENANCE=1` ustawionego poza sesją agenta).
2. **Diff Ratchet Guard (`Stop` / `pre-commit` / CI):** Analiza dodanych i usuniętych linii w `git diff`:
   - Blokada nowych dyrektyw wyciszających bez wpisu w `AGENT_POLICY.yaml -> exceptions`:
     `# noqa`, `# type: ignore`, `# pyright: ignore`, `@ts-ignore`, `@ts-expect-error`, `eslint-disable`, `biome-ignore`, `#[allow(`, `@Suppress(`, `pytest.mark.skip`, `.skip(`, `#[ignore]`.
   - Blokada usuwania istniejących plików/funkcji testowych oraz spadku pokrycia testami.
3. **Deterministyczny licznik pętli naprawczej:**
   - Stan utrzymywany przez `aiguard` w `.aiguard/state.json` (poza kontekstem LLM).
   - Limit domyślny: **maksymalnie 4 próby automatycznej naprawy** w jednej sesji.
   - Po przekroczeniu limitu `aiguard` zwraca twardy status `ESCALATE_TO_HUMAN` i zezwala na zatrzymanie pętli z pełną diagnostyką — zero nieskończonego palenia tokenów.

### 4.2. Bezpieczeństwo kodu, komend i specyficzne zagrożenia AI
- **Kontrola komend i izolacja środowiska:**
  - `PreToolUse` blokuje operacje destrukcyjne poza workspace, dostęp do `.env`/sekretów, zmianę uprawnień, nieautoryzowane `git push --force`, `git commit --no-verify`, wysyłkę danych na zewnątrz.
  - Rzeczywista izolacja na poziomie procesu: natywny sandbox agenta (Windows), a dla zadań ryzykownych / niezaufanych repozytoriów — kontener **Docker / WSL** z ograniczoną siecią i zamontowanym wyłącznie katalogiem projektu.
- **Skanowanie AppSec (bez duplikacji narzędzi):**
  - **Gitleaks** — wykrywanie sekretów w kodzie i diffach.
  - **Secret Redactor (w `aiguard`)** — maskowanie wzorców tokenów/kluczy w logach hooków i raportach, aby sekrety nie trafiały ani do repo, ani do telemetrii.
  - **Semgrep** — SAST (SQLi, XSS, deserializacja, command injection) + własne reguły domenowe (np. GIS).
  - **Trivy** — jeden spójny skaner dla zależności (SCA), obrazów Docker i plików IaC (zamiast dublowania z OSV-Scannerem na starcie; OSV-Scanner opcjonalnie jako lekki fallback offline).
  - **CodeQL** — opcjonalnie w CI dla większych lub krytycznych repozytoriów.
- **Zagrożenia specyficzne dla agentów AI:**
  - **Dependency / Slopsquatting Gate:** wykrywanie nowo dopisanych pakietów w `pyproject.toml`, `Cargo.toml`, `package.json`, `build.gradle.kts` — wymaga potwierdzenia przez człowieka lub weryfikacji istnienia/reputacji pakietu przed instalacją.
  - **Audyt konfiguracji agenta (Prompt Injection / Harness Lint):** kontrola `AGENTS.md`, `GEMINI.md`, `CLAUDE.md` i konfiguracji MCP pod kątem sprzecznych reguł i ukrytych wstrzyknięć.

---

## 5. Profile Technologiczne (Priorytety wdrożenia)

### 5.1. Profil A — Python oraz Python + GIS *(Priorytet #1 — MVP)*

**Python Core:**
- **Tier 0 (`PostToolUse`):** `ruff check` (grupy: `E, F, I, B, C4, UP, SIM, S, RUF, ASYNC, DTZ, LOG, PERF, PT`; opcjonalnie `ANN` i `E501`) + `ruff format --check`. *(Reguły `S` w Ruff zastępują większość Bandita — unikamy dublowania alertów.)*
- **Tier 1 (`Stop` / `pre-commit`):**
  - `basedpyright` lub `pyright` (stopniowo do `strict`),
  - `pytest` (szybkie testy zmienionych modułów przez `pytest-testmon` lub ścieżki mapowane z diffu),
  - `import-linter` (kontrola warstw i zakazanych importów),
  - `vulture` (wykrywanie martwego kodu generowanego przez agenta).
- **Tier 2 (CI):** pełny `pytest --cov`, `Semgrep`, `Trivy`, `Gitleaks`; projektowo: `Hypothesis` (property-based), `Schemathesis` (OpenAPI), `mutmut` (mutation testing na krytycznej logice).

**Rozszerzenie `python-gis` (inwarianty przestrzenne):**
- **Statyczne reguły GIS (AST w `aiguard` + reguły `Semgrep`):**
  - Wykrywanie wywołań `.buffer()`, `.area`, `.length`, `.distance()` na warstwach w CRS geograficznym (np. `EPSG:4326` — częsty błąd LLM: buforowanie w stopniach zamiast metrach).
  - Wymuszanie jawnego `crs=` przy konstrukcji `GeoDataFrame` oraz ostrzeganie przed niekontrolowanym zapisem `.to_file()` bez walidacji.
- **Walidacja danych i schematów:** `Pandera` (kontrakty kolumn i typów), `GeoPandas` + `Shapely` (inwarianty w testach i warstwie I/O), `SQLFluff` + `pgTAP` dla baz PostgreSQL/PostGIS.
- **10 obowiązkowych inwariantów GIS:**
  1. Jawny CRS na każdej warstwie przestrzennej.
  2. Zakaz niejawnego mieszania różnych CRS.
  3. Wyłącznie jawne transformacje CRS.
  4. Walidacja geometrii przed zapisem (pełne `is_valid` w testach i ETL, kontrolowane w gorących ścieżkach; kontrola typu geometrii po `make_valid`, żeby uniknąć niespodziewanych `GeometryCollection`).
  5. Kontrola wartości `NULL` i pustych geometrii.
  6. Jawne jednostki pomiarowe (metry vs stopnie).
  7. Kontrola zakresów współrzędnych i obszaru opracowania (bounding box).
  8. Kontrola indeksów przestrzennych (`GIST`) w migracjach PostGIS.
  9. Dla rastrów (`rasterio`): kontrola `NoData`, rozdzielczości, CRS i wyrównania siatki.
  10. Testy brzegowe dla buforowania, przecięć, poligonów z dziurami i samoprzecięć.

---

### 5.2. Profil B — Rust *(Priorytet #2)*

- **Tier 0 (`PostToolUse`):** `rustfmt --check` (błyskawiczne sprawdzenie formatowania pliku).
- **Tier 1 (`Stop` / `pre-commit`):**
  - `cargo clippy --all-targets` z wybranymi regułami jako `deny` (m.in. zakaz nieuzasadnionego `unwrap()`/`expect()` w kodzie produkcyjnym, wymóg komentarza `// SAFETY:` nad każdym blokiem `unsafe`, stopniowe włączanie grupy `pedantic`),
  - `cargo nextest run` (szybszy i bardziej deterministyczny runner testów).
- **Tier 2 (CI):**
  - `cargo deny check` (polityki licencji, źródeł crate'ów, duplikatów i podatności),
  - `cargo audit` (advisories RustSec),
  - `cargo-machete` (wykrywanie nieużywanych zależności dopisanych przez agenta),
  - opcjonalnie `proptest` (property-based testing — odpowiednik Hypothesis).

---

### 5.3. Profil C — Webdev: HTML, CSS, JavaScript, TypeScript + rekomendowane *(Priorytet #3)*

- **Tier 0 (`PostToolUse`, < 300 ms):**
  - **Biome** (ultraszybki formatter + bazowy lint dla JS/TS/JSX/TSX/JSON/CSS w jednym narzędziu) *lub* **Oxlint** + Prettier.
- **Tier 1 (`Stop` / `pre-commit`):**
  - `tsc --noEmit` z TypeScript `strict: true`, `noUncheckedIndexedAccess: true`,
  - **ESLint + `typescript-eslint` (type-aware rules):** `no-floating-promises`, `no-misused-promises`, `no-explicit-any`, `strict-boolean-expressions`, `no-unnecessary-type-assertion`, `curly`,
  - **Stylelint** (CSS/SCSS/Tailwind — spójność stylów i zakaz błędnych właściwości),
  - **Markuplint** (lub **HTMLHint**) — walidacja semantyki HTML i podstawowej dostępności (brak `alt`, zła hierarchia nagłówków, niepoprawne atrybuty ARIA),
  - **Vitest** (szybkie testy jednostkowe i komponentowe),
  - **knip** (wykrywanie nieużywanych plików, eksportów i zależności — eliminuje „AI slop”),
  - **dependency-cruiser** (kontrola cyklicznych importów i granic warstw UI ↔ domena ↔ infrastruktura).
- **Tier 2 (CI):**
  - **Playwright** (testy E2E) + **`@axe-core/playwright`** (automatyczne testy dostępności WCAG),
  - **Trivy** (skan zależności npm/pnpm/bun),
  - opcjonalnie kontrola rozmiaru bundle'a i **Lighthouse CI** (wydajność / SEO / a11y).

---

### 5.4. Profil D — Kotlin + Gradle (Android / Mobile) + rekomendowane *(Priorytet #4)*

- **Tier 0 (`PostToolUse`):**
  - **ktlint** (lub `ktfmt`) na zmienionym pliku `.kt` / `.kts`.
- **Tier 1 (`Stop` / `pre-commit`):**
  - **detekt** (złożoność cyklomatyczna, `TooGenericExceptionCaught`, `MagicNumber`, `LongMethod`, reguły coroutines/Compose),
  - szybkie testy jednostkowe JVM (`./gradlew testDebugUnitTest` z JUnit 5 + **MockK** + **Turbine** do testowania Kotlin `Flow`),
  - **Konsist** — nowoczesny linter/tester architektury natywny dla Kotlina (weryfikuje granice MVVM/Clean Architecture, czystość domeny, konwencje nazewnicze).
- **Tier 2 (CI):**
  - `./gradlew check` jako wspólna brama,
  - **Android Lint** (`./gradlew lintDebug` z wybranymi regułami jako `error` — wycieki `Context`, brakujące uprawnienia, bezpieczeństwo `WebView`/`Intent`, błędy Jetpack Compose, a11y),
  - testy UI / snapshoty (**Paparazzi** lub **Roborazzi** — szybkie testy screenshotowe Compose bez emulatora + testy instrumentacyjne tam, gdzie konieczne),
  - **Gradle Dependency Verification** (weryfikacja sum kontrolnych artefaktów przeciw atakom supply-chain) + **Trivy** na lockfile'ach Gradle.

---

### 5.5. Profile przekrojowe — Shell/Docker, AI Harness, SQL/PostGIS, IaC/DevOps i Docs/i18n

Dopinane automatycznie tam, gdzie występują odpowiednie pliki:
- **`docker-shell` (Windows / Docker / WSL / Higiena Kodu AI):**
  - **PowerShell (`.ps1`):** `PSScriptAnalyzer` (`AvoidUsingPlainTextForPassword`, `UsePSCredentialType`, `AvoidUsingInvokeExpression`, `AvoidUsingConvertToSecureStringWithPlainText`).
  - **Bash / Shell (`.sh`, WSL):** `ShellCheck` (ze szczególnym rygorem na `SC2086`, `SC2046`, zakaz `eval`).
  - **Docker (`Dockerfile`, `docker-compose.yml`):** `Hadolint` + `Trivy config/image` (brak `latest`, brak uruchamiania jako `root`, brak sekretów w `ENV`/`ARG`).
  - **Higiena kodu generowanego przez AI:** `jscpd` (kontrola progu kopiuj-wklej w diffie) + limit rozmiaru diffu (*scope guard*).
- **`ai-harness` (Bezpieczeństwo Harnessu Agenta i Promptów):**
  - Czysto pythonowy audyt w Tier 0 / 1 / 2 obejmujący `AGENTS.md`, `GEMINI.md`, `CLAUDE.md`, `.agents/`, `.codex/`, `.claude/` oraz pliki JSON MCP (`.mcp.json`, `mcp.json`).
  - Wykrywa ukryte znaki Unicode / bidi (`HARNESS-INJ-001`), pośrednie wstrzyknięcia promptów i eksfiltrację sekretów (`HARNESS-INJ-002`), błędy schematów JSON hooków/MCP (`HARNESS-SCHEMA-001`–`003`) oraz nadmierny rozmiar kontekstu (`HARNESS-CTX-001`).
- **`sql-db` (SQL, PostgreSQL i PostGIS):**
  - **Tier 0 / 1 / 2:** `sqlfluff` (`--dialect postgres`), bezpieczne migracje PostgreSQL (`squawk`) oraz wbudowane strażniki offline dla brakujących indeksów przestrzennych PostGIS `GIST`/`SPGIST` (`SQL-GIS-001`) i blokujących migracji (`SQL-MIG-001` — m.in. `CREATE INDEX` bez `CONCURRENTLY`, `DROP COLUMN`, `ALTER COLUMN TYPE`, `ADD COLUMN ... NOT NULL` bez `DEFAULT`).
- **`iac-devops` (IaC, GitHub Actions i DevOps):**
  - **Tier 0 / 1:** Wbudowany strażnik wstrzykiwania skryptów w GitHub Actions (`IAC-GHA-001` dla niezaufanej interpolacji `${{ github.event.* }}` w `run:`) oraz ostrzeżenie dla `permissions: write-all` (`IAC-GHA-002`), `actionlint`, `yamllint` i `tflint` (Terraform/OpenTofu).
  - **Tier 2 (CI):** Dodaje `trivy config` do wykrywania błędnych konfiguracji IaC (`IAC-TRIVY-001`).
- **`docs-i18n` (Jakość Dokumentacji, Linki i Spójność i18n):**
  - **Tier 0 / 1 / 2:** `markdownlint-cli2` / `markdownlint` (`DOCS-MD-001`), sprawdzanie uszkodzonych linków `lychee` (`--offline` w Tier 1, pełne URL-e zewnętrzne w Tier 2, `DOCS-LINK-001`) oraz wbudowane przypomnienia o spójności tłumaczeń wielojęzycznych (`DOCS-I18N-001` dla rodzin plików takich jak `README.{pl,pt-BR}.md` czy `docs/*.{en,pl,pt-BR}.md`).

---

## 6. Centralna Polityka (`AGENT_POLICY.yaml`) — Schemat v2

Polityka w projekcie jest wersjonowana w Git, chroniona przez `Protected Paths` i dziedziczy po prywatnym hubie:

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
  secrets_scan: required          # Gitleaks + redakcja logów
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
    reason: "Asercje pytest są wymagane w plikach testowych"
    expires_at: null              # null tylko dla stałych reguł ścieżek testowych
  - rule_id: "PYRIGHT-STRICT"
    path: "src/legacy_loader.py"
    owner: "maintainer"
    reason: "Dług techniczny przed refaktoryzacją modułu ETL"
    expires_at: "2027-03-01"      # Po tej dacie wyjątek wygasa i staje się ERROR
```

---

## 7. Raportowanie, Telemetria i Analiza Pracy Agentów

System rozdziela **komunikację z agentem** od **raportowania inżynierskiego i audytu**.

### 7.1. Format dla agenta (Token-Efficient Feedback)
Zamiast zrzucać agentowi kilkaset linii surowego wyjścia lintera:
- `aiguard` zwraca **maksymalnie 10 najbardziej krytycznych błędów** (posortowanych: `BLOCKER` → `ERROR` → `WARNING`),
- dołącza licznik prób (`attempt: 2/4`), konkretny `rule_id`, `file:line` oraz jednozdaniowy `fix_hint`,
- przy przekroczeniu limitu zwraca instrukcję `ESCALATE_TO_HUMAN`.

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

### 7.2. Format dla CI i analiza wdrożeń pracy agentów
1. **SARIF 2.1.0** — standardowy artefakt CI (natywna integracja z GitHub Code Scanning i IDE).
2. **Agent Telemetry Log (`.aiguard/telemetry.jsonl`)** — każda interwencja hooka/bramki zapisuje ustrukturyzowany wpis (z zredagowanymi sekretami):
   - agent (`antigravity` / `codex` / `claude-code`), projekt, profil, tier, czas wykonania,
   - czy nastąpiła pętla naprawcza i ile prób wymagała,
   - lista złamanych reguł i zablokowanych komend / prób obejścia (`tampering_attempts`),
   - metryki higieny diffu.
3. **Komenda `aiguard report`** — generuje czytelne podsumowanie Markdown:
   - *First-pass rate* (% zmian przechodzących bez poprawek),
   - *Top naruszane reguły* (konkretny sygnał, co dopisać do `AGENTS.md` lub poprawić w architekturze projektu),
   - *Escalation & Tampering rate*.
4. **Opcjonalny krok Cross-Check (Analiza logiczna wdrożenia):**
   - Dla większych PR-ów / zmian krytycznych: niezależny prompt/subagent recenzujący diff pod kątem zgodności z wymaganiami biznesowymi i przypadków brzegowych.

---

## 8. Roadmap Wdrożenia

- **Etap 0 — Fundament repozytorium prywatnego:** ✅ Zrealizowane (`agent-quality-framework`, `bootstrap.ps1`, `bootstrap.sh`, `mise.toml`, `aiguard` CLI).
- **Etap 1 — MVP End-to-End (Python + GIS + Antigravity/Codex/Claude + CI):** ✅ Zrealizowane i przetestowane (strażnicy, adaptery, Tier 0/1/2, AST GIS, reguły Semgrep, SARIF, telemetria, 10/10 testów).
- **Etap 2 — Profil Rust + pełny GIS + testy na żywo z Claude Code:** w kolejce (`rustfmt`, `clippy`, `nextest`, `cargo-deny`, `cargo-audit`, `Pandera`, `SQLFluff`/`pgTAP`).
- **Etap 3 — Profil Webdev (HTML, CSS, JS, TS):** w kolejce (`Biome`, `tsc`, `ESLint`, `Stylelint`, `Markuplint`, `Vitest`, `knip`, `dependency-cruiser`, `Playwright + axe-core`).
- **Etap 4 — Profil Kotlin + Gradle (Android) + Zaawansowana Analityka:** w kolejce (`ktlint`, `detekt`, `Konsist`, `Android Lint`, `Paparazzi/Roborazzi`, porównywarka agentów w `aiguard report`, Cross-Check Review).

---

## 9. Zasady niepodlegające negocjacji

1. Agent nie może samodzielnie modyfikować polityki, konfiguracji CI, hooków ani reguł bezpieczeństwa (**Protected Paths**).
2. Agent nie może wyciszać linterów ani usuwać testów, aby uzyskać `PASS` (**Diff Ratchet Guard**).
3. Licznik prób pętli naprawczej jest pilnowany deterministycznie poza kontekstem agenta (**Loop Guard**).
4. Agent nie może uznać zadania za zakończone bez przejścia bramki Tier 1 (`Stop` hook / `pre-commit`).
5. CI niezależnie weryfikuje rezultat pracy agenta w trybie **fail-closed** z pinowanymi wersjami narzędzi.
6. Operacje destrukcyjne, sieciowe oraz dodawanie nowych zależności wysokiego ryzyka wymagają autoryzacji.
7. Wyjątki od reguł muszą być jawne, przypisane do właściciela, uzasadnione i posiadać datę wygaśnięcia.
8. Sekrety nie mogą trafiać ani do repozytorium, ani do logów/telemetrii agenta.
9. Wyniki kontroli muszą być odtwarzalne między Windowsem, WSL, Dockerem i CI.
10. Poprawność składniowa i zielone linty nie zastępują poprawności funkcjonalnej i testów.

---

## 10. Konwencja zespołu trójjęzycznego i historia zmian (`v2.1.0`)

- **Współpraca w zespole EN / PL / PT-BR:**
  - Wszystkie pliki dokumentacji `.md` utrzymywane są równolegle w 3 językach: **English** (`README.md`, `*.en.md`), **Polski** (`README.pl.md`, `*.pl.md`), **Português (BR)** (`README.pt-BR.md`, `*.pt-BR.md`).
  - Kod, komunikaty błędów CLI (`aiguard`), identyfikatory reguł (`GIS-AST-002`, `RATCHET-SUP-001`) oraz klucze YAML pozostają w języku angielskim jako wspólny kontrakt techniczny zespołu i agentów AI.
- **Zmiany w `v2.1.0` (2026-12-12):**
  - Dodano pełną dokumentację trójjęzyczną (`EN`, `PL`, `PT-BR`) z nawigacją językową i indeksem w [docs/README.md](README.md).
  - Zsynchronizowano drzewo katalogów i status roadmapy z wdrożonym MVP CLI `aiguard`.

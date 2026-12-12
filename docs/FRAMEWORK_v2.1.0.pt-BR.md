> 🌐 **Language / Język / Idioma:** [English](FRAMEWORK_v2.1.0.en.md) | [Polski](FRAMEWORK_v2.1.0.pl.md) | **Português (BR)**  
> ⬅️ [Voltar para o README (PT-BR)](../README.pt-BR.md)

# Universal AI Agent Quality & Security Framework (`v2.1.0`)

> **Versão:** 2.1.0  
> **Data:** 2026-12-12  
> **Status:** MVP implementado (Etapas 0–1 concluídas), documentação trilíngue (`EN` / `PL` / `PT-BR`)  
> **Ambiente-alvo:** Windows (principal) + Docker / WSL + Linux CI  
> **Agentes suportados:** Antigravity, OpenAI Codex CLI, Claude Code (e futuros agentes via padrão Adapter)

---

## 1. Objetivo, Filosofia e Princípios Orientadores

O objetivo deste projeto é construir um **sistema portátil e independente de fornecedor para impor qualidade de código, segurança, arquitetura e observabilidade do trabalho de agentes de IA**, mantido em **um único repositório privado (Policy & Harness Hub)** e fácil de implantar em qualquer máquina ou projeto.

### Princípios Fundamentais
1. **Determinismo acima de prompts flexíveis:** `AGENTS.md` / `GEMINI.md` / `CLAUDE.md` servem para fornecer contexto, nunca como única linha de defesa. As regras devem ser aplicadas automaticamente por hooks, CLI e CI.
2. **Zero-Trust em relação ao agente:** Um agente de IA não é um executor confiável — ele pode alucinar pacotes, contornar testes, adicionar `# noqa` ou enfraquecer configurações de linter para obter `PASS`. O sistema deve impedir ativamente qualquer tentativa de burla (**Anti-Tampering & Ratcheting**).
3. **Passar nos linters ≠ código correto:** A análise estática deve sempre ser combinada com testes, varredura de segurança, validação arquitetural e (para mudanças de alto risco) revisão lógica independente.
4. **Portabilidade e determinismo entre ambientes:** Todas as ferramentas e hooks devem operar de forma consistente no **Windows (PowerShell)**, **WSL**, **Docker** e **Linux CI** — sem scripts dependentes exclusivamente de Bash e com versões de ferramentas fixadas.
5. **Observabilidade do trabalho dos agentes:** O sistema audita não apenas o código gerado, mas também o **comportamento do agente** (número de ciclos de correção, regras mais violadas, tentativas de burlar proteções, tamanho e higiene dos diffs).

---

## 2. Arquitetura do Repositório Privado (“Policy & Harness Hub”)

Para centralizar todas as regras em um repositório privado e replicá-las facilmente entre estações de trabalho e projetos, o sistema adota o modelo **Central Hub + Thin Project Attachment**.

### 2.1. Estrutura do Repositório Privado (`agent-quality-framework`)

```text
agent-quality-framework/
├── README.md                         # Visão geral do projeto (EN — padrão do GitHub)
├── README.pl.md                      # Visão geral do projeto (PL)
├── README.pt-BR.md                   # Visão geral do projeto (PT-BR)
├── mise.toml                         # Versões fixadas de ferramentas (Windows / WSL / CI)
├── bootstrap/
│   ├── bootstrap.ps1                 # Instalação em novo Windows (AIGUARD_HUB_DIR, aiguard, winget)
│   └── bootstrap.sh                  # Instalação em WSL / Linux / contêiner Docker
├── cli/                              # Motor CLI compartilhado: `aiguard` (Python 3.11+ / uv)
│   ├── pyproject.toml
│   ├── src/aiguard/
│   │   ├── main.py                   # Comandos: doctor, init, sync, hook, check, report
│   │   ├── hub.py                    # Localização do hub e carregamento seguro de YAML
│   │   ├── models.py                 # Modelos Finding, Severity, CheckResult, EffectivePolicy
│   │   ├── policy.py                 # Carregador e mesclador de políticas em 3 camadas
│   │   ├── scaffolder.py             # Geração de configurações nos projetos (`init`, `sync`, `doctor`)
│   │   ├── state.py                  # Contador determinístico de ciclos de reparo (.aiguard/state.json)
│   │   ├── guards/
│   │   │   ├── protected_paths.py    # Bloqueia edição de arquivos de política/CI/hooks
│   │   │   ├── command_guard.py      # Controle de comandos shell de alto risco
│   │   │   ├── ratchet_guard.py      # Detecta novos #noqa, @ts-ignore e exclusão de testes
│   │   │   ├── secret_redactor.py    # Scanner rápido de segredos Tier 0 + redação em logs/stdout
│   │   │   └── dependency_guard.py   # Sinaliza novos pacotes adicionados (anti-slopsquatting)
│   │   ├── adapters/
│   │   │   └── dispatcher.py         # Tradutores de protocolo: Antigravity, Codex CLI, Claude Code
│   │   ├── runners/
│   │   │   ├── common.py             # Auxiliares multiplataforma de subprocesso e Git diff
│   │   │   ├── engine.py             # Motor de execução Tier 0 / Tier 1 / Tier 2
│   │   │   └── gis_runner.py         # Guardião estático AST rápido para invariantes GIS
│   │   └── telemetry/
│   │       ├── formatter.py          # Formatadores agent (compacto), JSON e SARIF 2.1.0
│   │       ├── logger.py             # Registro JSONL com redação (.aiguard/telemetry.jsonl)
│   │       └── report.py             # Gerador de relatório Markdown (`aiguard report`)
│   └── tests/
│       └── test_aiguard.py           # Testes unitários e de integração dos guardiões e adaptadores
├── policies/
│   ├── global.non_negotiable.yaml    # Limites globais rígidos que projetos não podem enfraquecer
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
├── rulesets/                         # Presets reutilizáveis e regras customizadas
│   ├── ruff/base.toml
│   ├── gitleaks/gitleaks.toml
│   └── semgrep/
│       ├── security-common.yaml
│       └── gis-invariants.yaml       # Regras estáticas GIS (ex.: buffer em EPSG:4326)
└── docs/                             # Documentação trilíngue (v2.1.0)
    ├── README.md
    ├── FRAMEWORK_v2.1.0.en.md
    ├── FRAMEWORK_v2.1.0.pl.md
    └── FRAMEWORK_v2.1.0.pt-BR.md
```

### 2.2. Modelo de Herança de Políticas em 3 Camadas

| Camada | Origem | O que pode fazer |
| :--- | :--- | :--- |
| **1. Global (Inegociável)** | Hub privado (`global.non_negotiable.yaml`) | Define limites rígidos de segurança (proibição de segredos, caminhos protegidos, proibição de excluir testes). **Projetos não podem desabilitar estas regras.** |
| **2. Perfis por Stack** | Hub privado (`profiles/*.yaml`) | Módulos componíveis (ex.: `profiles: [python, python-gis, docker-shell]`). Seleciona linters, type-checkers, testes e regras arquiteturais. |
| **3. Projeto (`AGENT_POLICY.yaml`)** | Repositório de destino | Pode **endurecer** regras, escolher o nível de rigor (`baseline` / `strict`) e declarar **exceções auditáveis com data de expiração** (`owner`, `reason`, `expires_at`). |

### 2.3. Configuração em uma Nova Máquina e Integração em Projetos

**Em uma nova estação de trabalho (Windows ou WSL):**
```powershell
git clone <url-do-seu-hub-privado> $env:USERPROFILE\.aiguard-hub
& "$env:USERPROFILE\.aiguard-hub\bootstrap\bootstrap.ps1"
aiguard doctor   # Verifica presença e versões das ferramentas (uv, ruff, gitleaks, trivy, lefthook...)
```

**Em qualquer projeto de destino:**
```powershell
aiguard init --profiles python,python-gis --agents antigravity,codex,claude-code
```
O comando gera apenas arquivos leves de configuração (`AGENT_POLICY.yaml` com `hub_version` fixada, `lefthook.yml`, configurações de hooks dos agentes escolhidos e workflow de CI). Para atualizar as regras a partir do hub, basta executar `aiguard sync`.

**Determinismo de versões das ferramentas:**
- Versões fixadas via `mise.toml` (ou lockfiles `uv` para Python) no repositório hub.
- Imagem Docker opcional leve (`aiguard-runner`) garantindo 100% de paridade entre verificações locais (WSL/Docker) e CI.

---

## 3. Arquitetura de Controle: 3 Níveis de Velocidade + Adaptadores Leves

Em vez de rodar verificações pesadas após cada edição de arquivo (o que quebra refatorações multiarquivo e desperdiça tokens), os controles são divididos em **3 níveis (Tiers) de velocidade**:

| Tier | Gatilho | Orçamento de Tempo | Escopo das Verificações |
| :--- | :--- | :--- | :--- |
| **Tier 0 (Fast Guard)** | `PreToolUse` + `PostToolUse` | `< 500 ms` | Bloqueio de comandos perigosos e caminhos protegidos (`PreToolUse`); lint/formatação rápida por arquivo + varredura de segredos (`PostToolUse`). |
| **Tier 1 (Turn Gate)** | `Stop` / `PostInvocation` + `pre-commit` | `2 – 30 s` | Verificação de tipos (`pyright`/`tsc`/`cargo check`), testes unitários afetados (*affected tests*), regras de arquitetura, **Diff Ratchet Guard**, contador de ciclos de reparo. |
| **Tier 2 (Release Gate)** | `pre-push` + **CI** independente | `1 – 10 min` | Suíte completa de testes (unitários + integração + E2E), SAST (`Semgrep`), SCA/IaC/contêineres (`Trivy`), `Gitleaks` completo, testes avançados (`Hypothesis`, `mutmut`, `Playwright`), relatório **SARIF**. |

### 3.1. Adaptadores Leves para os 3 Agentes Suportados

Todos os ambientes chamam exatamente a mesma CLI (`aiguard hook --agent <nome> --event <evento>`), e a camada de adaptador traduz o protocolo JSON `stdin`/`stdout` de cada agente:

| Agente | Arquivo de Configuração | Detalhes do Protocolo (tratados pelo adaptador `aiguard`) |
| :--- | :--- | :--- |
| **Antigravity** | `.agents/hooks.json` (projeto) ou `~/.gemini/config/hooks.json` (global) | `protojson` estrito (camelCase). `PreToolUse` em `run_command\|edit_file\|write_file` retorna `{"decision":"deny","reason":"..."}` (exit `0`). **Detalhe importante:** `PostToolUse` não possui campo `additionalContext` — o feedback dos Tiers 0/1 é entregue via `PostInvocation` (`injectSteps`) e `Stop` (`{"decision":"continue","reason":"..."}` respeitando `continuationActive`). Hooks locais operam em *fail-open* se o script falhar, portanto o CI segue obrigatório em *fail-closed*. |
| **OpenAI Codex CLI** | `.codex/hooks.json` (projeto, requer *trust*) ou `%USERPROFILE%\.codex\hooks.json` | Matchers para `Bash`, `apply_patch`. `PreToolUse` bloqueia com código de saída `2` + JSON; `PostToolUse` executa Tier 0; `Stop` retorna JSON (`continue`/`stopReason`) quando o Tier 1 falha. |
| **Claude Code** | `.claude/settings.json` (projeto) ou `~/.claude/settings.json` | Matchers para `Bash`, `Edit\|Write`. `PreToolUse` retorna `permissionDecision: "deny"`, `PostToolUse` injeta `additionalContext`, `Stop` bloqueia a conclusão do turno até o Tier 1 passar. |
| **Git (local)** | `lefthook.yml` | Binário nativo **Lefthook** (idêntico no Windows/WSL/Linux) executando `aiguard check --tier 1` no `pre-commit` e `aiguard check --tier 2` no `pre-push`. |
| **CI / Release Gate** | `.github/workflows/aiguard.yml` (ou GitLab CI) | Validação independente com `aiguard check --tier 2 --format sarif`. Opera em modo **fail-closed**, independentemente dos hooks locais. |

> **Tecnologia do núcleo CLI (`aiguard`):** O MVP utiliza **Python 3.11+ empacotado com `uv`/`pip`** (evolução rápida, suporte nativo a YAML/JSON/AST/GIS e comportamento uniforme no Windows, WSL e Docker). Graças à fronteira limpa da CLI, caminhos críticos podem ser migrados no futuro para um binário único em **Rust** sem alterar nenhum adaptador ou política.

---

## 4. Anti-Tampering, Ratcheting e Segurança Específica para Agentes

### 4.1. Impedindo que Agentes Contornem as Barreiras
1. **Protected Paths (`PreToolUse`):** O agente não pode editar arquivos de governança ou segurança:
   - `AGENT_POLICY.yaml`, `.agents/hooks.json`, `.codex/hooks.json`, `.claude/settings.json`,
   - `lefthook.yml`, `.gitleaks.toml`, `.github/workflows/*`,
   - configurações de linter protegidas pelo perfil.
   - Alterações exigem edição humana direta ou `AIGUARD_MAINTENANCE=1` definido fora da sessão do agente.
2. **Diff Ratchet Guard (`Stop` / `pre-commit` / CI):** Analisa adições e remoções no `git diff`:
   - Bloqueia novas diretivas de supressão sem exceção ativa em `AGENT_POLICY.yaml -> exceptions`:
     `# noqa`, `# type: ignore`, `# pyright: ignore`, `@ts-ignore`, `@ts-expect-error`, `eslint-disable`, `biome-ignore`, `#[allow(`, `@Suppress(`, `pytest.mark.skip`, `.skip(`, `#[ignore]`.
   - Bloqueia a exclusão líquida de testes existentes.
3. **Contador Determinístico de Ciclos de Reparo:**
   - Estado mantido pelo `aiguard` em `.aiguard/state.json` (fora da janela de contexto do LLM).
   - Limite padrão: **máximo de 4 tentativas automáticas de reparo** por sessão.
   - Ao exceder o limite, o `aiguard` emite `ESCALATE_TO_HUMAN` e encerra novas tentativas automáticas para que o agente apresente o diagnóstico ao humano sem desperdiçar tokens.

### 4.2. Segurança de Código, Comandos e Ameaças de IA
- **Controle de Comandos e Isolamento de Ambiente:**
  - `PreToolUse` bloqueia exclusões destrutivas fora do workspace, leitura/exfiltração de `.env`/segredos, escalação de privilégios, `git push --force`, `git commit --no-verify` e execução remota encadeada (`curl | sh`, `irm | iex`).
  - Isolamento real de processo: sandbox nativo do agente no Windows e contêineres **Docker / WSL** com rede restrita e montagem apenas do workspace para tarefas de maior risco.
- **Varredura AppSec (sem ferramentas redundantes):**
  - **Gitleaks** — detecção de segredos no repositório e diffs.
  - **Secret Redactor (integrado ao `aiguard`)** — mascara padrões de tokens/chaves nas saídas de hooks e logs de telemetria.
  - **Semgrep** — SAST (SQLi, XSS, desserialização insegura, command injection) + regras de domínio customizadas (ex.: GIS).
  - **Trivy** — scanner unificado para dependências (SCA), imagens Docker e IaC (evitando duplicação com OSV-Scanner no início; OSV-Scanner fica como alternativa leve offline).
  - **CodeQL** — opcional no CI para repositórios maiores ou críticos.
- **Ameaças Específicas de Agentes de IA:**
  - **Dependency / Slopsquatting Gate:** sinaliza novos pacotes adicionados em `pyproject.toml`, `Cargo.toml`, `package.json` e `build.gradle.kts`, exigindo confirmação humana e verificação de procedência antes da instalação.
  - **Auditoria de Harness e Prompt Injection:** verifica `AGENTS.md`, `GEMINI.md`, `CLAUDE.md` e configurações MCP contra regras conflitantes ou instruções injetadas.

---

## 5. Perfis Tecnológicos (Ordem de Prioridade)

### 5.1. Perfil A — Python e Python + GIS *(Prioridade #1 — MVP)*

**Python Core:**
- **Tier 0 (`PostToolUse`):** `ruff check` (`E, F, I, B, C4, UP, SIM, S, RUF, ASYNC, DTZ, LOG, PERF, PT`; opcionais `ANN`, `E501`) + `ruff format --check`. *(As regras `S` do Ruff cobrem a maioria dos alertas do Bandit, evitando duplicidade.)*
- **Tier 1 (`Stop` / `pre-commit`):**
  - `basedpyright` ou `pyright` (adoção gradual até `strict`),
  - `pytest` (testes rápidos dos módulos afetados via `pytest-testmon` ou caminhos do diff),
  - `import-linter` (fronteiras de camadas e imports proibidos),
  - `vulture` (detecção de código morto deixado por agentes).
- **Tier 2 (CI):** `pytest --cov` completo, `Semgrep`, `Trivy`, `Gitleaks`; conforme o projeto: `Hypothesis` (property-based), `Schemathesis` (OpenAPI), `mutmut` (mutation testing em lógica crítica).

**Extensão `python-gis` (Invariantes Espaciais):**
- **Regras Estáticas GIS (guardião AST no `aiguard` + regras `Semgrep`):**
  - Detecta chamadas `.buffer()`, `.area`, `.length`, `.distance()` em camadas com CRS geográfico (ex.: `EPSG:4326` — erro clássico de LLMs que gera buffers em graus em vez de metros).
  - Exige `crs=` explícito ao construir `GeoDataFrame` e alerta sobre exportações `.to_file()` sem validação visível de geometria/CRS.
- **Validação de Dados e Esquemas:** `Pandera` (contratos de colunas e tipos), `GeoPandas` + `Shapely` (invariantes em testes e camada de I/O), `SQLFluff` + `pgTAP` para PostgreSQL/PostGIS.
- **10 Invariantes Obrigatórios de GIS:**
  1. CRS explícito em toda camada espacial.
  2. Proibição de misturar CRSs diferentes implicitamente.
  3. Apenas transformações explícitas de CRS.
  4. Validação de geometrias antes de gravar (`is_valid` completo em testes/ETL, controlado em caminhos críticos; verificar o tipo de geometria após `make_valid` para evitar `GeometryCollection` inesperadas).
  5. Verificação de geometrias `NULL` e vazias.
  6. Unidades de medida explícitas (metros vs graus).
  7. Validação de faixas de coordenadas e área de estudo (bounding box).
  8. Verificação de índices espaciais (`GIST`) em migrações PostGIS.
  9. Para rasters (`rasterio`): controle de `NoData`, resolução, CRS e alinhamento da grade.
  10. Testes de casos extremos para buffers, interseções, polígonos com buracos e autointerseções.

---

### 5.2. Perfil B — Rust *(Prioridade #2)*

- **Tier 0 (`PostToolUse`):** `rustfmt --check` (verificação instantânea de formatação).
- **Tier 1 (`Stop` / `pre-commit`):**
  - `cargo clippy --all-targets` com regras selecionadas em `deny` (proibição de `unwrap()`/`expect()` sem justificativa em produção, comentário `// SAFETY:` obrigatório em todo bloco `unsafe`, adoção gradual de `pedantic`),
  - `cargo nextest run` (executor de testes mais rápido e determinístico).
- **Tier 2 (CI):**
  - `cargo deny check` (licenças, origens de crates, duplicatas e vulnerabilidades),
  - `cargo audit` (alertas RustSec),
  - `cargo-machete` (dependências não utilizadas adicionadas por agentes),
  - `proptest` opcional (property-based testing — equivalente ao Hypothesis em Rust).

---

### 5.3. Perfil C — Webdev: HTML, CSS, JavaScript, TypeScript + Recomendados *(Prioridade #3)*

- **Tier 0 (`PostToolUse`, < 300 ms):**
  - **Biome** (formatador + linter base ultrarrápido unificado para JS/TS/JSX/TSX/JSON/CSS) *ou* **Oxlint** + Prettier.
- **Tier 1 (`Stop` / `pre-commit`):**
  - `tsc --noEmit` com TypeScript `strict: true`, `noUncheckedIndexedAccess: true`,
  - **ESLint + `typescript-eslint` (regras com análise de tipos):** `no-floating-promises`, `no-misused-promises`, `no-explicit-any`, `strict-boolean-expressions`, `no-unnecessary-type-assertion`, `curly`,
  - **Stylelint** (consistência de CSS/SCSS/Tailwind e propriedades inválidas),
  - **Markuplint** (ou **HTMLHint**) — semântica HTML e acessibilidade básica (atributos `alt`, hierarquia de títulos, ARIA válido),
  - **Vitest** (testes unitários e de componentes rápidos),
  - **knip** (arquivos, exports e dependências não utilizados — elimina "AI slop"),
  - **dependency-cruiser** (imports circulares e fronteiras entre camadas UI ↔ domínio ↔ infraestrutura).
- **Tier 2 (CI):**
  - **Playwright** (testes E2E) + **`@axe-core/playwright`** (auditoria automática de acessibilidade WCAG),
  - **Trivy** (varredura de dependências npm/pnpm/bun),
  - controle opcional de tamanho de bundle e **Lighthouse CI** (desempenho / SEO / a11y).

---

### 5.4. Perfil D — Kotlin + Gradle (Android / Mobile) + Recomendados *(Prioridade #4)*

- **Tier 0 (`PostToolUse`):**
  - **ktlint** (ou `ktfmt`) no arquivo `.kt` / `.kts` editado.
- **Tier 1 (`Stop` / `pre-commit`):**
  - **detekt** (complexidade ciclomática, `TooGenericExceptionCaught`, `MagicNumber`, `LongMethod`, regras de coroutines/Compose),
  - testes unitários rápidos na JVM (`./gradlew testDebugUnitTest` com JUnit 5 + **MockK** + **Turbine** para Kotlin `Flow`),
  - **Konsist** — linter/testador arquitetural moderno e nativo para Kotlin (valida fronteiras de MVVM/Clean Architecture, pureza de domínio e convenções de nomenclatura).
- **Tier 2 (CI):**
  - `./gradlew check` como porta unificada,
  - **Android Lint** (`./gradlew lintDebug` com regras críticas em `error` — vazamentos de `Context`, permissões, segurança de `WebView`/`Intent`, erros de Jetpack Compose, a11y),
  - testes de UI / snapshot (**Paparazzi** ou **Roborazzi** — testes rápidos de screenshot para Compose sem emulador + testes instrumentados quando necessário),
  - **Gradle Dependency Verification** (verificação de checksums contra ataques de supply-chain) + **Trivy** nos lockfiles do Gradle.

---

### 5.5. Perfis Transversais — Shell/Docker, AI Harness, SQL/PostGIS, IaC/DevOps e Docs/i18n

Ativados automaticamente conforme os arquivos presentes no projeto:
- **`docker-shell` (Windows / Docker / WSL / Higiene de Código IA):**
  - **PowerShell (`.ps1`):** `PSScriptAnalyzer` (`AvoidUsingPlainTextForPassword`, `UsePSCredentialType`, `AvoidUsingInvokeExpression`, `AvoidUsingConvertToSecureStringWithPlainText`).
  - **Bash / Shell (`.sh`, WSL):** `ShellCheck` (rigor em `SC2086`, `SC2046`, proibição de `eval` inseguro).
  - **Docker (`Dockerfile`, `docker-compose.yml`):** `Hadolint` + `Trivy config/image` (sem `:latest`, usuário não-root, sem segredos em `ENV`/`ARG`).
  - **Higiene de Código Gerado por IA:** `jscpd` (limite de duplicação) + alerta de tamanho de diff (*scope guard*).
- **`ai-harness` (Segurança de Harness de Agentes e Prompts):**
  - Auditoria em Python puro nos Tiers 0 / 1 / 2 para `AGENTS.md`, `GEMINI.md`, `CLAUDE.md`, `.agents/`, `.codex/`, `.claude/` e arquivos JSON MCP (`.mcp.json`, `mcp.json`).
  - Detecta caracteres Unicode ocultos / bidi (`HARNESS-INJ-001`), injeção indireta de prompts e exfiltração de segredos (`HARNESS-INJ-002`), esquemas JSON inválidos de hooks/MCP (`HARNESS-SCHEMA-001`–`003`) e arquivos de contexto excessivamente grandes (`HARNESS-CTX-001`).
- **`sql-db` (SQL, PostgreSQL e PostGIS):**
  - **Tier 0 / 1 / 2:** `sqlfluff` (`--dialect postgres`), migrações seguras de PostgreSQL (`squawk`) e guardiões offline integrados para índices espaciais PostGIS `GIST`/`SPGIST` ausentes (`SQL-GIS-001`) e migrações bloqueantes (`SQL-MIG-001` — ex.: `CREATE INDEX` sem `CONCURRENTLY`, `DROP COLUMN`, `ALTER COLUMN TYPE`, `ADD COLUMN ... NOT NULL` sem `DEFAULT`).
- **`iac-devops` (IaC, GitHub Actions e DevOps):**
  - **Tier 0 / 1:** Guardião integrado contra injeção de scripts em GitHub Actions (`IAC-GHA-001` para interpolação não confiável de `${{ github.event.* }}` em `run:`) e alerta para `permissions: write-all` (`IAC-GHA-002`), `actionlint`, `yamllint` e `tflint` (Terraform/OpenTofu).
  - **Tier 2 (CI):** Adiciona `trivy config` para detecção de falhas de configuração em IaC (`IAC-TRIVY-001`).
- **`docs-i18n` (Qualidade de Documentação, Links e Paridade i18n):**
  - **Tier 0 / 1 / 2:** `markdownlint-cli2` / `markdownlint` (`DOCS-MD-001`), verificação de links quebrados com `lychee` (`--offline` no Tier 1, URLs externas completas no Tier 2, `DOCS-LINK-001`) e lembretes integrados de paridade entre traduções multilíngues (`DOCS-I18N-001` para famílias como `README.{pl,pt-BR}.md` ou `docs/*.{en,pl,pt-BR}.md`).

---

## 6. Política Central (`AGENT_POLICY.yaml`) — Esquema v2

Versionada no Git, protegida por `Protected Paths` e herdando do hub privado:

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
  secrets_scan: required          # Gitleaks + redação de logs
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
    reason: "Asserções do pytest são necessárias nos arquivos de teste"
    expires_at: null              # null permitido apenas para regras permanentes de testes
  - rule_id: "PYRIGHT-STRICT"
    path: "src/legacy_loader.py"
    owner: "maintainer"
    reason: "Dívida técnica aguardando refatoração do módulo ETL"
    expires_at: "2027-03-01"      # Torna-se ERROR automaticamente após expirar
```

---

## 7. Relatórios, Telemetria e Análise do Trabalho dos Agentes

O sistema separa o **feedback operacional ao agente** dos **relatórios de auditoria e CI**.

### 7.1. Formato de Feedback ao Agente (Otimizado para Tokens)
Em vez de despejar centenas de linhas brutas de linter na janela de contexto:
- o `aiguard` retorna **no máximo os 10 erros mais críticos** (`BLOCKER` → `ERROR` → `WARNING`),
- inclui o contador de tentativas (`attempt: 2/4`), `rule_id`, `file:line` e um `fix_hint` direto,
- muda para `ESCALATE_TO_HUMAN` ao atingir o limite de tentativas.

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

### 7.2. Relatórios de CI e Observabilidade dos Agentes
1. **SARIF 2.1.0** — artefato padrão de CI (integração nativa com GitHub Code Scanning e IDEs).
2. **Log de Telemetria de Agentes (`.aiguard/telemetry.jsonl`)** — cada execução registra um evento estruturado com segredos redigidos:
   - agente (`antigravity` / `codex` / `claude-code`), projeto, perfil, tier, latência,
   - ciclos de reparo e escalações,
   - regras violadas, comandos bloqueados e tentativas de burla (`tampering_attempt`),
   - métricas de higiene do diff.
3. **Comando `aiguard report`** — gera um resumo em Markdown com KPIs:
   - *First-pass rate* (% de alterações aprovadas sem ciclos de correção),
   - *Regras mais violadas* (sinal prático para melhorar o `AGENTS.md` ou a arquitetura do projeto),
   - *Taxa de escalação e tentativas de burla*.
4. **Etapa Opcional de Cross-Check (Auditoria Lógica):**
   - Para PRs maiores ou alterações críticas: um subagente revisor independente audita o diff exclusivamente quanto aos requisitos de negócio e casos de borda.

---

## 8. Roadmap de Implementação

- **Etapa 0 — Base do Hub Privado:** ✅ Concluída (`agent-quality-framework`, `bootstrap.ps1`, `bootstrap.sh`, `mise.toml`, CLI `aiguard`).
- **Etapa 1 — MVP End-to-End (Python + GIS + Antigravity/Codex/Claude + CI):** ✅ Concluída e testada (guardiões, adaptadores, Tier 0/1/2, AST GIS, regras Semgrep, SARIF, telemetria, 10/10 testes passando).
- **Etapa 2 — Perfil Rust + GIS Completo + Validação ao vivo no Claude Code:** Próxima (`rustfmt`, `clippy`, `nextest`, `cargo-deny`, `cargo-audit`, `Pandera`, `SQLFluff`/`pgTAP`).
- **Etapa 3 — Perfil Webdev (HTML, CSS, JS, TS):** Planejada (`Biome`, `tsc`, `ESLint`, `Stylelint`, `Markuplint`, `Vitest`, `knip`, `dependency-cruiser`, `Playwright + axe-core`).
- **Etapa 4 — Perfil Kotlin + Gradle (Android) + Analytics Avançado:** Planejada (`ktlint`, `detekt`, `Konsist`, `Android Lint`, `Paparazzi/Roborazzi`, comparativo entre agentes no `aiguard report`, Cross-Check Review).

---

## 9. Regras Inegociáveis

1. Agentes não podem modificar políticas, workflows de CI, hooks ou regras de segurança (**Protected Paths**).
2. Agentes não podem adicionar supressões de linter nem excluir testes apenas para obter `PASS` (**Diff Ratchet Guard**).
3. O contador de ciclos de reparo é controlado de forma determinística fora do contexto do LLM (**Loop Guard**).
4. Agentes não podem encerrar uma tarefa sem aprovação do Tier 1 (hook `Stop` / `pre-commit`).
5. O CI valida de forma independente o resultado do agente em modo **fail-closed** com versões fixadas.
6. Operações destrutivas, acesso externo à rede e novas dependências de risco exigem autorização.
7. Exceções de regras devem ser explícitas, possuir responsável, justificativa e data de expiração.
8. Segredos nunca devem entrar no repositório, nas saídas de hooks ou nos logs de telemetria.
9. Os resultados das verificações devem ser reproduzíveis entre Windows, WSL, Docker e CI.
10. Código sintaticamente limpo e linters verdes nunca substituem correção funcional e testes.

---

## 10. Convenção para Equipe Trilíngue e Histórico (`v2.1.0`)

- **Colaboração EN / PL / PT-BR:**
  - Toda a documentação Markdown é mantida em paralelo nos três idiomas: **Inglês** (`README.md`, `*.en.md`), **Polonês** (`README.pl.md`, `*.pl.md`) e **Português Brasileiro** (`README.pt-BR.md`, `*.pt-BR.md`).
  - Código-fonte, mensagens da CLI (`aiguard`), identificadores de regras (`GIS-AST-002`, `RATCHET-SUP-001`) e chaves YAML permanecem em inglês como contrato técnico comum entre a equipe e os agentes de IA.
- **Novidades da `v2.1.0` (2026-12-12):**
  - Adicionada documentação completa trilíngue (`EN`, `PL`, `PT-BR`) com barra de troca de idioma e índice central em [docs/README.md](README.md).
  - Estrutura de diretórios e status do roadmap sincronizados com o MVP implementado da CLI `aiguard`.

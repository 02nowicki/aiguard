> 🌐 **Language / Język / Idioma:** [English](README.md) | [Polski](README.pl.md) | **Português (BR)**  
> **Versão:** `v2.1.0`

# AI Guard (`aiguard`) — Universal AI Agent Quality & Security Framework

Um repositório portátil — pronto para uso como hub público open-source ou fork privado (**Policy & Harness Hub**) — contendo a CLI central `aiguard`, políticas de qualidade e segurança, conjuntos de regras estáticas (incluindo perfil espacial GIS), adaptadores de hooks de ciclo de vida para **Antigravity**, **OpenAI Codex CLI** e **Claude Code**, além de um **CI Release Gate** independente (*fail-closed*).

- Plano completo de arquitetura (`v2.1.0`): [Português (BR)](docs/FRAMEWORK_v2.1.0.pt-BR.md) | [English](docs/FRAMEWORK_v2.1.0.en.md) | [Polski](docs/FRAMEWORK_v2.1.0.pl.md)

---

## Início Rápido em uma Nova Máquina

### Windows (PowerShell)
```powershell
git clone <URL_DO_REPOSITORIO> "$env:USERPROFILE\.aiguard-hub"
& "$env:USERPROFILE\.aiguard-hub\bootstrap\bootstrap.ps1"
aiguard doctor
```

*(Opcional: passe `-InstallOptionalTools` para o `bootstrap.ps1` para instalar `uv`, `ruff`, `lefthook`, `gitleaks` e `trivy` via `winget`.)*

### WSL / Linux / Docker
```bash
git clone <URL_DO_REPOSITORIO> "$HOME/.aiguard-hub"
bash "$HOME/.aiguard-hub/bootstrap/bootstrap.sh"
aiguard doctor
```

---

## Conectando o `aiguard` a um Projeto de Destino

Dentro de qualquer repositório (por exemplo, Python + GIS):
```powershell
aiguard init --profiles python,python-gis --agents antigravity,codex,claude-code
```

Para sincronizar hooks e templates atualizados a partir do hub central sem sobrescrever as exceções do projeto em `AGENT_POLICY.yaml`:
```powershell
aiguard sync
```

---

## Principais Comandos do `aiguard`

| Comando | Finalidade |
| :--- | :--- |
| `aiguard list` *(alias: `stacks`)* | Lista as stacks ativas/detectadas no projeto atual (com sugestões de perfis faltantes) e todas as stacks disponíveis (`--active-only`, `--json`) |
| `aiguard help [tópico\|stack]` | Ajuda guiada para comandos, qualquer stack (`aiguard help rust`, `aiguard help web`) ou como adicionar uma nova linguagem (`aiguard help custom-stack`) |
| `aiguard doctor [--profiles ...\|--all]` | Verifica o caminho do hub e a disponibilidade das ferramentas centrais + ferramentas das stacks ativas do projeto |
| `aiguard init` | Gera `AGENT_POLICY.yaml`, adaptadores leves de hooks para os agentes selecionados, `lefthook.yml` e o workflow de CI do GitHub Actions |
| `aiguard sync` | Atualiza os templates de hooks e Git a partir da versão atual do hub, preservando as exceções definidas em `AGENT_POLICY.yaml` |
| `aiguard check --tier 0\|1\|2` | Executa validações determinísticas de qualidade, segurança e arquitetura para o nível de velocidade escolhido (suporta `--format agent\|json\|sarif`) |
| `aiguard hook --agent <nome> --event <evento>` | Ponto de entrada chamado pelos hooks nativos do Antigravity / Codex / Claude Code (traduz JSON via `stdin`/`stdout`) |
| `aiguard report` | Analisa `.aiguard/telemetry.jsonl` e gera um relatório em Markdown sobre o desempenho dos agentes (*first-pass rate*, regras mais violadas, tentativas de burlar proteções) |

## Stacks Integradas e Personalizadas

Plugins integrados de linguagem e plataforma (6):
- `python` — `ruff` (lint/formatação), `basedpyright`/`pyright`, `pytest`, `import-linter` e `vulture`
- `python-gis` — invariantes espaciais de CRS, guardiões AST para buffers/áreas em WGS84 e verificações PostGIS
- `rust` — `rustfmt`, `cargo clippy`, `cargo nextest`, `cargo-deny`, `cargo-audit` e `cargo-machete`
- `web` — Biome/Oxlint, TypeScript `strict`, ESLint, Stylelint, Markuplint, Vitest, `knip` e Playwright
- `kotlin-android` — `ktlint`, `detekt`, testes arquiteturais Konsist, Android Lint e verificações Gradle
- `docker-shell` — `PSScriptAnalyzer` (PowerShell), `ShellCheck` (Bash/WSL) e `Hadolint` (Dockerfile)

Perfis transversais integrados (4):
- `ai-harness` — audita arquivos de instrução e skills (`AGENTS.md`, `GEMINI.md`, `CLAUDE.md`, `.cursor/rules`, `copilot-instructions.md`, `SKILL.md`), contrabando Unicode/variation-selector, injeção de prompt multilinha e furtiva, segurança de comandos em hooks, segurança de supply-chain MCP (segredos hardcoded, `npx`/`uvx` sem versão fixada, HTTP sem TLS) e higiene de contexto e links quebrados
- `sql-db` — `sqlfluff` (PostgreSQL/PostGIS), migrações seguras com `squawk` e guardiões integrados de índice espacial `GIST` e migrações bloqueantes
- `iac-devops` — guardiões contra injeção de scripts em GitHub Actions, `actionlint`, `yamllint`, `tflint` (Terraform/OpenTofu) e `trivy config`
- `docs-i18n` — `markdownlint`, detecção de links quebrados com `lychee` e lembretes de paridade entre traduções multilíngues (`EN` / `PL` / `PT-BR`, etc.)

Precisa de outra linguagem (Go, PHP, C#, Java, Swift)? Crie um perfil YAML declarativo sem escrever Python em `<projeto>/.aiguard/profiles/<nome>.yaml` ou `policies/profiles/<nome>.yaml` — veja [docs/examples/go.profile.yaml](docs/examples/go.profile.yaml) ou execute `aiguard help custom-stack`.

---

## Estrutura do Repositório

- `bootstrap/` — instaladores de ambiente para Windows (`bootstrap.ps1`) e WSL/Linux/Docker (`bootstrap.sh`)
- `cli/` — pacote Python (`aiguard`) com políticas em 3 camadas, guardiões (*Protected Paths*, *Command Guard*, *Diff Ratchet Guard*, *Loop Guard*, *Secret Redactor*, *Dependency Guard*), adaptadores de agentes e runners
- `policies/` — regras globais inegociáveis (`global.non_negotiable.yaml`) e perfis componíveis por stack (`profiles/*.yaml`)
- `rulesets/` — configurações reutilizáveis de `ruff`, `gitleaks` e regras customizadas de `semgrep` (segurança + invariantes GIS)
- `docs/` — documentação trilíngue de arquitetura e governança (`v2.1.0`: EN / PL / PT-BR)

---

## Convenção para Equipe Trilíngue (`v2.1.0`)

A documentação deste repositório é mantida em três idiomas: **Inglês** (`*.en.md`, padrão em `README.md`), **Polonês** (`*.pl.md`) e **Português Brasileiro** (`*.pt-BR.md`). Qualquer alteração arquitetural ou de política deve manter as três versões sincronizadas.

- Guia de contribuição (PRs): [CONTRIBUTING.md](CONTRIBUTING.md)
- Política de segurança: [SECURITY.md](SECURITY.md)
- Licença: [MIT](LICENSE)

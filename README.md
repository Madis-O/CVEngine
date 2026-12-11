<p align="center">
  <img src="CVEngine_banner.png" alt="CVEngine" width="100%">
</p>

[![CI](https://github.com/Madis-O/CVEngine/actions/workflows/ci.yml/badge.svg)](https://github.com/Madis-O/CVEngine/actions/workflows/ci.yml)

Started as a small CLI tool for sysadmins and homelabbers to check installed packages against known CVEs. It grew into a full repository security auditor: secrets and entropy scanning, stealth/supply-chain and GitHub Actions checks, AI agent and MCP security auditing, cross-file Python and JS/TS taint tracing, web/API auth outlier detection, multi-language static analysis, Kubernetes and Terraform IaC checks, verified ReDoS, sandboxed crash hunting, git history archaeology, and reachability-tagged lockfile CVE lookups. Exports clean Markdown, JSON, SARIF 2.1.0, CycloneDX 1.5 SBOMs, and GHSA/CVE drafts ready for tickets or CI.

Want raw terminal output instead of claims? Check **[PROOF.md](PROOF.md)** for unedited runs (OWASP crAPI, VAmPI, OWASP NodeGoat, Cambridge Trojan Source) and **[benchmarks/README.md](benchmarks/README.md)** for full head-to-head benchmark tables and repro scripts.

## Benchmarks (OWASP BenchmarkPython)

**Read this first:** CVEngine was tuned on the other half of this benchmark (`tune`), the other five tools weren't. It's home turf. The holdout half helps (we never debug on it), but take the gap with that in mind. Only Semgrep's free OSS engine was tested, not Semgrep Pro. And one benchmark isn't the real world, which is why there's a torture corpus below.

All six tools get the same 556 holdout cases and the same scorer (`Youden's J = TPR - FPR`, official OWASP style). Every tool runs on the full repo and gets scored both `strict` (dropping each tool's own low/info notes) and `all` (everything counted). The table shows each tool's best view:

| Tool | Youden | Category avg | Full-repo time | TP / FN / FP / TN |
|---|---|---|---|---|
| **CVEngine 0.4.0** (strict) | **96.9%** | **95.8%** | 7.3s | 201 / 4 / 4 / 347 |
| **CVEngine 0.4.0** (all) | 89.5% | 78.8% | 7.3s | 201 / 4 / 30 / 321 |
| Bearer 2.1.3 | 39.8% | 17.0% | 7.0s | 84 / 121 / 4 / 347 |
| Bandit 1.9.4 (all) | 37.3% | 17.2% | 3.2s | 98 / 107 / 37 / 314 |
| Ruff 0.17.7 (`--select S`) | 34.5% | 23.1% | 0.1s | 90 / 115 / 33 / 318 |
| Semgrep OSS 1.189.0 | 17.3% | 6.9% | 22.6s | 60 / 145 / 42 / 309 |
| CodeQL 2.27.6 (`python-security-extended`) | 3.2% | 7.6% | 48.6s | 44 / 161 / 64 / 287 |

**Torture corpus (not OWASP):** 142 hand-labeled lines of realistic Flask, FastAPI and Django code in [`benchmarks/torture/`](benchmarks/torture/), labels written before the first run. It started at 65.1%. It's at 98.5% now (67 of 68 real bugs, 0 false alarms on 74 safe lines), and I fixed the engine against it, so it's tuned on too. The separate `hard.py` context traps (HTML attributes, `--` argument injection) sit at 50%. Run it yourself: `python benchmarks/run_torture.py`.

Also passes 42/42 on the built-in multi-engine corpus. Those fixtures were written alongside the rules, so treat that as a regression check, not proof.

**Where each tool actually shines (no spin):**
- **CVEngine:** Best on this Python taint suite (100% on 11/14 categories: `codeinj`, `deserialization`, `hash`, `ldapi`, `redirect`, `securecookie`, `sqli`, `trustbound`, `weakrand`, `xpathi`, `xxe`; ties Bearer for lowest FP count at 4/351) and all-in-one repo coverage (secrets, supply-chain/GHA, AI/MCP, verified ReDoS, OSV + EPSS/KEV lockfile reachability, sandboxed fuzzing) with zero external services. Weakest spot here: `cmdi` (66.7%, tied with CodeQL).
- **CodeQL:** Tied CVEngine on `cmdi` (66.7%), and outside this benchmark is still the gold standard for deep semantic taint across compiled languages (C/C++, Java, C#, Go, Swift) and custom graph queries.
- **Bearer:** Tied for lowest false-positive noise of all six tools (4 FPs across 351 safe holdout cases, 100% on `hash` and `weakrand`), and built specifically for PII/privacy data-flow mapping (GDPR/HIPAA).
- **Ruff (`--select S`):** 0.1s Rust speed for instant IDE/pre-commit feedback, still hits 100% on `hash` and `sqli` with zero dataflow.
- **Bandit:** Fast (3.2s), zero-config Python AST smell checker (100% `hash`, 78.3% `weakrand`, 62.5% `deserialization`).
- **Semgrep OSS:** Fast custom YAML rules across 30+ languages (and Semgrep Pro adds cross-file taint that OSS does not include).

Full 14-category breakdown, full 1,230-case numbers, pinned versions, and exact copy-paste commands to rerun it yourself: **[benchmarks/README.md](benchmarks/README.md)**.

## What it does

- **Installed package scanning:** Finds what is installed on your machine (`pip`, `npm`, `apt`, `rpm`), checks it against [OSV.dev](https://osv.dev), scores it with CVSS, and shows the fix version (`• fix:`) when one exists.
- **Project & monorepo dependency scanning + reachability:** Recursively reads lockfiles and manifests across 8 ecosystems (`PyPI`, `npm`, `Packagist/PHP`, `Go`, `crates.io/Rust`, `RubyGems`, `Maven/Gradle`, `NuGet/.NET`), and cross-references your actual imports so vulnerable packages are tagged `[DIRECT: file:line]` vs `[TRANSITIVE]`.
- **AI Agent & MCP auditing:** Catches MCP tool poisoning (Unicode tag smuggling, hidden override + secret-read directives, markdown image exfil), unpinned `npx`/`uvx` MCP server rug-pull configs, unauthenticated `0.0.0.0` MCP servers, MCP tool-handler RCE, and raw LLM outputs flowing into `eval`/`exec`/shell/HTML sinks.
- **Dynamic crash hunting (`hunt`):** Throws deterministic edge-case seeds and Hypothesis fuzzing at Python functions and class methods inside isolated sandboxed subprocesses. Shrinks crashes down to minimal repros, dedupes duplicates, and explains root cause + fix.
- **Full repo audit (`audit`):** Runs secrets + entropy, stealth/supply-chain/GHA checks, AI/MCP security, cross-file Python & JS/TS taint analysis, web/API auth & JWT/CORS/SSRF-token-leak checks, multi-language static rules, Kubernetes & Terraform IaC checks, empirical ReDoS verification, dynamic hunting, git `--diff`/`--history` scanning, and dependency CVE checks in one parallel pass.
- **Exports, baselines & CI gating:** Writes Markdown/JSON reports (`--out`), GHSA/CVE disclosure drafts (`--advisory`), SARIF 2.1.0 (`--sarif`), CycloneDX 1.5 SBOMs with VEX reachability (`--sbom`), supports `--baseline <json>` diffing and inline `cvengine: ignore` comments, and fails CI on a severity threshold (`--fail-on`).
- **Readable on bad monitors:** `--theme dark|light|mono` (and respects `NO_COLOR`) built for glare-heavy SOC screens with >=4.5:1 contrast, bold Critical hits, and `[CRIT]`/`[HIGH]` text tags so color never carries meaning alone.

## Platform & Ecosystem Support

| Target / Ecosystem | Platforms | Status |
|---|---|---|
| `pip` / `npm` (global) | macOS, Linux, Windows | Working (tested in CI on all 3 OSes) |
| `apt` | Ubuntu, Debian | Working |
| `rpm` | Rocky, AlmaLinux | Experimental (written, untested on a live RPM box) |
| Project Folder / Lockfiles | macOS, Linux, Windows | Working. Python (`requirements.txt`, `poetry.lock`, `Pipfile.lock`, `uv.lock`), Node (`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `bun.lock`, `package.json`), .NET (`packages.lock.json`, `*.csproj`), PHP (`composer.lock`, `composer.json`), Go (`go.mod`), Rust (`Cargo.lock`), Ruby (`Gemfile.lock`), Java/Kotlin (`pom.xml`, `build.gradle`, `build.gradle.kts`, `libs.versions.toml`) |
| Static, Taint, Web, AI & IaC Audit | macOS, Linux, Windows | Working. Python & JS/TS (cross-file taint + sinks), Web/API (Express/Fastify/Next.js/FastAPI/Flask/Go/Laravel/Symfony auth outliers, Bearer SSRF token leaks, JWT/CORS/uploads/GraphQL), AI/MCP (tool poisoning, unpinned MCP servers, unauth network MCP, LLM-to-sink RCE), PHP, Go, C/C++, Java, Rust, Docker/Compose, Kubernetes YAML, Terraform `.tf`, GitHub Actions (Zizmor rules), Trojan Source / homoglyphs / supply-chain hooks (+ auto-wraps `opengrep`, `semgrep`, `bandit` if installed) |
| Dynamic Crash Hunt | macOS, Linux, Windows | Working. Python (Hypothesis + stress seeds; POSIX `rlimit` + `firejail`/`docker`/`podman` sandbox) |
| Fedora, Arch / AUR | Linux | Not supported yet (OSV does not cover them) |

## Install

Needs Python 3.9+. Never touches your global Python install.

**With `pipx` or `uv` (one command, no clone needed):**
```bash
pipx install git+https://github.com/Madis-O/CVEngine.git
# or:
uv tool install git+https://github.com/Madis-O/CVEngine.git
```

**Only have Python? Use the built-in isolated installer (macOS, Linux, Windows):**
```bash
git clone https://github.com/Madis-O/CVEngine.git
cd CVEngine
python3 install.py        # Windows: python install.py
```
This creates an isolated venv in `~/.cvengine` (no PEP 668 headaches), precompiles bytecode, and asks if you want to add `cvng` to your user `PATH` automatically (works on Windows, macOS, and Linux; pass `--add-path` or `--no-path` to skip the prompt). Open a fresh terminal and run `cvng`.

**Updating or uninstalling later:**
```bash
cvng update               # pulls latest build from GitHub (works on Windows, macOS, Linux)
cvng update --check       # check latest commit without installing
python3 install.py --uninstall
```

**For development (editable inside your own venv):**
```bash
pip install -e .
```

Optional: if `opengrep`, `semgrep`, or `bandit` are on your `PATH`, `cvng audit` picks them up automatically.

## MCP Server (For AI Agents & Coding Assistants)

CVEngine ships a built-in, zero-dependency **Model Context Protocol (MCP)** STDIO server (`cvng mcp`). Any MCP-compatible agent (Claude Code, Claude Desktop, Cursor, Windsurf, VS Code) can run security checks natively before writing, installing, or committing code.

**Quick setup:**
```bash
# Print ready-to-paste config with your exact local cvng path
cvng mcp --print-config

# Claude Code (one command)
claude mcp add cvengine -- cvng mcp
```

**Cursor (`.cursor/mcp.json`) / Claude Desktop / Windsurf:**
```json
{
  "mcpServers": {
    "cvengine": {
      "command": "cvng",
      "args": ["mcp"]
    }
  }
}
```

**Tools exposed to agents (all `readOnlyHint: true`, STDIO-only, zero network listener, never executes target code):**

| Tool | Inputs | When an agent should call it |
|---|---|---|
| `scan_code` | `code`, `filename` | Right before saving/committing generated code or configs (`route.ts`, `app.py`, `deploy.yaml`, `infra.tf`, `mcp.json`) |
| `audit_repo` | `path`, `diff_ref?`, `check_deps?`, `include_vendored?`, `max_findings?` | Before opening a PR (`diff_ref: "main"`) or when auditing a repo for secrets, taint, auth outliers, MCP poisoning, and IaC bugs |
| `lookup_package` | `name`, `version`, `ecosystem?` | Before running `pip install`, `npm install`, `go get`, or `cargo add` to check live OSV.dev CVEs + fixed version |
| `scan_dependencies` | `path` | To audit lockfiles (`pnpm`, `yarn`, `bun`, `npm`, `uv`, `poetry`, `Cargo`, `Go`, `NuGet`, etc.) with `[DIRECT]` vs `[TRANSITIVE]` reachability |

All outputs return structured JSON with sanitized paths and truncated snippets marked as untrusted data.

## Commands & How Each Mode Works

### 1. Interactive Menu
```bash
cvng
```
(`cvengine` and `python -m cvengine` do the same thing.) Pick **Scan Installed**, **Scan Project Folder**, **Lookup Package**, **Hunt a Repo**, **Full Repo Audit**, **Update CVEngine**, or **Settings** (saved to `~/.cvengine.json`) with arrow keys. Hit `Esc` anytime to go back or quit.

### 2. Check a Single PyPI Package
```bash
cvng django 3.0.0
```
Hits OSV.dev directly for that package + version and prints every advisory ranked by CVSS score.

### 3. Hunt Mode (Sandboxed Dynamic Crash Testing)
```bash
cvng hunt <local-path-or-git-url>
cvng hunt <local-path-or-git-url> --examples 100
```
How it works boiled down:
1. Resolves a local folder or shallow-clones a git URL into temp storage (wiped automatically after, because laptop storage is never enough).
2. Walks `.py` files with Python's AST to find testable public functions and class methods (skips tests, benchmarks, and functions with destructive shell/file side effects).
3. Runs each target inside an isolated subprocess with deterministic parser stress seeds (deep nesting, null bytes, path traversal strings, surrogates, invalid UTF-8) followed by Hypothesis fuzzing.
4. Shrinks failing inputs to minimal repros, dedupes crashes hitting the same `(exception, file, line)`, and maps each hit to a CWE, CVSS 3.1 vector, root cause, and fix hint.

**Sandbox safety:** Because `hunt` imports and runs target code, it uses `firejail`, `docker`, or `podman` (no network, read-only repo mount) plus scrubbed env and POSIX `rlimit` caps. If no sandbox is available, it refuses to run untrusted code on your host. For your own trusted local code, opt in explicitly with `CVENGINE_UNSAFE_HUNT=1 cvng hunt <path>` (PowerShell: `$env:CVENGINE_UNSAFE_HUNT=1; cvng hunt <path>`).

### 4. Full Repo Audit (6-Stage Pipeline)
```bash
cvng audit <local-path-or-git-url>
```
Runs 6 stages in one go:
1. **Secrets & Entropy Scan:** Catches private keys (verifies actual PEM body so bare header strings in code don't spam you), AWS/GitHub/Slack/Stripe/Google/Anthropic/OpenAI/npm/PyPI tokens, JWTs, hardcoded creds, and unknown high-entropy secrets via Shannon entropy. Masks values and skips placeholders.
2. **Stealth, Obfuscation, AI/MCP & Supply-Chain Scan:** Catches hidden stuff normal linters miss: Trojan Source BiDi chars, Unicode tag-character smuggling, zero-width & mixed-script homoglyphs, MCP tool poisoning (`mcp.json`, `.cursor/mcp.json`, `SKILL.md`, `CLAUDE.md`, `.cursorrules`, tool docstrings), unpinned `npx`/`uvx` MCP configs, malicious `setup.py`/`package.json` install hooks (follows referenced local scripts like `node compile.js`), two-punch behavioral exfiltration, GitHub Actions Pwn Requests, `artipacked` credential persistence, cache poisoning, known compromised actions (`tj-actions`/`reviewdog`), unpinned actions, `permissions: write-all`, `GITHUB_ENV`/`GITHUB_PATH` & `${{ github.event.* }}` shell injection, obfuscated payloads, and exfil webhooks.
3. **Cross-File Python & JS/TS Taint / Dataflow Analysis:** Traces untrusted inputs across branches, loops, containers, class attributes, and helper calls across files (up to 8-hop interprocedural summaries in Python plus cross-file JS/TS, including Express/Fastify/Next.js App Router `await params` and ES6 destructured params) into dangerous sinks (`open`/`fs.readFile`, `subprocess`/`exec`, `eval`, `pickle`/`yaml`/`torch.load`/`joblib.load`, SQL `.execute`/`.query`, `requests`/`fetch`, `render_template_string`/`ejs.render`, `redirect`, `Markup`, XML/XPath, LDAP, session trust boundaries, `re.*`). Respects sanitizers (`os.path.basename`/`path.basename`, `commonpath`, `shlex.quote`, `int()`/`parseInt()`, `encodeURIComponent`, `html.escape`, `re.escape`, LDAP/XPath quote checks) and prints the full `source -> var -> callee -> sink` trace.
4. **Multi-Language Static, Web/API, IaC & Verified ReDoS:** Audits Python (including ML/AI pickle RCE: `torch.load` without `weights_only=True`, `np.load(allow_pickle=True)`, `joblib`/`dill`/`cloudpickle`), JS/TS (Bearer-token SSRF leaks, client secret env leaks, Prototype Pollution, NoSQL `$where`, SSRF, Open Redirect, GraphQL misconfigs), route auth-consistency outliers across Express/Fastify/Next.js/FastAPI/Flask/Go/Laravel/Symfony, unauthenticated MCP servers & LLM-to-sink RCE, PHP, Go, C/C++, Java, Rust, Docker/Compose, Kubernetes YAML, and Terraform `.tf`. Flagged ReDoS regexes are timed in an isolated subprocess across growing input lengths to prove real backtracking instead of guessing.
5. **Dynamic Crash Hunt:** Runs Hypothesis + stress seeds against Python targets inside the sandbox.
6. **Dependency CVE & Reachability Check:** Recursively scans all supported lockfiles/manifests in the repo, queries OSV.dev, and tags hits `[DIRECT: file:line]` when imported in your app code vs `[TRANSITIVE]` when buried in transitive deps.

### 5. Diff, History, Exports & CI Gating Flags
```bash
# Fast PR/branch diff audit (only changed files vs a git ref)
cvng audit . --diff main

# Git history archaeology (catch deleted secrets/backdoors in last N commits)
cvng audit . --history 50

# Export full Markdown or JSON audit report
cvng audit <path-or-url> --out report.md
cvng audit <path-or-url> --out report.json

# Generate GHSA / CVE disclosure drafts (ranked by CVSS 3.1 with CWE, commit SHA, traces, and repros)
cvng audit <path-or-url> --advisory draft.md

# Export SARIF 2.1.0 for GitHub Code Scanning / SIEM pipelines
cvng audit <path-or-url> --sarif results.sarif

# Export CycloneDX 1.5 JSON SBOM (with purls & VEX reachability states)
cvng audit <path-or-url> --sbom bom.cdx.json

# Baseline diffing: only alert on NEW findings not in a previous JSON report
cvng audit . --baseline prev-report.json --fail-on high

# Inline suppressions (transparently noted in output):
#   # cvengine: ignore[rule-id]   or   // cvengine: ignore

# CI gate: exit with code 2 if any finding meets or exceeds threshold
cvng audit <path-or-url> --fail-on high

# Offline-only audit (skip OSV.dev network lookup)
cvng audit <path-or-url> --no-deps

# Switch terminal color theme (default: dark; respects NO_COLOR)
cvng --theme light audit <path-or-url>
cvng --theme mono audit <path-or-url>
```

## Package Layout

One file per job inside `cvengine/`:

| Path | What it does |
|---|---|
| `cvengine/cli.py` | CLI entrypoint, arg parsing, and top-level command flow |
| `cvengine/config.py` | Persistent user preferences (`~/.cvengine.json`) |
| `cvengine/menu.py` | Cross-platform arrow-key menus (`questionary`), Settings screen, instant `Esc` back/exit |
| `cvengine/discover.py` | Plugin registry (`DISCOVERERS`) for installed `pip`, `npm`, `apt`, `rpm` packages |
| `cvengine/project.py` | Recursive lockfile/manifest readers (`READERS`) across 8 ecosystems (`pnpm`, `yarn`, `bun`, `uv`, `NuGet`, `Gradle`, etc.) |
| `cvengine/reachability.py` | Static direct-import reachability analyzer tagging vulnerable deps `[DIRECT]` vs `[TRANSITIVE]` |
| `cvengine/osv.py` | Concurrent OSV.dev API client with retries and reachability check |
| `cvengine/scoring.py` | CVSS score extraction from OSV advisories |
| `cvengine/versions.py` | Fixed-version lookup per ecosystem |
| `cvengine/secrets_scan.py` | Hardcoded secret, verified PEM key, AI/registry token, and Shannon entropy scanner |
| `cvengine/stealth.py` | Trojan Source, homoglyph, supply-chain hook, behavioral exfil, and GitHub Actions (Zizmor) scanner |
| `cvengine/ai_audit.py` | AI Agent & MCP auditor (tool poisoning, unpinned MCP servers, unauth network MCP, tool RCE, LLM-to-sink) |
| `cvengine/taint/` | Cross-function & cross-file Python AST taint/dataflow package (sources, CFG, containers, guards, sinks, summaries) |
| `cvengine/js_taint.py` | Cross-file JS/TS dataflow taint engine with ES6 destructuring & sanitizer awareness |
| `cvengine/web_audit.py` | Route auth-outlier detection (Express/Next.js/FastAPI/Go/PHP), Bearer SSRF token leaks, JWT, CORS, uploads, GraphQL |
| `cvengine/iac_audit.py` | Kubernetes YAML & Terraform `.tf` security misconfiguration auditor |
| `cvengine/git_audit.py` | Git PR `--diff` scoping and `--history` deleted-secret/backdoor archaeology |
| `cvengine/static_audit.py` | Multi-language static rules (Python, JS/TS, PHP taint, Go, C/C++, Java, Rust, Docker) + `opengrep`/`semgrep`/`bandit` wrappers |
| `cvengine/redos.py` | Isolated subprocess timing verifier for CWE-1333 ReDoS regexes |
| `cvengine/hunt.py` | Sandboxed Hypothesis + stress-seed crash hunter (`HUNTERS` registry) |
| `cvengine/mcp_server.py` | Zero-dependency Model Context Protocol (MCP) STDIO server (`cvng mcp`) exposing 4 read-only security tools to AI agents |
| `cvengine/updater.py` | Cross-platform self-updater (`cvng update`) with retry fallback and detached Windows handoff |
| `cvengine/explain.py` | CWE IDs, computed CVSS 3.1 vectors, root-cause explanations, and fix hints |
| `cvengine/audit.py` | Orchestrates the parallel audit pipeline, inline suppressions, `--baseline`, `--include-vendored`, and `--fail-on` thresholds |
| `cvengine/export.py` | Markdown, JSON, GHSA/CVE advisory draft, SARIF 2.1.0, and CycloneDX 1.5 SBOM exporters |
| `cvengine/display.py` | WCAG-contrast `dark`/`light`/`mono` themes, `NO_COLOR`, path escaping, Gothic Crimson/Steel palette, and `[CRIT]` tags |
| `cvengine/report.py` | All terminal progress and report formatting |
| `install.py` | Zero-dependency isolated installer (`~/.cvengine`) with automatic User `PATH` setup for macOS, Linux, and Windows |
| `benchmarks/` | Ground-truth 42-case corpus, OWASP BenchmarkPython runner (`tune`/`holdout`), and 6-tool head-to-head comparator |
| `tests/test_engine.py` | Automated test suite (`unittest`, 92 tests across Linux, macOS, and Windows in CI) |

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```

## Heads up

- Dependency lookups (`cvng`, `cvng <pkg> <ver>`, and stage 6 of `audit`) need internet for OSV.dev. Pass `--no-deps` on `audit` to run 100% offline.
- A crash or static hit isn't automatically a CVE. Verify the real trust boundary yourself before filing any advisory. Maintainers deal with enough junk reports as it is.
- Long-term personal project, still growing fast.

---

*Architected and directed by Madis; AI assisted with parts of the implementation and docs.*

<a href="https://nullsec.nl">
  <img src="https://nullsec.nl/88x31.gif?v=1" alt="NullSec" width="88" height="31">
</a>

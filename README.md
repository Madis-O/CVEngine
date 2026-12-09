# CVEngine

[![CI](https://github.com/Madis-O/CVEngine/actions/workflows/ci.yml/badge.svg)](https://github.com/Madis-O/CVEngine/actions/workflows/ci.yml)

Started as a CLI tool for sysadmins and homelabbers to check installed packages against known vulnerabilities. It grew into a full repository security auditor — combining secrets & Shannon entropy scanning, supply-chain and obfuscation detection, cross-file Python and JS/TS taint tracing, multi-language static rules, empirically verified ReDoS, sandboxed crash hunting, git history archaeology, and dependency CVE checks — with exports built for tickets, CI pipelines, and security advisories.

Want raw terminal receipts? See **[PROOF.md](PROOF.md)** for unedited benchmark runs (OWASP crAPI, VAmPI, OWASP NodeGoat, Cambridge Trojan Source) and full platform test transparency.

## What it does

- **Installed package scanning:** Finds packages on your machine (`pip`, `npm`, `apt`, `rpm`), checks them against [OSV.dev](https://osv.dev), scores them with CVSS, and shows the fix version (`• fix:`) when one exists.
- **Project & monorepo dependency scanning:** Recursively reads lockfiles and manifests across 7 ecosystems (`PyPI`, `npm`, `Packagist/PHP`, `Go`, `crates.io/Rust`, `RubyGems`, `Maven/Gradle`).
- **Dynamic crash hunting (`hunt`):** Stress-tests Python functions and class methods with deterministic edge-case seeds + Hypothesis in isolated sandboxed subprocesses, shrinks crashes to minimal repros, deduplicates them, and explains root cause + fix.
- **Full 6-stage repo audit (`audit`):** Combines secrets & entropy detection, stealth/supply-chain/CI-CD auditing, cross-file Python & JS/TS dataflow taint analysis, multi-language static rules, empirical ReDoS verification, dynamic hunting, git `--diff`/`--history` archaeology, and dependency CVE checks in one command.
- **Report & CI exports:** Outputs Markdown/JSON reports (`--out`), GHSA/CVE disclosure drafts (`--advisory`), SARIF 2.1.0 for GitHub Code Scanning/SIEM (`--sarif`), and CI severity gating (`--fail-on`).
- **Accessible themes:** `--theme dark|light|mono` (respects `NO_COLOR`) with ≥4.5:1 contrast for glare-heavy SOC monitors, bold on Critical, and `[CRIT]`/`[HIGH]` text tags so color never carries meaning alone.

## Platform & Ecosystem Support

| Target / Ecosystem | Platforms | Status |
|---|---|---|
| `pip` / `npm` (global) | macOS, Linux, Windows | Working (CI tested on all 3 OSes) |
| `apt` | Ubuntu, Debian | Working |
| `rpm` | Rocky, AlmaLinux | Experimental (implemented, untested on live RPM host) |
| Project Folder / Lockfiles | macOS, Linux, Windows | Working — Python (`requirements.txt`, `poetry.lock`, `Pipfile.lock`, `uv.lock`), Node (`package-lock.json`, `package.json`), PHP (`composer.lock`, `composer.json`), Go (`go.mod`), Rust (`Cargo.lock`), Ruby (`Gemfile.lock`), Java/Kotlin (`pom.xml`, `build.gradle`, `build.gradle.kts`, `libs.versions.toml`) |
| Static, Taint & Stealth Audit | macOS, Linux, Windows | Working — Python (cross-file AST taint + sinks), JS/TS (dataflow taint + destructuring), PHP (variable-tracking taint + sanitizers), Go (SQLi, SSRF, Zip/Path traversal), C/C++ (buffer overflow, format strings, shell, temp), Java, Rust, Docker/Compose, GitHub Actions, Trojan Source / homoglyphs / supply-chain hooks (+ auto-wraps `opengrep`, `semgrep`, `bandit` if installed) |
| Dynamic Crash Hunt | macOS, Linux, Windows | Working — Python (Hypothesis + stress seeds; POSIX `rlimit` + `firejail`/`docker`/`podman` sandbox) |
| Fedora, Arch / AUR | Linux | Not supported yet (not covered by OSV) |

## Install

Needs Python 3.9+ (never touches your global Python environment).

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
Creates an isolated venv in `~/.cvengine` (avoids PEP 668 errors) and links `cvng` + `cvengine` so you can run `cvng` from any directory. Remove cleanly anytime with `python3 install.py --uninstall`.

**For development (editable inside your own venv):**
```bash
pip install -e .
```

Optional extras: if `opengrep`, `semgrep`, or `bandit` are on your `PATH`, `cvng audit` picks them up automatically.

## Commands & How Each Mode Works

### 1. Interactive Menu
```bash
cvng
```
(`cvengine` and `python -m cvengine` do the same thing.) Pick **Scan Installed**, **Scan Project Folder**, **Lookup Package**, **Hunt a Repo**, **Full Repo Audit**, or **Settings** (saved to `~/.cvengine.json`) with arrow keys — hit `Esc` anytime to go back or exit.

### 2. Check a Single PyPI Package
```bash
cvng django 3.0.0
```
Queries OSV.dev directly for that package + version and prints every advisory ranked by CVSS score.

### 3. Hunt Mode (Sandboxed Dynamic Crash Testing)
```bash
cvng hunt <local-path-or-git-url>
cvng hunt <local-path-or-git-url> --examples 100
```
How it works:
1. Resolves a local folder or shallow-clones a git URL into a temporary directory (deleted automatically when done so it doesn't eat disk space).
2. Parses `.py` files with Python's AST to discover testable public functions and class methods (skipping tests, benchmarks, and functions with destructive shell/file side effects).
3. Runs each target inside an isolated subprocess with deterministic parser stress seeds (deep nesting, null bytes, path traversal strings, surrogates, invalid UTF-8) followed by Hypothesis fuzzing.
4. Shrinks failing inputs to minimal repros, deduplicates crashes hitting the same `(exception, file, line)`, and maps each hit to a CWE, CVSS 3.1 vector, root cause, and fix hint.

**Sandbox safety:** Because `hunt` imports and executes target code, it runs inside `firejail`, `docker`, or `podman` (no network, read-only repo mount) plus scrubbed env and POSIX `rlimit` caps. If no sandbox is available, it refuses to run untrusted code on your host. For your own trusted local code, opt in explicitly with `CVENGINE_UNSAFE_HUNT=1 cvng hunt <path>` (PowerShell: `$env:CVENGINE_UNSAFE_HUNT=1; cvng hunt <path>`).

### 4. Full Repo Audit (6-Stage Pipeline)
```bash
cvng audit <local-path-or-git-url>
```
Runs 6 stages in one pass:
1. **Secrets & Entropy Scan:** Detects private keys (verifies real PEM body to avoid bare-header noise), AWS/GitHub/Slack/Stripe/Google/Anthropic/OpenAI/npm/PyPI tokens, JWTs, hardcoded credentials, and unknown high-entropy secrets via Shannon entropy (masks values and filters placeholders).
2. **Stealth, Obfuscation & Supply-Chain Scan:** Catches hidden threats standard linters miss — Trojan Source BiDi control chars, zero-width & mixed-script homoglyph identifiers, malicious `setup.py`/`package.json` install hooks (including following referenced local scripts like `node compile.js`), two-punch behavioral exfiltration (sensitive env/cred read + encoding + outbound network), GitHub Actions Pwn Requests, unpinned third-party actions, `permissions: write-all`, `GITHUB_ENV`/`GITHUB_PATH` & `${{ github.event.* }}` shell injection, obfuscated payloads, and exfil webhooks.
3. **Cross-File Python & JS/TS Taint / Dataflow Analysis:** Tracks untrusted sources across helper functions and files (2-hop call-graph summaries in Python, plus Express/Fastify/Next.js sources and ES6 destructuring in JS/TS) into dangerous sinks (`open`/`fs.readFile`, `subprocess`/`exec`, `eval`, `pickle`/`yaml`/`torch.load`/`joblib.load`, SQL `.execute`/`.query`, `requests`/`fetch`, `render_template_string`/`ejs.render`, `redirect`, `Markup`, XML, `re.*`), while respecting sanitizers (`os.path.basename`/`path.basename`, `commonpath`, `shlex.quote`, `int()`/`parseInt()`, `html.escape`, `re.escape`). Prints the full `source -> var -> callee -> sink` trace.
4. **Multi-Language Static Security & Empirical ReDoS Verification:** Audits Python (including ML/AI pickle RCE: `torch.load` without `weights_only=True`, `np.load(allow_pickle=True)`, `joblib`/`dill`/`cloudpickle`), JS/TS (Prototype Pollution, NoSQL `$where`, SSRF, Open Redirect), PHP (variable-tracking taint with sanitizer awareness across SQLi, LFI, SSRF, Open Redirect, XSS, XXE, `unserialize`), Go (SQLi, SSRF, HTTP path traversal, Zip/Tar Slip, TLS, shell), C/C++ (unbounded buffer copies/reads, format strings, dynamic `system()`/`popen()`, insecure temp files), Java (Zip Slip, XXE with mitigation awareness, SSRF, SQLi, deserialization), Rust, and Docker/Compose files. Any flagged ReDoS regex is empirically timed in an isolated subprocess across growing input lengths to confirm real super-linear backtracking and eliminate false positives.
5. **Dynamic Crash Hunt:** Runs Hypothesis + stress seeds against Python targets inside the sandbox.
6. **Dependency CVE Check:** Recursively scans all supported lockfiles/manifests in the repo and queries OSV.dev.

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

# CI gate: exit with code 2 if any finding meets or exceeds threshold
cvng audit <path-or-url> --fail-on high

# Offline-only audit (skip OSV.dev network lookup)
cvng audit <path-or-url> --no-deps

# Switch terminal color theme (default: dark; respects NO_COLOR)
cvng --theme light audit <path-or-url>
cvng --theme mono audit <path-or-url>
```

## Package Layout

Modular by design — one file per responsibility inside `cvengine/`:

| Path | What it does |
|---|---|
| `cvengine/cli.py` | CLI entrypoint, argument parsing, and top-level command flow |
| `cvengine/config.py` | Persistent user preferences (`~/.cvengine.json`) |
| `cvengine/menu.py` | Cross-platform arrow-key menus (`questionary`), Settings screen, instant `Esc` navigation |
| `cvengine/discover.py` | Plugin registry (`DISCOVERERS`) for installed `pip`, `npm`, `apt`, `rpm` packages |
| `cvengine/project.py` | Recursive lockfile/manifest readers (`READERS`) across 7 ecosystems including Gradle |
| `cvengine/osv.py` | Concurrent OSV.dev API client with retries and reachability check |
| `cvengine/scoring.py` | CVSS score extraction from OSV advisories |
| `cvengine/versions.py` | Fixed-version lookup per ecosystem |
| `cvengine/secrets_scan.py` | Hardcoded secret, verified PEM key, AI/registry token, and Shannon entropy scanner |
| `cvengine/stealth.py` | Trojan Source, homoglyph, supply-chain hook, behavioral exfil, and GitHub Actions scanner |
| `cvengine/taint.py` | Interprocedural (cross-function & cross-file) Python AST taint/dataflow engine |
| `cvengine/js_taint.py` | JavaScript/TypeScript dataflow taint engine with ES6 destructuring & sanitizer awareness |
| `cvengine/git_audit.py` | Git PR `--diff` scoping and `--history` deleted-secret/backdoor archaeology |
| `cvengine/static_audit.py` | Multi-language static rules (Python, JS/TS, PHP taint, Go, C/C++, Java, Rust, Docker) + `opengrep`/`semgrep`/`bandit` wrappers |
| `cvengine/redos.py` | Isolated subprocess timing verifier for CWE-1333 ReDoS regexes |
| `cvengine/hunt.py` | Sandboxed Hypothesis + stress-seed crash hunter (`HUNTERS` registry) |
| `cvengine/explain.py` | CWE IDs, computed CVSS 3.1 vectors, root-cause explanations, and fix hints |
| `cvengine/audit.py` | Orchestrates the 6-stage audit, git metadata, and `--fail-on` thresholds |
| `cvengine/export.py` | Markdown, JSON, GHSA/CVE advisory draft, and SARIF 2.1.0 exporters |
| `cvengine/display.py` | WCAG-contrast `dark`/`light`/`mono` themes, `NO_COLOR`, Gothic Crimson/Steel palette, and `[CRIT]` tags |
| `cvengine/report.py` | All terminal progress and report formatting |
| `install.py` | Zero-dependency isolated installer (`~/.cvengine`) for macOS, Linux, and Windows |
| `tests/test_engine.py` | Automated test suite (`unittest`, 40 tests across Linux, macOS, and Windows in CI) |

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```

## Heads up

- Dependency lookups (`cvng`, `cvng <pkg> <ver>`, and stage 6 of `audit`) need internet for OSV.dev. Use `--no-deps` on `audit` to run 100% offline.
- A crash or static hit isn't automatically a CVE. Always verify the real trust boundary manually before filing any advisory — don't spam maintainers with unverified scanner output.
- Active long-term project; expect rapid iteration as engines deepen.

---

*Built and directed by Madis with AI engineering assistance on implementation and documentation.*

<a href="https://nullsec.nl">
  <img src="https://nullsec.nl/88x31.gif?v=1" alt="NullSec" width="88" height="31">
</a>

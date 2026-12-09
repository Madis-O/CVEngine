# CVEngine

I'll cut the bullshit, this is a long term project of mine. Started as a CLI tool aimed at sysadmins and homelabbers that checks what's installed on your machine against known vulnerabilities aand now it also audits full repositories (secrets, dataflow taint tracing, static security across languages, verified ReDoS, dynamic crash hunting, lockfile CVEs and so much more fancy shit) and export reports ready for tickets, CI pipelines or hell security advisories !!

**DISCLAIMER:** This project is for a strong majority made by hand, but AI assistance is present on the more so complex parts (Claude from Anthropic)
**UPDATE AS OF 07-12-2026:** It is now for a good part done by 2 AI models by 2 different companies. The core engineering and choices are still at it's core by me. Though I'll put it straight its for a good chunk Vibe-Coded. Like I said tho it's not another "Code me insane scanner make no mistakes" no, I did my research. I poked at the areas myself and ensured everything went according my way.

## What it does

- **Installed package scanning:** finds packages on your machine (`pip`, `npm`, `apt`, `rpm`), checks them against [OSV.dev](https://osv.dev), scores them with CVSS (grey to blood red), and shows the fix version (green dot) when one exists.
- **Project & monorepo dependency scanning** it recursively reads lockfiles and manifests across 7 ecosystems (`PyPI`, `npm`, `Packagist/PHP`, `Go`, `crates.io/Rust`, `RubyGems`, `Maven/Java`).
- **Dynamic crash hunting (`hunt`):** Stress-tests Python functions and class methods with deterministic edge-case seeds + Hypothesis in isolated subprocesses, shrinks crashes to minimal repros, deduplicates them, and explains root cause + fix.
- **Full 6-stage repo audit (`audit`):** Combines secrets detection, stealth/supply-chain/obfuscation scanning (Trojan Source BiDi, homoglyphs, `setup.py`/`package.json` install hooks, GitHub Actions injection), cross-file Python & JS/TS taint/dataflow analysis, multi-language static auditing, empirical ReDoS verification, dynamic hunting, git `--diff`/`--history` archaeology, and dependency CVE checks in one command.
- **Report & CI exports:** Outputs Markdown/JSON audit reports (`--out`), GHSA/CVE disclosure drafts (`--advisory`), SARIF 2.1.0 for GitHub Code Scanning/SIEM (`--sarif`), and CI severity gating (`--fail-on`).
- **Accessible themes:** `--theme dark|light|mono` (and respects `NO_COLOR`) with ≥4.5:1 contrast for glare-heavy SOC monitors, bold on Critical, and `[CRIT]`/`[HIGH]` text tags so color never carries meaning alone.

Want raw terminal receipts? See **[PROOF.md](PROOF.md)** for unedited benchmark runs (OWASP crAPI, VAmPI, OWASP NodeGoat, Cambridge Trojan Source) and full OS test transparency.

## What it can scan

| Target / Ecosystem | Works on | Status |
|---|---|---|
| `pip` / `npm` (global) | Windows, Linux, macOS | Working  |
| `apt` | Ubuntu, Debian | Working |
| `rpm` | Rocky, AlmaLinux | Written but don't fully trust it (untested on live box) |
| Project Folder / Lockfiles | Windows, Linux, macOS | Working. Python (`requirements.txt`, `poetry.lock`, `Pipfile.lock`, `uv.lock`), Node (`package-lock.json`, `package.json`), PHP (`composer.lock`, `composer.json`), Go (`go.mod`), Rust (`Cargo.lock`), Ruby (`Gemfile.lock`), Java/Kotlin (`pom.xml`, `build.gradle`, `build.gradle.kts`, `libs.versions.toml`) had to go full fuckin fledged >:) |
| Static, Taint & Stealth Audit | Windows, Linux, macOS | Working !! Python (AST taint + sinks), JS/TS, PHP, Go, Java, Rust, Docker/Compose, GitHub Actions, Trojan Source / homoglyphs / supply-chain hooks (+ auto-wraps `bandit` & `semgrep` if installed) |
| Dynamic Crash Hunt | Windows, Linux, macOS | Working. Python (Hypothesis + stress seeds) |
| Fedora, Arch / AUR | Linux | Not supported yet (OSV doesn't cover them so too bad too bad.) |

## Install

Needs Python 3.9+ (works identically on Windows, Linux, and macOS — never touches your global Python).

**If you have `pipx` or `uv` (one command, no clone needed):**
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
This creates an isolated environment in `~/.cvengine` (never touches global Python, no PEP 668 errors) and links `cvng` + `cvengine` so you can run `cvng` from any folder. To remove it cleanly later: `python3 install.py --uninstall`.

**For development (editable inside your own venv):**
```bash
pip install -e .
```

Optional extras: if `opengrep`, `semgrep`, or `bandit` are installed on your `PATH`, `cvng audit` picks them up automatically.

## Commands & How Each Mode Works

### 1. Interactive Menu
```bash
cvng
```
(`cvengine` does the same thing.) Pick **Scan Installed**, **Scan Project Folder**, **Lookup Package**, **Hunt a Repo**, **Full Repo Audit**, or **Settings** (saved to `~/.cvengine.json`) using arrow keys — hit `Esc` anytime to go back or exit.

### 2. Check a Single PyPI Package
```bash
cvng django 3.0.0
```
Queries OSV.dev directly (internet required !!) for that package + version and prints every advisory with its CVSS score.

### 3. Hunt Mode (Dynamic Crash & Edge-Case Testing)
```bash
cvng hunt <local-path-or-git-url>
cvng hunt <local-path-or-git-url> --examples 100
```
How it works boiled down:
1. Resolves a local folder or shallow-clones a git URL into a temporary directory (deleted automatically after, personal touch considering storage is shit on my G16 and M1 AIR).
2. Parses `.py` files with Python's AST to find testable public functions and class methods (skipping tests, benchmarks, and functions with destructive shell/file side effects).
3. Runs each target inside an isolated subprocess with deterministic parser stress seeds (deep nesting, null bytes, path traversal strings, surrogates, invalid UTF-8) followed by Hypothesis fuzzing.
4. Shrinks failing inputs to minimal repros, deduplicates crashes hitting the same `(exception, file, line)`, and assigns a CWE, CVSS 3.1 vector, root cause and fix hint.

**Sandbox safety:** Because `hunt` imports and executes target code, it runs inside `firejail`, `docker`, or `podman` (no network, read-only repo mount) plus scrubbed env and POSIX `rlimit` caps. If no sandbox is available, it refuses to run untrusted code on your host. For your own trusted local code, opt in explicitly with `CVENGINE_UNSAFE_HUNT=1 cvng hunt <path>` (Windows PowerShell: `$env:CVENGINE_UNSAFE_HUNT=1; cvng hunt <path>`).

### 4. Full Repo Audit (6-Stage Pipeline)
```bash
cvng audit <local-path-or-git-url>
```
Runs 6 stages in one pass:
1. **Secrets Scan:** Detects private keys (verified PEM body, no bare-header noise), AWS/GitHub/Slack/Stripe/Google/Anthropic/OpenAI/npm/PyPI tokens, JWTs, hardcoded credentials, and unknown high-entropy secrets via Shannon entropy (masks values and filters placeholders, also if you hardcode any of these I think thats on you gang...)
2. **Stealth, Obfuscation & Supply-Chain Scan:** Catches hidden threats normal linters miss — Trojan Source BiDi control chars, zero-width & mixed-script homoglyph identifiers, malicious `setup.py`/`package.json` install hooks (including following referenced local scripts like `node compile.js`), two-punch behavioral exfiltration (sensitive env/cred read + encoding + outbound network), GitHub Actions **Pwn Requests**, unpinned third-party actions (`@vN` instead of 40-char SHA), `permissions: write-all`, `GITHUB_ENV`/`GITHUB_PATH` & `${{ github.event.* }}` shell injection, obfuscated `eval`/`\xNN`/`chr()`/`base64 -d | sh`/PowerShell `-enc` payloads, and Discord/Telegram exfil webhooks.
3. **Cross-File Python & JS/TS Taint / Dataflow Analysis:** Tracks untrusted sources across helper functions and files (2-hop call-graph summaries in Python, plus Express/Fastify/Next.js sources and ES6 destructuring in JS/TS) through variables, string formatting, and `os.path.join`/`path.join` into dangerous sinks (`open`/`fs.readFile`, `subprocess`/`exec`, `eval`, `pickle`/`yaml`/`torch.load`/`joblib.load`, SQL `.execute`/`.query`, `requests`/`fetch`, `render_template_string`/`ejs.render`, `redirect`, `Markup`, XML, `re.*`), while respecting sanitizers (`os.path.basename`/`path.basename`, `commonpath`, `shlex.quote`, `int()`/`parseInt()`, `html.escape`, `re.escape`). Prints the exact `source -> var -> callee -> sink` trace.
4. **Multi-Language Static Security & Empirical ReDoS Verification:** Audits Python (including ML/AI pickle RCE: `torch.load` without `weights_only=True`, `np.load(allow_pickle=True)`, `joblib`/`dill`/`cloudpickle`), JS/TS (Prototype Pollution, NoSQL `$where`, SSRF, Open Redirect), PHP, Go (Zip/Tar Slip, TLS, shell), Java (Zip Slip, XXE with mitigation awareness, SQLi, deserialization), Rust, and Docker/Compose files. Any flagged ReDoS regex is empirically timed in an isolated subprocess across growing input lengths to confirm real super-linear backtracking and eliminate false positives.
5. **Dynamic Crash Hunt:** Runs Hypothesis + stress seeds against Python targets.
6. **Dependency CVE Check:** Recursively scans all supported lockfiles/manifests in the repo and queries OSV.dev.

### 5. Exports & CI Gating Flags
```bash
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

# Fast PR/branch diff audit (only changed files vs a git ref)
cvng audit . --diff main

# Git history archaeology (catch deleted secrets/backdoors in last N commits)
cvng audit . --history 50

# Switch terminal color theme (default: dark; respects NO_COLOR)
cvng --theme light audit <path-or-url>
cvng --theme mono audit <path-or-url>
```

## Module Layout

Everything is kept flat and modular, one file per job, modularity is king:

| File | What it does |
|---|---|
| `cvengine.py` | CLI entrypoint, arg parsing, and top level flow |
| `config.py` | Persistent user preferences (`~/.cvengine.json`) |
| `menu.py` | Cross-platform arrow-key menus (`questionary`), Settings screen, instant `Esc` navigation |
| `install.py` | Zero-dependency isolated installer (`~/.cvengine`) for macOS, Linux, and Windows |
| `discover.py` | Plugin registry (`DISCOVERERS`) for installed `pip`, `npm`, `apt`, `rpm` packages |
| `project.py` | Recursive lockfile/manifest readers (`READERS`) across 7 ecosystems |
| `osv.py` | Concurrent OSV.dev API client with retries and reachability check |
| `scoring.py` | CVSS score extraction from OSV advisories |
| `versions.py` | Fixed-version lookup per ecosystem |
| `secrets_scan.py` | Offline hardcoded secret and private-key scanner |
| `stealth.py` | Trojan Source BiDi, homoglyph, supply-chain hook, GitHub Actions injection & obfuscation scanner |
| `taint.py` | Interprocedural (cross-function & cross-file) Python AST taint/dataflow engine |
| `js_taint.py` | JavaScript/TypeScript dataflow taint engine with ES6 destructuring & sanitizer awareness |
| `git_audit.py` | Git PR `--diff` scoping and `--history` deleted-secret/backdoor archaeology |
| `static_audit.py` | Multi-language static rules (Python, JS/TS, PHP, Go, Java, Rust, Docker) + `opengrep`/`semgrep`/`bandit` wrappers |
| `redos.py` | Isolated subprocess timing verifier for CWE-1333 ReDoS regexes |
| `hunt.py` | Subprocess-isolated Hypothesis + stress-seed crash hunter (`HUNTERS` registry) |
| `explain.py` | CWE IDs, computed CVSS 3.1 vectors, root-cause explanations, and fix hints |
| `audit.py` | Orchestrates the 6-stage audit, git commit metadata, and `--fail-on` thresholds |
| `export.py` | Markdown, JSON, GHSA/CVE advisory draft, and SARIF 2.1.0 exporters |
| `display.py` | WCAG-contrast `dark`/`light`/`mono` themes, `NO_COLOR`, Gothic Crimson/Steel palette, and `[CRIT]` tags |
| `report.py` | All terminal progress and report formatting |
| `tests/test_engine.py` | Unit test suite (`unittest`, 39 tests) |

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```

## Heads up !!!!

- Dependency lookups (`cvng`, `cvng <pkg> <ver>`, and stage 6 of `audit`) need internet for OSV.dev. Use `--no-deps` on `audit` to run 100% offline.
- A crash or static hit isn't automatically a CVE !! Always verify the trust boundary manually before filing any advisory. Don't be a Skiddie that makes someone like Linus rage quit.
- It's a long term project, expect rough edges while it grows. komt goed ^^


**The structure of this README is also provided by Claude and Gemini Neon as I am no .MD connoisseur, I am transperant with my AI usage so yk what is done by who, main README struture done by NEON, writing assistance too on the technical aspects. But human at it's core for me. Like I said. Engineering issue.**

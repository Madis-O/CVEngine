<p align="center">
  <img src="CVEngine_banner.png" alt="CVEngine" width="100%">
</p>

[![CI](https://github.com/Madis-O/CVEngine/actions/workflows/ci.yml/badge.svg)](https://github.com/Madis-O/CVEngine/actions/workflows/ci.yml) [![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

My own security scanner. You point it at a codebase and it tells you what could get it hacked: leaked keys, backdoors, user input landing somewhere dangerous, and dependencies with known CVEs.

It started as a tiny tool to check my installed packages against CVEs, an educational project. Then it kept growing. As a SOC analyst I use it to hunt real bugs in real apps (or git repos) and report them properly. Made for developers, AI-coders and blue teamers, and AI agents can use it too through MCP. 

## What it does boiled down

You hand it a folder or a git URL, it reads the code (never runs it, unless you ask for `hunt`), and prints what it found with a score, the file and line, and how to fix it with that following vuln.

- Finds hardcoded secrets (API keys, tokens, private keys, stuff that'd give you generational debt)
- Finds hidden backdoors (invisible Unicode tricks, sketchy install scripts, unsafe GitHub Actions)
- Follows user input through your code and flags it when it reaches something dangerous (shell commands, SQL, file paths, eval, HTML)
- Checks your dependencies for known CVEs on [OSV.dev](https://osv.dev), and tells you if your code actually uses the vulnerable one
- Checks Docker, Kubernetes, Terraform and AI agent (MCP) configs for risky settings
- Throws weird inputs at Python functions in a sandbox to make them crash (`hunt`)
- Saves reports as Markdown or JSON, plus SARIF (GitHub Code Scanning) and SBOMs for CI

Heads up: the input tracking only works on Python and JS/TS. Go, Java, PHP, C/C++ and Rust only get simpler pattern checks, and the report tells you when that's most of your repo.

## Does it actually work?

'Course !! I tested it against 5 other scanners on [OWASP BenchmarkPython](https://github.com/OWASP-Benchmark/BenchmarkPython). Same 556 test cases, same scoring for everyone. Score = how many real bugs it caught minus how often it threw a false alarm. Flag everything and you get about 0%.

Before you look: I tuned CVEngine on the *other* half of this benchmark, so it's home turf. I never debug on the half below. Only Semgrep's free version was tested, not Pro. And one benchmark isn't the real world.

| Tool | Score | Real bugs caught | False alarms |
|---|---|---|---|
| **CVEngine 0.4.0** | **96.9%** | 201 of 205 | 4 of 351 |
| Bearer 2.1.3 | 39.8% | 84 of 205 | 4 of 351 |
| Bandit 1.9.4 | 37.3% | 98 of 205 | 37 of 351 |
| Ruff 0.17.7 | 34.5% | 90 of 205 | 33 of 351 |
| Semgrep OSS 1.189.0 | 17.3% | 60 of 205 | 42 of 351 |
| CodeQL 2.27.6 | 3.2% | 44 of 205 | 64 of 351 |

Why the gap: most of the others flag every `eval` or XML parse, safe or not. CVEngine checks where the input came from and if it got cleaned first. Ofc the others have their own strengths: CodeQL owns compiled languages and custom queries, Bearer is built for privacy data flows, Semgrep does custom rules in 30+ languages, and Ruff runs all speedy in 0.1s.

Since OWASP isn't enough, I also wrote my own torture test: 142 hand-labeled lines of realistic Flask, FastAPI and Django code, labels written before the first run. It started at 65.1%, it's at 98.5% now. I fixed the engine against it, so it's tuned on too. The nasty context traps in `hard.py` sit at 50%.

Per-category numbers, pinned versions and the exact commands to rerun all of it yourself: [benchmarks/README.md](benchmarks/README.md). Raw unedited runs on known-vulnerable apps: [PROOF.md](PROOF.md).

## Platforms & ecosystems

| What | Platforms | Status |
|---|---|---|
| `pip` / `npm` (global) | macOS, Linux, Windows | Works, tested in CI on all 3 |
| `apt` | Ubuntu, Debian | Works |
| `rpm` | Rocky, AlmaLinux | Experimental (written, never tested on a real RPM box) |
| Project folder / lockfiles | macOS, Linux, Windows | Works. Python (`requirements.txt`, `poetry.lock`, `Pipfile.lock`, `uv.lock`), Node (`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `bun.lock`, `package.json`), .NET (`packages.lock.json`, `*.csproj`), PHP (`composer.lock`, `composer.json`), Go (`go.mod`), Rust (`Cargo.lock`), Ruby (`Gemfile.lock`), Java/Kotlin (`pom.xml`, `build.gradle`, `build.gradle.kts`, `libs.versions.toml`) |
| Code audit (static, taint, web, AI, IaC) | macOS, Linux, Windows | Works. Input tracking (taint) for Python and JS/TS, across files. Web/API: auth outliers in Express, Fastify, Next.js, FastAPI, Flask, Go, Laravel and Symfony, Bearer token leaks via SSRF, JWT, CORS, uploads, GraphQL. AI/MCP: tool poisoning, unpinned MCP servers, unauthenticated network MCP, LLM output reaching dangerous calls. Pattern rules for PHP, Go, C/C++, Java and Rust. Docker/Compose, Kubernetes YAML, Terraform `.tf`, GitHub Actions (Zizmor rules), Trojan Source, homoglyphs and supply-chain hooks. Picks up `opengrep`, `semgrep` or `bandit` if you have them |
| Crash hunting (`hunt`) | macOS, Linux, Windows | Works. Python only (Hypothesis + stress inputs, POSIX `rlimit` + `firejail`/`docker`/`podman` sandbox) |
| Fedora, Arch / AUR | Linux | Not supported yet (OSV doesn't cover them) |

## Install

Needs Python 3.9+. Never touches your global Python.

With `pipx` or `uv` (one command, no clone needed):
```bash
pipx install git+https://github.com/Madis-O/CVEngine.git
# or
uv tool install git+https://github.com/Madis-O/CVEngine.git
```

Only have plain Python? Use the built-in installer (macOS, Linux, Windows):
```bash
git clone https://github.com/Madis-O/CVEngine.git
cd CVEngine
python3 install.py        # Windows: python install.py
```
It makes its own venv in `~/.cvengine` (so no PEP 668 headaches), and asks if you want `cvng` on your PATH. Pass `--add-path` or `--no-path` to skip the question. Open a fresh terminal and run `cvng`.

Updating or uninstalling later:
```bash
cvng update               # pulls the latest build from GitHub
cvng update --check       # just check if there's a newer one
python3 install.py --uninstall
```

Working on CVEngine itself? Install it editable inside your own venv:
```bash
pip install -e .
```

Got `opengrep`, `semgrep` or `bandit` on your PATH? `cvng audit` picks them up on its own.

## Quick start

```bash
cvng                              # arrow-key menu, easiest way in
cvng audit .                      # full audit of the current folder
cvng audit <git-url>              # audit a repo without cloning it yourself
cvng audit . --no-deps            # same, fully offline
cvng audit . --diff main          # only files changed vs main (good for PRs)
cvng audit . --fail-on high       # exit 2 if anything high or worse, for CI
cvng audit . --sarif out.sarif    # for GitHub Code Scanning
cvng django 3.0.0                 # check one package version for CVEs
```

More flags: `--history 50` (scan old commits for deleted secrets), `--out report.md`, `--sbom bom.cdx.json`, `--baseline old.json` (only show new stuff), `--theme light|mono`. Silence a line with `# cvengine: ignore`.

`hunt` actually runs the target's code, so it only runs inside `firejail`, `docker` or `podman`. No sandbox, no hunt. For your own code you can force it with `CVENGINE_UNSAFE_HUNT=1`.

## MCP server (for AI agents)

CVEngine has its own MCP server built in (`cvng mcp`, no extra deps). So any MCP agent (Claude Code, Claude Desktop, Cursor, Windsurf, VS Code) can run security checks before it writes, installs or commits anything.

Setup:
```bash
# prints a ready-to-paste config with your exact cvng path
cvng mcp --print-config

# Claude Code, one command
claude mcp add cvengine -- cvng mcp
```

Cursor (`.cursor/mcp.json`), Claude Desktop or Windsurf:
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

What agents get. All 4 tools are read-only, it only talks over STDIO (no network port), and it never runs the code it scans:

| Tool | Inputs | When to call it |
|---|---|---|
| `scan_code` | `code`, `filename` | Right before saving or committing generated code or configs (`route.ts`, `app.py`, `deploy.yaml`, `infra.tf`, `mcp.json`) |
| `audit_repo` | `path`, `diff_ref?`, `check_deps?`, `include_vendored?`, `max_findings?` | Before opening a PR (`diff_ref: "main"`), or to audit a whole repo |
| `lookup_package` | `name`, `version`, `ecosystem?` | Before `pip install`, `npm install`, `go get` or `cargo add`, to check for known CVEs and the fixed version |
| `scan_dependencies` | `path` | To check lockfiles for known CVEs, tagged `[DIRECT]` if your code uses it, `[TRANSITIVE]` if it's buried deeper |

Everything comes back as JSON, with paths cleaned up and code snippets cut short and marked as untrusted, so a sketchy repo can't sneak instructions into your agent.

## Layout

- `cvengine/`: the tool itself, one file per job (secrets, stealth, static rules, deps, MCP server, reports)
- `cvengine/taint/`: the Python input tracking engine, split into sources, guards, sinks and flow
- `benchmarks/`: OWASP runner, the 6-tool comparison, the torture corpus and the regression corpus
- `tests/`: 92 tests, run on Linux, macOS and Windows in CI (`python3 -m unittest discover -s tests`)
- `install.py`: the isolated installer, no deps needed

## Heads up

- Dependency checks need internet for OSV.dev. `--no-deps` skips them.
- A finding isn't automatically a CVE. Check that an attacker can actually reach it before reporting anything. Maintainers deal with enough junk reports as it is.
- Found a bug in CVEngine itself? See [SECURITY.md](SECURITY.md).

---

*Architected and directed by Madis; AI assisted with parts of the implementation and docs.*

<a href="https://nullsec.nl">
  <img src="https://nullsec.nl/88x31.gif?v=1" alt="NullSec" width="88" height="31">
</a>

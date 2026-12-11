# Changelog

## 0.4.0 (2026-12-11)

Big one. Everything since `v0.3.0`, including the untagged 0.3.1 updater fixes.

### Security fixes in CVEngine itself (upgrade if you scan repos you don't trust)

Older versions could be turned against you by the repo you were scanning:

- **`--diff` and `--history` could run code from a hostile repo.** A repo's own `.git/config` could point git at its own programs (fsmonitor, textconv, filters, gpg via `log.showSignature`), and CVEngine ran git inside that repo. All git calls now switch those off, refuse repo-local filters, and pin diff prefixes so a repo can't blind history scanning either.
- **`--diff <ref>` option injection.** A ref starting with `-` was passed to git as an option. It's refused now.
- **MCP server hardening.** Root confinement on Windows drive paths, a crash on bad deps JSON, an RPC loop that could stall the server and scanned-repo text (filenames, OSV summaries, errors) reaching the AI unsanitized. All fixed up.

If you run anything older than 0.4.0 against untrusted code, upgrade: `cvng update` or `cvng` ↓ (5x) `Update CVEngine` Enter.

### Taint engine
- Rebuilt the Python taint engine completely: control flow (if/loops/try/with/match), containers, `self.x`, closures, cross-file summaries up to 8 hops.
- Split the 3,200-line `taint.py` into `cvengine/taint/` (sources, sinks, guards, flow, summaries...). Same output, same API.
- Proven-safe downgrades: `eval`, shell, SQL and SSRF calls the engine can *prove* are constant or validated drop to a 2.5 note instead of a critical.
- Knows real guards: literal allowlists, `isdigit()`/`isalnum()`, keep-only `re.sub`, hostname allowlists (and tells them apart from denylists), `shlex.quote`, sandboxed Jinja.
- Knows what reaches the browser: FastAPI strings are JSON, `PlainTextResponse`/`JSONResponse` and non-HTML mimetypes don't render, SVG/XML do.
- New coverage: Django views and class-based views, LDAP injection, session trust boundary, XPath, Django `.extra()`, upload `.save()` with the client's filename, user-chosen `subprocess` programs.
- Cross-file calls follow the import, not the bare name. SQLAlchemy query chains aren't SQL strings.
- About psh 30% faster (OWASP repo 9.4s to 7.3s).

### Other engines
- AI agent and MCP auditor (tool poisoning, unpinned MCP servers, unauth network MCP, LLM output into sinks).
- Kubernetes and Terraform IaC checks, GitHub Actions rules (artipacked, cache poisoning, compromised actions).
- Web/API auth outliers, JWT, CORS, uploads, GraphQL, SSRF token leaks.
- C/C++ memory safety, deeper Go, PHP taint, Java multiline SQLi, cross-file JS/TS taint.
- Stealth scanner: AST string folding catches obfuscated imports, `eval` smuggling, encoded droppers, Unicode spoofing, `.pth` hooks.

### Dependencies
- FIRST.org EPSS and CISA KEV scoring on every CVE.
- Reachability tags: `[DIRECT: file:line]` vs `[TRANSITIVE]`.
- pnpm, yarn, bun and NuGet lockfiles.
- CycloneDX 1.5 SBOM export (`--sbom`).

### Tooling
- `cvng mcp`: native MCP STDIO server for AI agents.
- `cvng update`: cross-platform self-updater with retries and a Windows fallback.
- `--baseline` diffing and inline `cvengine: ignore` suppressions.

### Benchmarks
- OWASP BenchmarkPython runner with a fixed tune/holdout split. Scores come from the holdout half, never the half we tune on.
- 6-tool head-to-head (CodeQL, Bearer, Bandit, Semgrep OSS, Ruff) with pinned versions and repro steps.
- Hand-labeled torture corpus (`benchmarks/torture/`), labels written before the first run.

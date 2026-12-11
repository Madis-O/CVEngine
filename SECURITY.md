# Security Policy

CVEngine reads code you don't trust. That's the whole job. So a repo that can make CVEngine do something it shouldn't is a real bug, and I want to hear about it !!

## Supported versions

| Version | Supported |
|---|---|
| 0.4.x | Yes |
| < 0.4.0 | No. Please Upgrade with `cvng update` (see [CHANGELOG.md](CHANGELOG.md), older versions could run code from a hostile repo during `--diff`/`--history`) |

## Reporting a vulnerability

Use GitHub's private reporting: **Security tab → Report a vulnerability** on this repo.

Please don't open a public issue for security bugs. It's standard practice and goes beyond me even.

Include what you can: the CVEngine version (`cvng --version`), your OS, and a minimal repo or file that triggers it. The 'detes really help me, either way your decision ^^

I'm just one person, so no SLA, but I aim to reply within a week and ship a fix as fast as the bug deserves. You get credit in the release notes unless you'd rather not. I value general-scope OPSEC too.

## In scope

- A scanned repo or file making CVEngine run code, read or write outside the target, hang, or crash.
- The MCP server (`cvng mcp`): escaping `CVENGINE_MCP_ROOT`, getting attacker text from a scanned repo into the AI's context unsanitized, DoS.
- The self-updater (`cvng update`) pulling or running something it shouldn't.
- Secrets CVEngine itself leaks in reports, SARIF or SBOM output.

## Not a security bug

- A missed vulnerability or a false alarm in your code. That's a detection quality issue, open a normal issue (a minimal repro gets it fixed fastest!)
- Untrusted code doing damage after you said yes to running `cvng hunt` without a sandbox (or set `CVENGINE_UNSAFE_HUNT=1`). Hunt executes the target's functions on purpose, that's what the `docker`/`podman`/`firejail` sandbox is for. Hunt *skipping* the sandbox without asking you is a bug though, report that pls.

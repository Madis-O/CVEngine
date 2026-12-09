#Stealth.py  Hidden, obfuscated, and supply-chain threat detector
# Catches Trojan Source BiDi chars, malicious setup.py/package.json install hooks, GitHub Actions script injection, encoded payloads, and exfil webhooks.
import ast
from collections import namedtuple
import json
import os
import re

from explain import rule_metadata

StealthFinding = namedtuple(
    "StealthFinding",
    ["rule", "cwe", "vector", "file", "line", "code", "score", "cause", "fix"],
)

SKIP_DIRS = {
    ".git", ".venv", "venv", "env", "__pycache__", "node_modules",
    "build", "dist", "vendor", "target", ".tox", ".mypy_cache",
}

CODE_EXTS = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs", ".go", ".php",
    ".java", ".rs", ".rb", ".sh", ".bash", ".zsh", ".ps1", ".yml", ".yaml", ".json",
    ".c", ".h", ".cc", ".cpp", ".hpp", ".cs", ".sol", ".swift", ".kt", ".sql",
}

MAX_FILE_BYTES = 512 * 1024

# Trojan Source Unicode BiDi overrides (CVE-2021-42574), zero-width & mixed-script homoglyph spoofing
BIDI_RE = re.compile(r"[\u202a-\u202e\u2066-\u2069\u200e\u200f]")
ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200d\u2060]")
HOMOGLYPH_IDENT_RE = re.compile(
    r"(?<!\w)(?:[A-Za-z_]+[\u0370-\u03ff\u0400-\u04ff][\w\u0370-\u03ff\u0400-\u04ff]*|"
    r"[\u0370-\u03ff\u0400-\u04ff]+[A-Za-z_][\w\u0370-\u03ff\u0400-\u04ff]*)"
)

# Obfuscation & hidden payload patterns
HEX_ESCAPE_CHAIN = re.compile(r"(?:\\x[0-9a-fA-F]{2}){8,}")
CHR_CHAIN = re.compile(r"(?:chr\(\s*\d+\s*\)\s*(?:\+|,)\s*){5,}")
BASE64_PIPE = re.compile(r"base64\s+(?:-d|--decode)[^\n|]*\|\s*(?:sh|bash|zsh|python|perl|node)\b", re.IGNORECASE)
PS_ENCODED = re.compile(r"\b(?:powershell|pwsh)(?:\.exe)?\s+[^\n]*(?:-e(?:nc(?:odedcommand)?)?\s+[A-Za-z0-9+/=]{20,}|DownloadString|Invoke-Expression|\bIEX\b)", re.IGNORECASE)
EXFIL_WEBHOOK = re.compile(r"https://(?:discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+|hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+|api\.telegram\.org/bot[0-9]+:[A-Za-z0-9_-]+/)")
PY_SUSPICIOUS_IMPORT = re.compile(r"""__import__\(\s*['"](?:os|subprocess|socket|urllib|urllib\.request|http\.client|pty|ctypes)['"]\s*\)""")

# Malicious npm lifecycle hooks
NPM_HOOKS = ("preinstall", "install", "postinstall", "prepare", "preuninstall")
NPM_RISKY_CMD = re.compile(r"(?:\bcurl\b|\bwget\b|\bbase64\b|\bpowershell\b|\bpwsh\b|\bnc\b|\bncat\b|node\s+-e\b|python[3]?\s+-c\b|/dev/tcp/)", re.IGNORECASE)

# GitHub Actions untrusted expression injection & Pwn Request patterns
GHA_UNTRUSTED_EXPR = re.compile(
    r"\$\{\{\s*github\.event\.(?:issue\.(?:title|body)|pull_request\.(?:title|body|head\.(?:ref|label))|"
    r"comment\.body|review\.body|review_comment\.body|discussion\.(?:title|body)|"
    r"commits\[\d+\]\.(?:message|author\.(?:name|email))|head_commit\.message)|"
    r"\$\{\{\s*github\.head_ref\s*\}\}"
)
GHA_PR_TARGET = re.compile(r"\bpull_request_target\b")
GHA_UNTRUSTED_CHECKOUT = re.compile(
    r"ref\s*:\s*['\"]?\$\{\{\s*(?:github\.event\.pull_request\.head\.(?:sha|ref)|github\.head_ref)\s*\}\}"
)
GHA_ENV_INJECT = re.compile(
    r"\$\{\{\s*(?:github\.event\.|github\.head_ref|inputs\.)[^}]+\}\}[^\n]*>>\s*\"?\$\{?GITHUB_(?:ENV|PATH)\}?"
)

SETUP_DANGEROUS_CALLS = {
    "os.system", "os.popen", "subprocess.run", "subprocess.Popen", "subprocess.call",
    "subprocess.check_output", "subprocess.check_call", "eval", "exec",
    "urllib.request.urlopen", "urlopen", "requests.get", "requests.post",
    "socket.socket", "socket.create_connection", "base64.b64decode", "b64decode",
}


def _make(rule, rel_path, lineno, code, cause, fix):
    cwe, vector, score = rule_metadata(rule)
    snippet = code.strip()[:160]
    return StealthFinding(rule, cwe, vector, rel_path, lineno, snippet, score, cause, fix)


def _call_name(node):
    if isinstance(node.func, ast.Name):
        return node.func.id
    if isinstance(node.func, ast.Attribute):
        parts = [node.func.attr]
        cur = node.func.value
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            parts.append(cur.id)
        return ".".join(reversed(parts))
    return ""


def _scan_setup_py(full_path, rel_path, text, lines):
    findings = []
    try:
        tree = ast.parse(text, filename=full_path)
    except SyntaxError:
        return findings
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = _call_name(node)
            if name in SETUP_DANGEROUS_CALLS:
                code = lines[node.lineno - 1] if 1 <= node.lineno <= len(lines) else ""
                findings.append(_make(
                    "supply-chain-hook",
                    rel_path,
                    node.lineno,
                    code,
                    f"Install-time execution risk: setup.py calls {name}() during pip install",
                    "Audit setup.py carefully; replace imperative install hooks with declarative pyproject.toml metadata",
                ))
    return findings


def _scan_package_json_hooks(rel_path, text):
    findings = []
    try:
        data = json.loads(text)
    except ValueError:
        return findings
    scripts = data.get("scripts")
    if not isinstance(scripts, dict):
        return findings
    for hook in NPM_HOOKS:
        cmd = scripts.get(hook)
        if isinstance(cmd, str) and NPM_RISKY_CMD.search(cmd):
            findings.append(_make(
                "supply-chain-hook",
                rel_path,
                1,
                f'"{hook}": "{cmd}"',
                f"Suspicious npm lifecycle hook '{hook}' executes shell/network/inline code on install",
                "Inspect the install script for supply-chain backdoors and run npm install --ignore-scripts if untrusted",
            ))
    return findings


def _scan_github_workflow(rel_path, lines):
    findings = []
    full_text = "\n".join(lines)
    has_pr_target = bool(GHA_PR_TARGET.search(full_text))
    in_run_block = False
    run_indent = 0
    for lineno, raw in enumerate(lines, 1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        if in_run_block and indent <= run_indent:
            in_run_block = False

        if has_pr_target and GHA_UNTRUSTED_CHECKOUT.search(stripped):
            findings.append(_make(
                "gha-pwn-request",
                rel_path,
                lineno,
                stripped,
                "GitHub Actions Pwn Request: pull_request_target workflow checks out untrusted PR head code with write/secrets context",
                "Never checkout PR head code inside pull_request_target; use pull_request trigger or isolate untrusted code in an unprivileged workflow",
            ))

        if re.match(r"^(?:-\s+)?run\s*:", stripped):
            after = stripped.split(":", 1)[1].strip()
            if after in ("|", ">", "|-", ">-"):
                in_run_block = True
                run_indent = indent
            elif GHA_ENV_INJECT.search(after):
                findings.append(_make(
                    "gha-script-injection",
                    rel_path,
                    lineno,
                    stripped,
                    "Untrusted GitHub workflow value appended directly to GITHUB_ENV/GITHUB_PATH (env injection -> RCE)",
                    "Validate/sanitize values and use multiline EOF delimiters with an env: variable instead of direct ${{ ... }}",
                ))
            elif GHA_UNTRUSTED_EXPR.search(after):
                findings.append(_make(
                    "gha-script-injection",
                    rel_path,
                    lineno,
                    stripped,
                    "Untrusted GitHub event expression interpolated directly into workflow run: shell command",
                    "Pass the value through an env: variable and quote \"$VAR\" in the shell script instead of ${{ ... }}",
                ))
            continue

        if in_run_block and GHA_ENV_INJECT.search(stripped):
            findings.append(_make(
                "gha-script-injection",
                rel_path,
                lineno,
                stripped,
                "Untrusted GitHub workflow value appended directly to GITHUB_ENV/GITHUB_PATH (env injection -> RCE)",
                "Pass via env: and sanitize newlines before writing to GITHUB_ENV or GITHUB_PATH",
            ))
        elif in_run_block and GHA_UNTRUSTED_EXPR.search(stripped):
            findings.append(_make(
                "gha-script-injection",
                rel_path,
                lineno,
                stripped,
                "Untrusted GitHub event expression interpolated directly into workflow run: script block",
                "Assign ${{ ... }} to a step env: variable and reference \"$ENV_VAR\" safely in shell",
            ))
    return findings


def scan_stealth(repo_path):
    repo_path = os.path.abspath(repo_path)
    findings = []
    scanned = 0

    for dirpath, dirnames, filenames in os.walk(repo_path):
        # Allow .github/workflows while skipping other dot-dirs like .git/.venv
        dirnames[:] = [
            d for d in dirnames
            if d not in SKIP_DIRS and (not d.startswith(".") or d == ".github")
        ]
        for filename in sorted(filenames):
            ext = os.path.splitext(filename)[1].lower()
            if ext not in CODE_EXTS:
                continue
            full_path = os.path.join(dirpath, filename)
            try:
                if os.path.getsize(full_path) > MAX_FILE_BYTES:
                    continue
                with open(full_path, encoding="utf-8", errors="ignore") as handle:
                    text = handle.read()
            except OSError:
                continue

            scanned += 1
            rel_path = os.path.relpath(full_path, repo_path)
            norm_rel = rel_path.replace("\\", "/")
            lines = text.splitlines()

            if filename == "setup.py":
                findings.extend(_scan_setup_py(full_path, rel_path, text, lines))
            elif filename == "package.json":
                findings.extend(_scan_package_json_hooks(rel_path, text))
            elif norm_rel.startswith(".github/workflows/") and ext in (".yml", ".yaml"):
                findings.extend(_scan_github_workflow(rel_path, lines))

            # Skip self-tests when checking pattern signatures
            is_test = filename.startswith("test_") or filename.endswith("_test.py") or "/tests/" in f"/{norm_rel}"
            for lineno, line in enumerate(lines, 1):
                if BIDI_RE.search(line):
                    findings.append(_make(
                        "trojan-source",
                        rel_path,
                        lineno,
                        repr(line.strip()),
                        "Hidden Unicode BiDi override character detected (Trojan Source CVE-2021-42574)",
                        "Remove all invisible bidirectional control characters and inspect the true execution order",
                    ))
                elif ZERO_WIDTH_RE.search(line) and ext not in (".yml", ".yaml", ".json"):
                    findings.append(_make(
                        "trojan-source",
                        rel_path,
                        lineno,
                        repr(line.strip()),
                        "Invisible zero-width Unicode character embedded in source code",
                        "Strip zero-width characters and verify identifiers/strings weren't spoofing another symbol",
                    ))
                elif HOMOGLYPH_IDENT_RE.search(line) and ext not in (".yml", ".yaml", ".json"):
                    match = HOMOGLYPH_IDENT_RE.search(line)
                    findings.append(_make(
                        "trojan-source",
                        rel_path,
                        lineno,
                        repr(match.group(0)),
                        f"Mixed-script homoglyph identifier {match.group(0)!r} mixes Latin with Cyrillic/Greek characters",
                        "Replace confusable non-ASCII characters with plain ASCII identifiers and audit for shadowed functions",
                    ))

                if is_test:
                    continue

                if HEX_ESCAPE_CHAIN.search(line):
                    findings.append(_make(
                        "obfuscated-exec",
                        rel_path,
                        lineno,
                        line,
                        "Long hex-escaped byte/string sequence (common payload obfuscation technique)",
                        "Decode and inspect the literal contents; replace obfuscated strings with plain readable code",
                    ))
                if CHR_CHAIN.search(line):
                    findings.append(_make(
                        "obfuscated-exec",
                        rel_path,
                        lineno,
                        line,
                        "chr() concatenation chain used to hide strings or function names",
                        "Decode the constructed string and verify it is not hiding eval/exec/shell commands",
                    ))
                if BASE64_PIPE.search(line):
                    findings.append(_make(
                        "obfuscated-exec",
                        rel_path,
                        lineno,
                        line,
                        "Base64-decoded payload piped directly into an interpreter/shell",
                        "Decode and inspect the payload immediately; remove obfuscated shell execution",
                    ))
                if PS_ENCODED.search(line):
                    findings.append(_make(
                        "obfuscated-exec",
                        rel_path,
                        lineno,
                        line,
                        "Encoded or download-and-execute PowerShell command detected",
                        "Decode the PowerShell payload and verify legitimacy; never run encoded commands in build scripts",
                    ))
                if EXFIL_WEBHOOK.search(line):
                    findings.append(_make(
                        "exfil-webhook",
                        rel_path,
                        lineno,
                        line,
                        "Hardcoded Discord/Slack/Telegram webhook URL (credential leak or data exfiltration channel)",
                        "Rotate/revoke the webhook URL and verify no sensitive host/env data is being sent to it",
                    ))
                if ext == ".py" and PY_SUSPICIOUS_IMPORT.search(line):
                    findings.append(_make(
                        "obfuscated-exec",
                        rel_path,
                        lineno,
                        line,
                        "Inline __import__() of OS/network/execution module (common static-scanner evasion)",
                        "Use normal top-level imports and audit why the call was obscured",
                    ))

    # Dedupe by (rule, file, line)
    seen = set()
    unique = []
    for f in findings:
        key = (f.rule, f.file, f.line)
        if key not in seen:
            seen.add(key)
            unique.append(f)

    unique.sort(key=lambda f: (-f.score, f.file, f.line))
    return scanned, unique

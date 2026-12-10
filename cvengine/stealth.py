#Stealth.py  Hidden, obfuscated, and supply-chain threat detector
# Catches Trojan Source BiDi chars, malicious setup.py/package.json install hooks, GitHub Actions script injection, encoded payloads, and exfil webhooks.
import ast
from collections import namedtuple
import json
import os
import re

from cvengine.explain import rule_metadata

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
SCRIPT_HEX_EXTS = {".py", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs", ".php", ".rb", ".sh", ".bash", ".zsh", ".ps1"}

# Trojan Source Unicode BiDi overrides (CVE-2021-42574), zero-width & mixed-script homoglyph spoofing
BIDI_OVERRIDE_RE = re.compile(r"[\u202a-\u202e\u2066-\u2069]")
BIDI_RE = re.compile(r"[\u202a-\u202e\u2066-\u2069\u200e\u200f]")
ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200d\u2060]")
EMOJI_ZWJ_RE = re.compile(
    r"[\U00010000-\U0010ffff\u2600-\u27bf\u0600-\u06ff\u0900-\u0dff][\u200c\u200d]|"
    r"[\u200c\u200d][\U00010000-\U0010ffff\u2600-\u27bf\ufe0f\u0600-\u06ff\u0900-\u0dff]"
)
HOMOGLYPH_IDENT_RE = re.compile(
    r"(?<!\\)(?<!\w)(?:[A-Za-z_]+[\u0370-\u03ff\u0400-\u04ff][\w\u0370-\u03ff\u0400-\u04ff]*|"
    r"[\u0370-\u03ff\u0400-\u04ff]+[A-Za-z_][\w\u0370-\u03ff\u0400-\u04ff]*)"
)
MATH_UNIT_RE = re.compile(r"^[μµΔΩΣΠλθσ][A-Za-z0-9_]{1,2}$")
LOCALE_PATH_HINTS = ("/locales/", "/locale/", "/i18n/", "/translations/", "/l10n/", "-locales/", "_locales/")
HEX_BYTE_RE = re.compile(r"\\x([0-9a-fA-F]{2})")


def _is_locale_path(norm_rel):
    low = "/" + norm_rel.lower()
    if any(h in low for h in LOCALE_PATH_HINTS):
        return True
    base = os.path.basename(low)
    return ".locale." in base or base.startswith("locale_") or base.endswith("_locale.ts") or base.endswith("_locale.js")


def _is_printable_hex_payload(match_text):
    vals = [int(h, 16) for h in HEX_BYTE_RE.findall(match_text)]
    if not vals:
        return False
    printable = sum(1 for b in vals if 32 <= b <= 126 or b in (9, 10, 13))
    return (printable / len(vals)) >= 0.75

# Obfuscation & hidden payload patterns
HEX_ESCAPE_CHAIN = re.compile(r"(?:\\x[0-9a-fA-F]{2}){8,}")
CHR_CHAIN = re.compile(r"(?:chr\(\s*\d+\s*\)\s*(?:\+|,)\s*){5,}")
BASE64_PIPE = re.compile(r"base64\s+(?:-d|--decode)[^\n|]*\|\s*(?:sh|bash|zsh|python|perl|node)\b", re.IGNORECASE)
PS_ENCODED = re.compile(r"\b(?:powershell|pwsh)(?:\.exe)?\s+[^\n]*(?:-e(?:nc(?:odedcommand)?)?\s+[A-Za-z0-9+/=]{20,}|DownloadString|Invoke-Expression|\bIEX\b)", re.IGNORECASE)
EXFIL_WEBHOOK = re.compile(r"https://(?:discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+|hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+|api\.telegram\.org/bot[0-9]+:[A-Za-z0-9_-]+/)")
PY_SUSPICIOUS_IMPORT = re.compile(r"""__import__\(\s*['"](?:os|subprocess|socket|urllib|urllib\.request|http\.client|pty|ctypes)['"]\s*\)""")
STEALTH_PAYLOAD_HINTS = (
    "\\x", "chr(", "base64", "powershell", "pwsh",
    "discord.com/api/webhooks", "discordapp.com/api/webhooks",
    "hooks.slack.com/services", "api.telegram.org/bot", "__import__(",
)
EXFIL_SOURCE_HINTS = ("os.environ", "process.env.GITHUB_", "process.env.AWS_", "/.ssh/", "/.aws/credentials", "/etc/passwd")

# Malicious npm lifecycle hooks (inline commands + referenced local scripts)
NPM_HOOKS = ("preinstall", "install", "postinstall", "prepare", "preuninstall")
NPM_RISKY_CMD = re.compile(r"(?:\bcurl\b|\bwget\b|\bbase64\b|\bpowershell\b|\bpwsh\b|\bnc\b|\bncat\b|node\s+-e\b|python[3]?\s+-c\b|/dev/tcp/)", re.IGNORECASE)
NPM_SCRIPT_REF = re.compile(r"\b(?:node|python3?|sh|bash)\s+([./A-Za-z0-9_-]+\.(?:js|mjs|cjs|py|sh))\b")
HOOK_SCRIPT_RISKY = re.compile(
    r"(?:https?\s*\.\s*(?:get|request)|fetch\s*\(|axios\.|net\.connect|child_process|os\.system|subprocess\.|"
    r"urllib\.request|requests\.(?:get|post)|process\.env\.GITHUB_|fs\.writeFile(?:Sync)?)"
)

# GuardDog-style two-punch behavioral exfiltration correlation
EXFIL_SOURCE_RE = re.compile(r"(?:os\.environ|process\.env\.GITHUB_|process\.env\.AWS_|/\.ssh/|/\.aws/credentials|/etc/passwd)")
EXFIL_ENCODE_RE = re.compile(r"(?:base64\.b64encode|Buffer\.from\([^)]*\)\.toString\(\s*['\"](?:base64|hex)['\"]|btoa\s*\()")
EXFIL_NETWORK_RE = re.compile(r"(?:requests\.post|urllib\.request\.urlopen|https?\.request|fetch\s*\(|socket\.create_connection|\.connect\s*\()")

# GitHub Actions untrusted expression injection, Pwn Requests, unpinned actions & excessive perms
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
GHA_USES_RE = re.compile(r"^(?:-\s+)?uses\s*:\s*['\"]?([A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+)@([^\s'\"#]+)")
GHA_FULL_SHA = re.compile(r"^[0-9a-fA-F]{40}$")
GHA_TRUSTED_OWNERS = {"actions", "github", "dependabot"}
GHA_WRITE_ALL = re.compile(r"^permissions\s*:\s*write-all\b")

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


def _scan_package_json_hooks(full_path, rel_path, text):
    findings = []
    try:
        data = json.loads(text)
    except ValueError:
        return findings
    scripts = data.get("scripts")
    if not isinstance(scripts, dict):
        return findings
    pkg_dir = os.path.dirname(full_path)
    for hook in NPM_HOOKS:
        cmd = scripts.get(hook)
        if not isinstance(cmd, str):
            continue
        if NPM_RISKY_CMD.search(cmd):
            findings.append(_make(
                "supply-chain-hook",
                rel_path,
                1,
                f'"{hook}": "{cmd}"',
                f"Suspicious npm lifecycle hook '{hook}' executes shell/network/inline code on install",
                "Inspect the install script for supply-chain backdoors and run npm install --ignore-scripts if untrusted",
            ))
            continue
        # GuardDog-style follow-through: inspect local script invoked by install hook
        ref_m = NPM_SCRIPT_REF.search(cmd)
        if ref_m:
            script_rel = ref_m.group(1)
            script_path = os.path.normpath(os.path.join(pkg_dir, script_rel))
            if script_path.startswith(pkg_dir) and os.path.isfile(script_path):
                try:
                    with open(script_path, encoding="utf-8", errors="ignore") as sh:
                        script_body = sh.read(65536)
                except OSError:
                    script_body = ""
                hit = HOOK_SCRIPT_RISKY.search(script_body)
                if hit:
                    findings.append(_make(
                        "supply-chain-hook",
                        rel_path,
                        1,
                        f'"{hook}": "{cmd}" -> {hit.group(0)}',
                        f"npm lifecycle hook '{hook}' runs {script_rel} which performs network/shell/workspace-tampering ({hit.group(0)})",
                        "Audit the referenced install script for credential exfiltration or build backdoors before installing",
                    ))
    return findings


GHA_COMPROMISED_SHAS = {
    "0e58ed8671d6b60d0890c21b07f8835ace038e67",  # tj-actions/changed-files CVE-2025-30066
}
GHA_COMPROMISED_UNPINNED = {
    "tj-actions/changed-files": "CVE-2025-30066 (runner secret-dump supply-chain attack)",
    "tj-actions/eslint-changed-files": "CVE-2025-30066 related tj-actions compromise",
    "reviewdog/action-setup": "CVE-2025-30154 (mutable v1 tag compromise)",
}
GHA_PRIVILEGED_CACHE_TRIGGER = re.compile(
    r"(?:\bpull_request_target\b|\bworkflow_run\b|\brelease\s*:|\bpublish\b|"
    r"pypa/gh-action-pypi-publish|npm\s+publish|twine\s+upload|gh\s+release\s+create)",
    re.IGNORECASE,
)
GHA_CACHE_SAFE_MODE = re.compile(r"cache-mode\s*:\s*['\"]?(?:none|write|write-only)['\"]?", re.IGNORECASE)


def _scan_github_workflow(rel_path, lines):
    findings = []
    full_text = "\n".join(lines)
    has_pr_target = bool(GHA_PR_TARGET.search(full_text))
    has_priv_cache_ctx = bool(GHA_PRIVILEGED_CACHE_TRIGGER.search(full_text))
    has_upload_artifact = "actions/upload-artifact@" in full_text
    in_run_block = False
    run_indent = 0
    for lineno, raw in enumerate(lines, 1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        if in_run_block and indent <= run_indent:
            in_run_block = False

        if GHA_WRITE_ALL.match(stripped):
            findings.append(_make(
                "gha-excessive-perms",
                rel_path,
                lineno,
                stripped,
                "GitHub Actions workflow grants broad permissions: write-all to GITHUB_TOKEN",
                "Follow least privilege: set permissions: {} at workflow level and grant only needed scopes per job",
            ))

        uses_m = GHA_USES_RE.match(stripped)
        if uses_m:
            action_ref, tag = uses_m.group(1), uses_m.group(2)
            action_low = action_ref.lower()
            tag_low = tag.lower()
            owner = action_low.split("/", 1)[0]
            step_window = "\n".join(lines[lineno:min(len(lines), lineno + 10)])

            if tag_low in GHA_COMPROMISED_SHAS or (action_low in GHA_COMPROMISED_UNPINNED and not GHA_FULL_SHA.match(tag)):
                advisory = GHA_COMPROMISED_UNPINNED.get(action_low, "known compromised GitHub Action commit")
                findings.append(_make(
                    "gha-compromised-action",
                    rel_path,
                    lineno,
                    stripped,
                    f"Workflow references compromised/high-risk action '{action_ref}@{tag}' ({advisory})",
                    "Remove or migrate to a verified clean commit SHA and rotate any secrets exposed to this workflow",
                ))
            elif owner not in GHA_TRUSTED_OWNERS and not GHA_FULL_SHA.match(tag):
                findings.append(_make(
                    "gha-unpinned-action",
                    rel_path,
                    lineno,
                    stripped,
                    f"Third-party GitHub Action '{action_ref}@{tag}' is pinned to a mutable tag/branch instead of a 40-char commit SHA",
                    "Pin third-party actions to a full immutable 40-char commit SHA (e.g. uses: owner/repo@<sha> # v1.2.3)",
                ))

            # Zizmor artipacked: actions/checkout without persist-credentials: false in artifact-uploading workflow
            if action_low == "actions/checkout" and has_upload_artifact:
                if not re.search(r"persist-credentials\s*:\s*false", step_window, re.IGNORECASE):
                    findings.append(_make(
                        "gha-artipacked",
                        rel_path,
                        lineno,
                        stripped,
                        "actions/checkout persists git credentials on disk in a workflow that uploads build artifacts (artipacked leak risk)",
                        "Add `persist-credentials: false` under `with:` on actions/checkout unless git push is explicitly required",
                    ))

            # Zizmor cache-poisoning: actions/cache (not save-only) in privileged or release workflow
            if has_priv_cache_ctx and action_low in ("actions/cache", "actions/cache/restore"):
                if not GHA_CACHE_SAFE_MODE.search(step_window):
                    findings.append(_make(
                        "gha-cache-poisoning",
                        rel_path,
                        lineno,
                        stripped,
                        "Privileged or release workflow restores from shared GitHub Actions cache (cache poisoning / Cacheract risk)",
                        "Disable cache restoration in release/privileged workflows (or set cache-mode: none / isolate untrusted builds)",
                    ))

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


def _scan_stealth_file(full_path, rel_path, ext, text, findings):
    filename = os.path.basename(rel_path)
    norm_rel = rel_path.replace("\\", "/")
    lines = None

    def get_lines():
        nonlocal lines
        if lines is None:
            lines = text.splitlines()
        return lines

    if filename == "setup.py":
        findings.extend(_scan_setup_py(full_path, rel_path, text, get_lines()))
    elif filename == "package.json":
        findings.extend(_scan_package_json_hooks(full_path, rel_path, text))
    elif norm_rel.startswith(".github/workflows/") and ext in (".yml", ".yaml"):
        findings.extend(_scan_github_workflow(rel_path, get_lines()))

    # Skip self-tests when checking pattern signatures (Python + JS/TS test/spec/e2e files)
    low_rel = "/" + norm_rel.lower()
    low_name = filename.lower()
    is_test = (
        low_name.startswith("test_")
        or low_name.endswith(("_test.py", "_test.go", ".spec.ts", ".spec.js", ".spec.tsx", ".test.ts", ".test.js", ".test.tsx"))
        or any(d in low_rel for d in ("/tests/", "/__tests__/", "/e2e/"))
    )

    # GuardDog-style behavioral correlation: sensitive env/cred access + encoding + outbound network in same file
    if not is_test and ext in (".py", ".js", ".ts", ".mjs", ".cjs") and any(h in text for h in EXFIL_SOURCE_HINTS):
        src_m = EXFIL_SOURCE_RE.search(text)
        if src_m and EXFIL_ENCODE_RE.search(text):
            net_m = EXFIL_NETWORK_RE.search(text)
            if net_m:
                line_no = text[:net_m.start()].count("\n") + 1
                ls = get_lines()
                findings.append(_make(
                    "supply-chain-exfil",
                    rel_path,
                    line_no,
                    ls[line_no - 1] if 1 <= line_no <= len(ls) else "",
                    f"Behavioral exfiltration combo: file accesses sensitive data ({src_m.group(0)}), encodes it, and sends outbound traffic ({net_m.group(0)})",
                    "Inspect this file for credential/environment exfiltration or supply-chain malware",
                ))

    # Fast C-level bypass: plain ASCII files never have Unicode BiDi/zero-width/homoglyph attacks
    needs_unicode = (not text.isascii()) and (not is_test)
    is_locale = _is_locale_path(norm_rel)
    needs_payload = False
    if not is_test:
        low = text.lower()
        needs_payload = any(h in low for h in STEALTH_PAYLOAD_HINTS)
    if not needs_unicode and not needs_payload:
        return

    for lineno, line in enumerate(get_lines(), 1):
        if needs_unicode and not line.isascii():
            bidi_match = BIDI_OVERRIDE_RE.search(line) if (ext == ".json" or is_locale) else BIDI_RE.search(line)
            if bidi_match:
                findings.append(_make(
                    "trojan-source",
                    rel_path,
                    lineno,
                    repr(line.strip()),
                    "Hidden Unicode BiDi override character detected (Trojan Source CVE-2021-42574)",
                    "Remove all invisible bidirectional control characters and inspect the true execution order",
                ))
            elif not is_locale and ZERO_WIDTH_RE.search(line) and ext not in (".yml", ".yaml", ".json") and not EMOJI_ZWJ_RE.search(line):
                findings.append(_make(
                    "trojan-source",
                    rel_path,
                    lineno,
                    repr(line.strip()),
                    "Invisible zero-width Unicode character embedded in source code",
                    "Strip zero-width characters and verify identifiers/strings weren't spoofing another symbol",
                ))
            elif not is_locale and ext not in (".yml", ".yaml", ".json"):
                match = HOMOGLYPH_IDENT_RE.search(line)
                if match and not MATH_UNIT_RE.match(match.group(0)):
                    findings.append(_make(
                        "trojan-source",
                        rel_path,
                        lineno,
                        repr(match.group(0)),
                        f"Mixed-script homoglyph identifier {match.group(0)!r} mixes Latin with Cyrillic/Greek characters",
                        "Replace confusable non-ASCII characters with plain ASCII identifiers and audit for shadowed functions",
                    ))

        if not needs_payload:
            continue

        if ext in SCRIPT_HEX_EXTS:
            hex_m = HEX_ESCAPE_CHAIN.search(line)
            if hex_m and _is_printable_hex_payload(hex_m.group(0)):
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


def scan_stealth(repo_path, file_cache=None):
    repo_path = os.path.abspath(repo_path)
    findings = []
    scanned = 0

    if file_cache is not None:
        for rel_path, ext, text in file_cache:
            if ext not in CODE_EXTS:
                continue
            scanned += 1
            _scan_stealth_file(os.path.join(repo_path, rel_path), rel_path, ext, text, findings)
    else:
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
                _scan_stealth_file(full_path, os.path.relpath(full_path, repo_path), ext, text, findings)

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

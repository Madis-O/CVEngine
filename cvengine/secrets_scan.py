#Secrets_scan.py  Offline hardcoded secret and credential scanner
# Walks a repo for leaked API keys, private keys, tokens, and hardcoded passwords.
from collections import Counter, namedtuple
import math
import os
import re

from cvengine.explain import rule_metadata

SecretFinding = namedtuple(
    "SecretFinding",
    ["rule", "cwe", "vector", "file", "line", "match", "score", "cause", "fix"],
)

SKIP_DIRS = {
    ".git", ".venv", "venv", "env", "__pycache__", "node_modules",
    "build", "dist", ".tox", ".mypy_cache", "vendor", "benchmarks",
}

SKIP_EXTS = {
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".zip", ".tar", ".gz",
    ".whl", ".pyc", ".so", ".dylib", ".dll", ".exe", ".bin", ".lock", ".svg",
}

MAX_FILE_BYTES = 512 * 1024

PATTERNS = [
    (
        "private-key",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
        9.5,
        "Private cryptographic key committed in source",
        "Remove the key from source and git history, revoke it, and load keys from a secrets manager",
    ),
    (
        "aws-access-key",
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        9.0,
        "AWS access key ID found in source",
        "Rotate the IAM key immediately and use IAM roles or environment variables",
    ),
    (
        "aws-secret-key",
        re.compile(
            r"""(?i)\baws_?secret_?(?:access_?)?key\b\s*[:=]\s*['"]?([A-Za-z0-9/+=]{40})['"]?(?![A-Za-z0-9/+=])"""
        ),
        9.1,
        "AWS secret access key found in source",
        "Rotate the IAM secret key immediately and load AWS credentials via IAM roles or environment variables",
    ),
    (
        "github-token",
        re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b"),
        9.0,
        "GitHub personal/OAuth access token found in source",
        "Revoke the token in GitHub settings and inject via CI/environment secrets",
    ),
    (
        "slack-token",
        re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,48}\b"),
        8.5,
        "Slack API token found in source",
        "Revoke the Slack token and move it to environment configuration",
    ),
    (
        "stripe-live-key",
        re.compile(r"\bsk_live_[0-9a-zA-Z]{24,}\b"),
        9.0,
        "Stripe live secret key found in source",
        "Roll the Stripe secret key immediately and load from server-side secrets",
    ),
    (
        "google-api-key",
        re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"),
        8.0,
        "Google API key found in source",
        "Restrict or rotate the key in Google Cloud Console and move out of source",
    ),
    (
        "jwt-token",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
        7.0,
        "Hardcoded JWT token found in source",
        "Remove static tokens from code and issue short-lived tokens at runtime",
    ),
    (
        "anthropic-api-key",
        re.compile(r"\bsk-ant-api\d{2}-[A-Za-z0-9_-]{20,}\b"),
        9.1,
        "Anthropic API key found in source",
        "Revoke the key in Anthropic Console immediately and inject via environment secrets",
    ),
    (
        "openai-api-key",
        re.compile(r"\bsk-proj-[A-Za-z0-9_-]{20,}\b"),
        9.1,
        "OpenAI project API key found in source",
        "Revoke the key in OpenAI dashboard immediately and load from environment variables",
    ),
    (
        "npm-token",
        re.compile(r"\bnpm_[A-Za-z0-9]{36}\b"),
        9.1,
        "npm registry auth token found in source (supply-chain publish risk)",
        "Revoke the npm token immediately and use short-lived CI OIDC / secrets",
    ),
    (
        "pypi-token",
        re.compile(r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{20,}\b"),
        9.1,
        "PyPI API token found in source (supply-chain publish risk)",
        "Revoke the PyPI token immediately and switch to Trusted Publishers (OIDC)",
    ),
    (
        "generic-secret-assign",
        re.compile(
            r"""(?i)(?:\b(?:password|passwd|pwd|api_key|apikey|secret_key|access_token|auth_token|private_key|cookieSecret|cryptoKey|jwtSecret|jwt_secret|signing_key|client_secret)\b|\[['"](?:SECRET_KEY|API_KEY|JWT_SECRET|PRIVATE_KEY)['"]\])\s*[:=]\s*['"]([^'"\s]{4,})['"]"""
        ),
        7.5,
        "Hardcoded credential or API secret assignment",
        "Move credentials to environment variables or a vault instead of hardcoding in source",
    ),
]

PLACEHOLDERS = (
    "example", "changeme", "your_", "your-", "dummy", "placeholder", "xxxx",
    "test_", "fake", "sample", "foobar", "000000",
)
EXACT_PLACEHOLDERS = {
    "test", "dev", "prod", "local", "foo", "bar", "baz", "root", "admin",
    "none", "null", "true", "false", "secret", "password", "passwd", "config", "demo",
}
DOC_OR_TEST_DIRS = {
    "tests", "test", "__tests__", "e2e", "docs", "doc", "examples", "example",
    "fixtures", "testdata", "mocks", "mock", "locales", "locale", "i18n",
}

PREFILTER = re.compile(
    r"(?i)PRIVATE KEY|AKIA|ASIA|gh[pousr]_|xox[baprs]-|sk_live_|sk-ant-api|sk-proj-|npm_|pypi-AgEI|AIza|eyJ|"
    r"password|passwd|pwd|api_key|apikey|secret_key|access_token|auth_token|private_key|"
    r"cookiesecret|cryptokey|jwtsecret|jwt_secret|signing_key|client_secret|token|secret|bearer|credential"
)
SECRET_HINTS = (
    "private key", "akia", "asia", "ghp_", "gho_", "ghu_", "ghs_", "ghr_",
    "xoxb-", "xoxa-", "xoxp-", "xoxr-", "xoxs-", "sk_live_", "sk-ant-api",
    "sk-proj-", "npm_", "pypi-agei", "aiza", "eyj", "password", "passwd",
    "pwd", "api_key", "apikey", "secret_key", "access_token", "auth_token",
    "private_key", "cookiesecret", "cryptokey", "jwtsecret", "jwt_secret",
    "signing_key", "client_secret", "token", "secret", "bearer", "credential",
)
ENTROPY_ASSIGN = re.compile(
    r"""(?i)\b[A-Za-z0-9_]*(?:token|secret|key|auth|bearer|credential)[A-Za-z0-9_]*\b\s*[:=]\s*['"]([A-Za-z0-9+/=_\-]{20,120})['"]"""
)
PEM_BODY_LINE = re.compile(r"^[A-Za-z0-9+/=]{16,}$")


def _shannon_entropy(text):
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _has_pem_body(lines, line_idx, line):
    # Skip bare PEM header strings inside code (e.g. writer.print("-----BEGIN PRIVATE KEY-----"))
    after = line.split("PRIVATE KEY-----", 1)[-1]
    if re.search(r"(?:\\n)?[A-Za-z0-9+/=]{20,}", after):
        return True
    # Check next few lines for real base64 key material or PEM Proc-Type/DEK-Info header
    for nxt in lines[line_idx:line_idx + 4]:
        s = nxt.strip().strip('"\'+,;\\ ')
        if not s:
            continue
        if s.startswith(("Proc-Type:", "DEK-Info:")):
            return True
        if PEM_BODY_LINE.match(s):
            return True
    return False


def _mask(value):
    text = value.strip()
    if len(text) <= 10:
        return text[:3] + "***"
    return text[:6] + "..." + text[-4:]


def _looks_placeholder(text):
    if text.startswith(("$", "<", "{", "%", "/")):
        return True
    if "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789" in text:
        return True
    lower = text.lower()
    if lower in EXACT_PLACEHOLDERS:
        return True
    return any(p in lower for p in PLACEHOLDERS)


def _is_doc_or_test_path(rel_path):
    norm = rel_path.replace("\\", "/")
    parts = [p.lower() for p in norm.split("/")]
    if any(p in DOC_OR_TEST_DIRS for p in parts[:-1]):
        return True
    fname = parts[-1]
    return (
        fname.startswith("test_")
        or fname.endswith(("_test.py", "_test.go", "test.java", ".test.js", ".test.ts", ".spec.js", ".spec.ts", ".min.js", ".min.css", ".rst", ".md"))
    )


def _scan_secret_text(rel_path, text, findings):
    if len(text) < 10:
        return
    lower_text = text.lower()
    if not any(h in lower_text for h in SECRET_HINTS):
        return
    is_doc_or_test = _is_doc_or_test_path(rel_path)
    lines = text.splitlines()
    for line_no, line in enumerate(lines, 1):
        if len(line) < 10:
            continue
        low_line = line.lower()
        if not any(h in low_line for h in SECRET_HINTS):
            continue
        matched = False
        for rule, regex, score, cause, fix in PATTERNS:
            match = regex.search(line)
            if not match:
                continue
            raw = match.group(1) if match.lastindex else match.group(0)
            if rule == "private-key" and not _has_pem_body(lines, line_no, line):
                continue
            if rule == "generic-secret-assign" and (is_doc_or_test or _looks_placeholder(raw)):
                continue
            if _looks_placeholder(raw):
                continue
            if is_doc_or_test and rule in ("openai-api-key", "github-token", "slack-token", "jwt-token", "anthropic-api-key"):
                continue
            cwe, vector, cvss = rule_metadata(rule)
            findings.append(
                SecretFinding(
                    rule=rule,
                    cwe=cwe,
                    vector=vector,
                    file=rel_path,
                    line=line_no,
                    match=_mask(raw),
                    score=cvss,
                    cause=cause,
                    fix=fix,
                )
            )
            matched = True
            break
        if not matched and not is_doc_or_test:
            ent_m = ENTROPY_ASSIGN.search(line)
            if ent_m:
                val = ent_m.group(1)
                if not _looks_placeholder(val) and not val.startswith("http") and _shannon_entropy(val) >= 4.2:
                    cwe, vector, cvss = rule_metadata("high-entropy-secret")
                    findings.append(
                        SecretFinding(
                            rule="high-entropy-secret",
                            cwe=cwe,
                            vector=vector,
                            file=rel_path,
                            line=line_no,
                            match=_mask(val),
                            score=cvss,
                            cause=f"High-entropy credential/token literal (Shannon entropy {_shannon_entropy(val):.2f})",
                            fix="Verify whether this high-entropy value is a live secret; rotate and move to environment variables",
                        )
                    )


def scan_secrets(repo_path, file_cache=None, include_vendored=False):
    repo_path = os.path.abspath(repo_path)
    findings = []
    scanned = 0
    skip_dirs = {".git", ".venv", "venv", "env", "__pycache__", ".tox", ".mypy_cache"} if include_vendored else SKIP_DIRS

    if file_cache is not None:
        for rel_path, ext, text in file_cache:
            if ext in SKIP_EXTS:
                continue
            parts = rel_path.replace("\\", "/").split("/")
            if any(p in skip_dirs or p.startswith(".") for p in parts[:-1]):
                continue
            scanned += 1
            _scan_secret_text(rel_path, text, findings)
    else:
        for dirpath, dirnames, filenames in os.walk(repo_path):
            dirnames[:] = [d for d in dirnames if d not in skip_dirs and not d.startswith(".")]
            for filename in sorted(filenames):
                ext = os.path.splitext(filename)[1].lower()
                if ext in SKIP_EXTS:
                    continue
                full_path = os.path.join(dirpath, filename)
                try:
                    with open(full_path, encoding="utf-8-sig", errors="ignore") as handle:
                        text = handle.read(MAX_FILE_BYTES)
                except OSError:
                    continue
                scanned += 1
                _scan_secret_text(os.path.relpath(full_path, repo_path), text, findings)

    findings.sort(key=lambda f: (-f.score, f.file, f.line))
    return scanned, findings

#Static_audit.py  Offline Python AST security sink analyzer (+ optional Bandit wrapper)
# Flags risky sinks like eval/exec, unsafe deserialization, shell=True, SQL formatting, TLS verify=False, weak crypto, and ZipSlip.
import ast
from collections import namedtuple
import json
import os
import shutil
import subprocess

StaticFinding = namedtuple(
    "StaticFinding",
    ["rule", "file", "line", "code", "score", "cause", "fix"],
)

SKIP_DIRS = {
    ".git", ".venv", "venv", "env", "__pycache__", "node_modules",
    "build", "dist", "tests", "test", "docs", "examples", ".tox",
}

SQL_KEYWORDS = ("select ", "insert ", "update ", "delete ", "drop ", "union ")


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


def _kwarg(node, name):
    for kw in node.keywords:
        if kw.arg == name:
            return kw.value
    return None


def _is_const_bool(expr, expected):
    return isinstance(expr, ast.Constant) and expr.value is expected


def _is_dynamic_sql(expr):
    if isinstance(expr, ast.JoinedStr):
        text = "".join(v.value for v in expr.values if isinstance(v, ast.Constant) and isinstance(v.value, str))
        return any(k in text.lower() for k in SQL_KEYWORDS)
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, (ast.Mod, ast.Add)):
        if isinstance(expr.left, ast.Constant) and isinstance(expr.left.value, str):
            return any(k in expr.left.value.lower() for k in SQL_KEYWORDS)
    if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute) and expr.func.attr == "format":
        if isinstance(expr.func.value, ast.Constant) and isinstance(expr.func.value.value, str):
            return any(k in expr.func.value.value.lower() for k in SQL_KEYWORDS)
    return False


def _audit_ast(tree, rel_path, lines):
    findings = []

    def add(rule, lineno, score, cause, fix):
        code = lines[lineno - 1].strip() if 1 <= lineno <= len(lines) else ""
        findings.append(StaticFinding(rule, rel_path, lineno, code, score, cause, fix))

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = _call_name(node)

            if name in ("eval", "exec"):
                add(
                    "code-exec",
                    node.lineno,
                    8.5,
                    f"Dynamic code execution via {name}()",
                    "Avoid eval/exec on untrusted input; use ast.literal_eval() or explicit parsing",
                )
            elif name in ("pickle.loads", "pickle.load", "cPickle.loads", "cPickle.load", "marshal.loads", "shelve.open"):
                add(
                    "unsafe-deserialize",
                    node.lineno,
                    8.5,
                    f"Unsafe deserialization via {name}() allows arbitrary code execution",
                    "Use JSON or a safe schema-validated format instead of pickle/marshal",
                )
            elif name in ("yaml.load", "yaml.unsafe_load"):
                loader = _kwarg(node, "Loader")
                safe_loader = (
                    name == "yaml.load"
                    and loader is not None
                    and isinstance(loader, (ast.Name, ast.Attribute))
                    and getattr(loader, "attr", getattr(loader, "id", "")) in ("SafeLoader", "CSafeLoader", "BaseLoader")
                )
                if not safe_loader:
                    add(
                        "unsafe-yaml",
                        node.lineno,
                        8.0,
                        f"{name}() without SafeLoader can instantiate arbitrary Python objects",
                        "Use yaml.safe_load() or pass Loader=yaml.SafeLoader",
                    )
            elif name in ("os.system", "os.popen"):
                add(
                    "os-shell-exec",
                    node.lineno,
                    8.0,
                    f"Shell command execution via {name}()",
                    "Use subprocess.run([...], shell=False) with an explicit argument list",
                )
            elif name.startswith("subprocess.") and _is_const_bool(_kwarg(node, "shell"), True):
                add(
                    "subprocess-shell",
                    node.lineno,
                    8.0,
                    f"{name}() invoked with shell=True",
                    "Pass command arguments as a list with shell=False to prevent command injection",
                )
            elif name.endswith(".execute") and node.args and _is_dynamic_sql(node.args[0]):
                add(
                    "sql-injection",
                    node.lineno,
                    8.5,
                    "SQL query built with string formatting/concatenation",
                    "Use parameterized queries (e.g. cursor.execute(sql, params)) instead of string formatting",
                )
            elif _is_const_bool(_kwarg(node, "verify"), False):
                add(
                    "tls-no-verify",
                    node.lineno,
                    7.0,
                    f"TLS certificate verification disabled (verify=False) in {name}()",
                    "Remove verify=False or point verify to a valid CA bundle",
                )
            elif name in ("hashlib.md5", "hashlib.sha1"):
                add(
                    "weak-hash",
                    node.lineno,
                    4.5,
                    f"Weak hash algorithm {name}()",
                    "Use SHA-256/SHA-3 for integrity, or argon2/bcrypt/scrypt for passwords",
                )
            elif name == "tempfile.mktemp":
                add(
                    "insecure-temp",
                    node.lineno,
                    6.0,
                    "tempfile.mktemp() is vulnerable to race conditions (TOCTOU)",
                    "Use tempfile.NamedTemporaryFile() or tempfile.mkstemp()",
                )
            elif name.endswith(".extractall") and _kwarg(node, "filter") is None:
                add(
                    "archive-extractall",
                    node.lineno,
                    7.0,
                    f"{name}() without path validation/filter (potential ZipSlip / TarSlip path traversal)",
                    "Validate archive member paths stay inside destination dir (or pass filter='data' in Python 3.12+)",
                )
            elif name == "ssl._create_unverified_context":
                add(
                    "tls-unverified-ctx",
                    node.lineno,
                    7.0,
                    "Unverified SSL context disables certificate validation",
                    "Use ssl.create_default_context()",
                )

    return findings


def _run_bandit(repo_path):
    bandit = shutil.which("bandit")
    if bandit is None:
        return []
    try:
        proc = subprocess.run(
            [bandit, "-r", repo_path, "-f", "json", "-q"],
            capture_output=True,
            text=True,
            timeout=60,
        )
        data = json.loads(proc.stdout)
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return []

    sev_scores = {"HIGH": 8.0, "MEDIUM": 6.0, "LOW": 3.5}
    findings = []
    for item in data.get("results", []):
        raw_file = item.get("filename", "")
        try:
            rel_path = os.path.relpath(raw_file, repo_path) if raw_file else ""
        except ValueError:
            rel_path = raw_file
        findings.append(
            StaticFinding(
                rule=f"bandit:{item.get('test_id', 'B000')}",
                file=rel_path,
                line=item.get("line_number", 0),
                code=(item.get("code") or "").strip().splitlines()[0] if item.get("code") else "",
                score=sev_scores.get(item.get("issue_severity", "LOW"), 4.0),
                cause=item.get("issue_text", "Bandit security finding"),
                fix=item.get("more_info", "Review Bandit recommendation and harden sink"),
            )
        )
    return findings


def audit_python_static(repo_path, use_bandit=True):
    repo_path = os.path.abspath(repo_path)
    findings = []
    scanned = 0

    for dirpath, dirnames, filenames in os.walk(repo_path):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
        for filename in sorted(filenames):
            if not filename.endswith(".py") or filename.startswith("test_") or filename.endswith("_test.py"):
                continue
            full_path = os.path.join(dirpath, filename)
            try:
                with open(full_path, encoding="utf-8", errors="replace") as handle:
                    source = handle.read()
                tree = ast.parse(source, filename=full_path)
            except (OSError, SyntaxError):
                continue

            scanned += 1
            rel_path = os.path.relpath(full_path, repo_path)
            findings.extend(_audit_ast(tree, rel_path, source.splitlines()))

    if use_bandit:
        existing = {(f.file, f.line) for f in findings}
        for item in _run_bandit(repo_path):
            if (item.file, item.line) not in existing:
                findings.append(item)

    findings.sort(key=lambda f: (-f.score, f.file, f.line))
    return scanned, findings

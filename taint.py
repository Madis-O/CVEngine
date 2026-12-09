#Taint.py  Intraprocedural Python AST taint/dataflow analyzer
# Tracks untrusted sources through assignments, expressions, and sanitizers into security sinks with full source->sink traces.
import ast
from collections import namedtuple
import os

from explain import rule_metadata

TaintFinding = namedtuple(
    "TaintFinding",
    ["rule", "cwe", "vector", "file", "line", "code", "score", "trace", "cause", "fix"],
)

SKIP_DIRS = {
    ".git", ".venv", "venv", "env", "__pycache__", "node_modules",
    "build", "dist", "tests", "test", "docs", "examples", ".tox",
    "benchmark", "benchmarks", "fuzzer", "fuzz",
}

IGNORED_PARAMS = {
    "self", "cls", "db", "conn", "cursor", "session", "logger", "log",
    "config", "cfg", "app", "client", "ctx", "context", "settings",
}

REQUEST_ATTRS = {
    "args", "form", "json", "data", "values", "cookies", "headers", "files",
    "GET", "POST", "FILES", "COOKIES", "META", "body", "query_params", "path_params",
}

ALL_KINDS = frozenset({"path", "shell", "sql", "code", "deser", "ssrf", "html", "xml", "regex", "ssti", "redirect"})

FULL_SANITIZERS = {"int", "float", "bool", "len", "uuid.UUID", "UUID"}
KIND_SANITIZERS = {
    "os.path.basename": "path",
    "basename": "path",
    "secure_filename": "path",
    "shlex.quote": "shell",
    "quote": "shell",
    "html.escape": "html",
    "markupsafe.escape": "html",
    "bleach.clean": "html",
    "nh3.clean": "html",
    "re.escape": "regex",
}

PATH_GUARD_FUNCS = {"commonpath", "startswith", "is_relative_to"}
SQL_RECEIVER_TOKENS = (
    "cursor", "cur", "conn", "connection", "db", "session", "engine",
    "sql", "sqlite", "postgres", "pg", "mysql", "tx", "stmt", "query", "pool",
)
NON_SQL_RECEIVERS = ("gdb", "lldb", "script", "cmd", "task", "job", "action", "runner", "workflow", "plugin")
SQL_KEYWORDS = ("select ", "insert ", "update ", "delete ", "drop ", "union ", "where ")


def _looks_sql_execute(name, arg_node):
    prefix = name.rsplit(".", 1)[0].lower()
    parts = prefix.split(".")
    if any(p in NON_SQL_RECEIVERS for p in parts):
        return False
    if any(tok in prefix for tok in SQL_RECEIVER_TOKENS):
        return True
    # Fall back to checking if the query expression itself mentions SQL or text(...)
    for sub in ast.walk(arg_node):
        if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
            low = sub.value.lower()
            if any(k in low for k in SQL_KEYWORDS):
                return True
        elif isinstance(sub, ast.Call) and _call_name(sub) in ("text", "sqlalchemy.text", "sa.text"):
            return True
    return False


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


def _is_request_source(node):
    if isinstance(node, ast.Attribute) and node.attr in REQUEST_ATTRS:
        if isinstance(node.value, ast.Name) and node.value.id in ("request", "req"):
            return f"{node.value.id}.{node.attr} (L{node.lineno})"
    if isinstance(node, ast.Call):
        name = _call_name(node)
        if name in ("input", "os.getenv", "os.environ.get"):
            return f"{name}() (L{node.lineno})"
        if name.startswith(("request.", "req.")) and any(a in name for a in REQUEST_ATTRS):
            return f"{name}() (L{node.lineno})"
    if isinstance(node, ast.Subscript):
        if isinstance(node.value, ast.Attribute):
            if isinstance(node.value.value, ast.Name) and node.value.value.id == "sys" and node.value.attr == "argv":
                return f"sys.argv (L{node.lineno})"
            if isinstance(node.value.value, ast.Name) and node.value.value.id == "os" and node.value.attr == "environ":
                return f"os.environ (L{node.lineno})"
    return None


def _merge_taint(items):
    best_trace = None
    active_kinds = set()
    for trace, kinds in items:
        if trace is None or not kinds:
            continue
        if best_trace is None:
            best_trace = list(trace)
        active_kinds |= kinds
    if best_trace is None or not active_kinds:
        return None, frozenset()
    return best_trace, frozenset(active_kinds)


def _expr_taint(expr, env):
    if expr is None or isinstance(expr, ast.Constant):
        return None, frozenset()

    req_src = _is_request_source(expr)
    if req_src:
        return [req_src], ALL_KINDS

    if isinstance(expr, ast.Name):
        return env.get(expr.id, (None, frozenset()))

    if isinstance(expr, ast.JoinedStr):
        parts = [_expr_taint(v.value, env) for v in expr.values if isinstance(v, ast.FormattedValue)]
        return _merge_taint(parts)

    if isinstance(expr, ast.BinOp):
        return _merge_taint([_expr_taint(expr.left, env), _expr_taint(expr.right, env)])

    if isinstance(expr, ast.Subscript):
        return _expr_taint(expr.value, env)

    if isinstance(expr, ast.Attribute):
        trace, kinds = _expr_taint(expr.value, env)
        if trace and expr.attr == "name":
            return trace, kinds - {"path"}
        return trace, kinds

    if isinstance(expr, ast.IfExp):
        return _merge_taint([_expr_taint(expr.body, env), _expr_taint(expr.orelse, env)])

    if isinstance(expr, (ast.List, ast.Tuple, ast.Set)):
        return _merge_taint([_expr_taint(e, env) for e in expr.elts])

    if isinstance(expr, ast.Call):
        name = _call_name(expr)
        if name in FULL_SANITIZERS:
            return None, frozenset()

        arg_taints = [_expr_taint(a, env) for a in expr.args]
        arg_taints += [_expr_taint(kw.value, env) for kw in expr.keywords]
        if isinstance(expr.func, ast.Attribute):
            arg_taints.append(_expr_taint(expr.func.value, env))

        trace, kinds = _merge_taint(arg_taints)
        if not trace:
            return None, frozenset()

        cleared = KIND_SANITIZERS.get(name)
        if cleared:
            kinds = kinds - {cleared}
            if not kinds:
                return None, frozenset()
        return trace, kinds

    return None, frozenset()


def _guarded_path_vars(test_node):
    names = set()
    has_guard = False
    for node in ast.walk(test_node):
        if isinstance(node, ast.Call):
            cname = _call_name(node)
            if any(cname == g or cname.endswith("." + g) for g in PATH_GUARD_FUNCS):
                has_guard = True
    if has_guard:
        for node in ast.walk(test_node):
            if isinstance(node, ast.Name):
                names.add(node.id)
    return names


def _is_path_composed_or_external(expr, trace):
    # External/HTTP sources are always untrusted even without path joining
    if trace and not trace[0].startswith("param '"):
        return True
    # Multi-step path composition (os.path.join, Path / x, f-string, +, %, .format, or derived var)
    if len(trace) >= 2:
        # Check if the expression itself or earlier assignment composed a path (not just abspath/expanduser of a direct file-reader arg)
        return True
    if isinstance(expr, (ast.JoinedStr, ast.BinOp)):
        return True
    if isinstance(expr, ast.Call):
        cname = _call_name(expr)
        if cname in ("os.path.join", "posixpath.join", "ntpath.join") or cname.endswith(".format"):
            return True
    return False


def _is_direct_path_passthrough(stmt_value):
    # `path = os.path.abspath(os.path.expanduser(path))` isn't joining onto a base directory
    if isinstance(stmt_value, ast.Call):
        cname = _call_name(stmt_value)
        if cname in ("os.path.abspath", "os.path.expanduser", "os.path.normpath", "os.path.realpath", "str"):
            return True
    return False


def _check_sink_call(node, env, rel_path, lines, findings):
    name = _call_name(node)
    if not name:
        return

    def record(rule, trace, sink_label, cause, fix):
        cwe, vector, score = rule_metadata(rule)
        code = lines[node.lineno - 1].strip() if 1 <= node.lineno <= len(lines) else ""
        full_trace = " -> ".join(trace + [f"{sink_label} (L{node.lineno})"])
        findings.append(TaintFinding(rule, cwe, vector, rel_path, node.lineno, code, score, full_trace, cause, fix))

    # 1. Path traversal (CWE-22): open(), send_file(), Path(tainted).read_text()/open()
    if name in ("open", "io.open", "flask.send_file", "send_file", "shutil.copy", "shutil.copyfile") and node.args:
        trace, kinds = _expr_taint(node.args[0], env)
        if trace and "path" in kinds and (
            name in ("flask.send_file", "send_file") or _is_path_composed_or_external(node.args[0], trace)
        ):
            record(
                "path-traversal",
                trace,
                f"{name}()",
                f"Tainted path reaches {name}() without containment/basename sanitization",
                "Resolve with Path.resolve() and verify path.is_relative_to(base_dir) or use os.path.basename()",
            )
            return

    if isinstance(node.func, ast.Attribute) and node.func.attr in ("open", "read_text", "read_bytes", "write_text", "write_bytes"):
        trace, kinds = _expr_taint(node.func.value, env)
        if trace and "path" in kinds:
            record(
                "path-traversal",
                trace,
                f".{node.func.attr}()",
                f"Tainted Path object reaches .{node.func.attr}() without path containment check",
                "Verify resolved path stays inside base_dir using os.path.commonpath() or Path.is_relative_to()",
            )
            return

    # 2. OS Command Injection (CWE-78)
    if name in ("os.system", "os.popen") and node.args:
        trace, kinds = _expr_taint(node.args[0], env)
        if trace and "shell" in kinds:
            record(
                "os-shell-exec",
                trace,
                f"{name}()",
                f"Tainted input reaches shell command sink {name}()",
                "Use subprocess.run([...], shell=False) with an argument list instead of shell strings",
            )
            return

    if name.startswith("subprocess.") and _is_const_bool(_kwarg(node, "shell"), True) and node.args:
        trace, kinds = _expr_taint(node.args[0], env)
        if trace and "shell" in kinds:
            record(
                "subprocess-shell",
                trace,
                f"{name}(shell=True)",
                f"Tainted input reaches {name}() with shell=True",
                "Pass arguments as a list with shell=False and avoid shell interpolation",
            )
            return

    # 3. Code Execution (CWE-94)
    if name in ("eval", "exec") and node.args:
        trace, kinds = _expr_taint(node.args[0], env)
        if trace and "code" in kinds:
            record(
                "code-exec",
                trace,
                f"{name}()",
                f"Tainted input reaches dynamic code execution sink {name}()",
                "Never pass untrusted data to eval/exec; use ast.literal_eval() or an explicit parser",
            )
            return

    # 4. Unsafe Deserialization (CWE-502) — includes ML/AI pickle loaders
    if name in (
        "pickle.loads", "pickle.load", "marshal.loads",
        "joblib.load", "dill.loads", "dill.load", "cloudpickle.loads", "cloudpickle.load",
    ) and node.args:
        trace, kinds = _expr_taint(node.args[0], env)
        if trace and "deser" in kinds:
            record(
                "unsafe-deserialize",
                trace,
                f"{name}()",
                f"Tainted input reaches unsafe pickle-based deserializer {name}()",
                "Use safetensors/JSON/ONNX or a safe schema-validated format instead of pickle-based loaders",
            )
            return

    if name == "torch.load" and node.args and not _is_const_bool(_kwarg(node, "weights_only"), True):
        trace, kinds = _expr_taint(node.args[0], env)
        if trace and "deser" in kinds:
            record(
                "unsafe-deserialize",
                trace,
                "torch.load()",
                "Tainted model path reaches torch.load() without weights_only=True (pickle RCE)",
                "Pass weights_only=True to torch.load() or migrate model weights to safetensors",
            )
            return

    if name in ("yaml.load", "yaml.unsafe_load") and node.args:
        loader = _kwarg(node, "Loader")
        safe_loader = (
            name == "yaml.load"
            and loader is not None
            and isinstance(loader, (ast.Name, ast.Attribute))
            and getattr(loader, "attr", getattr(loader, "id", "")) in ("SafeLoader", "CSafeLoader", "BaseLoader")
        )
        if not safe_loader:
            trace, kinds = _expr_taint(node.args[0], env)
            if trace and "deser" in kinds:
                record(
                    "unsafe-yaml",
                    trace,
                    f"{name}()",
                    f"Tainted input reaches {name}() without SafeLoader",
                    "Use yaml.safe_load() or pass Loader=yaml.SafeLoader",
                )
                return

    # 5. SQL Injection (CWE-89)
    if name.endswith(".execute") and node.args and _looks_sql_execute(name, node.args[0]):
        trace, kinds = _expr_taint(node.args[0], env)
        if trace and "sql" in kinds:
            record(
                "sql-injection",
                trace,
                f"{name}()",
                "Tainted input flows into SQL query string passed to .execute()",
                "Use parameterized queries: cursor.execute('SELECT ... WHERE id = ?', (val,))",
            )
            return

    # 6. SSRF (CWE-918)
    if name in (
        "requests.get", "requests.post", "requests.put", "requests.delete", "requests.head", "requests.request",
        "urllib.request.urlopen", "urlopen", "httpx.get", "httpx.post", "httpx.request",
    ) and node.args:
        url_arg = node.args[1] if name.endswith(".request") and len(node.args) > 1 else node.args[0]
        trace, kinds = _expr_taint(url_arg, env)
        if trace and "ssrf" in kinds:
            record(
                "ssrf-request",
                trace,
                f"{name}()",
                f"Tainted URL flows into outbound HTTP request {name}() (SSRF risk)",
                "Allowlist schemes/hosts and block resolved private, loopback, and cloud metadata IPs",
            )
            return

    # 7. XSS / Unsafe HTML (CWE-79)
    if name in ("mark_safe", "django.utils.safestring.mark_safe", "Markup", "markupsafe.Markup") and node.args:
        trace, kinds = _expr_taint(node.args[0], env)
        if trace and "html" in kinds:
            record(
                "xss-template",
                trace,
                f"{name}()",
                f"Tainted input reaches HTML-unescaped sink {name}()",
                "Sanitize with nh3/bleach or escape with html.escape() before marking safe",
            )
            return

    # 8. XXE (CWE-611)
    if name in ("xml.etree.ElementTree.fromstring", "ET.fromstring", "xml.dom.minidom.parseString") and node.args:
        trace, kinds = _expr_taint(node.args[0], env)
        if trace and "xml" in kinds:
            record(
                "xxe-xml",
                trace,
                f"{name}()",
                f"Tainted XML reaches {name}() without defusedxml protections",
                "Use defusedxml.ElementTree instead of stdlib xml parsers on untrusted input",
            )
            return

    # 9. Server-Side Template Injection (CWE-1336)
    if name in ("render_template_string", "flask.render_template_string", "jinja2.Template", "Template") and node.args:
        trace, kinds = _expr_taint(node.args[0], env)
        if trace and "ssti" in kinds:
            record(
                "ssti-template",
                trace,
                f"{name}()",
                f"Tainted template string flows into {name}() (Server-Side Template Injection -> RCE)",
                "Use render_template() with static template files and pass untrusted data as context args",
            )
            return

    # 10. Open Redirect (CWE-601)
    if name in ("redirect", "flask.redirect", "django.shortcuts.redirect", "HttpResponseRedirect") and node.args:
        trace, kinds = _expr_taint(node.args[0], env)
        if trace and "redirect" in kinds and not trace[0].startswith("param '"):
            record(
                "open-redirect",
                trace,
                f"{name}()",
                f"Untrusted request URL flows into {name}() (Open Redirect)",
                "Validate redirect URLs are relative paths or match a strict host allowlist",
            )
            return

    # 11. Regex Injection (CWE-1333)
    if name in ("re.compile", "re.search", "re.match", "re.sub", "re.findall") and node.args:
        trace, kinds = _expr_taint(node.args[0], env)
        if trace and "regex" in kinds:
            record(
                "redos-regex",
                trace,
                f"{name}()",
                f"Tainted pattern flows into {name}() without re.escape() (regex injection / ReDoS)",
                "Escape untrusted pattern fragments with re.escape() before compiling or substituting",
            )


def _walk_stmts(stmts, env, rel_path, lines, findings):
    for stmt in stmts:
        # Check all call expressions inside this statement (except nested bodies walked below)
        if isinstance(stmt, ast.Assign):
            for child in ast.walk(stmt.value):
                if isinstance(child, ast.Call):
                    _check_sink_call(child, env, rel_path, lines, findings)
            trace, kinds = _expr_taint(stmt.value, env)
            for target in stmt.targets:
                if isinstance(target, ast.Name):
                    if trace:
                        if len(trace) == 1 and trace[0] == f"param '{target.id}' (L{trace[0].split('(L')[1]}" and _is_direct_path_passthrough(stmt.value):
                            env[target.id] = (trace, kinds)
                        else:
                            env[target.id] = (trace + [f"var '{target.id}' (L{stmt.lineno})"], kinds)
                    else:
                        env.pop(target.id, None)
        elif isinstance(stmt, ast.AnnAssign):
            if stmt.value:
                for child in ast.walk(stmt.value):
                    if isinstance(child, ast.Call):
                        _check_sink_call(child, env, rel_path, lines, findings)
                trace, kinds = _expr_taint(stmt.value, env)
                if isinstance(stmt.target, ast.Name):
                    if trace:
                        env[stmt.target.id] = (trace + [f"var '{stmt.target.id}' (L{stmt.lineno})"], kinds)
                    else:
                        env.pop(stmt.target.id, None)
        elif isinstance(stmt, ast.AugAssign):
            for child in ast.walk(stmt.value):
                if isinstance(child, ast.Call):
                    _check_sink_call(child, env, rel_path, lines, findings)
            if isinstance(stmt.target, ast.Name):
                t1 = env.get(stmt.target.id, (None, frozenset()))
                t2 = _expr_taint(stmt.value, env)
                trace, kinds = _merge_taint([t1, t2])
                if trace:
                    env[stmt.target.id] = (trace + [f"var '{stmt.target.id}' (L{stmt.lineno})"], kinds)
        elif isinstance(stmt, ast.If):
            guarded = _guarded_path_vars(stmt.test)
            # If the if-branch raises/returns on a failed path guard, sanitize the variable for subsequent statements
            exits_early = any(isinstance(s, (ast.Raise, ast.Return)) for s in stmt.body)
            branch_env = dict(env)
            if guarded and not exits_early:
                for var in guarded:
                    if var in branch_env:
                        t, k = branch_env[var]
                        branch_env[var] = (t, k - {"path"})
            _walk_stmts(stmt.body, branch_env, rel_path, lines, findings)
            _walk_stmts(stmt.orelse, dict(env), rel_path, lines, findings)
            if guarded and exits_early:
                for var in guarded:
                    if var in env:
                        t, k = env[var]
                        env[var] = (t, k - {"path"})
        elif isinstance(stmt, (ast.For, ast.AsyncFor, ast.While)):
            _walk_stmts(stmt.body, dict(env), rel_path, lines, findings)
            _walk_stmts(stmt.orelse, dict(env), rel_path, lines, findings)
        elif isinstance(stmt, (ast.With, ast.AsyncWith)):
            for item in stmt.items:
                for child in ast.walk(item.context_expr):
                    if isinstance(child, ast.Call):
                        _check_sink_call(child, env, rel_path, lines, findings)
            _walk_stmts(stmt.body, dict(env), rel_path, lines, findings)
        elif isinstance(stmt, ast.Try):
            _walk_stmts(stmt.body, dict(env), rel_path, lines, findings)
            for handler in stmt.handlers:
                _walk_stmts(handler.body, dict(env), rel_path, lines, findings)
            _walk_stmts(stmt.orelse, dict(env), rel_path, lines, findings)
            _walk_stmts(stmt.finalbody, dict(env), rel_path, lines, findings)
        elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        else:
            for child in ast.walk(stmt):
                if isinstance(child, ast.Call):
                    _check_sink_call(child, env, rel_path, lines, findings)


def analyze_python_taint_tree(tree, lines, rel_path):
    findings = []

    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        env = {}
        all_args = node.args.posonlyargs + node.args.args + node.args.kwonlyargs
        for arg in all_args:
            if arg.arg in IGNORED_PARAMS or arg.arg.startswith("_"):
                continue
            env[arg.arg] = ([f"param '{arg.arg}' (L{node.lineno})"], ALL_KINDS)
        _walk_stmts(node.body, env, rel_path, lines, findings)

    return findings


def analyze_python_taint_source(source, rel_path):
    try:
        tree = ast.parse(source, filename=rel_path)
    except SyntaxError:
        return []
    return analyze_python_taint_tree(tree, source.splitlines(), rel_path)


def audit_python_taint(repo_path, py_ast_cache=None):
    repo_path = os.path.abspath(repo_path)
    findings = []
    scanned = 0

    if py_ast_cache is not None:
        for rel_path, lines, tree in py_ast_cache:
            scanned += 1
            findings.extend(analyze_python_taint_tree(tree, lines, rel_path))
    else:
        for dirpath, dirnames, filenames in os.walk(repo_path):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
            for filename in sorted(filenames):
                if not filename.endswith(".py") or filename.startswith("test_") or filename.endswith("_test.py"):
                    continue
                full_path = os.path.join(dirpath, filename)
                try:
                    with open(full_path, encoding="utf-8", errors="replace") as handle:
                        source = handle.read()
                except OSError:
                    continue
                scanned += 1
                rel_path = os.path.relpath(full_path, repo_path)
                findings.extend(analyze_python_taint_source(source, rel_path))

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

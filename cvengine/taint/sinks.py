#Sinks.py  Dangerous calls tainted input must not reach
# One check per bug class (SQLi, RCE, SSRF, XXE, LDAP, ...) plus the proven-safe markers.
import ast
import re

from cvengine.explain import rule_metadata
from cvengine.taint.common import (
    _is_lxml_xxe_parser,
    ALL_NAMES,
    NON_SQL_RECEIVERS,
    SQL_KEYWORDS,
    SQL_RECEIVER_TOKENS,
    TaintFinding,
    _arg_or_kw,
    _attr_key,
    _call_arg_for_param,
    _call_name,
    _const_slice_key,
    _is_const_bool,
    _is_sqlalchemy_core_expr,
    _kwarg,
    _lookup_summaries,
    _summaries_for_call,
    _shell_flag_cmd_arg,
    resolve_call_name,
)
from cvengine.taint.consts import _has_lit_head, _eval_const_expr, _is_lit_expr
from cvengine.taint.guards import _piece_proven, _proof_pieces
from cvengine.taint.flow import _bind_lambda_env, _expr_taint


def _looks_sql_execute(name, arg_node):
    prefix = name.rsplit(".", 1)[0].lower()
    parts = prefix.split(".")
    if any(p in NON_SQL_RECEIVERS for p in parts):
        return False
    if any(tok in prefix for tok in SQL_RECEIVER_TOKENS):
        return True
    for sub in ast.walk(arg_node):
        if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
            low = sub.value.lower()
            if any(k in low for k in SQL_KEYWORDS):
                return True
        elif isinstance(sub, ast.Call) and _call_name(sub) in ("text", "sqlalchemy.text", "sa.text"):
            return True
    return False


def _is_path_composed_or_external(expr, trace, env=None, return_summaries=None, lambdas=None, aliases=None):
    if trace and not trace[0].startswith("param '"):
        return True
    # Joining a hardcoded literal filename onto a base-dir param (e.g. os.path.join(work_dir, "manifest.json")
    # or (workspace / "config.json")) is NOT path traversal unless an appended segment is tainted.
    if env is not None and isinstance(expr, ast.Call):
        cname = _call_name(expr, aliases)
        if cname in ("os.path.join", "posixpath.join", "ntpath.join") and len(expr.args) >= 2:
            sub_tainted = any(
                "path" in _expr_taint(a, env, return_summaries, lambdas, aliases)[1]
                for a in expr.args[1:]
            )
            return sub_tainted
    if env is not None and isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Div):
        _, right_kd = _expr_taint(expr.right, env, return_summaries, lambdas, aliases)
        if "path" not in right_kd:
            return False
        return True
    if len(trace) >= 2:
        return True
    if isinstance(expr, (ast.JoinedStr, ast.BinOp)):
        return True
    if isinstance(expr, ast.Call):
        cname = _call_name(expr, aliases)
        if cname in ("os.path.join", "posixpath.join", "ntpath.join") or cname.endswith(".format"):
            return True
    return False


def _strip_cross_prefix(cause):
    prefix = "Cross-function dataflow: "
    while cause.startswith(prefix):
        cause = cause[len(prefix):]
    return cause


LDAP_SEARCH_METHODS = {"search", "search_s", "search_st", "search_ext", "search_ext_s", "paged_search", "extend.standard.paged_search"}
SESSION_BASES = {"flask.session", "request.session", "self.request.session", "flask.request.session"}
# Session slots that decide who you are / what you can do
AUTH_SESSION_KEY = re.compile(r"user|uid|account|role|admin|auth|login|logged|perm|priv|group|owner|tenant|staff|superuser", re.I)


def _check_session_write(target, value_node, env, rel_path, lines, lineno, findings, return_summaries, lambdas, aliases, building):
    """Trust boundary (CWE-501): attacker picks the session key, or user input lands in an identity/authz slot."""
    if building or not isinstance(target, ast.Subscript):
        return
    base = _attr_key(target.value)
    if not base:
        return
    resolved = resolve_call_name(base, aliases) if aliases else base
    if resolved not in SESSION_BASES:
        return
    k_tr, k_kd = _expr_taint(target.slice, env, return_summaries, lambdas, aliases)
    v_tr, v_kd = _expr_taint(value_node, env, return_summaries, lambdas, aliases) if value_node is not None else (None, frozenset())
    key = _const_slice_key(target.slice)
    if k_tr and "session" in k_kd:
        trace, why = k_tr, "attacker-controlled session key (can overwrite any slot, e.g. is_admin)"
    elif v_tr and "session" in v_kd and isinstance(key, str) and AUTH_SESSION_KEY.search(key):
        trace, why = v_tr, f"user input stored in identity/authz session slot '{key}'"
    else:
        return
    cwe, vector, score = rule_metadata("session-trust-boundary")
    code = lines[lineno - 1].strip() if 1 <= lineno <= len(lines) else ""
    findings.append(TaintFinding(
        "session-trust-boundary", cwe, vector, rel_path, lineno, code, score,
        " -> ".join(list(trace) + [f"{base}[...] (L{lineno})"]),
        f"Trust boundary violation: {why}",
        "Only put server-verified values in the session. Never let the request pick the key",
    ))
# Stdlib parsers that take an optional sax parser. Since 3.7.1 they don't resolve external
# entities unless someone flips feature_external_ges on that parser (see Python docs "XML vulnerabilities").
STDLIB_XML_PARSE = {
    "xml.dom.minidom.parseString", "xml.dom.minidom.parse",
    "xml.dom.pulldom.parseString", "xml.dom.pulldom.parse",
    "xml.sax.parseString", "xml.sax.parse",
}
# lxml resolves entities by default before 5.0
LXML_PARSE = {"lxml.etree.fromstring", "lxml.etree.XML", "lxml.etree.parse"}


SINK_PROVEN = "__sink_proven__"
SINK_UNPROVEN = "__sink_unproven__"


# Literal start of a URL that pins the host: scheme://host then / ? or #. "https://api.x.com" + x isn't it (@evil.com).
FIXED_HOST_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://[^/?#@\\{}\s]+[/?#]")
# Literal start of a same-site path: / then not another / or \ (//evil.com and /\evil.com leave the site)
SAME_SITE_PATH_RE = re.compile(r"^/[^/\\]")


SANDBOX_ENVS = ("SandboxedEnvironment", "ImmutableSandboxedEnvironment")
OPERATOR_SOURCES = ("param '", "os.getenv", "os.environ", "sys.argv", "input()")  # whoever runs it, not a web visitor


def _is_sandboxed_env(call, env):
    # SandboxedEnvironment().from_string(x) or env = SandboxedEnvironment(); env.from_string(x)
    recv = call.func.value if isinstance(call.func, ast.Attribute) else None
    if isinstance(recv, ast.Call):
        return _call_name(recv).rsplit(".", 1)[-1] in SANDBOX_ENVS
    key = _attr_key(recv) if recv is not None else None
    return bool(key) and str(env.get(f"__type__:{key}", "")).rsplit(".", 1)[-1] in SANDBOX_ENVS


def _literal_prefix(expr, env):
    """The text a string build is guaranteed to start with: f"https://x/{a}", "https://x/" + a, CONST + a."""
    if isinstance(expr, ast.JoinedStr):
        first = expr.values[0] if expr.values else None
        return first.value if isinstance(first, ast.Constant) and isinstance(first.value, str) else ""
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
        return _literal_prefix(expr.left, env)
    ok, val = _eval_const_expr(expr, env)
    return val if ok and isinstance(val, str) else ""


def _note_sink_proof(findings, rel_path, node, rule, arg, trace, kinds, kind, env):
    """Leave a marker saying whether this sink's arg is provably harmless.
    Positive proof only: it folds to a constant, or it's user input a guard/sanitizer stripped `kind` from.
    'No source seen' is NOT proof, could be a DB row or socket we don't model.
    audit.py uses proven markers to drop the matching static backstop finding."""
    names = {n.id for n in ast.walk(arg) if isinstance(n, ast.Name)}
    scope_esc = env.get("__meta__:scope_escaped", ALL_NAMES)
    trusted = not any(n in scope_esc for n in names)
    if _is_lit_expr(arg, env):
        proven = trusted
    else:
        # Every piece has to be safe on its own. One unknown piece (db row, socket) kills the proof.
        pieces = _proof_pieces(arg)
        proven = trusted and all(_piece_proven(p, kind, env, p is arg) for p in pieces)
        if kind == "shell" and not _has_lit_head(arg, env):
            proven = False  # clean chars or quoted, user input still picks the program
    findings.append(TaintFinding(
        SINK_PROVEN if proven else SINK_UNPROVEN, "", "", rel_path, node.lineno, "", 0, "", rule, "",
    ))


def _split_proven(findings):
    """Pull the proof markers out. A sink only counts as proven if every pass over it agreed."""
    real, proven, unproven = [], set(), set()
    for f in findings:
        if f.rule == SINK_PROVEN:
            proven.add((f.file, f.line, f.cause))
        elif f.rule == SINK_UNPROVEN:
            unproven.add((f.file, f.line, f.cause))
        else:
            real.append(f)
    return real, proven - unproven


def _check_sink_call(
    node,
    env,
    rel_path,
    lines,
    findings,
    sink_summaries=None,
    return_summaries=None,
    safe_xml_aliases=None,
    lambdas=None,
    current_func=None,
    building_summaries=False,
    aliases=None,
):
    # Immediate lambda call: (lambda c: os.system(c))(user_input)
    if isinstance(node.func, ast.Lambda):
        lam_env = _bind_lambda_env(node.func, node, env, return_summaries, lambdas, aliases)
        for child in ast.walk(node.func.body):
            if isinstance(child, ast.Call):
                _check_sink_call(
                    child, lam_env, rel_path, lines, findings,
                    sink_summaries, return_summaries, safe_xml_aliases,
                    lambdas, current_func, building_summaries, aliases,
                )
        return

    raw_name = _call_name(node)
    if not raw_name:
        return
    name = resolve_call_name(raw_name, aliases) if aliases else raw_name

    # Resolve functools.partial(sink, ...) calls into synthetic calls
    partial_key = f"__partial__:{raw_name}"
    if partial_key in env:
        p_func, p_args, p_kws = env[partial_key]
        syn_call = ast.Call(func=p_func, args=list(p_args) + list(node.args), keywords=list(p_kws) + list(node.keywords))
        syn_call.lineno = node.lineno
        syn_call.col_offset = node.col_offset
        _check_sink_call(
            syn_call, env, rel_path, lines, findings,
            sink_summaries, return_summaries, safe_xml_aliases,
            lambdas, current_func, building_summaries, aliases,
        )
        return

    # Resolve typed instance method calls (e.g. s = requests.Session(); s.get() -> requests.Session.get)
    typed_name = None
    if isinstance(node.func, ast.Attribute):
        recv_key = _attr_key(node.func.value)
        if recv_key and f"__type__:{recv_key}" in env:
            cls_type = env[f"__type__:{recv_key}"]
            typed_name = f"{cls_type}.{node.func.attr}"
            name = typed_name
        elif isinstance(node.func.value, ast.Call):
            ctor_raw = _call_name(node.func.value)
            ctor = resolve_call_name(ctor_raw, aliases) if aliases else ctor_raw
            tail = ctor.rsplit(".", 1)[-1] if ctor else ""
            if tail and tail[0].isupper():
                typed_name = f"{ctor}.{node.func.attr}"
                name = typed_name

    # Local lambda invocation: run = lambda c: os.system(c); run(user_input)
    if lambdas and raw_name in lambdas:
        lam_node = lambdas[raw_name]
        lam_env = _bind_lambda_env(lam_node, node, env, return_summaries, lambdas, aliases)
        for child in ast.walk(lam_node.body):
            if isinstance(child, ast.Call):
                _check_sink_call(
                    child, lam_env, rel_path, lines, findings,
                    sink_summaries, return_summaries, safe_xml_aliases,
                    lambdas, current_func, building_summaries, aliases,
                )
        return

    # map(fn, tainted) where fn is a lambda or dangerous sink
    if raw_name == "map" and len(node.args) >= 2:
        fn_arg, iter_arg = node.args[0], node.args[1]
        it_tr, it_kd = _expr_taint(iter_arg, env, return_summaries, lambdas, aliases)
        if it_tr and it_kd:
            if isinstance(fn_arg, ast.Lambda) and fn_arg.args.args:
                lam_env = dict(env)
                p0 = fn_arg.args.args[0].arg
                lam_env[p0] = (it_tr + [f"lambda arg '{p0}' (L{node.lineno})"], it_kd)
                for child in ast.walk(fn_arg.body):
                    if isinstance(child, ast.Call):
                        _check_sink_call(
                            child, lam_env, rel_path, lines, findings,
                            sink_summaries, return_summaries, safe_xml_aliases,
                            lambdas, current_func, building_summaries, aliases,
                        )
                return
            fn_name = resolve_call_name(_attr_key(fn_arg) or "", aliases)
            if fn_name in ("eval", "exec") and "code" in it_kd:
                cwe, vector, score = rule_metadata("code-exec")
                code = lines[node.lineno - 1].strip() if 1 <= node.lineno <= len(lines) else ""
                full_trace = " -> ".join(it_tr + [f"map({fn_name}) (L{node.lineno})"])
                findings.append(TaintFinding(
                    "code-exec", cwe, vector, rel_path, node.lineno, code, score, full_trace,
                    f"Tainted iterable mapped directly into dynamic code execution sink {fn_name}",
                    "Never map untrusted data into eval/exec; use ast.literal_eval() or an explicit parser",
                ))
                return
            if fn_name in ("os.system", "os.popen") and "shell" in it_kd:
                cwe, vector, score = rule_metadata("os-shell-exec")
                code = lines[node.lineno - 1].strip() if 1 <= node.lineno <= len(lines) else ""
                full_trace = " -> ".join(it_tr + [f"map({fn_name}) (L{node.lineno})"])
                findings.append(TaintFinding(
                    "os-shell-exec", cwe, vector, rel_path, node.lineno, code, score, full_trace,
                    f"Tainted iterable mapped directly into shell sink {fn_name}",
                    "Use subprocess.run([...], shell=False) with an argument list instead of shell strings",
                ))
                return

    def record(rule, trace, sink_label, cause, fix):
        cwe, vector, score = rule_metadata(rule)
        code = lines[node.lineno - 1].strip() if 1 <= node.lineno <= len(lines) else ""
        full_trace = " -> ".join(trace + [f"{sink_label} (L{node.lineno})"])
        findings.append(TaintFinding(rule, cwe, vector, rel_path, node.lineno, code, score, full_trace, cause, fix))

    # 1. Path traversal (CWE-22): open(), codecs.open(), send_file(), file copy/delete/move, Path(tainted).read_text()/open()
    if name in (
        "open", "io.open", "codecs.open", "flask.send_file", "send_file",
        "shutil.copy", "shutil.copyfile", "shutil.rmtree", "shutil.move",
        "os.remove", "os.unlink", "os.rmdir", "os.replace",
    ):
        path_arg = _arg_or_kw(node, 0, "file", "path", "path_or_file", "filename_or_fp", "src")
        if path_arg is not None:
            trace, kinds = _expr_taint(path_arg, env, return_summaries, lambdas, aliases)
            if trace and "path" in kinds and (
                name in ("flask.send_file", "send_file")
                or _is_path_composed_or_external(path_arg, trace, env, return_summaries, lambdas, aliases)
            ):
                record(
                    "path-traversal",
                    trace,
                    f"{name}()",
                    f"Tainted path reaches {name}() without containment/basename sanitization",
                    "Resolve with Path.resolve() and verify path.is_relative_to(base_dir) or use os.path.basename()",
                )
                return

    # request.files["f"].save(join(BASE, f.filename)): the client names the file, ../../ and all
    if isinstance(node.func, ast.Attribute) and node.func.attr == "save" and node.args:
        up_tr, _ = _expr_taint(node.func.value, env, return_summaries, lambdas, aliases)
        if up_tr and not up_tr[0].startswith("param '"):  # an upload from the request, not any db.save(key) helper
            trace, kinds = _expr_taint(node.args[0], env, return_summaries, lambdas, aliases)
            if trace and "path" in kinds:
                record(
                    "path-traversal",
                    trace,
                    ".save()",
                    "Uploaded file is saved to a path built from untrusted input (client filename)",
                    "Run the name through secure_filename() or generate your own (uuid4) before joining it to the upload dir",
                )
                return

    if isinstance(node.func, ast.Attribute) and node.func.attr in ("open", "read_text", "read_bytes", "write_text", "write_bytes"):
        trace, kinds = _expr_taint(node.func.value, env, return_summaries, lambdas, aliases)
        if trace and "path" in kinds and _is_path_composed_or_external(node.func.value, trace, env, return_summaries, lambdas, aliases):
            record(
                "path-traversal",
                trace,
                f".{node.func.attr}()",
                f"Tainted Path object reaches .{node.func.attr}() without path containment check",
                "Verify resolved path stays inside base_dir using os.path.commonpath() or Path.is_relative_to()",
            )
            return

    # 2. OS Command Injection (CWE-78)
    if name in ("os.system", "os.popen", "asyncio.create_subprocess_shell", "asyncio.subprocess.create_subprocess_shell", "pty.spawn"):
        cmd_arg = _arg_or_kw(node, 0, "command", "cmd")
        if cmd_arg is not None:
            trace, kinds = _expr_taint(cmd_arg, env, return_summaries, lambdas, aliases)
            if trace and "shell" in kinds:
                record(
                    "os-shell-exec",
                    trace,
                    f"{name}()",
                    f"Tainted input reaches shell command sink {name}()",
                    "Use subprocess.run([...], shell=False) with an argument list instead of shell strings",
                )
                return
            _note_sink_proof(findings, rel_path, node, "os-shell-exec", cmd_arg, trace, kinds, "shell", env)

    if name.startswith("subprocess."):
        cmd_arg = _arg_or_kw(node, 0, "args")
        if _is_const_bool(_kwarg(node, "shell"), True) and cmd_arg is not None:
            trace, kinds = _expr_taint(cmd_arg, env, return_summaries, lambdas, aliases)
            if trace and "shell" in kinds:
                record(
                    "subprocess-shell",
                    trace,
                    f"{name}(shell=True)",
                    f"Tainted input reaches {name}() with shell=True",
                    "Pass arguments as a list with shell=False and avoid shell interpolation",
                )
                return
            _note_sink_proof(findings, rel_path, node, "subprocess-shell", cmd_arg, trace, kinds, "shell", env)
        else:
            argv = env.get(f"__argv__:{cmd_arg.id}") if isinstance(cmd_arg, ast.Name) else None
            if argv and len(argv) >= 3 and argv[0][0] == "bin" and argv[1][0] == "flag" and argv[2][1] and "shell" in argv[2][3]:
                record(
                    "subprocess-shell",
                    list(argv[2][1]) + [f"argv '{cmd_arg.id}'[2] (L{node.lineno})"],
                    f"{name}([sh, -c, ...])",
                    f"Tainted input becomes the shell -c command string in {name}()",
                    "Invoke the target executable directly without wrapping in sh/bash -c",
                )
                return
            prog = cmd_arg.elts[0] if isinstance(cmd_arg, (ast.List, ast.Tuple)) and cmd_arg.elts else None
            if isinstance(prog, ast.Starred):
                prog = None  # [*base_argv, ...]: argv[0] comes from a list we can't see into, not the user
            ptr, pkd = _expr_taint(prog, env, return_summaries, lambdas, aliases) if prog is not None else (None, frozenset())
            if not ptr and argv and argv[0][0] == "dyn" and argv[0][1]:
                ptr, pkd = list(argv[0][1]), argv[0][3]
            # Only web request data picking the program. A function param (py_exe, git), an env var the admin
            # set (PDF_TO_HTML_TOOL) or the CLI user's own argv is the operator choosing their binary.
            if ptr and "shell" in pkd and not ptr[0].startswith(OPERATOR_SOURCES):
                record(
                    "subprocess-shell",
                    ptr,
                    f"{name}([<user program>, ...])",
                    f"Tainted input picks the program {name}() runs (argv[0])",
                    "Map the request value to a fixed allowlist of programs instead of running what it names",
                )
                return
            shell_el = _shell_flag_cmd_arg(cmd_arg)
            if shell_el is not None:
                trace, kinds = _expr_taint(shell_el, env, return_summaries, lambdas, aliases)
                if trace and "shell" in kinds:
                    record(
                        "subprocess-shell",
                        trace,
                        f"{name}(['sh', '-c', ...])",
                        f"Tainted input reaches shell -c command argument in {name}()",
                        "Invoke the target executable directly without wrapping in sh/bash -c",
                    )
                    return

    # 3. Code Execution (CWE-94)
    if name in ("eval", "exec") and node.args:
        trace, kinds = _expr_taint(node.args[0], env, return_summaries, lambdas, aliases)
        if trace and "code" in kinds:
            record(
                "code-exec",
                trace,
                f"{name}()",
                f"Tainted input reaches dynamic code execution sink {name}()",
                "Never pass untrusted data to eval/exec; use ast.literal_eval() or an explicit parser",
            )
            return
        _note_sink_proof(findings, rel_path, node, "code-exec", node.args[0], trace, kinds, "code", env)

    # 4. Unsafe Deserialization (CWE-502) — includes ML/AI pickle loaders
    if name in (
        "pickle.loads", "pickle.load", "marshal.loads",
        "joblib.load", "dill.loads", "dill.load", "cloudpickle.loads", "cloudpickle.load",
    ) and node.args:
        trace, kinds = _expr_taint(node.args[0], env, return_summaries, lambdas, aliases)
        if trace and "deser" in kinds:
            record(
                "unsafe-deserialize",
                trace,
                f"{name}()",
                f"Tainted input reaches unsafe pickle-based deserializer {name}()",
                "Use safetensors/JSON/ONNX or a safe schema-validated format instead of pickle-based loaders",
            )
            return
        _note_sink_proof(findings, rel_path, node, "unsafe-deserialize", node.args[0], trace, kinds, "deser", env)

    if name == "torch.load" and node.args and not _is_const_bool(_kwarg(node, "weights_only"), True):
        trace, kinds = _expr_taint(node.args[0], env, return_summaries, lambdas, aliases)
        if trace and "deser" in kinds:
            record(
                "unsafe-deserialize",
                trace,
                "torch.load()",
                "Tainted model path reaches torch.load() without weights_only=True (pickle RCE)",
                "Pass weights_only=True to torch.load() or migrate model weights to safetensors",
            )
            return

    if name in ("yaml.load", "yaml.unsafe_load"):
        yaml_arg = _arg_or_kw(node, 0, "stream")
        loader = _kwarg(node, "Loader")
        safe_loader = (
            name == "yaml.load"
            and loader is not None
            and isinstance(loader, (ast.Name, ast.Attribute))
            and getattr(loader, "attr", getattr(loader, "id", "")) in ("SafeLoader", "CSafeLoader", "BaseLoader")
        )
        if yaml_arg is not None and not safe_loader:
            trace, kinds = _expr_taint(yaml_arg, env, return_summaries, lambdas, aliases)
            if trace and "deser" in kinds:
                record(
                    "unsafe-yaml",
                    trace,
                    f"{name}()",
                    f"Tainted input reaches {name}() without SafeLoader",
                    "Use yaml.safe_load() or pass Loader=yaml.SafeLoader",
                )
                return
            _note_sink_proof(findings, rel_path, node, "unsafe-yaml", yaml_arg, trace, kinds, "deser", env)

    # 5. SQL Injection (CWE-89)
    # sqlite3.connect(db).execute(q): the receiver is a call, so name is just "execute"
    inline_db = (
        isinstance(node.func, ast.Attribute) and node.func.attr in ("execute", "executemany", "executescript")
        and isinstance(node.func.value, ast.Call)
        and _call_name(node.func.value).rsplit(".", 1)[-1] in ("connect", "cursor")
    )
    if node.args and (
        (name.endswith((".execute", ".executemany", ".executescript", ".exec_driver_sql")) and _looks_sql_execute(name, node.args[0]))
        or name.endswith(".objects.raw")
        or inline_db
    ):
        if _is_sqlalchemy_core_expr(node.args[0]):
            return
        trace, kinds = _expr_taint(node.args[0], env, return_summaries, lambdas, aliases)
        if trace and "sql" in kinds:
            record(
                "sql-injection",
                trace,
                f"{name}()",
                "Tainted input flows into SQL query string passed to database execution sink",
                "Use parameterized queries: cursor.execute('SELECT ... WHERE id = ?', (val,))",
            )
            return
        _note_sink_proof(findings, rel_path, node, "sql-injection", node.args[0], trace, kinds, "sql", env)

    # Django QuerySet.extra(where=[...], select={...}): raw SQL fragments, params= is the safe way in
    if name.endswith(".extra"):
        for kw in node.keywords:
            if kw.arg in ("where", "select", "tables", "order_by"):
                trace, kinds = _expr_taint(kw.value, env, return_summaries, lambdas, aliases)
                if trace and "sql" in kinds:
                    record(
                        "sql-injection",
                        trace,
                        f"{name}({kw.arg}=)",
                        f"Tainted input flows into raw SQL fragment {name}({kw.arg}=...)",
                        "Pass values through params=[...] instead of formatting them into the SQL",
                    )
                    return

    # 6. SSRF (CWE-918) — includes requests.Session, httpx.Client/AsyncClient, aiohttp.ClientSession, urllib3.PoolManager
    HTTP_CLIENT_SINKS = (
        "requests.get", "requests.post", "requests.put", "requests.delete", "requests.head", "requests.patch", "requests.request",
        "requests.Session.get", "requests.Session.post", "requests.Session.put", "requests.Session.delete", "requests.Session.head", "requests.Session.patch", "requests.Session.request",
        "urllib.request.urlopen", "urlopen",
        "httpx.get", "httpx.post", "httpx.put", "httpx.delete", "httpx.head", "httpx.patch", "httpx.request",
        "httpx.Client.get", "httpx.Client.post", "httpx.Client.put", "httpx.Client.delete", "httpx.Client.head", "httpx.Client.patch", "httpx.Client.request",
        "httpx.AsyncClient.get", "httpx.AsyncClient.post", "httpx.AsyncClient.put", "httpx.AsyncClient.delete", "httpx.AsyncClient.head", "httpx.AsyncClient.patch", "httpx.AsyncClient.request",
        "aiohttp.ClientSession.get", "aiohttp.ClientSession.post", "aiohttp.ClientSession.put", "aiohttp.ClientSession.delete", "aiohttp.ClientSession.head", "aiohttp.ClientSession.patch", "aiohttp.ClientSession.request",
        "urllib3.PoolManager.request",
    )
    if name in HTTP_CLIENT_SINKS:
        url_arg = _arg_or_kw(node, 1, "url") if name.endswith(".request") else _arg_or_kw(node, 0, "url")
        fixed_host = url_arg is not None and FIXED_HOST_RE.match(_literal_prefix(url_arg, env))
        if fixed_host:
            # https://api.example.com/{x}: input only lands in the path, the host is ours. Tell static so too.
            findings.append(TaintFinding(SINK_PROVEN, "", "", rel_path, node.lineno, "", 0, "", "ssrf-request", ""))
            url_arg = None
        if url_arg is not None:
            trace, kinds = _expr_taint(url_arg, env, return_summaries, lambdas, aliases)
            if trace and "ssrf" not in kinds:
                # request input, and a hostname allowlist check took ssrf off it: positive proof, not 'no source seen'
                findings.append(TaintFinding(SINK_PROVEN, "", "", rel_path, node.lineno, "", 0, "", "ssrf-request", ""))
            elif not trace:
                findings.append(TaintFinding(SINK_UNPROVEN, "", "", rel_path, node.lineno, "", 0, "", "ssrf-request", ""))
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
        trace, kinds = _expr_taint(node.args[0], env, return_summaries, lambdas, aliases)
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
    # Stdlib only resolves external entities if a parser had feature_external_ges switched on.
    xxe_parser = None
    if name in STDLIB_XML_PARSE:
        for a in list(node.args[1:]) + [kw.value for kw in node.keywords]:
            ak = _attr_key(a)
            if ak and env.get(f"__xxe_on__:{ak}"):
                xxe_parser = ak
    elif isinstance(node.func, ast.Attribute) and node.func.attr in ("parse", "feed"):
        rk = _attr_key(node.func.value)
        if rk and env.get(f"__xxe_on__:{rk}"):
            xxe_parser = rk
    if name in LXML_PARSE:
        p = _kwarg(node, "parser") or (node.args[1] if len(node.args) >= 2 else None)
        pk = _attr_key(p) if p is not None else None
        if _is_lxml_xxe_parser(p, aliases) or (pk and env.get(f"__xxe_on__:{pk}")):
            xxe_parser = pk or "XMLParser(resolve_entities=True)"
    lxml_default = name in LXML_PARSE and _kwarg(node, "parser") is None and not (len(node.args) >= 2)
    if (xxe_parser or lxml_default) and node.args:
        if safe_xml_aliases and raw_name.split(".", 1)[0] in safe_xml_aliases:
            return
        trace, kinds = _expr_taint(node.args[0], env, return_summaries, lambdas, aliases)
        if trace and "xml" in kinds:
            why = (
                f"parser '{xxe_parser}' has external entities switched on"
                if xxe_parser else "lxml's default parser resolves entities"
            )
            record(
                "xxe-xml",
                trace,
                f"{name}()",
                f"Tainted XML reaches {name}() and {why}",
                "Leave feature_external_ges off (the default), or use defusedxml on untrusted XML",
            )
            return
        _note_sink_proof(findings, rel_path, node, "xxe-xml", node.args[0], trace, kinds, "xml", env)

    # 10. LDAP injection (CWE-90). .search() is a common name, so only in files that import ldap/ldap3
    # and never on re/regex. ldap3: search(base, filter), python-ldap: search_s(base, scope, filterstr).
    if (
        env.get("__meta__:ldap")
        and isinstance(node.func, ast.Attribute)
        and node.func.attr in LDAP_SEARCH_METHODS
        and (_attr_key(node.func.value) or "").split(".")[0] not in ("re", "regex")
    ):
        ldap_args = list(node.args[:3]) + [
            kw.value for kw in node.keywords if kw.arg in ("search_base", "search_filter", "base", "filterstr")
        ]
        for a in ldap_args:
            trace, kinds = _expr_taint(a, env, return_summaries, lambdas, aliases)
            if trace and "ldap" in kinds:
                record(
                    "ldap-injection",
                    trace,
                    f"{node.func.attr}()",
                    f"Tainted input built into an LDAP filter/DN passed to {node.func.attr}()",
                    "Escape with ldap3.utils.conv.escape_filter_chars() / ldap.filter.filter_format() before building filters",
                )
                return

    # 9. Server-Side Template Injection (CWE-1336)
    if (
        name in ("render_template_string", "flask.render_template_string", "jinja2.Template", "Template", "jinja2.Environment.from_string", "Environment.from_string", "mako.template.Template")
        or (name.endswith(".from_string") and any(t in name.lower() for t in ("jinja", "env", "template")))
    ) and node.args and not _is_sandboxed_env(node, env):
        trace, kinds = _expr_taint(node.args[0], env, return_summaries, lambdas, aliases)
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
    if (
        name in ("redirect", "flask.redirect", "django.shortcuts.redirect", "HttpResponseRedirect") and node.args
        and not SAME_SITE_PATH_RE.match(_literal_prefix(node.args[0], env))  # /docs/{x} can't leave the site
    ):
        trace, kinds = _expr_taint(node.args[0], env, return_summaries, lambdas, aliases)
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
    if name in ("re.compile", "re.search", "re.match", "re.sub", "re.findall"):
        pat_arg = _arg_or_kw(node, 0, "pattern")
        if pat_arg is not None:
            trace, kinds = _expr_taint(pat_arg, env, return_summaries, lambdas, aliases)
            if trace and "regex" in kinds:
                record(
                    "redos-regex",
                    trace,
                    f"{name}()",
                    f"Tainted pattern flows into {name}() without re.escape() (regex injection / ReDoS)",
                    "Escape untrusted pattern fragments with re.escape() before compiling or substituting",
                )
                return

    # 11b. XPath Injection (CWE-643)
    xpath_arg = None
    if (name in ("lxml.etree.XPath", "etree.XPath", "XPath", "elementpath.Selector") or name.endswith(".xpath")) and node.args:
        xpath_arg = node.args[0]
    elif name in ("elementpath.select", "elementpath.iter_select"):
        xpath_arg = _arg_or_kw(node, 1, "path")
    if xpath_arg is not None:
        trace, kinds = _expr_taint(xpath_arg, env, return_summaries, lambdas, aliases)
        # a quote-neutered value used bare (no quote pair around it) is still injectable
        if trace and ("xpath" in kinds or any(k.startswith("xq") for k in kinds)):
            record(
                "xpath-injection",
                trace,
                f"{name}()",
                f"Tainted input flows into XPath expression {name}() (XPath Injection)",
                "Use parameterized XPath variables ($var) instead of interpolating untrusted input",
            )
            return

    # 12. Interprocedural (cross-function / cross-file) sink propagation
    sum_hits = _summaries_for_call(name, raw_name, sink_summaries, env, aliases)
    if not sum_hits and typed_name and "." in typed_name:
        short_typed = ".".join(typed_name.rsplit(".", 2)[-2:])
        sum_hits = _lookup_summaries(short_typed, sink_summaries)
    for summary in sum_hits:
        if summary.rel_path == rel_path and summary.finding.line == node.lineno:
            continue
        if current_func and summary.rel_path == rel_path and summary.func_name == current_func:
            continue
        arg = _call_arg_for_param(node, summary.param_idx, summary.param_name)
        if arg is None:
            continue
        trace, kinds = _expr_taint(arg, env, return_summaries, lambdas, aliases)
        if not trace or summary.kind not in kinds:
            continue
        is_external = not trace[0].startswith("param '")
        is_cross_file = summary.rel_path != rel_path
        if not is_external and not is_cross_file and not building_summaries:
            continue
        sf = summary.finding
        # Prevent cycle in summary traces
        if f"{raw_name}() (L{node.lineno})" in sf.trace:
            continue
        code = lines[node.lineno - 1].strip() if 1 <= node.lineno <= len(lines) else ""
        hop = f"[{summary.rel_path}] {sf.trace}" if is_cross_file else sf.trace
        full_trace = " -> ".join(trace + [f"{raw_name}() (L{node.lineno})", hop])
        findings.append(
            TaintFinding(
                sf.rule,
                sf.cwe,
                sf.vector,
                rel_path,
                node.lineno,
                code,
                sf.score,
                full_trace,
                f"Cross-function dataflow: {_strip_cross_prefix(sf.cause)}",
                sf.fix,
            )
        )
        return

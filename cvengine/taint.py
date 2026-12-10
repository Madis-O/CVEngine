#Taint.py  Intraprocedural + cross-function/cross-file Python AST taint/dataflow analyzer
# Tracks untrusted sources through branches, loops, attributes, containers, unpacking, walrus, lambdas,
# helper calls, and sanitizers into security sinks with full source->sink traces.
import ast
import re
from collections import defaultdict, namedtuple
import os

from cvengine.explain import rule_metadata

TaintFinding = namedtuple(
    "TaintFinding",
    ["rule", "cwe", "vector", "file", "line", "code", "score", "trace", "cause", "fix"],
)

SinkSummary = namedtuple(
    "SinkSummary",
    ["func_name", "rel_path", "param_idx", "param_name", "kind", "finding"],
)

RULE_TO_KIND = {
    "path-traversal": "path",
    "os-shell-exec": "shell",
    "subprocess-shell": "shell",
    "code-exec": "code",
    "unsafe-deserialize": "deser",
    "unsafe-yaml": "deser",
    "sql-injection": "sql",
    "ssrf-request": "ssrf",
    "xss-template": "html",
    "xxe-xml": "xml",
    "ssti-template": "ssti",
    "open-redirect": "redirect",
    "redos-regex": "regex",
    "xpath-injection": "xpath",
    "ldap-injection": "ldap",
    "session-trust-boundary": "session",
}

AMBIGUOUS_FUNC_NAMES = {
    "get", "set", "run", "load", "save", "read", "write", "open", "close",
    "parse", "format", "check", "validate", "update", "delete", "create",
    "send", "call", "init", "main", "process", "handle", "execute", "query",
    "fetch", "render", "copy", "move", "remove", "clear", "find", "search",
    "match", "split", "join", "encode", "decode", "filter", "map", "apply",
    "start", "stop", "build", "make", "dump", "loads", "dumps", "info",
    "debug", "error", "warn", "log", "print", "show", "test", "helper",
}

SKIP_DIRS = {
    ".git", ".venv", "venv", "env", "__pycache__", "node_modules",
    "build", "dist", "tests", "test", "docs", "examples", ".tox",
    "benchmark", "benchmarks", "fuzzer", "fuzz",
}

IGNORED_PARAMS = {
    "self", "cls", "db", "conn", "cursor", "session", "logger", "log",
    "config", "cfg", "app", "client", "ctx", "context", "settings",
}

CONFIG_PARAM_PREFIXES = ("config_", "cfg_", "settings_", "default_", "base_")
CONFIG_PARAM_SUFFIXES = ("_config", "_cfg", "_settings")
CONFIG_BASE_NAMES = {"config", "cfg", "settings", "conf", "options", "opts", "defaults"}

ENTRY_DECORATOR_TOKENS = {
    "route", "get", "post", "put", "delete", "patch", "head", "options",
    "api_view", "endpoint", "tool", "resource", "prompt", "command",
    "task", "websocket", "handler", "webhook", "expose", "action",
}

REQUEST_ATTRS = {
    "args", "form", "json", "data", "values", "cookies", "headers", "files",
    "GET", "POST", "FILES", "COOKIES", "META", "body", "query_params", "path_params",
    "url", "path", "full_path", "host", "stream", "query_string",
}

ALL_KINDS = frozenset({"path", "shell", "sql", "code", "deser", "ssrf", "html", "xml", "regex", "ssti", "redirect", "xpath", "ldap", "session"})
ENV_VAR_KINDS = frozenset({"shell", "code"})

FULL_SANITIZERS = {"int", "float", "bool", "len", "uuid.UUID", "UUID"}
KIND_SANITIZERS = {
    "os.path.basename": "path",
    "basename": "path",
    "secure_filename": "path",
    "os.walk": "path",
    "os.scandir": "path",
    "os.listdir": "path",
    "glob.glob": "path",
    "glob.iglob": "path",
    "shlex.quote": "shell",
    "quote": "shell",
    "html.escape": "html",
    "markupsafe.escape": "html",
    "escape": "html",
    "escape_for_html": "html",
    "bleach.clean": "html",
    "nh3.clean": "html",
    "render_template": "html",
    "flask.render_template": "html",
    "jsonify": "html",
    "flask.jsonify": "html",
    "send_from_directory": "html",
    "flask.send_from_directory": "html",
    "redirect": "html",
    "flask.redirect": "html",
    "re.escape": "regex",
    "escape_filter_chars": "ldap",
    "ldap3.utils.conv.escape_filter_chars": "ldap",
    "ldap.filter.escape_filter_chars": "ldap",
    "filter_format": "ldap",
    "ldap.filter.filter_format": "ldap",
    "escape_rdn": "ldap",
    "ldap3.utils.dn.escape_rdn": "ldap",
    "escape_dn_chars": "ldap",
    "ldap.dn.escape_dn_chars": "ldap",
}

PATH_GUARD_FUNCS = {"commonpath", "startswith", "is_relative_to"}
SQL_RECEIVER_TOKENS = (
    "cursor", "cur", "conn", "connection", "db", "session", "engine",
    "sql", "sqlite", "postgres", "pg", "mysql", "tx", "stmt", "query", "pool",
)
NON_SQL_RECEIVERS = ("gdb", "lldb", "script", "cmd", "task", "job", "action", "runner", "workflow", "plugin")
SQL_KEYWORDS = ("select ", "insert ", "update ", "delete ", "drop ", "union ", "where ")
SQLALCHEMY_CORE_BUILDERS = {
    "select", "insert", "update", "delete", "CreateTable",
    "pg_insert", "sqlite_insert", "mysql_insert",
    "sqlalchemy.select", "sqlalchemy.insert", "sqlalchemy.update", "sqlalchemy.delete",
    "sa.select", "sa.insert", "sa.update", "sa.delete",
    "postgresql.insert", "sqlite.insert", "mysql.insert",
}
SQLALCHEMY_CHAIN_METHODS = {
    "where", "values", "returning", "on_conflict_do_update", "on_conflict_do_nothing",
    "filter", "filter_by", "order_by", "group_by", "having", "limit", "offset",
    "select_from", "join", "outerjoin", "options", "distinct", "subquery",
    "scalar_subquery", "correlate", "with_for_update", "execution_options", "cte",
    "union", "union_all", "intersect", "except_", "from_statement", "add_columns",
}

MAX_INTERPROC_ROUNDS = 8
EXPLICIT_CLEAN = (None, frozenset())
# Return-summary slot for "returns user input whatever you pass it". NOT -1, that's already *args/kw-only.
SOURCE_RETURN = "source"


class _AllNames:
    # Stand-in "every name escaped" set for code we didn't run escape analysis on
    def __contains__(self, _):
        return True


ALL_NAMES = _AllNames()


def is_config_param_name(name):
    low = (name or "").lower()
    if low in IGNORED_PARAMS or low in CONFIG_BASE_NAMES:
        return True
    return low.startswith(CONFIG_PARAM_PREFIXES) or low.endswith(CONFIG_PARAM_SUFFIXES)


WEB_ROUTE_DECORATORS = {"route", "get", "post", "put", "delete", "patch", "head", "options", "api_view"}


def _is_web_route_func(func_node):
    for dec in getattr(func_node, "decorator_list", ()):
        if isinstance(dec, ast.Call):
            dname = _call_name(dec).lower()
        elif isinstance(dec, ast.Attribute):
            dname = dec.attr.lower()
        elif isinstance(dec, ast.Name):
            dname = dec.id.lower()
        else:
            dname = ""
        if dname:
            tail = dname.rsplit(".", 1)[-1]
            if tail in WEB_ROUTE_DECORATORS:
                return True
    return False


def _is_json_return_expr(expr):
    if isinstance(expr, ast.Dict):
        return True
    if isinstance(expr, ast.Tuple) and expr.elts and isinstance(expr.elts[0], ast.Dict):
        return True
    return False


def _is_entry_point_func(func_node):
    for dec in getattr(func_node, "decorator_list", ()):
        if isinstance(dec, ast.Call):
            dname = _call_name(dec).lower()
        elif isinstance(dec, ast.Attribute):
            dname = dec.attr.lower()
        elif isinstance(dec, ast.Name):
            dname = dec.id.lower()
        else:
            dname = ""
        if dname:
            parts = dname.split(".")
            if any(p in ENTRY_DECORATOR_TOKENS for p in parts):
                return True
    all_args = func_node.args.posonlyargs + func_node.args.args + func_node.args.kwonlyargs
    for arg in all_args:
        if arg.arg in ("request", "req"):
            return True
    return False


def _contains_raw_sql_text(node):
    for sub in ast.walk(node):
        if isinstance(sub, ast.Call) and _call_name(sub) in ("text", "sqlalchemy.text", "sa.text"):
            return True
    return False


def _is_sqlalchemy_core_expr(node):
    if not isinstance(node, ast.Call) or _contains_raw_sql_text(node):
        return False
    cur = node
    while isinstance(cur, ast.Call):
        cname = _call_name(cur)
        if cname in SQLALCHEMY_CORE_BUILDERS:
            return True
        if isinstance(cur.func, ast.Attribute) and cur.func.attr in SQLALCHEMY_CHAIN_METHODS:
            cur = cur.func.value
            if isinstance(cur, ast.Name):
                return True
            continue
        break
    return False


def _defusedxml_aliases(tree):
    aliases = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "defusedxml" or alias.name.startswith("defusedxml."):
                    aliases.add(alias.asname or alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            if mod == "defusedxml" or mod.startswith("defusedxml."):
                for alias in node.names:
                    aliases.add(alias.asname or alias.name)
    return aliases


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


def collect_import_aliases(tree):
    aliases = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.asname:
                    aliases[a.asname] = a.name
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            for a in node.names:
                if a.name == "*":
                    continue
                local = a.asname or a.name
                aliases[local] = f"{mod}.{a.name}" if mod else a.name
    return aliases


def resolve_call_name(cname, aliases):
    if not cname or not aliases:
        return cname
    parts = cname.split(".")
    head = parts[0]
    if head in aliases:
        target = aliases[head]
        return target if len(parts) == 1 else f"{target}." + ".".join(parts[1:])
    return cname


def _call_name(node, aliases=None):
    if isinstance(node.func, ast.Name):
        raw = node.func.id
    elif isinstance(node.func, ast.Attribute):
        parts = [node.func.attr]
        cur = node.func.value
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            parts.append(cur.id)
        raw = ".".join(reversed(parts))
    else:
        return ""
    return resolve_call_name(raw, aliases) if aliases else raw


def _attr_key(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _attr_key(node.value)
        if base:
            if base == "cls":
                base = "self"
            return f"{base}.{node.attr}"
    return None


def _const_slice_key(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, (str, int, float, bool)):
        return node.value
    return None


def _kwarg(node, name):
    for kw in node.keywords:
        if kw.arg == name:
            return kw.value
    return None


def _arg_or_kw(node, idx, *kw_names):
    if 0 <= idx < len(node.args):
        return node.args[idx]
    for name in kw_names:
        val = _kwarg(node, name)
        if val is not None:
            return val
    return None


def _is_const_bool(expr, expected):
    return isinstance(expr, ast.Constant) and expr.value is expected


def _static_route(func_node):
    """True when every route decorator on this handler is a fixed path (no <param>).
    Then request.path can only ever be that literal, Flask won't call us for anything else."""
    rules = []
    for dec in getattr(func_node, "decorator_list", ()):
        if not isinstance(dec, ast.Call):
            continue
        tail = _call_name(dec).lower().rsplit(".", 1)[-1]
        if tail not in WEB_ROUTE_DECORATORS:
            continue
        rule = dec.args[0] if dec.args else _kwarg(dec, "rule")
        if not (isinstance(rule, ast.Constant) and isinstance(rule.value, str)):
            return False
        rules.append(rule.value)
    return bool(rules) and not any("<" in r or "{" in r for r in rules)


def _is_request_source(node, static_route=False):
    # request.path on a fixed route is a constant, everything else on request is attacker-controlled
    if static_route:
        if isinstance(node, ast.Attribute) and node.attr == "path" and _attr_key(node.value) in ("request", "flask.request"):
            return None, frozenset()
        if isinstance(node, ast.Call):
            parts = _call_name(node).split(".")
            if "request" in parts and parts.index("request") + 1 < len(parts) and parts[parts.index("request") + 1] == "path":
                return None, frozenset()
    if isinstance(node, ast.Attribute) and node.attr in REQUEST_ATTRS:
        if isinstance(node.value, ast.Name) and node.value.id in ("request", "req"):
            return f"{node.value.id}.{node.attr} (L{node.lineno})", ALL_KINDS
        if isinstance(node.value, ast.Attribute) and node.value.attr == "request":
            return f"{_attr_key(node)} (L{node.lineno})", ALL_KINDS
    if isinstance(node, ast.Call):
        name = _call_name(node)
        if name == "input":
            return f"{name}() (L{node.lineno})", ALL_KINDS
        if name in ("os.getenv", "os.environ.get"):
            return f"{name}() (L{node.lineno})", ENV_VAR_KINDS
        if (name.startswith(("request.", "req.")) or ".request." in name) and any(a in name for a in REQUEST_ATTRS):
            return f"{name}() (L{node.lineno})", ALL_KINDS
    if isinstance(node, ast.Subscript):
        if isinstance(node.value, ast.Attribute):
            if isinstance(node.value.value, ast.Name) and node.value.value.id == "sys" and node.value.attr == "argv":
                return f"sys.argv (L{node.lineno})", ALL_KINDS
            if isinstance(node.value.value, ast.Name) and node.value.value.id == "os" and node.value.attr == "environ":
                return f"os.environ (L{node.lineno})", ENV_VAR_KINDS
    return None, frozenset()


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


def _join_envs(envs):
    if not envs:
        return {}
    if len(envs) == 1:
        return dict(envs[0])
    all_keys = set()
    for e in envs:
        all_keys.update(e.keys())
    merged = {}
    for k in all_keys:
        if k.startswith(("__type__:", "__partial__:", "__url_src__:", "__meta__:", "__xxe_on__:")):
            for e in envs:
                if k in e:
                    merged[k] = e[k]
                    break
            continue
        if k.startswith("__valid__:"):
            # Validated only if every incoming path validated it
            if all(k in e for e in envs):
                merged[k] = frozenset.intersection(*[e[k] for e in envs])
            continue
        if k.startswith("__lit__:"):
            if all(e.get(k) for e in envs):
                merged[k] = True
            continue
        if k.startswith("__argv__:"):
            if all(k in e for e in envs):
                j = _join_argv([e[k] for e in envs])
                if j is not None:
                    merged[k] = j
            continue
        if k.startswith("__const__:"):
            if all(k in e for e in envs):
                vals = [e[k] for e in envs]
                first = vals[0]
                if all(type(v) is type(first) and v == first for v in vals[1:]):
                    merged[k] = first
            continue
        tainted_entries = []
        clean_count = 0
        for e in envs:
            if k in e:
                tr, kd = e[k]
                if tr is not None and kd:
                    tainted_entries.append((tr, kd))
                else:
                    clean_count += 1
        if tainted_entries:
            merged[k] = _merge_taint(tainted_entries)
        elif clean_count == len(envs):
            merged[k] = EXPLICIT_CLEAN
    return merged


def _block_exits(stmts):
    for s in stmts:
        if isinstance(s, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
            return True
        if isinstance(s, ast.If) and s.body and s.orelse:
            if _block_exits(s.body) and _block_exits(s.orelse):
                return True
    return False


def _call_arg_for_param(node, param_idx, param_name):
    if 0 <= param_idx < len(node.args):
        return node.args[param_idx]
    for kw in node.keywords:
        if kw.arg == param_name:
            return kw.value
    return None


def _lookup_summaries(cname, summaries):
    if not summaries or not cname:
        return []
    hits = summaries.get(cname)
    if hits:
        return hits
    parts = cname.split(".")
    if len(parts) >= 2:
        tail2 = ".".join(parts[-2:])
        if tail2 in summaries:
            return summaries[tail2]
    tail = parts[-1]
    return summaries.get(tail, [])


def _bind_lambda_env(lam_node, call_node, env, return_summaries, lambdas, aliases=None):
    lam_env = dict(env)
    pos_args = lam_node.args.posonlyargs + lam_node.args.args
    for idx, arg in enumerate(pos_args):
        if idx < len(call_node.args):
            tr, kd = _expr_taint(call_node.args[idx], env, return_summaries, lambdas, aliases)
            if tr and kd:
                lam_env[arg.arg] = (tr + [f"lambda arg '{arg.arg}' (L{call_node.lineno})"], kd)
            else:
                lam_env.pop(arg.arg, None)
        else:
            kw_val = _kwarg(call_node, arg.arg)
            if kw_val is not None:
                tr, kd = _expr_taint(kw_val, env, return_summaries, lambdas, aliases)
                if tr and kd:
                    lam_env[arg.arg] = (tr + [f"lambda arg '{arg.arg}' (L{call_node.lineno})"], kd)
                else:
                    lam_env.pop(arg.arg, None)
            else:
                lam_env.pop(arg.arg, None)
    for arg in lam_node.args.kwonlyargs:
        kw_val = _kwarg(call_node, arg.arg)
        if kw_val is not None:
            tr, kd = _expr_taint(kw_val, env, return_summaries, lambdas, aliases)
            if tr and kd:
                lam_env[arg.arg] = (tr + [f"lambda arg '{arg.arg}' (L{call_node.lineno})"], kd)
            else:
                lam_env.pop(arg.arg, None)
        else:
            lam_env.pop(arg.arg, None)
    if lam_node.args.vararg is not None:
        extra = call_node.args[len(pos_args):]
        tr, kd = _merge_taint([_expr_taint(a, env, return_summaries, lambdas, aliases) for a in extra])
        if tr and kd:
            lam_env[lam_node.args.vararg.arg] = (tr + [f"lambda arg '*{lam_node.args.vararg.arg}' (L{call_node.lineno})"], kd)
        else:
            lam_env.pop(lam_node.args.vararg.arg, None)
    if lam_node.args.kwarg is not None:
        tr, kd = _merge_taint([_expr_taint(kw.value, env, return_summaries, lambdas, aliases) for kw in call_node.keywords])
        if tr and kd:
            lam_env[lam_node.args.kwarg.arg] = (tr + [f"lambda arg '**{lam_node.args.kwarg.arg}' (L{call_node.lineno})"], kd)
        else:
            lam_env.pop(lam_node.args.kwarg.arg, None)
    return lam_env


def _bind_comprehension_env(generators, env, return_summaries, lambdas, aliases=None):
    comp_env = dict(env)
    for gen in generators:
        tr, kd = _expr_taint(gen.iter, comp_env, return_summaries, lambdas, aliases)
        _assign_target(gen.target, None, tr, kd, comp_env, lambdas, getattr(gen.target, "lineno", 0), return_summaries, aliases)
        for cond in gen.ifs:
            _expr_taint(cond, comp_env, return_summaries, lambdas, aliases)
    return comp_env


def _eval_const_expr(expr, env, depth=0):
    """Pure-AST constant folder for simple immutable scalar/boolean expressions."""
    if expr is None or depth > 12:
        return False, None
    if isinstance(expr, ast.Constant):
        if isinstance(expr.value, (int, float, bool, str, type(None))):
            return True, expr.value
        return False, None
    if isinstance(expr, ast.Name):
        ck = f"__const__:{expr.id}"
        if env and ck in env:
            return True, env[ck]
        return False, None
    if isinstance(expr, ast.IfExp):
        ok, cond = _eval_const_expr(expr.test, env, depth + 1)
        if not ok:
            return False, None
        return _eval_const_expr(expr.body if cond else expr.orelse, env, depth + 1)
    if isinstance(expr, ast.Subscript):
        # d['k'] where we saw d['k'] = <const>, only for dicts nobody else can touch
        base = _attr_key(expr.value)
        skey = _const_slice_key(expr.slice)
        ck = f"__const__:{base}[{skey!r}]"
        if env and base and skey is not None and ck in env and base not in env.get("__meta__:mut_escaped", ALL_NAMES):
            return True, env[ck]
        slot = _argv_slot(expr, env)
        if slot is not None and slot[0] != "dyn" and slot[2] is not None:
            return True, slot[2]
        # "ABC"[1] / s[1:-1] on a constant string
        ok, v = _eval_const_expr(expr.value, env, depth + 1)
        if not ok or not isinstance(v, str):
            return False, None
        sl = expr.slice
        if isinstance(sl, ast.Slice):
            parts = []
            for p in (sl.lower, sl.upper, sl.step):
                if p is None:
                    parts.append(None)
                    continue
                ok_p, pv = _eval_const_expr(p, env, depth + 1)
                if not ok_p or not isinstance(pv, int) or isinstance(pv, bool):
                    return False, None
                parts.append(pv)
            if parts[2] == 0:
                return False, None
            return True, v[slice(*parts)]
        ok_i, iv = _eval_const_expr(sl, env, depth + 1)
        if ok_i and isinstance(iv, int) and not isinstance(iv, bool) and -len(v) <= iv < len(v):
            return True, v[iv]
        return False, None
    if isinstance(expr, ast.UnaryOp):
        ok, v = _eval_const_expr(expr.operand, env, depth + 1)
        if not ok:
            return False, None
        if isinstance(expr.op, ast.Not):
            return True, not v
        if isinstance(expr.op, ast.USub) and isinstance(v, (int, float)) and not isinstance(v, bool):
            return True, -v
        if isinstance(expr.op, ast.UAdd) and isinstance(v, (int, float)) and not isinstance(v, bool):
            return True, +v
        return False, None
    if isinstance(expr, ast.BinOp):
        ok1, a = _eval_const_expr(expr.left, env, depth + 1)
        ok2, b = _eval_const_expr(expr.right, env, depth + 1)
        if not (ok1 and ok2):
            return False, None
        try:
            if isinstance(expr.op, ast.Add) and ((isinstance(a, (int, float)) and isinstance(b, (int, float))) or (isinstance(a, str) and isinstance(b, str))):
                return True, a + b
            if isinstance(expr.op, ast.Sub) and isinstance(a, (int, float)) and isinstance(b, (int, float)):
                return True, a - b
            if isinstance(expr.op, ast.Mult) and isinstance(a, (int, float)) and isinstance(b, (int, float)):
                return True, a * b
            if isinstance(expr.op, ast.FloorDiv) and isinstance(a, (int, float)) and isinstance(b, (int, float)) and b != 0:
                return True, a // b
            if isinstance(expr.op, ast.Mod) and isinstance(a, (int, float)) and isinstance(b, (int, float)) and b != 0:
                return True, a % b
        except (TypeError, ZeroDivisionError, OverflowError):
            return False, None
        return False, None
    if isinstance(expr, ast.BoolOp):
        is_and = isinstance(expr.op, ast.And)
        last = None
        for val in expr.values:
            ok, v = _eval_const_expr(val, env, depth + 1)
            if not ok:
                return False, None
            last = v
            if is_and and not v:
                return True, v
            if not is_and and v:
                return True, v
        return True, last
    if isinstance(expr, ast.Compare):
        ok, left = _eval_const_expr(expr.left, env, depth + 1)
        if not ok:
            return False, None
        cur = left
        for op, comp in zip(expr.ops, expr.comparators):
            ok_r, right = _eval_const_expr(comp, env, depth + 1)
            if not ok_r:
                return False, None
            try:
                if isinstance(op, ast.Eq):
                    res = cur == right
                elif isinstance(op, ast.NotEq):
                    res = cur != right
                elif isinstance(op, ast.Lt):
                    res = cur < right
                elif isinstance(op, ast.LtE):
                    res = cur <= right
                elif isinstance(op, ast.Gt):
                    res = cur > right
                elif isinstance(op, ast.GtE):
                    res = cur >= right
                elif isinstance(op, ast.In) and isinstance(right, str) and isinstance(cur, str):
                    res = cur in right
                elif isinstance(op, ast.NotIn) and isinstance(right, str) and isinstance(cur, str):
                    res = cur not in right
                elif isinstance(op, ast.Is):
                    res = cur is right
                elif isinstance(op, ast.IsNot):
                    res = cur is not right
                else:
                    return False, None
            except TypeError:
                return False, None
            if not res:
                return True, False
            cur = right
        return True, True
    return False, None


def _expr_taint(expr, env, return_summaries=None, lambdas=None, aliases=None):
    if expr is None or isinstance(expr, ast.Constant):
        return None, frozenset()

    req_src, req_kinds = _is_request_source(expr, bool(env and env.get("__meta__:static_route")))
    if req_src:
        return [req_src], req_kinds

    if isinstance(expr, ast.NamedExpr):
        tr, kd = _expr_taint(expr.value, env, return_summaries, lambdas, aliases)
        if isinstance(expr.target, ast.Name):
            _forget_facts(env, expr.target.id)
            if tr and kd:
                env[expr.target.id] = (tr + [f"var '{expr.target.id}' (L{expr.lineno})"], kd)
            else:
                env.pop(expr.target.id, None)
        return tr, kd

    if isinstance(expr, ast.Name):
        return env.get(expr.id, (None, frozenset()))

    if isinstance(expr, ast.JoinedStr):
        parts = [_expr_taint(v.value, env, return_summaries, lambdas, aliases) for v in expr.values if isinstance(v, ast.FormattedValue)]
        return _merge_taint(parts)

    if isinstance(expr, ast.BinOp):
        return _merge_taint([
            _expr_taint(expr.left, env, return_summaries, lambdas, aliases),
            _expr_taint(expr.right, env, return_summaries, lambdas, aliases),
        ])

    if isinstance(expr, ast.BoolOp):
        return _merge_taint([_expr_taint(v, env, return_summaries, lambdas, aliases) for v in expr.values])

    if isinstance(expr, ast.UnaryOp):
        return _expr_taint(expr.operand, env, return_summaries, lambdas, aliases)

    if isinstance(expr, ast.Subscript):
        base = _attr_key(expr.value)
        skey = _const_slice_key(expr.slice)
        if base is not None and skey is not None:
            item_key = f"{base}[{skey!r}]"
            if item_key in env:
                return env[item_key]
        slot = _argv_slot(expr, env)
        if slot is not None:
            # Per-index list taint: lst.pop(0); lst[1] is whatever really sits there now
            if slot[1]:
                return list(slot[1]) + [f"item '{base}[{skey}]' (L{expr.lineno})"], slot[3]
            return None, frozenset()
        return _expr_taint(expr.value, env, return_summaries, lambdas, aliases)

    if isinstance(expr, ast.Attribute):
        akey = _attr_key(expr)
        if akey and akey in env:
            return env[akey]
        trace, kinds = _expr_taint(expr.value, env, return_summaries, lambdas, aliases)
        if trace and expr.attr == "name":
            return trace, kinds - {"path"}
        return trace, kinds

    if isinstance(expr, ast.IfExp):
        _expr_taint(expr.test, env, return_summaries, lambdas, aliases)
        ok, cval = _eval_const_expr(expr.test, env)
        if ok:
            branch = expr.body if bool(cval) else expr.orelse
            return _expr_taint(branch, env, return_summaries, lambdas, aliases)
        return _merge_taint([
            _expr_taint(expr.body, env, return_summaries, lambdas, aliases),
            _expr_taint(expr.orelse, env, return_summaries, lambdas, aliases),
        ])

    if isinstance(expr, (ast.List, ast.Tuple, ast.Set)):
        return _merge_taint([_expr_taint(e, env, return_summaries, lambdas, aliases) for e in expr.elts])

    if isinstance(expr, ast.Dict):
        items = []
        for k, v in zip(expr.keys, expr.values):
            if k is not None:
                items.append(_expr_taint(k, env, return_summaries, lambdas, aliases))
            items.append(_expr_taint(v, env, return_summaries, lambdas, aliases))
        return _merge_taint(items)

    if isinstance(expr, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
        comp_env = _bind_comprehension_env(expr.generators, env, return_summaries, lambdas, aliases)
        return _expr_taint(expr.elt, comp_env, return_summaries, lambdas, aliases)

    if isinstance(expr, ast.DictComp):
        comp_env = _bind_comprehension_env(expr.generators, env, return_summaries, lambdas, aliases)
        return _merge_taint([
            _expr_taint(expr.key, comp_env, return_summaries, lambdas, aliases),
            _expr_taint(expr.value, comp_env, return_summaries, lambdas, aliases),
        ])

    if isinstance(expr, ast.Starred):
        return _expr_taint(expr.value, env, return_summaries, lambdas, aliases)

    if isinstance(expr, ast.Await):
        return _expr_taint(expr.value, env, return_summaries, lambdas, aliases)

    if isinstance(expr, ast.Call):
        if isinstance(expr.func, ast.Lambda):
            lam_env = _bind_lambda_env(expr.func, expr, env, return_summaries, lambdas, aliases)
            return _expr_taint(expr.func.body, lam_env, return_summaries, lambdas, aliases)

        raw_name = _call_name(expr)
        name = resolve_call_name(raw_name, aliases) if aliases else raw_name
        if name in FULL_SANITIZERS or raw_name in FULL_SANITIZERS:
            return None, frozenset()

        if lambdas and raw_name in lambdas:
            lam_env = _bind_lambda_env(lambdas[raw_name], expr, env, return_summaries, lambdas, aliases)
            return _expr_taint(lambdas[raw_name].body, lam_env, return_summaries, lambdas, aliases)

        # getattr(obj, "attr", default) dynamic attribute lookup
        if raw_name == "getattr" and len(expr.args) >= 2:
            base = _attr_key(expr.args[0])
            attr_name = _const_slice_key(expr.args[1])
            if base and isinstance(attr_name, str):
                if base == "cls":
                    base = "self"
                akey = f"{base}.{attr_name}"
                if akey in env:
                    items = [env[akey]]
                    if len(expr.args) >= 3:
                        items.append(_expr_taint(expr.args[2], env, return_summaries, lambdas, aliases))
                    return _merge_taint(items)

        # dict.get("known_key", default) precision lookup
        if isinstance(expr.func, ast.Attribute) and expr.func.attr == "get" and expr.args:
            base = _attr_key(expr.func.value)
            if base is not None and len(expr.args) >= 2:
                cp_key = f"{base}[{(_const_slice_key(expr.args[0]), _const_slice_key(expr.args[1]))!r}]"
                if None not in (_const_slice_key(expr.args[0]), _const_slice_key(expr.args[1])) and cp_key in env:
                    return env[cp_key]
            skey = _const_slice_key(expr.args[0])
            if base is not None and skey is not None:
                item_key = f"{base}[{skey!r}]"
                if item_key in env:
                    items = [env[item_key]]
                    if len(expr.args) > 1:
                        items.append(_expr_taint(expr.args[1], env, return_summaries, lambdas, aliases))
                    return _merge_taint(items)

        # map(lambda x: ..., iterable)
        if raw_name == "map" and len(expr.args) >= 2:
            fn_arg, iter_arg = expr.args[0], expr.args[1]
            it_tr, it_kd = _expr_taint(iter_arg, env, return_summaries, lambdas, aliases)
            if isinstance(fn_arg, ast.Lambda) and fn_arg.args.args:
                lam_env = dict(env)
                p0 = fn_arg.args.args[0].arg
                if it_tr and it_kd:
                    lam_env[p0] = (it_tr + [f"lambda arg '{p0}' (L{expr.lineno})"], it_kd)
                else:
                    lam_env.pop(p0, None)
                return _expr_taint(fn_arg.body, lam_env, return_summaries, lambdas, aliases)
            return it_tr, it_kd

        # Cross-function return taint summaries
        ret_entries = _lookup_summaries(name, return_summaries) or _lookup_summaries(raw_name, return_summaries)
        if ret_entries:
            ret_taints = []
            for p_idx, p_name, r_kinds in ret_entries:
                if p_idx == SOURCE_RETURN:
                    ret_taints.append(([f"{raw_name}() returns {p_name}", f"{raw_name}() (L{expr.lineno})"], r_kinds))
                    continue
                arg = _call_arg_for_param(expr, p_idx, p_name)
                cands = [arg] if arg is not None else []
                if arg is None and p_idx == -1:
                    # *args slot: we don't know where it starts, so any positional could land in it
                    cands = list(expr.args)
                for a in cands:
                    tr, kd = _expr_taint(a, env, return_summaries, lambdas, aliases)
                    if tr and (kd & r_kinds):
                        ret_taints.append((tr + [f"{raw_name}() (L{expr.lineno})"], kd & r_kinds))
            merged_tr, merged_kd = _merge_taint(ret_taints)
            if merged_tr:
                return merged_tr, merged_kd
            return None, frozenset()

        arg_taints = [_expr_taint(a, env, return_summaries, lambdas, aliases) for a in expr.args]
        arg_taints += [_expr_taint(kw.value, env, return_summaries, lambdas, aliases) for kw in expr.keywords]
        if isinstance(expr.func, ast.Attribute):
            arg_taints.append(_expr_taint(expr.func.value, env, return_summaries, lambdas, aliases))

        trace, kinds = _merge_taint(arg_taints)
        if not trace:
            return None, frozenset()

        cleared = KIND_SANITIZERS.get(name) or KIND_SANITIZERS.get(raw_name)
        if (
            not cleared
            and isinstance(expr.func, ast.Attribute)
            and expr.func.attr == "replace"
            and len(expr.args) == 2
            and all(isinstance(a, ast.Constant) and isinstance(a.value, str) for a in expr.args)
            and expr.args[0].value in ("'", '"')
            and expr.args[0].value not in expr.args[1].value
        ):
            # every quote swapped for something quote-free (&apos;) -> can't break an XPath literal
            cleared = "xpath"
        if not cleared and isinstance(expr.func, ast.Attribute):
            if expr.func.attr in ("glob", "rglob", "iterdir"):
                cleared = "path"
            elif expr.func.attr in ("escape_for_html", "escape_html"):
                cleared = "html"
        if cleared:
            kinds = kinds - {cleared}
            if not kinds:
                return None, frozenset()
        if "sql" in kinds and _is_sqlalchemy_core_expr(expr):
            kinds = kinds - {"sql"}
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
        elif isinstance(node, ast.Compare):
            if (
                isinstance(node.left, ast.Constant)
                and isinstance(node.left.value, str)
                and node.left.value in ("..", "../", "..\\")
                and any(isinstance(op, (ast.In, ast.NotIn)) for op in node.ops)
            ):
                has_guard = True
    if has_guard:
        for node in ast.walk(test_node):
            if isinstance(node, ast.Name):
                names.add(node.id)
            elif isinstance(node, ast.Attribute):
                ak = _attr_key(node)
                if ak:
                    names.add(ak)
    return names


# str predicates that leave only [A-Za-z0-9] style chars. Can't break out of shell/sql/code/html/paths with those.
# ssrf stays: "internalhost" is all alnum and still a bad hostname.
CHARSET_PREDICATES = {"isdigit", "isdecimal", "isnumeric", "isalnum", "isalpha"}
CHARSET_CLEARED = frozenset({"path", "shell", "sql", "code", "html", "xml", "ssti", "redirect", "xpath", "ldap"})


def _guard_facts(test, truth, facts):
    """Collect what must be true about vars when `test` evaluates to `truth`."""
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        _guard_facts(test.operand, not truth, facts)
        return
    if isinstance(test, ast.BoolOp):
        # and-true / or-false means every part holds. Other combos tell us nothing for sure.
        if isinstance(test.op, ast.And) == truth:
            for v in test.values:
                _guard_facts(v, truth, facts)
        return
    if isinstance(test, ast.Call) and isinstance(test.func, ast.Attribute) and truth:
        var = _attr_key(test.func.value)
        meth = test.func.attr
        if var and meth in CHARSET_PREDICATES and not test.args:
            facts.add(("charset", var, None))
        elif var and meth in ("startswith", "endswith") and len(test.args) == 1:
            arg = test.args[0]
            if isinstance(arg, ast.Constant) and arg.value in ("'", '"'):
                facts.add((meth, var, arg.value))
        return
    # q in v[1:-1] being false -> no quote inside the outer pair
    if (
        isinstance(test, ast.Compare)
        and len(test.ops) == 1
        and isinstance(test.left, ast.Constant)
        and test.left.value in ("'", '"')
        and isinstance(test.comparators[0], ast.Subscript)
        and isinstance(test.comparators[0].slice, ast.Slice)
    ):
        op = test.ops[0]
        holds_not_in = (isinstance(op, ast.In) and not truth) or (isinstance(op, ast.NotIn) and truth)
        sl = test.comparators[0].slice
        lo = sl.lower.value if isinstance(sl.lower, ast.Constant) else None
        up = sl.upper
        up_v = -up.operand.value if isinstance(up, ast.UnaryOp) and isinstance(up.op, ast.USub) and isinstance(up.operand, ast.Constant) else None
        var = _attr_key(test.comparators[0].value)
        if holds_not_in and var and lo == 1 and up_v == -1 and sl.step is None:
            facts.add(("noinner", var, test.left.value))
    # q in v being false -> v has no quote char at all
    if (
        isinstance(test, ast.Compare)
        and len(test.ops) == 1
        and isinstance(test.left, ast.Constant)
        and test.left.value in ("'", '"')
        and not isinstance(test.comparators[0], ast.Subscript)
    ):
        op = test.ops[0]
        var = _attr_key(test.comparators[0])
        if var and ((isinstance(op, ast.In) and not truth) or (isinstance(op, ast.NotIn) and truth)):
            facts.add(("noquote", var, test.left.value))


def _validated_kinds(test, truth):
    """{var: kinds the guard rules out} when `test` is `truth`."""
    facts = set()
    _guard_facts(test, truth, facts)
    out = {}
    for fact, var, q in facts:
        if fact == "charset":
            out[var] = out.get(var, frozenset()) | CHARSET_CLEARED
        elif fact == "noquote":
            # XPath 1.0 literals have no escapes, no quote = can't leave the '...' it's dropped into
            out[var] = out.get(var, frozenset()) | {"xpath"}
        elif fact == "startswith" and ("endswith", var, q) in facts and ("noinner", var, q) in facts:
            # 'abc' with no quote inside can only ever eval to a plain string
            out[var] = out.get(var, frozenset()) | {"code"}
    return out


def _apply_validated(env, cleared):
    for var, kinds in cleared.items():
        # Remember the guard held even if we never saw the value tainted (unknown helper, DB row...)
        env[f"__valid__:{var}"] = frozenset(env.get(f"__valid__:{var}", frozenset()) | kinds)
        if var in env:
            t, k = env[var]
            if t is not None:
                env[var] = (t, k - kinds)


def _const_match_case(cases, subject):
    """Pick the case a constant subject hits. None if we can't tell statically."""
    for case in cases:
        if case.guard is not None:
            return None
        hit = _const_pattern_hits(case.pattern, subject)
        if hit is None:
            return None
        if hit:
            return case
    return False


def _const_pattern_hits(pat, subject):
    if isinstance(pat, ast.MatchValue):
        if isinstance(pat.value, ast.Constant):
            return type(pat.value.value) is type(subject) and pat.value.value == subject
        return None
    if isinstance(pat, ast.MatchSingleton):
        return pat.value is subject
    if isinstance(pat, ast.MatchOr):
        res = [_const_pattern_hits(p, subject) for p in pat.patterns]
        if None in res:
            return None
        return any(res)
    if isinstance(pat, ast.MatchAs) and pat.pattern is None and pat.name is None:
        return True
    return None


def _guarded_url_vars(test_node, env):
    """Identify URL variables validated via parsed.netloc / parsed.hostname allowlist checks."""
    names = set()
    for node in ast.walk(test_node):
        if isinstance(node, ast.Attribute) and node.attr in ("netloc", "hostname", "host"):
            base = _attr_key(node.value)
            if base:
                names.add(base)
                src = env.get(f"__url_src__:{base}")
                if src:
                    names.add(src)
    return names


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


def _is_direct_path_passthrough(stmt_value):
    if isinstance(stmt_value, ast.Call):
        cname = _call_name(stmt_value)
        if cname in ("os.path.abspath", "os.path.expanduser", "os.path.normpath", "os.path.realpath", "str"):
            return True
    return False


def _strip_cross_prefix(cause):
    prefix = "Cross-function dataflow: "
    while cause.startswith(prefix):
        cause = cause[len(prefix):]
    return cause


def _handle_container_mutation(call_node, env, return_summaries=None, lambdas=None, aliases=None):
    # Handle setattr(obj, "attr", val) dynamic attribute writes
    if isinstance(call_node.func, ast.Name) and call_node.func.id == "setattr" and len(call_node.args) >= 3:
        base = _attr_key(call_node.args[0])
        attr_name = _const_slice_key(call_node.args[1])
        if base and isinstance(attr_name, str):
            if base == "cls":
                base = "self"
            akey = f"{base}.{attr_name}"
            tr, kd = _expr_taint(call_node.args[2], env, return_summaries, lambdas, aliases)
            if tr and kd:
                env[akey] = (tr + [f"attr '{akey}' (L{call_node.lineno})"], kd)
            else:
                env.pop(akey, None)
        return
    if not isinstance(call_node.func, ast.Attribute):
        return
    toggle = xxe_feature_toggle(call_node)
    if toggle and toggle[0]:
        if toggle[1]:
            env[f"__xxe_on__:{toggle[0]}"] = True
        else:
            env.pop(f"__xxe_on__:{toggle[0]}", None)
        return
    attr = call_node.func.attr
    recv = _attr_key(call_node.func.value)
    argv_key = f"__argv__:{recv}"
    if recv and argv_key in env:
        # Follow argv built step by step: [] -> append('sh') -> append('-c') -> append(cmd)
        cur = env.pop(argv_key)
        if attr == "append" and len(call_node.args) == 1:
            env[argv_key] = cur + (_argv_entry(call_node.args[0], env, return_summaries, lambdas, aliases),)
        elif attr == "pop" and not call_node.keywords and len(call_node.args) <= 1:
            idx = -1
            if call_node.args:
                ok_i, idx = _eval_const_expr(call_node.args[0], env)
                if not ok_i or not isinstance(idx, int) or isinstance(idx, bool):
                    idx = None
            if idx is not None and -len(cur) <= idx < len(cur):
                lst = list(cur)
                del lst[idx]
                env[argv_key] = tuple(lst)
        elif attr in ("copy", "count", "index"):
            env[argv_key] = cur
        # anything else (insert/extend/remove/sort/...) and we stop pretending we know the shape
    if attr not in ("append", "extend", "insert", "add", "update", "setdefault", "set", "put", "clear", "write", "writelines"):
        return
    base = _attr_key(call_node.func.value)
    if not base:
        return
    _clear_const_subkeys(base, env)
    if attr == "set" and len(call_node.args) == 3:
        # configparser style set(section, option, value): remember per option, get() reads it back
        sec, opt = _const_slice_key(call_node.args[0]), _const_slice_key(call_node.args[1])
        if sec is not None and opt is not None:
            v_tr, v_kd = _expr_taint(call_node.args[2], env, return_summaries, lambdas, aliases)
            item_key = f"{base}[{(sec, opt)!r}]"
            env[item_key] = (v_tr + [f"{base}.set({sec!r}, {opt!r}) (L{call_node.lineno})"], v_kd) if v_tr and v_kd else EXPLICIT_CLEAN
    if attr == "clear":
        env.pop(base, None)
        for k in [k for k in env if k.startswith(base + "[")]:
            env.pop(k, None)
        return
    if attr == "insert":
        val_nodes = [call_node.args[1]] if len(call_node.args) >= 2 else []
    elif attr == "setdefault":
        val_nodes = [call_node.args[1]] if len(call_node.args) >= 2 else []
    else:
        val_nodes = list(call_node.args) + [kw.value for kw in call_node.keywords]
    taints = [_expr_taint(v, env, return_summaries, lambdas, aliases) for v in val_nodes]
    tr, kd = _merge_taint(taints)
    if tr and kd:
        existing = env.get(base, EXPLICIT_CLEAN)
        merged_tr, merged_kd = _merge_taint([existing, (tr + [f"{base}.{attr}() (L{call_node.lineno})"], kd)])
        env[base] = (merged_tr, merged_kd)
        if attr == "setdefault" and call_node.args:
            skey = _const_slice_key(call_node.args[0])
            if skey is not None:
                env[f"{base}[{skey!r}]"] = (tr + [f"{base}[{skey!r}] (L{call_node.lineno})"], kd)
        elif attr == "update":
            for k in [k for k, v in env.items() if k.startswith(base + "[") and v == EXPLICIT_CLEAN]:
                env.pop(k, None)


def _clear_dict_subkeys(base, env):
    prefix = base + "["
    for k in [k for k in env if k.startswith(prefix) or k.startswith("__const__:" + prefix)]:
        env.pop(k, None)


def _clear_const_subkeys(base, env):
    prefix = f"__const__:{base}["
    for k in [k for k in env if k.startswith(prefix)]:
        env.pop(k, None)


def _file_meta(tree):
    """Per-file facts sinks need: does this file talk LDAP at all."""
    uses_ldap = False
    for node in ast.walk(tree):
        mods = []
        if isinstance(node, ast.Import):
            mods = [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom) and node.module:
            mods = [node.module]
        if any(m.split(".")[0] in ("ldap", "ldap3") for m in mods):
            uses_ldap = True
            break
    return {"__meta__:ldap": uses_ldap}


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


# Methods _handle_container_mutation either models or wipes facts for. Anything else on a name = escape.
TRACKED_METHODS = {
    "append", "pop", "copy", "count", "index", "get", "keys", "items", "values",
    "extend", "insert", "add", "update", "setdefault", "clear", "write", "writelines", "getvalue",
}


def _escape_sets(func_node):
    """Names we can't trust constant facts about.
    mut: used as anything but d[...] (passed, aliased, method-called) so a dict could change behind our back.
    scope: touched by nested defs/lambdas/classes or global/nonlocal, so even a scalar could get rebound."""
    mut, scope = set(), set()

    def visit(node):
        for child in ast.iter_child_nodes(node):
            if (
                isinstance(node, ast.Call)
                and child is node.func
                and isinstance(child, ast.Attribute)
                and isinstance(child.value, ast.Name)
                and child.attr in TRACKED_METHODS
            ):
                # x.append()/x.pop()/... we model (or invalidate on) ourselves, not an escape
                continue
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
                for n in ast.walk(child):
                    if isinstance(n, ast.Name):
                        mut.add(n.id)
                        scope.add(n.id)
                    elif isinstance(n, (ast.Global, ast.Nonlocal)):
                        mut.update(n.names)
                        scope.update(n.names)
                continue
            if isinstance(child, (ast.Global, ast.Nonlocal)):
                mut.update(child.names)
                scope.update(child.names)
            if (
                isinstance(child, ast.Name)
                and isinstance(child.ctx, ast.Load)
                and not (isinstance(node, ast.Subscript) and node.value is child)
            ):
                mut.add(child.id)
            visit(child)

    for stmt in func_node.body:
        visit(ast.Module(body=[stmt], type_ignores=[]))
    for a in func_node.args.posonlyargs + func_node.args.args + func_node.args.kwonlyargs:
        mut.add(a.arg)
    return {"__meta__:mut_escaped": frozenset(mut), "__meta__:scope_escaped": frozenset(scope)}


def _assign_dict_literal(base, dict_node, env, lineno, return_summaries=None, lambdas=None, aliases=None):
    _clear_dict_subkeys(base, env)
    all_taints = []
    for k_node, v_node in zip(dict_node.keys, dict_node.values):
        v_tr, v_kd = _expr_taint(v_node, env, return_summaries, lambdas, aliases)
        k_tr, k_kd = _expr_taint(k_node, env, return_summaries, lambdas, aliases) if k_node is not None else EXPLICIT_CLEAN
        if v_tr and v_kd:
            all_taints.append((v_tr, v_kd))
        if k_tr and k_kd:
            all_taints.append((k_tr, k_kd))
        if k_node is None:
            if v_tr and v_kd:
                for ek in [k for k, v in env.items() if k.startswith(base + "[") and v == EXPLICIT_CLEAN]:
                    env.pop(ek, None)
            continue
        skey = _const_slice_key(k_node)
        if skey is not None:
            item_key = f"{base}[{skey!r}]"
            ok_c, cval = _eval_const_expr(v_node, env)
            if ok_c and isinstance(cval, (int, float, bool, str)):
                env[f"__const__:{item_key}"] = cval
            if v_tr and v_kd:
                env[item_key] = (v_tr + [f"item '{item_key}' (L{lineno})"], v_kd)
            else:
                env[item_key] = EXPLICIT_CLEAN
    merged_tr, merged_kd = _merge_taint(all_taints)
    if merged_tr and merged_kd:
        env[base] = (merged_tr + [f"var '{base}' (L{lineno})"], merged_kd)
    else:
        env.pop(base, None)


SHELL_BINARIES = {"sh", "bash", "zsh", "dash", "ksh", "cmd", "cmd.exe", "powershell", "pwsh"}
SHELL_EXEC_FLAGS = {"-c", "-lc", "/c", "/C", "-command", "-encodedcommand"}


def _shell_flag_cmd_arg(cmd_arg):
    if isinstance(cmd_arg, (ast.List, ast.Tuple)) and len(cmd_arg.elts) >= 3:
        e0, e1 = cmd_arg.elts[0], cmd_arg.elts[1]
        if isinstance(e0, ast.Constant) and isinstance(e0.value, str) and isinstance(e1, ast.Constant) and isinstance(e1.value, str):
            base_bin = os.path.basename(e0.value.replace("\\", "/")).lower()
            if base_bin in SHELL_BINARIES and e1.value.lower() in SHELL_EXEC_FLAGS:
                return cmd_arg.elts[2]
    return None


def _is_lit_expr(expr, env, depth=0):
    """True when every possible value is built only from literals/constants (dev-written, not user-supplied).
    Weaker than a constant: 'cmd /c ' on Windows vs 'sh -c ' elsewhere is still all literals."""
    if expr is None or depth > 12:
        return False
    ok, _ = _eval_const_expr(expr, env)
    if ok:
        return True
    if isinstance(expr, ast.Name):
        return bool(env.get(f"__lit__:{expr.id}"))
    if (
        isinstance(expr, ast.Attribute)
        and expr.attr == "path"
        and _attr_key(expr.value) in ("request", "flask.request")
        and env.get("__meta__:static_route")
    ):
        # fixed route -> request.path is that route string
        return True
    if isinstance(expr, ast.Subscript):
        return _is_lit_expr(expr.value, env, depth + 1) and _is_lit_expr(expr.slice, env, depth + 1)
    if isinstance(expr, ast.JoinedStr):
        return all(
            isinstance(v, ast.Constant) or (isinstance(v, ast.FormattedValue) and _is_lit_expr(v.value, env, depth + 1))
            for v in expr.values
        )
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, (ast.Add, ast.Mod)):
        return _is_lit_expr(expr.left, env, depth + 1) and _is_lit_expr(expr.right, env, depth + 1)
    if isinstance(expr, ast.IfExp):
        return _is_lit_expr(expr.body, env, depth + 1) and _is_lit_expr(expr.orelse, env, depth + 1)
    if isinstance(expr, ast.Call):
        # Pure transforms of dev-controlled values stay dev-controlled. NOT open()/read(): file contents aren't ours.
        args = list(expr.args) + [kw.value for kw in expr.keywords]
        if not all(_is_lit_expr(a, env, depth + 1) for a in args):
            return False
        cname = _call_name(expr)
        if cname in PURE_LIT_FUNCS:
            return True
        if isinstance(expr.func, ast.Attribute) and expr.func.attr in PURE_LIT_METHODS:
            return _is_lit_expr(expr.func.value, env, depth + 1)
    return False


PURE_LIT_FUNCS = {
    "str", "bytes", "int", "float", "bool", "repr",
    "base64.b64decode", "base64.b64encode", "base64.urlsafe_b64decode", "base64.urlsafe_b64encode",
    "base64.b32decode", "base64.b32encode", "base64.b16decode", "base64.b16encode", "bytes.fromhex",
    "codecs.encode", "codecs.decode", "json.dumps", "html.escape",
    "urllib.parse.quote", "urllib.parse.quote_plus", "urllib.parse.unquote", "urllib.parse.unquote_plus",
}
PURE_LIT_METHODS = {
    "encode", "decode", "lower", "upper", "title", "casefold", "strip", "lstrip", "rstrip",
    "replace", "format", "join", "zfill", "removeprefix", "removesuffix", "split", "rsplit", "splitlines",
}


def _forget_facts(env, var_key):
    for pfx in ("__const__:", "__valid__:", "__lit__:", "__argv__:", "__xxe_on__:"):
        env.pop(pfx + var_key, None)


XXE_FEATURE_NAMES = ("feature_external_ges", "feature_external_pes")
XXE_FEATURE_URLS = ("external-general-entities", "external-parameter-entities")
# Stdlib parsers that take an optional sax parser. Since 3.7.1 they don't resolve external
# entities unless someone flips feature_external_ges on that parser (see Python docs "XML vulnerabilities").
STDLIB_XML_PARSE = {
    "xml.dom.minidom.parseString", "xml.dom.minidom.parse",
    "xml.dom.pulldom.parseString", "xml.dom.pulldom.parse",
    "xml.sax.parseString", "xml.sax.parse",
}
# lxml resolves entities by default before 5.0
LXML_PARSE = {"lxml.etree.fromstring", "lxml.etree.XML", "lxml.etree.parse"}


def xxe_feature_toggle(call):
    """(receiver, on?) for parser.setFeature(feature_external_ges, X). None if it's not that."""
    if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute) and call.func.attr == "setFeature"):
        return None
    if len(call.args) < 2:
        return None
    feat = call.args[0]
    is_ext = (
        (isinstance(feat, ast.Attribute) and feat.attr in XXE_FEATURE_NAMES)
        or (isinstance(feat, ast.Name) and feat.id in XXE_FEATURE_NAMES)
        or (isinstance(feat, ast.Constant) and isinstance(feat.value, str) and any(u in feat.value for u in XXE_FEATURE_URLS))
    )
    if not is_ext:
        return None
    val = call.args[1]
    # Anything but a literal False/0 counts as on, fail loud
    on = not (isinstance(val, ast.Constant) and not val.value)
    return _attr_key(call.func.value), on


def _argv_entry(node, env, return_summaries=None, lambdas=None, aliases=None):
    """One list slot: (kind, taint trace or None, const value or None, taint kinds).
    kind is bin (shell binary), flag (-c and friends), const, or dyn."""
    ok, v = _eval_const_expr(node, env)
    if ok and isinstance(v, (str, int, float, bool)):
        if isinstance(v, str) and os.path.basename(v.replace("\\", "/")).lower() in SHELL_BINARIES:
            return ("bin", None, v, frozenset())
        if isinstance(v, str) and v.lower() in SHELL_EXEC_FLAGS:
            return ("flag", None, v, frozenset())
        return ("const", None, v, frozenset())
    tr, kd = _expr_taint(node, env, return_summaries, lambdas, aliases)
    if tr and kd:
        return ("dyn", tuple(tr), None, frozenset(kd))
    return ("dyn", None, None, frozenset())


def _join_argv(vals):
    if any(len(v) != len(vals[0]) for v in vals):
        return None
    out = []
    for slots in zip(*vals):
        cats = {s[0] for s in slots}
        tr = next((s[1] for s in slots if s[1]), None)
        consts = {(type(s[2]), s[2]) for s in slots}
        val = slots[0][2] if len(consts) == 1 else None
        kinds = frozenset().union(*[s[3] for s in slots])
        out.append((cats.pop() if len(cats) == 1 else "dyn", tr, val, kinds))
    return tuple(out)


def _argv_slot(expr, env):
    """The tracked slot for lst[<const int>], only for lists nothing else can touch."""
    if not isinstance(expr, ast.Subscript) or not env:
        return None
    base = _attr_key(expr.value)
    if not base or base in env.get("__meta__:mut_escaped", ALL_NAMES):
        return None
    argv = env.get(f"__argv__:{base}")
    if argv is None:
        return None
    idx = _const_slice_key(expr.slice)
    if not isinstance(idx, int) or isinstance(idx, bool) or not (-len(argv) <= idx < len(argv)):
        return None
    return argv[idx]


def _record_value_metadata(var_key, value_node, env, aliases=None):
    env.pop(f"__type__:{var_key}", None)
    env.pop(f"__partial__:{var_key}", None)
    env.pop(f"__url_src__:{var_key}", None)
    _forget_facts(env, var_key)
    if value_node is None:
        return
    if _is_lit_expr(value_node, env):
        env[f"__lit__:{var_key}"] = True
    if isinstance(value_node, (ast.List, ast.Tuple)) and not any(isinstance(e, ast.Starred) for e in value_node.elts):
        env[f"__argv__:{var_key}"] = tuple(_argv_entry(e, env, aliases=aliases) for e in value_node.elts)
    ok, cval = _eval_const_expr(value_node, env)
    if ok and isinstance(cval, (int, float, bool, str)):
        env[f"__const__:{var_key}"] = cval
        return
    if not isinstance(value_node, ast.Call):
        return
    raw_ctor = _call_name(value_node)
    if not raw_ctor:
        return
    ctor = resolve_call_name(raw_ctor, aliases) if aliases else raw_ctor
    if ctor in ("urllib.parse.urlparse", "urlparse", "urllib.parse.urlsplit", "urlsplit") and value_node.args:
        src_key = _attr_key(value_node.args[0])
        if src_key:
            env[f"__url_src__:{var_key}"] = src_key
        return
    if ctor in ("functools.partial", "partial") and value_node.args:
        env[f"__partial__:{var_key}"] = (value_node.args[0], list(value_node.args[1:]), list(value_node.keywords))
        return
    tail = ctor.rsplit(".", 1)[-1]
    if tail and tail[0].isupper():
        env[f"__type__:{var_key}"] = ctor


def _assign_target(target, value_node, trace, kinds, env, lambdas, lineno, return_summaries=None, aliases=None):
    if isinstance(target, ast.Starred):
        _assign_target(target.value, None, trace, kinds, env, lambdas, lineno, return_summaries, aliases)
        return

    if isinstance(target, (ast.Tuple, ast.List)):
        has_starred = any(isinstance(el, ast.Starred) for el in target.elts)
        if (
            not has_starred
            and isinstance(value_node, (ast.Tuple, ast.List))
            and len(value_node.elts) == len(target.elts)
        ):
            evaluated = [
                (t_el, v_el) + _expr_taint(v_el, env, return_summaries, lambdas, aliases)
                for t_el, v_el in zip(target.elts, value_node.elts)
            ]
            for t_el, v_el, el_tr, el_kd in evaluated:
                _assign_target(t_el, v_el, el_tr, el_kd, env, lambdas, lineno, return_summaries, aliases)
        else:
            for t_el in target.elts:
                _assign_target(t_el, None, trace, kinds, env, lambdas, lineno, return_summaries, aliases)
        return

    if isinstance(target, ast.Name):
        if isinstance(value_node, ast.Lambda):
            if lambdas is not None:
                lambdas[target.id] = value_node
            env.pop(target.id, None)
            _clear_dict_subkeys(target.id, env)
            return
        if lambdas is not None:
            lambdas.pop(target.id, None)
        _record_value_metadata(target.id, value_node, env, aliases)
        if isinstance(value_node, ast.Dict):
            _assign_dict_literal(target.id, value_node, env, lineno, return_summaries, lambdas, aliases)
            return
        _clear_dict_subkeys(target.id, env)
        if trace and kinds:
            if (
                value_node is not None
                and len(trace) == 1
                and trace[0].startswith(f"param '{target.id}' (L")
                and _is_direct_path_passthrough(value_node)
            ):
                env[target.id] = (trace, kinds)
            else:
                env[target.id] = (trace + [f"var '{target.id}' (L{lineno})"], kinds)
        else:
            env.pop(target.id, None)
        return

    if isinstance(target, ast.Attribute):
        akey = _attr_key(target)
        if not akey:
            return
        if isinstance(value_node, ast.Lambda):
            if lambdas is not None:
                lambdas[akey] = value_node
            env.pop(akey, None)
            return
        if lambdas is not None:
            lambdas.pop(akey, None)
        _record_value_metadata(akey, value_node, env, aliases)
        if isinstance(value_node, ast.Dict):
            _assign_dict_literal(akey, value_node, env, lineno, return_summaries, lambdas, aliases)
            return
        _clear_dict_subkeys(akey, env)
        if trace and kinds:
            env[akey] = (trace + [f"attr '{akey}' (L{lineno})"], kinds)
        else:
            env.pop(akey, None)
        return

    if isinstance(target, ast.Subscript):
        # Support both direct d["k"] = val AND nested d["a"]["b"] = val / arr[0][0] = val
        is_nested = isinstance(target.value, ast.Subscript)
        cur = target.value
        while isinstance(cur, ast.Subscript):
            cur = cur.value
        base = _attr_key(cur)
        if not base:
            return
        env.pop(f"__argv__:{base}", None)
        if not is_nested:
            skey = _const_slice_key(target.slice)
            if skey is not None:
                item_key = f"{base}[{skey!r}]"
                env.pop(f"__const__:{item_key}", None)
                ok_c, cval = _eval_const_expr(value_node, env) if value_node is not None else (False, None)
                if ok_c and isinstance(cval, (int, float, bool, str)):
                    env[f"__const__:{item_key}"] = cval
                if trace and kinds:
                    env[item_key] = (trace + [f"item '{item_key}' (L{lineno})"], kinds)
                    existing = env.get(base, EXPLICIT_CLEAN)
                    env[base] = _merge_taint([existing, env[item_key]])
                else:
                    env[item_key] = EXPLICIT_CLEAN
                return
        # Unknown key or nested write, could have overwritten any key we thought was constant
        _clear_const_subkeys(base, env)
        if trace and kinds:
            existing = env.get(base, EXPLICIT_CLEAN)
            env[base] = _merge_taint([existing, (trace + [f"item '{base}[*]' (L{lineno})"], kinds)])
            for k in [k for k, v in env.items() if k.startswith(base + "[") and v == EXPLICIT_CLEAN]:
                env.pop(k, None)


SINK_PROVEN = "__sink_proven__"
SINK_UNPROVEN = "__sink_unproven__"


def _note_sink_proof(findings, rel_path, node, rule, arg, trace, kinds, kind, env):
    """Leave a marker saying whether this sink's arg is provably harmless.
    Positive proof only: it folds to a constant, or it's user input a guard/sanitizer stripped `kind` from.
    'No source seen' is NOT proof, could be a DB row or socket we don't model.
    audit.py uses proven markers to drop the matching static backstop finding."""
    names = {n.id for n in ast.walk(arg) if isinstance(n, ast.Name)}
    scope_esc = env.get("__meta__:scope_escaped", ALL_NAMES)
    trusted = not any(n in scope_esc for n in names)
    ok = _is_lit_expr(arg, env)
    sanitized = bool(trace) and kind not in kinds
    guarded = isinstance(arg, ast.Name) and kind in env.get(f"__valid__:{arg.id}", ())
    proven = trusted and (ok or sanitized or guarded)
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
    if (
        (name.endswith((".execute", ".executemany", ".executescript", ".exec_driver_sql")) and node.args and _looks_sql_execute(name, node.args[0]))
        or (name.endswith(".objects.raw") and node.args)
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
        if url_arg is not None:
            trace, kinds = _expr_taint(url_arg, env, return_summaries, lambdas, aliases)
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
    lxml_default = name in LXML_PARSE and _kwarg(node, "parser") is None and not (len(node.args) >= 2)
    if (xxe_parser or lxml_default) and node.args:
        if safe_xml_aliases and raw_name.split(".", 1)[0] in safe_xml_aliases:
            return
        trace, kinds = _expr_taint(node.args[0], env, return_summaries, lambdas, aliases)
        if trace and "xml" in kinds:
            why = (
                f"parser '{xxe_parser}' has external entities switched on (feature_external_ges)"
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
    ) and node.args:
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
    if name in ("redirect", "flask.redirect", "django.shortcuts.redirect", "HttpResponseRedirect") and node.args:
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
        if trace and "xpath" in kinds:
            record(
                "xpath-injection",
                trace,
                f"{name}()",
                f"Tainted input flows into XPath expression {name}() (XPath Injection)",
                "Use parameterized XPath variables ($var) instead of interpolating untrusted input",
            )
            return

    # 12. Interprocedural (cross-function / cross-file) sink propagation
    sum_hits = _lookup_summaries(name, sink_summaries) or _lookup_summaries(raw_name, sink_summaries)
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


def _scan_expr_calls(
    expr,
    env,
    rel_path,
    lines,
    findings,
    sink_summaries,
    return_summaries,
    safe_xml_aliases,
    lambdas,
    current_func,
    building_summaries,
    aliases=None,
):
    if expr is None:
        return
    for sub in ast.walk(expr):
        if isinstance(sub, ast.NamedExpr):
            _expr_taint(sub, env, return_summaries, lambdas, aliases)
    for child in ast.walk(expr):
        if isinstance(child, ast.Call):
            _handle_container_mutation(child, env, return_summaries, lambdas, aliases)
            _check_sink_call(
                child, env, rel_path, lines, findings,
                sink_summaries, return_summaries, safe_xml_aliases,
                lambdas, current_func, building_summaries, aliases,
            )


def _walk_stmts(
    stmts,
    env,
    rel_path,
    lines,
    findings,
    sink_summaries=None,
    return_summaries=None,
    return_collector=None,
    safe_xml_aliases=None,
    lambdas=None,
    current_func=None,
    building_summaries=False,
    aliases=None,
    is_web_route=False,
):
    if lambdas is None:
        lambdas = {}
    for stmt in stmts:
        try_snaps = env.get("__meta__:trysnaps")
        if try_snaps is not None:
            try_snaps.append(dict(env))
        if isinstance(stmt, ast.Assign):
            _scan_expr_calls(
                stmt.value, env, rel_path, lines, findings,
                sink_summaries, return_summaries, safe_xml_aliases,
                lambdas, current_func, building_summaries, aliases,
            )
            trace, kinds = _expr_taint(stmt.value, env, return_summaries, lambdas, aliases)
            for target in stmt.targets:
                _check_session_write(
                    target, stmt.value, env, rel_path, lines, stmt.lineno, findings,
                    return_summaries, lambdas, aliases, building_summaries,
                )
                _assign_target(target, stmt.value, trace, kinds, env, lambdas, stmt.lineno, return_summaries, aliases)
        elif isinstance(stmt, ast.AnnAssign):
            if stmt.value is not None:
                _scan_expr_calls(
                    stmt.value, env, rel_path, lines, findings,
                    sink_summaries, return_summaries, safe_xml_aliases,
                    lambdas, current_func, building_summaries, aliases,
                )
                trace, kinds = _expr_taint(stmt.value, env, return_summaries, lambdas, aliases)
                _assign_target(stmt.target, stmt.value, trace, kinds, env, lambdas, stmt.lineno, return_summaries, aliases)
        elif isinstance(stmt, ast.AugAssign):
            _scan_expr_calls(
                stmt.value, env, rel_path, lines, findings,
                sink_summaries, return_summaries, safe_xml_aliases,
                lambdas, current_func, building_summaries, aliases,
            )
            if isinstance(stmt.target, ast.Name):
                still_lit = env.get(f"__lit__:{stmt.target.id}") and _is_lit_expr(stmt.value, env)
                _forget_facts(env, stmt.target.id)
                if still_lit:
                    env[f"__lit__:{stmt.target.id}"] = True
            t1 = _expr_taint(stmt.target, env, return_summaries, lambdas, aliases)
            t2 = _expr_taint(stmt.value, env, return_summaries, lambdas, aliases)
            trace, kinds = _merge_taint([t1, t2])
            if trace:
                _assign_target(stmt.target, None, trace, kinds, env, lambdas, stmt.lineno, return_summaries, aliases)
        elif isinstance(stmt, ast.Return):
            if stmt.value is not None:
                _scan_expr_calls(
                    stmt.value, env, rel_path, lines, findings,
                    sink_summaries, return_summaries, safe_xml_aliases,
                    lambdas, current_func, building_summaries, aliases,
                )
                tr, kd = _expr_taint(stmt.value, env, return_summaries, lambdas, aliases)
                if return_collector is not None and tr and kd:
                    return_collector.append((tr, kd))
                if (
                    is_web_route
                    and not building_summaries
                    and tr
                    and "html" in kd
                    and not _is_json_return_expr(stmt.value)
                ):
                    cwe, vector, score = rule_metadata("xss-template")
                    code = lines[stmt.lineno - 1].strip() if 1 <= stmt.lineno <= len(lines) else ""
                    full_trace = " -> ".join(tr + [f"return (L{stmt.lineno})"])
                    findings.append(
                        TaintFinding(
                            "xss-template",
                            cwe,
                            vector,
                            rel_path,
                            stmt.lineno,
                            code,
                            score,
                            full_trace,
                            "Tainted input returned directly in HTTP route response without HTML escaping (Reflected XSS)",
                            "Escape untrusted values with html.escape() / markupsafe.escape() or render via an auto-escaped template",
                        )
                    )
        elif isinstance(stmt, ast.Expr) and isinstance(stmt.value, (ast.Yield, ast.YieldFrom)):
            yval = stmt.value.value
            if yval is not None:
                _scan_expr_calls(
                    yval, env, rel_path, lines, findings,
                    sink_summaries, return_summaries, safe_xml_aliases,
                    lambdas, current_func, building_summaries, aliases,
                )
                if return_collector is not None:
                    tr, kd = _expr_taint(yval, env, return_summaries, lambdas, aliases)
                    if tr and kd:
                        return_collector.append((tr, kd))
        elif isinstance(stmt, ast.If):
            _scan_expr_calls(
                stmt.test, env, rel_path, lines, findings,
                sink_summaries, return_summaries, safe_xml_aliases,
                lambdas, current_func, building_summaries, aliases,
            )
            ok_const, const_cond = _eval_const_expr(stmt.test, env)
            if ok_const:
                taken = stmt.body if bool(const_cond) else stmt.orelse
                if taken:
                    _walk_stmts(
                        taken, env, rel_path, lines, findings,
                        sink_summaries, return_summaries, return_collector, safe_xml_aliases,
                        lambdas, current_func, building_summaries, aliases, is_web_route,
                    )
                continue
            guarded = _guarded_path_vars(stmt.test)
            guarded_urls = _guarded_url_vars(stmt.test, env)
            body_exits = _block_exits(stmt.body)
            else_exits = _block_exits(stmt.orelse) if stmt.orelse else False

            body_env = dict(env)
            body_lams = dict(lambdas)
            _apply_validated(body_env, _validated_kinds(stmt.test, True))
            if guarded and not body_exits:
                for var in guarded:
                    if var in body_env:
                        t, k = body_env[var]
                        body_env[var] = (t, k - {"path"})
            if guarded_urls and not body_exits:
                for var in guarded_urls:
                    if var in body_env:
                        t, k = body_env[var]
                        body_env[var] = (t, k - {"redirect", "ssrf"})
            _walk_stmts(
                stmt.body, body_env, rel_path, lines, findings,
                sink_summaries, return_summaries, return_collector, safe_xml_aliases,
                body_lams, current_func, building_summaries, aliases, is_web_route,
            )

            else_env = dict(env)
            else_lams = dict(lambdas)
            _apply_validated(else_env, _validated_kinds(stmt.test, False))
            if guarded and body_exits:
                for var in guarded:
                    if var in else_env:
                        t, k = else_env[var]
                        else_env[var] = (t, k - {"path"})
            if guarded_urls and body_exits:
                for var in guarded_urls:
                    if var in else_env:
                        t, k = else_env[var]
                        else_env[var] = (t, k - {"redirect", "ssrf"})
            if stmt.orelse:
                _walk_stmts(
                    stmt.orelse, else_env, rel_path, lines, findings,
                    sink_summaries, return_summaries, return_collector, safe_xml_aliases,
                    else_lams, current_func, building_summaries, aliases, is_web_route,
                )

            exit_envs = []
            if not body_exits:
                exit_envs.append(body_env)
            if not else_exits:
                exit_envs.append(else_env)
            if exit_envs:
                merged = _join_envs(exit_envs)
                env.clear()
                env.update(merged)
                if not body_exits:
                    lambdas.update(body_lams)
                if not else_exits:
                    lambdas.update(else_lams)
        elif isinstance(stmt, (ast.For, ast.AsyncFor, ast.While)):
            if isinstance(stmt, (ast.For, ast.AsyncFor)):
                _scan_expr_calls(
                    stmt.iter, env, rel_path, lines, findings,
                    sink_summaries, return_summaries, safe_xml_aliases,
                    lambdas, current_func, building_summaries, aliases,
                )
            else:
                _scan_expr_calls(
                    stmt.test, env, rel_path, lines, findings,
                    sink_summaries, return_summaries, safe_xml_aliases,
                    lambdas, current_func, building_summaries, aliases,
                )

            pre_env = dict(env)
            pre_lams = dict(lambdas)

            # break/continue hand their env over here instead of it getting dropped
            outer_jumps = (env.get("__meta__:breaks"), env.get("__meta__:conts"))
            brk1, cont1 = [], []
            loop_env = dict(pre_env)
            loop_env["__meta__:breaks"], loop_env["__meta__:conts"] = brk1, cont1
            loop_lams = dict(pre_lams)
            if isinstance(stmt, (ast.For, ast.AsyncFor)):
                it_tr, it_kd = _expr_taint(stmt.iter, loop_env, return_summaries, loop_lams, aliases)
                _assign_target(stmt.target, None, it_tr, it_kd, loop_env, loop_lams, stmt.lineno, return_summaries, aliases)
            _walk_stmts(
                stmt.body, loop_env, rel_path, lines, [],
                sink_summaries, return_summaries, None, safe_xml_aliases,
                loop_lams, current_func, building_summaries, aliases,
            )

            pass2_env = _join_envs([pre_env, loop_env] + cont1)
            brk2, cont2 = [], []
            pass2_env["__meta__:breaks"], pass2_env["__meta__:conts"] = brk2, cont2
            pass2_lams = dict(pre_lams)
            pass2_lams.update(loop_lams)
            if isinstance(stmt, (ast.For, ast.AsyncFor)):
                it_tr, it_kd = _expr_taint(stmt.iter, pass2_env, return_summaries, pass2_lams, aliases)
                _assign_target(stmt.target, None, it_tr, it_kd, pass2_env, pass2_lams, stmt.lineno, return_summaries, aliases)
            else:
                _expr_taint(stmt.test, pass2_env, return_summaries, pass2_lams, aliases)
            _walk_stmts(
                stmt.body, pass2_env, rel_path, lines, findings,
                sink_summaries, return_summaries, return_collector, safe_xml_aliases,
                pass2_lams, current_func, building_summaries, aliases, is_web_route,
            )

            exit_envs = [pre_env, pass2_env] + brk2 + cont2
            if stmt.orelse:
                else_env = dict(pass2_env)
                _walk_stmts(
                    stmt.orelse, else_env, rel_path, lines, findings,
                    sink_summaries, return_summaries, return_collector, safe_xml_aliases,
                    dict(pass2_lams), current_func, building_summaries, aliases, is_web_route,
                )
                exit_envs.append(else_env)
            merged = _join_envs(exit_envs)
            for k, outer in zip(("__meta__:breaks", "__meta__:conts"), outer_jumps):
                merged.pop(k, None)
                if outer is not None:
                    merged[k] = outer
            env.clear()
            env.update(merged)
            lambdas.update(pass2_lams)
        elif isinstance(stmt, (ast.With, ast.AsyncWith)):
            for item in stmt.items:
                _scan_expr_calls(
                    item.context_expr, env, rel_path, lines, findings,
                    sink_summaries, return_summaries, safe_xml_aliases,
                    lambdas, current_func, building_summaries, aliases,
                )
                if item.optional_vars is not None:
                    tr, kd = _expr_taint(item.context_expr, env, return_summaries, lambdas, aliases)
                    _assign_target(item.optional_vars, item.context_expr, tr, kd, env, lambdas, stmt.lineno, return_summaries, aliases)
            _walk_stmts(
                stmt.body, env, rel_path, lines, findings,
                sink_summaries, return_summaries, return_collector, safe_xml_aliases,
                lambdas, current_func, building_summaries, aliases, is_web_route,
            )
        elif isinstance(stmt, ast.Try) or (hasattr(ast, "TryStar") and isinstance(stmt, ast.TryStar)):
            pre_env = dict(env)
            # Any statement in the body can throw, so except can start from any of those states
            outer_snaps = env.get("__meta__:trysnaps")
            snaps = []
            try_env = dict(pre_env)
            try_env["__meta__:trysnaps"] = snaps
            try_lams = dict(lambdas)
            _walk_stmts(
                stmt.body, try_env, rel_path, lines, findings,
                sink_summaries, return_summaries, return_collector, safe_xml_aliases,
                try_lams, current_func, building_summaries, aliases, is_web_route,
            )
            if outer_snaps is not None:
                outer_snaps.extend(snaps)
            for e in [try_env] + snaps:
                e.pop("__meta__:trysnaps", None)
                if outer_snaps is not None:
                    e["__meta__:trysnaps"] = outer_snaps
            exit_envs = []
            if stmt.orelse:
                orelse_env = dict(try_env)
                _walk_stmts(
                    stmt.orelse, orelse_env, rel_path, lines, findings,
                    sink_summaries, return_summaries, return_collector, safe_xml_aliases,
                    dict(try_lams), current_func, building_summaries, aliases, is_web_route,
                )
                if not _block_exits(stmt.orelse):
                    exit_envs.append(orelse_env)
            elif not _block_exits(stmt.body):
                exit_envs.append(try_env)

            handler_base = _join_envs([pre_env, try_env] + snaps)
            for handler in stmt.handlers:
                h_env = dict(handler_base)
                _walk_stmts(
                    handler.body, h_env, rel_path, lines, findings,
                    sink_summaries, return_summaries, return_collector, safe_xml_aliases,
                    dict(try_lams), current_func, building_summaries, aliases, is_web_route,
                )
                if not _block_exits(handler.body):
                    exit_envs.append(h_env)
            if exit_envs:
                merged = _join_envs(exit_envs)
                env.clear()
                env.update(merged)
                lambdas.update(try_lams)
            if stmt.finalbody:
                _walk_stmts(
                    stmt.finalbody, env, rel_path, lines, findings,
                    sink_summaries, return_summaries, return_collector, safe_xml_aliases,
                    lambdas, current_func, building_summaries, aliases, is_web_route,
                )
        elif hasattr(ast, "Match") and isinstance(stmt, ast.Match):
            _scan_expr_calls(
                stmt.subject, env, rel_path, lines, findings,
                sink_summaries, return_summaries, safe_xml_aliases,
                lambdas, current_func, building_summaries, aliases,
            )
            ok_s, subj = _eval_const_expr(stmt.subject, env)
            chosen = _const_match_case(stmt.cases, subj) if ok_s else None
            if chosen is not None:
                # Constant subject, only one case can ever run (or none)
                if chosen:
                    _walk_stmts(
                        chosen.body, env, rel_path, lines, findings,
                        sink_summaries, return_summaries, return_collector, safe_xml_aliases,
                        lambdas, current_func, building_summaries, aliases, is_web_route,
                    )
                continue
            pre_env = dict(env)
            exit_envs = [pre_env]
            for case in stmt.cases:
                c_env = dict(pre_env)
                _walk_stmts(
                    case.body, c_env, rel_path, lines, findings,
                    sink_summaries, return_summaries, return_collector, safe_xml_aliases,
                    dict(lambdas), current_func, building_summaries, aliases, is_web_route,
                )
                if not _block_exits(case.body):
                    exit_envs.append(c_env)
            merged = _join_envs(exit_envs)
            env.clear()
            env.update(merged)
        elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            nested_env = dict(env)
            n_args = list(stmt.args.posonlyargs) + list(stmt.args.args) + list(stmt.args.kwonlyargs)
            if stmt.args.vararg is not None:
                n_args.append(stmt.args.vararg)
            if stmt.args.kwarg is not None:
                n_args.append(stmt.args.kwarg)
            for arg in n_args:
                if arg.arg in IGNORED_PARAMS or arg.arg.startswith("_"):
                    continue
                if is_config_param_name(arg.arg) and not _is_entry_point_func(stmt):
                    continue
                nested_env[arg.arg] = ([f"param '{arg.arg}' (L{stmt.lineno})"], ALL_KINDS)
            nested_env.update(_escape_sets(stmt))
            nested_env["__meta__:static_route"] = _static_route(stmt)
            _walk_stmts(
                stmt.body, nested_env, rel_path, lines, findings,
                sink_summaries, return_summaries, None, safe_xml_aliases,
                dict(lambdas), stmt.name, building_summaries, aliases, _is_web_route_func(stmt),
            )
        elif isinstance(stmt, ast.ClassDef):
            continue
        elif isinstance(stmt, (ast.Break, ast.Continue)):
            jumps = env.get("__meta__:breaks" if isinstance(stmt, ast.Break) else "__meta__:conts")
            if jumps is not None:
                jumps.append(dict(env))
            break
        elif isinstance(stmt, ast.Delete):
            for t in stmt.targets:
                if isinstance(t, ast.Subscript):
                    cur = t.value
                    while isinstance(cur, ast.Subscript):
                        cur = cur.value
                    base = _attr_key(cur)
                    if base:
                        _clear_const_subkeys(base, env)
                        env.pop(f"__argv__:{base}", None)
                elif isinstance(t, ast.Name):
                    env.pop(t.id, None)
                    _forget_facts(env, t.id)
                    _clear_dict_subkeys(t.id, env)
            _scan_expr_calls(
                stmt, env, rel_path, lines, findings,
                sink_summaries, return_summaries, safe_xml_aliases,
                lambdas, current_func, building_summaries, aliases,
            )
        else:
            _scan_expr_calls(
                stmt, env, rel_path, lines, findings,
                sink_summaries, return_summaries, safe_xml_aliases,
                lambdas, current_func, building_summaries, aliases,
            )


def _iter_functions(tree):
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            yield None, node
        elif isinstance(node, ast.ClassDef):
            for child in node.body:
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    yield node.name, child


def _extract_param_slots(func_node, include_config=False):
    all_args = list(func_node.args.posonlyargs) + list(func_node.args.args) + list(func_node.args.kwonlyargs)
    pos_args = func_node.args.posonlyargs + func_node.args.args
    offset = 1 if pos_args and pos_args[0].arg in ("self", "cls") else 0
    slots = {}
    for idx, arg in enumerate(all_args):
        if arg.arg in ("self", "cls") or arg.arg.startswith("_"):
            continue
        if not include_config and arg.arg in IGNORED_PARAMS:
            continue
        call_idx = (idx - offset) if idx < len(pos_args) else -1
        slots[arg.arg] = call_idx
    for extra in (func_node.args.vararg, func_node.args.kwarg):
        if extra is not None and not extra.arg.startswith("_"):
            if include_config or extra.arg not in IGNORED_PARAMS:
                slots[extra.arg] = -1
    return slots


def _const_default_params(func_node, mod_consts):
    safe_defaults = set()
    pos_args = func_node.args.posonlyargs + func_node.args.args
    defaults = func_node.args.defaults or []
    if defaults:
        for arg, dval in zip(pos_args[-len(defaults):], defaults):
            if is_safe_const_expr(dval, set(), mod_consts):
                safe_defaults.add(arg.arg)
    for arg, dval in zip(func_node.args.kwonlyargs, func_node.args.kw_defaults or []):
        if dval is not None and is_safe_const_expr(dval, set(), mod_consts):
            safe_defaults.add(arg.arg)
    return safe_defaults


def is_safe_const_expr(expr, local_consts, mod_consts):
    if expr is None or isinstance(expr, ast.Constant):
        return True
    if isinstance(expr, ast.Name):
        return (
            expr.id in local_consts
            or expr.id in mod_consts
            or expr.id in CONFIG_BASE_NAMES
            or is_config_param_name(expr.id)
        )
    if isinstance(expr, ast.Attribute):
        akey = _attr_key(expr)
        if akey and (akey in local_consts or akey in mod_consts):
            return True
        if isinstance(expr.value, ast.Name) and (
            expr.value.id in CONFIG_BASE_NAMES
            or expr.value.id in local_consts
            or expr.value.id in mod_consts
            or is_config_param_name(expr.value.id)
        ):
            return True
        return is_safe_const_expr(expr.value, local_consts, mod_consts)
    if isinstance(expr, ast.Subscript):
        if (
            isinstance(expr.value, ast.Attribute)
            and isinstance(expr.value.value, ast.Name)
            and expr.value.value.id == "os"
            and expr.value.attr == "environ"
        ):
            return True
        return is_safe_const_expr(expr.value, local_consts, mod_consts) and is_safe_const_expr(expr.slice, local_consts, mod_consts)
    if isinstance(expr, ast.JoinedStr):
        return all(
            isinstance(v, ast.Constant)
            or (isinstance(v, ast.FormattedValue) and is_safe_const_expr(v.value, local_consts, mod_consts))
            for v in expr.values
        )
    if isinstance(expr, ast.BinOp):
        return is_safe_const_expr(expr.left, local_consts, mod_consts) and is_safe_const_expr(expr.right, local_consts, mod_consts)
    if isinstance(expr, ast.UnaryOp):
        return is_safe_const_expr(expr.operand, local_consts, mod_consts)
    if isinstance(expr, ast.IfExp):
        return is_safe_const_expr(expr.body, local_consts, mod_consts) and is_safe_const_expr(expr.orelse, local_consts, mod_consts)
    if isinstance(expr, (ast.Tuple, ast.List, ast.Set)):
        return all(is_safe_const_expr(el, local_consts, mod_consts) for el in expr.elts)
    if isinstance(expr, ast.Dict):
        return (
            all(k is None or is_safe_const_expr(k, local_consts, mod_consts) for k in expr.keys)
            and all(is_safe_const_expr(v, local_consts, mod_consts) for v in expr.values)
        )
    if isinstance(expr, ast.Call):
        cname = _call_name(expr)
        if cname in ("os.getenv", "os.environ.get", "int", "float", "bool", "len", "uuid.UUID", "UUID"):
            return True
        if isinstance(expr.func, ast.Attribute) and expr.func.attr == "get":
            if is_safe_const_expr(expr.func.value, local_consts, mod_consts):
                return all(is_safe_const_expr(a, local_consts, mod_consts) for a in expr.args)
        if isinstance(expr.func, ast.Attribute) and expr.func.attr == "format":
            return (
                is_safe_const_expr(expr.func.value, local_consts, mod_consts)
                and all(is_safe_const_expr(a, local_consts, mod_consts) for a in expr.args)
                and all(is_safe_const_expr(kw.value, local_consts, mod_consts) for kw in expr.keywords)
            )
        if cname in (
            "os.path.join", "posixpath.join", "ntpath.join", "Path", "pathlib.Path", "str",
            "sorted", "reversed", "enumerate", "zip", "list", "tuple", "set", "frozenset", "dict", "range",
        ):
            return all(is_safe_const_expr(a, local_consts, mod_consts) for a in expr.args)
        if isinstance(expr.func, ast.Attribute) and expr.func.attr in (
            "items", "keys", "values", "strip", "lstrip", "rstrip", "lower", "upper", "title", "replace", "split", "join",
        ):
            return (
                is_safe_const_expr(expr.func.value, local_consts, mod_consts)
                and all(is_safe_const_expr(a, local_consts, mod_consts) for a in expr.args)
            )
    return False


def _collect_module_consts(tree):
    consts = set()
    non_consts = set()
    for _ in range(3):
        changed = False
        for stmt in tree.body:
            if isinstance(stmt, ast.Assign):
                safe = is_safe_const_expr(stmt.value, set(), consts - non_consts)
                for target in stmt.targets:
                    if isinstance(target, ast.Name):
                        if safe and target.id not in non_consts:
                            if target.id not in consts:
                                consts.add(target.id)
                                changed = True
                        else:
                            if target.id not in non_consts:
                                non_consts.add(target.id)
                                changed = True
                            consts.discard(target.id)
            elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
                safe = is_safe_const_expr(stmt.value, set(), consts - non_consts)
                if isinstance(stmt.target, ast.Name):
                    if safe and stmt.target.id not in non_consts:
                        if stmt.target.id not in consts:
                            consts.add(stmt.target.id)
                            changed = True
                    else:
                        if stmt.target.id not in non_consts:
                            non_consts.add(stmt.target.id)
                            changed = True
                        consts.discard(stmt.target.id)
            elif isinstance(stmt, ast.AugAssign) and isinstance(stmt.target, ast.Name):
                safe = is_safe_const_expr(stmt.value, set(), consts - non_consts)
                if not safe or stmt.target.id not in consts:
                    non_consts.add(stmt.target.id)
                    consts.discard(stmt.target.id)
        if not changed:
            break
    return consts - non_consts


def collect_local_const_vars(stmts, mod_consts, initial_consts=None):
    """Return variable names in `stmts` that are ONLY ever assigned constant/safe values."""
    consts = set(initial_consts or ())
    non_consts = set()

    def _collect_target_names(target):
        out = []
        if isinstance(target, ast.Name):
            out.append(target.id)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for el in target.elts:
                out.extend(_collect_target_names(el))
        elif isinstance(target, ast.Starred):
            out.extend(_collect_target_names(target.value))
        return out

    def _scan(node_list):
        for stmt in node_list:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            if isinstance(stmt, ast.Assign):
                safe = is_safe_const_expr(stmt.value, consts - non_consts, mod_consts)
                for t in stmt.targets:
                    for nm in _collect_target_names(t):
                        if safe and nm not in non_consts:
                            consts.add(nm)
                        else:
                            non_consts.add(nm)
                            consts.discard(nm)
            elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
                safe = is_safe_const_expr(stmt.value, consts - non_consts, mod_consts)
                for nm in _collect_target_names(stmt.target):
                    if safe and nm not in non_consts:
                        consts.add(nm)
                    else:
                        non_consts.add(nm)
                        consts.discard(nm)
            elif isinstance(stmt, ast.AugAssign):
                safe = is_safe_const_expr(stmt.value, consts - non_consts, mod_consts)
                for nm in _collect_target_names(stmt.target):
                    if not safe or nm not in consts:
                        non_consts.add(nm)
                        consts.discard(nm)
            elif isinstance(stmt, (ast.For, ast.AsyncFor)):
                safe = is_safe_const_expr(stmt.iter, consts - non_consts, mod_consts)
                for nm in _collect_target_names(stmt.target):
                    if safe and nm not in non_consts:
                        consts.add(nm)
                    else:
                        non_consts.add(nm)
                        consts.discard(nm)
                _scan(stmt.body)
                _scan(stmt.orelse)
            elif isinstance(stmt, ast.If):
                _scan(stmt.body)
                _scan(stmt.orelse)
            elif isinstance(stmt, ast.While):
                _scan(stmt.body)
                _scan(stmt.orelse)
            elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                for item in stmt.items:
                    if item.optional_vars is not None:
                        safe = is_safe_const_expr(item.context_expr, consts - non_consts, mod_consts)
                        for nm in _collect_target_names(item.optional_vars):
                            if safe and nm not in non_consts:
                                consts.add(nm)
                            else:
                                non_consts.add(nm)
                                consts.discard(nm)
                _scan(stmt.body)
            elif isinstance(stmt, ast.Try) or (hasattr(ast, "TryStar") and isinstance(stmt, ast.TryStar)):
                _scan(stmt.body)
                for h in stmt.handlers:
                    _scan(h.body)
                _scan(stmt.orelse)
                _scan(stmt.finalbody)
            elif hasattr(ast, "Match") and isinstance(stmt, ast.Match):
                for case in stmt.cases:
                    _scan(case.body)

    for _ in range(2):
        _scan(stmts)
    return consts - non_consts


def analyze_repo_call_sites(parsed_files):
    """Identify function parameters that are only ever supplied constant/config values across the repo."""
    mod_consts_by_file = {}
    aliases_by_file = {}
    func_defs = []  # (rel_path, cls_name, func_node, slots, const_defaults, is_entry)
    qualified_defs = defaultdict(list)
    local_defs = defaultdict(list)  # (rel_path, bare_or_cls_key) -> [rec]

    for rel_path, _lines, tree in parsed_files:
        mconsts = _collect_module_consts(tree)
        mod_consts_by_file[rel_path] = mconsts
        aliases_by_file[rel_path] = collect_import_aliases(tree)
        mod_stem = os.path.splitext(os.path.basename(rel_path))[0]
        for cls_name, func in _iter_functions(tree):
            slots = _extract_param_slots(func, include_config=True)
            cdefaults = _const_default_params(func, mconsts)
            is_entry = _is_entry_point_func(func)
            rec = (rel_path, cls_name, func, slots, cdefaults, is_entry)
            func_defs.append(rec)
            qualified_defs[f"{mod_stem}.{func.name}"].append(rec)
            if cls_name:
                qualified_defs[f"{cls_name}.{func.name}"].append(rec)
                local_defs[(rel_path, f"{cls_name}.{func.name}")].append(rec)
                if func.name == "__init__":
                    qualified_defs[f"{mod_stem}.{cls_name}"].append(rec)
                    local_defs[(rel_path, cls_name)].append(rec)
            if func.name != "__init__":
                local_defs[(rel_path, func.name)].append(rec)

    safe_params = set()

    for _ in range(3):
        call_counts = defaultdict(int)
        all_const = {}

        def _resolve_targets(raw_cname, caller_rel, caller_cls, aliases):
            if not raw_cname:
                return []
            if caller_cls and raw_cname.startswith(("self.", "cls.")):
                m = raw_cname.split(".", 1)[1]
                return local_defs.get((caller_rel, f"{caller_cls}.{m}"), [])
            resolved = resolve_call_name(raw_cname, aliases)
            # Bare call (not imported from another module): match ONLY same-file definitions
            if "." not in resolved:
                return local_defs.get((caller_rel, resolved), [])
            hits = qualified_defs.get(resolved)
            if hits:
                return hits
            parts = resolved.split(".")
            if len(parts) >= 2:
                tail2 = ".".join(parts[-2:])
                if tail2 in qualified_defs:
                    return qualified_defs[tail2]
            return []

        def _record_calls_in_node(root_node, local_consts, mconsts, caller_rel, caller_id, aliases):
            caller_cls = caller_id[1] if caller_id else None
            for node in ast.walk(root_node):
                if not isinstance(node, ast.Call):
                    continue
                raw_cname = _call_name(node)
                targets = _resolve_targets(raw_cname, caller_rel, caller_cls, aliases)
                if not targets:
                    continue
                for rel_p, cls_n, fn_n, slots, cdefaults, _is_entry in targets:
                    callee_id = (rel_p, cls_n, fn_n.name)
                    if callee_id == caller_id:
                        continue
                    has_dyn_star = any(
                        isinstance(a, ast.Starred) and not is_safe_const_expr(a.value, local_consts, mconsts)
                        for a in node.args
                    ) or any(
                        kw.arg is None and not is_safe_const_expr(kw.value, local_consts, mconsts)
                        for kw in node.keywords
                    )
                    for p_name, p_idx in slots.items():
                        arg = _call_arg_for_param(node, p_idx, p_name)
                        if arg is None:
                            arg_safe = (not has_dyn_star) and (p_name in cdefaults)
                        elif isinstance(arg, ast.Starred):
                            arg_safe = is_safe_const_expr(arg.value, local_consts, mconsts)
                        else:
                            arg_safe = is_safe_const_expr(arg, local_consts, mconsts)
                        pkey = (rel_p, cls_n, fn_n.name, p_name)
                        call_counts[pkey] += 1
                        if pkey not in all_const:
                            all_const[pkey] = arg_safe
                        else:
                            all_const[pkey] = all_const[pkey] and arg_safe

        for rel_path, _lines, tree in parsed_files:
            mconsts = mod_consts_by_file[rel_path]
            aliases = aliases_by_file[rel_path]
            top_stmts = [s for s in tree.body if not isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))]
            if top_stmts:
                top_local = collect_local_const_vars(top_stmts, mconsts)
                for s in top_stmts:
                    _record_calls_in_node(s, top_local, mconsts, rel_path, None, aliases)
            for cls_name, func in _iter_functions(tree):
                init_consts = {
                    p_name for (rp, cn, fn, p_name) in safe_params
                    if rp == rel_path and cn == cls_name and fn == func.name
                }
                local_c = collect_local_const_vars(func.body, mconsts, init_consts)
                _record_calls_in_node(func, local_c, mconsts, rel_path, (rel_path, cls_name, func.name), aliases)

        new_safe = set()
        for rel_p, cls_n, fn_n, slots, _cdefaults, is_entry in func_defs:
            if is_entry:
                continue
            for p_name in slots:
                pkey = (rel_p, cls_n, fn_n.name, p_name)
                cnt = call_counts.get(pkey, 0)
                is_const = all_const.get(pkey, False)
                if cnt >= 1 and is_const:
                    new_safe.add(pkey)
                elif is_config_param_name(p_name) and (cnt == 0 or is_const):
                    new_safe.add(pkey)

        if new_safe == safe_params:
            break
        safe_params = new_safe

    return safe_params, mod_consts_by_file


def _collect_class_self_env(cls_node, rel_path, lines, sink_summaries, return_summaries, safe_xml, safe_params=None, building_summaries=False, aliases=None):
    """Collect self.<attr> taints established in __init__ or external-source setters of a class."""
    cls_name = cls_node.name
    self_envs = []
    for child in cls_node.body:
        if not isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        slots = _extract_param_slots(child, include_config=building_summaries)
        env = {}
        for p in slots:
            if not building_summaries and safe_params and (rel_path, cls_name, child.name, p) in safe_params:
                continue
            if not building_summaries and is_config_param_name(p):
                continue
            env[p] = ([f"param '{p}' (L{child.lineno})"], ALL_KINDS)
        _walk_stmts(
            child.body, env, rel_path, lines, [],
            sink_summaries, return_summaries, None, safe_xml,
            {}, child.name, building_summaries, aliases,
        )
        self_only = {
            k: v for k, v in env.items()
            if k.startswith("self.") and v[0] is not None and v[1]
        }
        if self_only:
            self_envs.append(self_only)
    return _join_envs(self_envs)


def _build_class_self_envs(tree, rel_path, lines, sink_summaries, return_summaries, safe_xml, safe_params=None, building_summaries=False, aliases=None):
    class_self_envs = {}
    class_bases = {}
    for node in tree.body:
        if isinstance(node, ast.ClassDef):
            class_self_envs[node.name] = _collect_class_self_env(
                node, rel_path, lines, sink_summaries, return_summaries, safe_xml,
                safe_params=safe_params, building_summaries=building_summaries, aliases=aliases,
            )
            bases = []
            for b in node.bases:
                if isinstance(b, ast.Name):
                    bases.append(b.id)
                elif isinstance(b, ast.Attribute):
                    bases.append(b.attr)
            class_bases[node.name] = bases
    # Propagate inherited self.<attr> taints from Base -> Child (up to 3 inheritance levels)
    for _ in range(3):
        changed = False
        for cname, bases in class_bases.items():
            parts = [class_self_envs[cname]]
            for b in bases:
                if b in class_self_envs and class_self_envs[b]:
                    parts.append(class_self_envs[b])
            if len(parts) > 1:
                merged = _join_envs(parts)
                if merged != class_self_envs[cname]:
                    class_self_envs[cname] = merged
                    changed = True
        if not changed:
            break
    return class_self_envs


def _build_interprocedural_summaries(parsed_files, sink_summaries=None, return_summaries=None):
    raw_sinks = defaultdict(list)
    raw_returns = defaultdict(list)
    bare_sink_files = defaultdict(set)
    bare_ret_files = defaultdict(set)
    all_findings = []

    for rel_path, lines, tree in parsed_files:
        mod_stem = os.path.splitext(os.path.basename(rel_path))[0]
        safe_xml = _defusedxml_aliases(tree)
        aliases = collect_import_aliases(tree)
        class_self_envs = _build_class_self_envs(
            tree, rel_path, lines, sink_summaries, return_summaries, safe_xml,
            safe_params=None, building_summaries=True, aliases=aliases,
        )

        for cls_name, func in _iter_functions(tree):
            slots = _extract_param_slots(func, include_config=True)
            env = dict(class_self_envs.get(cls_name, {})) if cls_name else {}
            for p in slots:
                env[p] = ([f"param '{p}' (L{func.lineno})"], ALL_KINDS)
            env.update(_file_meta(tree))
            local_findings = []
            ret_collector = []
            _walk_stmts(
                func.body, env, rel_path, lines, local_findings,
                sink_summaries, return_summaries, ret_collector, safe_xml,
                {}, func.name, True, aliases,
            )
            all_findings.extend(local_findings)

            keys = [f"{mod_stem}.{func.name}"]
            if cls_name:
                keys.append(f"{cls_name}.{func.name}")
            if func.name not in AMBIGUOUS_FUNC_NAMES and not func.name.startswith("_"):
                keys.append(func.name)

            for f in local_findings:
                if not f.trace.startswith("param '"):
                    continue
                p_name = f.trace.split("'", 2)[1]
                if p_name not in slots:
                    continue
                kind = RULE_TO_KIND.get(f.rule)
                if not kind:
                    continue
                entry = SinkSummary(func.name, rel_path, slots[p_name], p_name, kind, f)
                for k in keys:
                    raw_sinks[k].append(entry)
                if func.name in keys:
                    bare_sink_files[func.name].add(rel_path)

            for tr, kd in ret_collector:
                if tr and kd and not tr[0].startswith("param '"):
                    # Source wrapper: returns request/input data no matter what you pass it
                    item = (SOURCE_RETURN, tr[0], kd)
                    for k in keys:
                        if item not in raw_returns[k]:
                            raw_returns[k].append(item)
                    if func.name in keys:
                        bare_ret_files[func.name].add(rel_path)
                    continue
                if not tr:
                    continue
                p_name = tr[0].split("'", 2)[1]
                if p_name not in slots:
                    continue
                item = (slots[p_name], p_name, kd)
                for k in keys:
                    if item not in raw_returns[k]:
                        raw_returns[k].append(item)
                if func.name in keys:
                    bare_ret_files[func.name].add(rel_path)

    clean_sinks = {
        k: v for k, v in raw_sinks.items()
        if "." in k or len(bare_sink_files.get(k, ())) <= 1
    }
    clean_returns = {
        k: v for k, v in raw_returns.items()
        if "." in k or len(bare_ret_files.get(k, ())) <= 1
    }
    return clean_sinks, clean_returns, all_findings


def _analyze_tree_pass(tree, lines, rel_path, sink_summaries=None, return_summaries=None, safe_params=None):
    findings = []
    safe_xml = _defusedxml_aliases(tree)
    aliases = collect_import_aliases(tree)

    top_stmts = [s for s in tree.body if not isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))]
    if top_stmts:
        _walk_stmts(
            top_stmts, {}, rel_path, lines, findings,
            sink_summaries, return_summaries, None, safe_xml,
            {}, None, False, aliases,
        )

    class_self_envs = _build_class_self_envs(
        tree, rel_path, lines, sink_summaries, return_summaries, safe_xml,
        safe_params=safe_params, building_summaries=False, aliases=aliases,
    )

    for cls_name, node in _iter_functions(tree):
        env = dict(class_self_envs.get(cls_name, {})) if cls_name else {}
        all_args = list(node.args.posonlyargs) + list(node.args.args) + list(node.args.kwonlyargs)
        if node.args.vararg is not None:
            all_args.append(node.args.vararg)
        if node.args.kwarg is not None:
            all_args.append(node.args.kwarg)
        for arg in all_args:
            if arg.arg in IGNORED_PARAMS or arg.arg.startswith("_"):
                continue
            if safe_params and (rel_path, cls_name, node.name, arg.arg) in safe_params:
                continue
            if is_config_param_name(arg.arg) and not _is_entry_point_func(node):
                continue
            env[arg.arg] = ([f"param '{arg.arg}' (L{node.lineno})"], ALL_KINDS)
        env.update(_escape_sets(node))
        env.update(_file_meta(tree))
        env["__meta__:static_route"] = _static_route(node)
        _walk_stmts(
            node.body, env, rel_path, lines, findings,
            sink_summaries, return_summaries, None, safe_xml,
            {}, node.name, False, aliases, _is_web_route_func(node),
        )
    return findings


def _dedupe_findings(findings):
    seen = set()
    unique = []
    for f in findings:
        key = (f.rule, f.file, f.line)
        if key not in seen:
            seen.add(key)
            unique.append(f)
    unique.sort(key=lambda f: (-f.score, f.file, f.line))
    return unique


def _converge_summaries(parsed):
    sinks, rets, _ = _build_interprocedural_summaries(parsed)
    for _ in range(MAX_INTERPROC_ROUNDS - 1):
        if not sinks and not rets:
            break
        sinks_next, rets_next, _ = _build_interprocedural_summaries(parsed, sinks, rets)
        changed = False
        for k, entries in sinks_next.items():
            existing = sinks.setdefault(k, [])
            existing_keys = {(e.func_name, e.rel_path, e.param_idx, e.kind) for e in existing}
            for e in entries:
                ek = (e.func_name, e.rel_path, e.param_idx, e.kind)
                if ek not in existing_keys:
                    existing.append(e)
                    existing_keys.add(ek)
                    changed = True
        if rets_next != rets:
            rets = rets_next
            changed = True
        if not changed:
            break
    return sinks, rets


def analyze_python_taint_tree(tree, lines, rel_path):
    parsed = [(rel_path, lines, tree)]
    safe_params, _ = analyze_repo_call_sites(parsed)
    sinks, rets = _converge_summaries(parsed)
    real, _ = _split_proven(_analyze_tree_pass(tree, lines, rel_path, sinks, rets, safe_params))
    return _dedupe_findings(real)


def analyze_python_taint_source(source, rel_path):
    source = source.lstrip("\ufeff")
    try:
        tree = ast.parse(source, filename=rel_path)
    except SyntaxError:
        return []
    return analyze_python_taint_tree(tree, source.splitlines(), rel_path)


def audit_python_taint(repo_path, py_ast_cache=None, include_vendored=False, with_proven=False):
    repo_path = os.path.abspath(repo_path)
    parsed = []
    skip_dirs = {".git", ".venv", "venv", "env", "__pycache__", ".tox", ".mypy_cache"} if include_vendored else SKIP_DIRS

    if py_ast_cache is not None:
        parsed = list(py_ast_cache)
    else:
        for dirpath, dirnames, filenames in os.walk(repo_path):
            dirnames[:] = [d for d in dirnames if d not in skip_dirs and not d.startswith(".")]
            for filename in sorted(filenames):
                if not filename.endswith(".py") or (not include_vendored and (filename.startswith("test_") or filename.endswith("_test.py"))):
                    continue
                full_path = os.path.join(dirpath, filename)
                try:
                    with open(full_path, encoding="utf-8-sig", errors="replace") as handle:
                        source = handle.read(512 * 1024)
                    tree = ast.parse(source, filename=full_path)
                except (OSError, SyntaxError):
                    continue
                parsed.append((os.path.relpath(full_path, repo_path), source.splitlines(), tree))

    safe_params, _ = analyze_repo_call_sites(parsed)
    sinks, rets = _converge_summaries(parsed)

    findings = []
    for rel_path, lines, tree in parsed:
        has_calls = any(isinstance(n, ast.Call) for n in ast.walk(tree))
        if has_calls:
            findings.extend(_analyze_tree_pass(tree, lines, rel_path, sinks, rets, safe_params))

    real, proven = _split_proven(findings)
    if with_proven:
        return len(parsed), _dedupe_findings(real), proven
    return len(parsed), _dedupe_findings(real)

#Common.py  Shared bits: finding types, kind tables, AST name helpers
# Everything else in taint/ leans on these, so this file imports nothing from taint/.
import ast
import os
from collections import namedtuple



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

ALL_KINDS = frozenset({"path", "shell", "sql", "code", "deser", "ssrf", "html", "xml", "regex", "ssti", "redirect", "xpath", "ldap", "session"})
ENV_VAR_KINDS = frozenset({"shell", "code"})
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


def _contains_raw_sql_text(node):
    for sub in ast.walk(node):
        if isinstance(sub, ast.Call) and _call_name(sub) in ("text", "sqlalchemy.text", "sa.text"):
            return True
    return False


# Chain methods only a query object has. join/values/union are out: str, dict and set have those too.
SQLALCHEMY_QUERY_ONLY_METHODS = SQLALCHEMY_CHAIN_METHODS - {
    "join", "values", "union", "union_all", "intersect", "except_",
}


def _is_string_build(node):
    # "id=" + x, f"id={x}", "id=%s" % x, "id={}".format(x)
    if isinstance(node, ast.JoinedStr):
        return True
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return True
    return isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format"


def _is_sqlalchemy_core_expr(node):
    if not isinstance(node, ast.Call) or _contains_raw_sql_text(node):
        return False
    cur = node
    string_args = False
    while isinstance(cur, ast.Call):
        cname = _call_name(cur)
        if cname in SQLALCHEMY_CORE_BUILDERS:
            return True
        if isinstance(cur.func, ast.Attribute) and cur.func.attr in SQLALCHEMY_CHAIN_METHODS:
            string_args = string_args or any(_is_string_build(a) for a in cur.args)
            cur = cur.func.value
            if isinstance(cur, ast.Name):
                return True
            continue
        break
    # self._query().filter_by(...): whatever the base was, .filter_by()/.where()/... hand back a query object,
    # never a SQL string. Unless a string is being built inside the chain: SQLAlchemy 1.x ran filter("id=" + x) raw.
    return (
        isinstance(node.func, ast.Attribute)
        and node.func.attr in SQLALCHEMY_QUERY_ONLY_METHODS
        and not string_args
    )


def _node_cached(node, key, build):
    # Pure per-tree answers get asked 5x per file (engine pass + 3 summary rounds + call sites). Work it out once.
    # Callers only read the result, never change it, so sharing one copy is safe (same deal as _file_meta).
    cache = node.__dict__.get("_cvengine_cache")
    if cache is None:
        cache = node._cvengine_cache = {}
    if key not in cache:
        cache[key] = build(node)
    return cache[key]


def _defusedxml_aliases(tree):
    return _node_cached(tree, "defusedxml", _build_defusedxml_aliases)


def _import_nodes(tree):
    # every Import/ImportFrom in walk order. Three per-file questions only care about imports, so walk the file once
    return _node_cached(tree, "imports", lambda t: [n for n in ast.walk(t) if isinstance(n, (ast.Import, ast.ImportFrom))])


def _build_defusedxml_aliases(tree):
    aliases = set()
    for node in _import_nodes(tree):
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


def collect_import_aliases(tree):
    return _node_cached(tree, "aliases", _build_import_aliases)


def _build_import_aliases(tree):
    aliases = {}
    for node in _import_nodes(tree):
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


def _module_dotted(rel_path):
    # helpers/separate_request.py -> helpers.separate_request, pkg/__init__.py -> pkg. Windows slashes too.
    parts = [p for p in os.path.splitext(rel_path.replace("\\", "/"))[0].split("/") if p and p != "."]
    if parts and parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts)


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


def _file_meta(tree):
    """Per-file facts sinks need: does this file talk LDAP at all. Cached on the tree, it's asked once per function."""
    cached = getattr(tree, "_cvengine_meta", None)
    if cached is not None:
        return cached
    uses_ldap = typed_routes = django = False
    heads = set()  # names an import binds in this file, so a call through them is an import path
    for node in _import_nodes(tree):
        mods = []
        if isinstance(node, ast.Import):
            mods = [a.name for a in node.names]
            heads.update(a.asname or a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            mods = [node.module] if node.module else []
            heads.update(a.asname or a.name for a in node.names if a.name != "*")
        if any(m.split(".")[0] in ("ldap", "ldap3") for m in mods):
            uses_ldap = True
        if any(m.split(".")[0] in ("fastapi", "starlette") for m in mods):
            typed_routes = True  # these validate handler annotations, Flask doesn't
        if any(m.split(".")[0] == "django" for m in mods):
            django = True  # def view(request) is a route here
    # app = Flask(...) / api = FastAPI() / router = APIRouter(): which framework owns each route decorator
    app_typed = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
            tail = _call_name(node.value).rsplit(".", 1)[-1]
            typed = True if tail in TYPED_APP_CTORS else False if tail in UNTYPED_APP_CTORS else None
            if typed is not None:
                app_typed.update((t.id, typed) for t in node.targets if isinstance(t, ast.Name))
    # ALLOWED = {"name", "date"} at module level, assigned once, only literals inside: safe to test membership against
    seen, consts = set(), set()
    for node in tree.body:
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            val = node.value
            if isinstance(val, ast.Call) and _call_name(val) in ("frozenset", "set", "tuple") and len(val.args) == 1:
                val = val.args[0]
            lit = isinstance(val, (ast.Tuple, ast.List, ast.Set)) and val.elts and all(isinstance(e, ast.Constant) for e in val.elts)
            for t in targets:
                if isinstance(t, ast.Name):
                    (consts.add if lit and t.id not in seen else consts.discard)(t.id)
                    seen.add(t.id)
    if consts:
        for node in ast.walk(tree):
            if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)) and node.id in consts:
                if not any(node is t for st in tree.body if isinstance(st, (ast.Assign, ast.AnnAssign))
                           for t in (st.targets if isinstance(st, ast.Assign) else [st.target])):
                    consts.discard(node.id)  # rebound somewhere (local shadow, loop var, global x; x = ...)
            elif isinstance(node, (ast.Global, ast.Nonlocal)):
                consts.difference_update(node.names)
            elif isinstance(node, ast.arg) and node.arg in consts:
                consts.discard(node.arg)  # def view(ALLOWED): the caller picks it
            elif isinstance(node, ast.Subscript) and isinstance(node.ctx, (ast.Store, ast.Del)):
                consts.discard(_attr_key(node.value) or "")
            elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id in consts:
                if node.attr in MUTATING_METHODS:
                    consts.discard(node.value.id)  # ALLOWED.append(user) / .add / .update ...
    tree._cvengine_meta = {
        "__meta__:ldap": uses_ldap, "__meta__:import_heads": frozenset(heads), "__meta__:typed_routes": typed_routes,
        "__meta__:django": django, "__meta__:app_typed": app_typed, "__meta__:const_collections": frozenset(consts),
    }
    return tree._cvengine_meta


MUTATING_METHODS = {
    "append", "extend", "insert", "add", "update", "setdefault", "pop", "remove", "discard", "clear",
    "__setitem__", "__iadd__", "__ior__", "symmetric_difference_update", "intersection_update", "difference_update",
}
TYPED_APP_CTORS = {"FastAPI", "APIRouter", "Starlette", "Router"}  # validate handler annotations, JSON by default
UNTYPED_APP_CTORS = {"Flask", "Blueprint", "Quart"}


def _call_import_module(raw_name, env, aliases):
    """Module a call goes through when it goes through an import (CTFd.utils for set_config imported from there),
    else None: local defs, self.x(), objects we can't type keep the old name-based lookup."""
    head = raw_name.split(".")[0] if raw_name else ""
    if not head or head in env or head not in env.get("__meta__:import_heads", ()):
        return None  # not imported here, or a local var/param shadows the import
    resolved = resolve_call_name(raw_name, aliases) if aliases else raw_name
    return resolved.rsplit(".", 1)[0] if "." in resolved else None


def _from_module(rel_path, module):
    # Could a def in rel_path be what `module` imports? Same module, a src/ layout prefix, re-exported from a
    # submodule (CTFd.utils -> CTFd/utils/config.py), or we're scanning inside the package so the import has
    # a leading pkg. the file path doesn't. A migration script that happens to define set_config isn't it.
    if module.rsplit(".", 1)[-1][:1].isupper():
        module = module.rsplit(".", 1)[0]  # pkg.mod.Cls.method -> the class lives in pkg.mod
    segs, f = module.split("."), f".{_module_dotted(rel_path)}."
    return any(f".{'.'.join(segs[i:])}." in f for i in range(len(segs)))


def _summaries_for_call(name, raw_name, summaries, env, aliases):
    """_lookup_summaries, minus same-named functions from files the import can't point at."""
    hits = _lookup_summaries(name, summaries) or _lookup_summaries(raw_name, summaries)
    module = _call_import_module(raw_name, env, aliases) if hits else None
    if module:
        hits = [h for h in hits if _from_module(h.rel_path if hasattr(h, "rel_path") else h[3], module)]
    return hits


def _fact_trusted(name, env):
    """Facts (const, literal, safe, validated) about a name a nested def / global / nonlocal can rewrite are stale.
    Copying it (c = w) must not launder them onto a fresh name either, so every fact read goes through here."""
    return name not in env.get("__meta__:scope_escaped", ())


def _is_lxml_xxe_parser(call, aliases=None):
    """An lxml XMLParser that resolves entities. Before lxml 5 that's the default, so anything but an
    explicit resolve_entities=False / 'internal' counts."""
    if not isinstance(call, ast.Call):
        return False
    raw = _call_name(call) or ""
    name = resolve_call_name(raw, aliases) if aliases else raw
    if name != "lxml.etree.XMLParser":
        return False  # bare XMLParser is often the stdlib one (expat, no external entities), only trust the import
    kw = _kwarg(call, "resolve_entities")
    return not (isinstance(kw, ast.Constant) and kw.value in (False, "internal"))


# A value with every ' (or ") swapped out can't break out of '...' (or "..."), and nowhere else.
# Flow marks it with one of these and only clears "xpath" once it's seen sitting inside that quote pair.
XPATH_QUOTE_MARK = {"'": "xq'", '"': 'xq"'}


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


XXE_FEATURE_NAMES = ("feature_external_ges", "feature_external_pes")
XXE_FEATURE_URLS = ("external-general-entities", "external-parameter-entities")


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

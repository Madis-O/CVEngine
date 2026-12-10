#Guards.py  Sanitizers and guard checks
# What makes tainted input safe: escapers, casts, allowlist checks, early-return guards.
import ast

from cvengine.taint.common import XPATH_QUOTE_MARK, _attr_key, _call_name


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
            # XPath 1.0 literals have no escapes, so no ' means it can't leave a '...'. Only a '...' though.
            out[var] = out.get(var, frozenset()) | {"xpath", XPATH_QUOTE_MARK[q]}
        elif fact == "startswith" and ("endswith", var, q) in facts and ("noinner", var, q) in facts:
            # 'abc' with no quote inside evals to a plain string. Only as the WHOLE eval arg: f'f{q}' is an f-string.
            out[var] = out.get(var, frozenset()) | {"code", "qlit"}
    return out


def _apply_validated(env, cleared):
    for var, kinds in cleared.items():
        # Remember the guard held even if we never saw the value tainted (unknown helper, DB row...)
        env[f"__valid__:{var}"] = frozenset(env.get(f"__valid__:{var}", frozenset()) | kinds)
        if var in env:
            t, k = env[var]
            if t is not None:
                marks = {m for m in kinds if m.startswith("xq")}
                env[var] = (t, (k - kinds) | marks)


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


def _forget_facts(env, var_key):
    for pfx in ("__const__:", "__valid__:", "__lit__:", "__head__:", "__argv__:", "__xxe_on__:"):
        env.pop(pfx + var_key, None)

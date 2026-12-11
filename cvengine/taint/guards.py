#Guards.py  Sanitizers and guard checks
# What makes tainted input safe: escapers, casts, allowlist checks, early-return guards.
import ast
import re

from cvengine.taint.common import ALL_KINDS, XPATH_QUOTE_MARK, _attr_key, _call_name, _fact_trusted
from cvengine.taint.consts import _is_lit_expr, _lit_call_key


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


def _is_literal_collection(node, const_names):
    # ("red", "blue"), {"name", "date"}, or a module-level ALLOWED = {...} that's only ever literals
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        return bool(node.elts) and all(isinstance(e, ast.Constant) for e in node.elts)
    return isinstance(node, ast.Name) and node.id in const_names


def _guard_facts(test, truth, facts, const_names=()):
    """Collect what must be true about vars when `test` evaluates to `truth`."""
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        _guard_facts(test.operand, not truth, facts, const_names)
        return
    if isinstance(test, ast.BoolOp):
        # and-true / or-false means every part holds. Other combos tell us nothing for sure.
        if isinstance(test.op, ast.And) == truth:
            for v in test.values:
                _guard_facts(v, truth, facts, const_names)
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
    # x in ("a", "b") holding -> x IS one of our own literals, nothing of the user's is left in it
    if isinstance(test, ast.Compare) and len(test.ops) == 1 and _is_literal_collection(test.comparators[0], const_names):
        op = test.ops[0]
        var = _attr_key(test.left)
        if var and ((isinstance(op, ast.In) and truth) or (isinstance(op, ast.NotIn) and not truth)):
            facts.add(("member", var, None))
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


def _validated_kinds(test, truth, env=None):
    """{var: kinds the guard rules out} when `test` is `truth`."""
    facts = set()
    _guard_facts(test, truth, facts, (env or {}).get("__meta__:const_collections", ()))
    out = {}
    for fact, var, q in facts:
        if fact == "member":
            out[var] = ALL_KINDS
        elif fact == "charset":
            out[var] = out.get(var, frozenset()) | CHARSET_CLEARED
        elif fact == "noquote":
            # XPath 1.0 literals have no escapes, so no ' means it can't leave a '...'. Only a '...' though.
            out[var] = out.get(var, frozenset()) | {"xpath", XPATH_QUOTE_MARK[q]}
        elif fact == "startswith" and ("endswith", var, q) in facts and ("noinner", var, q) in facts:
            # 'abc' with no quote inside evals to a plain string. Only as the WHOLE eval arg: f'f{q}' is an f-string.
            out[var] = out.get(var, frozenset()) | {"code", "qlit"}
    return out


# re.sub(r"[^A-Za-z0-9_-]", "", x): keep-only class of letters/digits/_/-, nothing left to break out with
KEEP_ONLY_CLASS = re.compile(r"^\[\^(?:A-Z|a-z|0-9|\\w|\\d|_|-|\.)+\][+*]?$")


def _keep_only_charset(call, name):
    """Kinds a keep-only re.sub strips: the same ones isalnum() rules out. A dot keeps path (.. still works).
    A denylist like [;&|] doesn't count, it always misses something."""
    if name != "re.sub" or len(call.args) != 3:
        return frozenset()  # 4th positional is count: count=1 strips the first bad char and keeps the rest
    if any(kw.arg == "count" and not (isinstance(kw.value, ast.Constant) and kw.value.value == 0) for kw in call.keywords):
        return frozenset()
    pat, repl = call.args[0], call.args[1]
    if not (isinstance(pat, ast.Constant) and isinstance(pat.value, str) and KEEP_ONLY_CLASS.match(pat.value)):
        return frozenset()
    singles = re.sub(r"A-Z|a-z|0-9", "", pat.value[2:pat.value.rindex("]")])
    if "-" in singles[1:-1]:
        return frozenset()  # [^a-z.-_]: .-_ is a RANGE that keeps / ; < and friends, only an edge - is literal
    if not (isinstance(repl, ast.Constant) and repl.value in ("", "_", "-")):
        return frozenset()
    return CHARSET_CLEARED - {"path"} if "." in pat.value else CHARSET_CLEARED


# Kinds the static backstop can be downgraded for, so the ones worth remembering per var
PROOF_KINDS = ("shell", "code", "deser", "xml", "sql")


def _proof_pieces(arg):
    """Split a string build into its parts: a + b, f'..{x}..', '%s %s' % (a, b)."""
    if isinstance(arg, ast.BinOp) and isinstance(arg.op, (ast.Add, ast.Mod)):
        return _proof_pieces(arg.left) + _proof_pieces(arg.right)
    if isinstance(arg, ast.JoinedStr):
        out = []
        for v in arg.values:
            if isinstance(v, ast.FormattedValue):
                out += _proof_pieces(v.value)
                if v.format_spec is not None:
                    out += _proof_pieces(v.format_spec)  # f"{x:{spec}}", spec is input too
            else:
                out.append(v)
        return out
    if isinstance(arg, ast.Tuple):
        return [p for e in arg.elts for p in _proof_pieces(e)]
    return [arg]


def _piece_proven(piece, kind, env, whole):
    """Positive proof only. A var counts if a guard validated it, it's literal-built, or every piece it was
    built from was proven (__safe__). 'Tainted with this kind stripped' is NOT proof: in
    quote(a) + db_row() the taint loses shell but db_row() is still unknown."""
    return _is_lit_expr(piece, env) or _open_piece_proven(piece, kind, env, whole)


def _open_piece_proven(piece, kind, env, whole):
    # the non-literal half of _piece_proven, split out so _proven_kinds checks literal-ness once, not per kind
    if isinstance(piece, ast.Name):
        if not _fact_trusted(piece.id, env):
            return False
        valid = env.get(f"__valid__:{piece.id}", ())
        if kind == "code" and "qlit" in valid:
            return whole  # 'x' only evals to a string as the WHOLE arg, f'f{x}' is an f-string
        return kind in valid or kind in env.get(f"__safe__:{piece.id}", ())
    if isinstance(piece, ast.Call):
        name = _call_name(piece) or ""
        if name in FULL_SANITIZERS or KIND_SANITIZERS.get(name) == kind or kind in _keep_only_charset(piece, name):
            return True
        clean = env.get("__meta__:clean_keys") or {}
        return bool(clean) and kind in clean.get(_lit_call_key(piece, env), ())  # our helper, every return proven
    return False


def _proven_kinds(value, env):
    """What a value is positively safe for, to remember on the var it lands in. Never 'whole', so qlit stays put."""
    open_pieces = [p for p in _proof_pieces(value) if not _is_lit_expr(p, env)]  # literal = safe for every kind
    return frozenset(k for k in PROOF_KINDS if all(_open_piece_proven(p, k, env, False) for p in open_pieces))


def _apply_validated(env, cleared):
    for var, kinds in cleared.items():
        # Remember the guard held even if we never saw the value tainted (unknown helper, DB row...)
        env[f"__valid__:{var}"] = frozenset(env.get(f"__valid__:{var}", frozenset()) | kinds)
        if kinds == ALL_KINDS:
            # x in ("a", "b") held: it IS one of our literals, as provable as x = "a". Lets the join with an
            # `else: x = "default"` branch stay proven (both sides carry __safe__).
            env[f"__safe__:{var}"] = frozenset(PROOF_KINDS)
        if var in env:
            t, k = env[var]
            if t is not None:
                marks = {m for m in kinds if m.startswith("xq")}
                env[var] = (t, (k - kinds) | marks)


def _host_side(node, env):
    """URL var a parsed host belongs to: urlparse(u).hostname -> u, parsed.netloc -> parsed and its source."""
    if not (isinstance(node, ast.Attribute) and node.attr in ("netloc", "hostname")):
        return set()
    if isinstance(node.value, ast.Call) and node.value.args and _call_name(node.value).rsplit(".", 1)[-1] in ("urlparse", "urlsplit"):
        src = _attr_key(node.value.args[0])
        return {src} if src else set()
    base = _attr_key(node.value)
    if not base:
        return set()
    src = env.get(f"__url_src__:{base}")
    return {base, src} if src else {base}


def _trusted_side(node, env):
    # what the host gets compared to has to be ours: a literal, a literal set, or a name holding no user input
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        return all(isinstance(e, ast.Constant) for e in node.elts)
    key = _attr_key(node)
    return bool(key) and (env.get(key) or (None,))[0] is None


def _guarded_url_vars(test_node, env, truth=True):
    """URL vars whose host is pinned to an allowlist when `test_node` is `truth`.
    Polarity matters: `host in ALLOWED` / `host == "api.x"` pins it on the true side, `not in` / `!=` on the
    false side. `if host == "169.254.169.254": return` is a DENYlist, the false side is anything else."""
    if isinstance(test_node, ast.UnaryOp) and isinstance(test_node.op, ast.Not):
        return _guarded_url_vars(test_node.operand, env, not truth)
    if isinstance(test_node, ast.BoolOp):
        if isinstance(test_node.op, ast.And) == truth:  # and-true / or-false: every part holds
            out = set()
            for v in test_node.values:
                out |= _guarded_url_vars(v, env, truth)
            return out
        return set()
    if not (isinstance(test_node, ast.Compare) and len(test_node.ops) == 1):
        return set()
    op, left, right = test_node.ops[0], test_node.left, test_node.comparators[0]
    if isinstance(op, (ast.In, ast.Eq)):
        pinned = truth
    elif isinstance(op, (ast.NotIn, ast.NotEq)):
        pinned = not truth
    else:
        return set()
    if not pinned:
        return set()
    if _host_side(left, env) and _trusted_side(right, env):
        return _host_side(left, env)
    if isinstance(op, ast.Eq) and _host_side(right, env) and _trusted_side(left, env):
        return _host_side(right, env)
    return set()


def _forget_facts(env, var_key):
    for pfx in ("__const__:", "__valid__:", "__safe__:", "__lit__:", "__head__:", "__argv__:", "__xxe_on__:"):
        env.pop(pfx + var_key, None)

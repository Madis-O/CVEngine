#Consts.py  Constant folding and literal tracking
# Works out what a value is when it never touched user input, so safe sinks stay quiet.
import ast

from cvengine.taint.common import (
    ALL_NAMES, CONFIG_BASE_NAMES, _attr_key, _call_name, _const_slice_key, _fact_trusted, resolve_call_name,
)
from cvengine.taint.sources import is_config_param_name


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
        if env and ck in env and _fact_trusted(expr.id, env):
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
    if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute) and expr.func.attr == "get" and not expr.keywords:
        base = _attr_key(expr.func.value)
        if env and base and _fact_trusted(base, env) and base not in env.get("__meta__:mut_escaped", ALL_NAMES):
            if len(expr.args) == 2:
                sec, opt = _const_slice_key(expr.args[0]), _const_slice_key(expr.args[1])
                if sec is not None and opt is not None:
                    ck = f"__const__:{base}[{(sec, opt)!r}]"
                    if ck in env:
                        return True, env[ck]
            elif len(expr.args) == 1:
                skey = _const_slice_key(expr.args[0])
                if skey is not None:
                    ck = f"__const__:{base}[{skey!r}]"
                    if ck in env:
                        return True, env[ck]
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


def _has_lit_head(expr, env):
    """Does the string this builds start with fixed text? Then user input can't pick the program a shell runs."""
    while isinstance(expr, ast.BinOp) and isinstance(expr.op, (ast.Add, ast.Mod)):
        if isinstance(expr.op, ast.Mod):
            expr = expr.left
            if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
                return bool(expr.value.split("%", 1)[0].strip())
            return False
        expr = expr.left
    if isinstance(expr, ast.JoinedStr):
        if not expr.values:
            return False
        first = expr.values[0]
        if isinstance(first, ast.FormattedValue):
            # f"{'ls':{spec}}" lets spec pad the program name with any fill char
            return _has_lit_head(first.value, env) and (first.format_spec is None or _is_lit_expr(first.format_spec, env))
        return _has_lit_head(first, env)
    if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
        return bool(expr.value.strip())
    if isinstance(expr, ast.Name):
        return _fact_trusted(expr.id, env) and bool(env.get(f"__head__:{expr.id}") or env.get(f"__lit__:{expr.id}"))
    if (
        isinstance(expr, ast.Call)
        and isinstance(expr.func, ast.Attribute)
        and expr.func.attr == "format"
        and isinstance(expr.func.value, ast.Constant)
        and isinstance(expr.func.value.value, str)
    ):
        return bool(expr.func.value.value.split("{", 1)[0].strip())
    return False


def _lit_call_key(call, env):
    """Where a call really lands, as an import path (helpers.util.get_x), or None if we can't tell.
    Only that path gets matched against our literal helpers, so a same-named third-party call never does."""
    mod = env.get("__meta__:lit_mod", "")
    aliases = env.get("__meta__:lit_aliases") or {}
    f = call.func
    if isinstance(f, ast.Name):
        if f.id in env or not _fact_trusted(f.id, env):
            return None  # param or local var shadowing the helper
        return aliases.get(f.id) or f"{mod}.{f.id}"
    if not isinstance(f, ast.Attribute):
        return None
    if isinstance(f.value, ast.Call):  # Draft().get_payload(), class built inline
        ctor = _lit_call_key(f.value, env)
        if ctor and ctor.rsplit(".", 1)[-1][:1].isupper():
            return f"{ctor}.{f.attr}"
        return None
    recv = _attr_key(f.value)
    rtype = env.get(f"__type__:{recv}") if recv else None
    if rtype:  # instance of a class we saw built: w = Wrap(...)
        return f"{rtype if '.' in rtype else mod + '.' + rtype}.{f.attr}"
    raw = _call_name(call)
    head = raw.split(".")[0] if raw else ""
    if not head or head in env:
        return None  # some object we don't know the class of
    return resolve_call_name(raw, aliases)  # module.func()


def _is_lit_expr(expr, env, depth=0):
    """True when every possible value is built only from literals/constants (dev-written, not user-supplied).
    Weaker than a constant: 'cmd /c ' on Windows vs 'sh -c ' elsewhere is still all literals."""
    if expr is None or depth > 12:
        return False
    ok, _ = _eval_const_expr(expr, env)
    if ok:
        return True
    if isinstance(expr, ast.Name):
        return _fact_trusted(expr.id, env) and bool(env.get(f"__lit__:{expr.id}"))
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
            isinstance(v, ast.Constant)
            or (
                isinstance(v, ast.FormattedValue)
                and _is_lit_expr(v.value, env, depth + 1)
                and (v.format_spec is None or _is_lit_expr(v.format_spec, env, depth + 1))
            )
            for v in expr.values
        )
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, (ast.Add, ast.Mod)):
        return _is_lit_expr(expr.left, env, depth + 1) and _is_lit_expr(expr.right, env, depth + 1)
    if isinstance(expr, ast.IfExp):
        return _is_lit_expr(expr.body, env, depth + 1) and _is_lit_expr(expr.orelse, env, depth + 1)
    if isinstance(expr, ast.Call):
        lit_keys = env.get("__meta__:lit_keys") if env else None
        if lit_keys and _lit_call_key(expr, env) in lit_keys:
            return True  # our own helper that only ever returns a literal, whatever you pass it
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
            or (
                isinstance(v, ast.FormattedValue)
                and is_safe_const_expr(v.value, local_consts, mod_consts)
                and (v.format_spec is None or is_safe_const_expr(v.format_spec, local_consts, mod_consts))
            )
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

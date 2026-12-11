#Flow.py  Value flow: how taint moves through expressions and assignments
# The env dict maps names to (trace, kinds); this is the code that reads and writes it.
import ast
import re
import os

from cvengine.taint.common import (
    _is_lxml_xxe_parser,
    XPATH_QUOTE_MARK,
    EXPLICIT_CLEAN,
    SHELL_BINARIES,
    SHELL_EXEC_FLAGS,
    SOURCE_RETURN,
    _attr_key,
    _call_arg_for_param,
    _call_name,
    _const_slice_key,
    _is_sqlalchemy_core_expr,
    _kwarg,
    _summaries_for_call,
    _merge_taint,
    _node_cached,
    resolve_call_name,
    xxe_feature_toggle,
)
from cvengine.taint.sources import _is_request_source
from cvengine.taint.consts import _argv_slot, _eval_const_expr, _has_lit_head, _is_lit_expr, _join_argv, _lit_call_key
from cvengine.taint.guards import FULL_SANITIZERS, KIND_SANITIZERS, _forget_facts, _keep_only_charset, _proven_kinds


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
        if k.startswith(("__valid__:", "__safe__:")):
            # Validated/safe only if every incoming path says so
            if all(k in e for e in envs):
                merged[k] = frozenset.intersection(*[e[k] for e in envs])
            continue
        if k.startswith(("__lit__:", "__head__:")):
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


def _escapes_its_args(call, name, env):
    """Calls that HTML-escape what you pass them, as long as the template/format string is ours:
    render_template_string("<p>{{ q }}</p>", q=x) autoescapes, format_html("<p>{}</p>", x) and
    Markup("<p>{}</p>").format(x) escape their args. Not if the template turns escaping off (|safe)."""
    tail = name.rsplit(".", 1)[-1]
    if tail in ("render_template_string", "format_html") and call.args:
        tpl = call.args[0]
    elif (
        isinstance(call.func, ast.Attribute) and call.func.attr == "format"
        and isinstance(call.func.value, ast.Call) and _call_name(call.func.value).rsplit(".", 1)[-1] == "Markup"
        and call.func.value.args
    ):
        tpl = call.func.value.args[0]
    else:
        return False
    if not _is_lit_expr(tpl, env):
        return False  # template built from input is SSTI/XSS on its own, not escaping
    ok, text = _eval_const_expr(tpl, env)
    return ok and isinstance(text, str) and not re.search(r"\|\s*safe\b|autoescape\s+false|\{%\s*autoescape", text, re.I)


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
        vals = expr.values
        return _merge_taint([
            _seat_xpath_quote(_expr_taint(v.value, env, return_summaries, lambdas, aliases), vals, i)
            for i, v in enumerate(vals) if isinstance(v, ast.FormattedValue)
        ] + [
            _expr_taint(v.format_spec, env, return_summaries, lambdas, aliases)  # f"{x:{spec}}"
            for v in vals if isinstance(v, ast.FormattedValue) and v.format_spec is not None
        ])

    if isinstance(expr, ast.BinOp):
        if isinstance(expr.op, ast.Add):
            pieces = _add_pieces(expr)
            return _merge_taint([
                _seat_xpath_quote(_expr_taint(p, env, return_summaries, lambdas, aliases), pieces, i)
                for i, p in enumerate(pieces) if not (isinstance(p, ast.Constant) and isinstance(p.value, str))
            ])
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
        lit_keys = env.get("__meta__:lit_keys") if env else None
        if lit_keys and _lit_call_key(expr, env) in lit_keys:
            return None, frozenset()  # our own helper that only ever returns a literal, whatever you pass it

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
        ret_entries = _summaries_for_call(name, raw_name, return_summaries, env, aliases)
        if ret_entries:
            ret_taints = []
            for p_idx, p_name, r_kinds, _src in ret_entries:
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
            # every quote swapped for something quote-free (&apos;) -> can't break an XPath literal in THAT quote
            cleared = "xpath"
            kinds = kinds | {XPATH_QUOTE_MARK[expr.args[0].value]}
        if not cleared and _escapes_its_args(expr, name, env):
            cleared = "html"
        if not cleared and isinstance(expr.func, ast.Attribute):
            if expr.func.attr in ("glob", "rglob", "iterdir"):
                cleared = "path"
            elif expr.func.attr in ("escape_for_html", "escape_html"):
                cleared = "html"
        if cleared:
            kinds = kinds - {cleared}
            if not kinds:
                return None, frozenset()
        kept = _keep_only_charset(expr, name)
        if kept:
            kinds = kinds - kept
            if not kinds:
                return None, frozenset()
        if "sql" in kinds and _is_sqlalchemy_core_expr(expr):
            kinds = kinds - {"sql"}
            if not kinds:
                return None, frozenset()
        return trace, kinds

    return None, frozenset()


def _add_pieces(expr):
    """a + 'b' + c -> [a, 'b', c]"""
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
        return _add_pieces(expr.left) + _add_pieces(expr.right)
    return [expr]


def _seat_xpath_quote(taint, pieces, i):
    """A quote-neutered value only stays XPath-clean sitting right inside that same quote pair."""
    trace, kinds = taint
    marks = {m for m in kinds if m.startswith("xq")}
    if not trace or not marks:
        return taint
    before = pieces[i - 1] if i > 0 else None
    after = pieces[i + 1] if i + 1 < len(pieces) else None
    before = before.value if isinstance(before, ast.Constant) and isinstance(before.value, str) else ""
    after = after.value if isinstance(after, ast.Constant) and isinstance(after.value, str) else ""
    seated = any(m in marks and before.endswith(q) and after.startswith(q) for q, m in XPATH_QUOTE_MARK.items())
    kinds = kinds - marks
    return trace, (kinds if seated else kinds | {"xpath"})


def _is_direct_path_passthrough(stmt_value):
    if isinstance(stmt_value, ast.Call):
        cname = _call_name(stmt_value)
        if cname in ("os.path.abspath", "os.path.expanduser", "os.path.normpath", "os.path.realpath", "str"):
            return True
    return False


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
    if attr == "set" and len(call_node.args) == 3:
        # configparser style set(section, option, value): remember per option, get() reads it back
        sec, opt = _const_slice_key(call_node.args[0]), _const_slice_key(call_node.args[1])
        if sec is not None and opt is not None:
            v_tr, v_kd = _expr_taint(call_node.args[2], env, return_summaries, lambdas, aliases)
            item_key = f"{base}[{(sec, opt)!r}]"
            env.pop(f"__const__:{item_key}", None)
            ok_c, cval = _eval_const_expr(call_node.args[2], env)
            if ok_c and isinstance(cval, (int, float, bool, str)):
                env[f"__const__:{item_key}"] = cval
            env[item_key] = (v_tr + [f"{base}.set({sec!r}, {opt!r}) (L{call_node.lineno})"], v_kd) if v_tr and v_kd else EXPLICIT_CLEAN
        else:
            _clear_const_subkeys(base, env)
    else:
        _clear_const_subkeys(base, env)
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


# Methods _handle_container_mutation either models or wipes facts for. Anything else on a name = escape.
TRACKED_METHODS = {
    "append", "pop", "copy", "count", "index", "get", "keys", "items", "values",
    "extend", "insert", "add", "update", "setdefault", "set", "add_section", "clear", "write", "writelines", "getvalue",
}


def _escape_sets(func_node):
    return _node_cached(func_node, "escape_sets", _build_escape_sets)


def _build_escape_sets(func_node):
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


def _record_value_metadata(var_key, value_node, env, aliases=None):
    env.pop(f"__type__:{var_key}", None)
    env.pop(f"__partial__:{var_key}", None)
    env.pop(f"__url_src__:{var_key}", None)
    # work out what the new value is safe for BEFORE forgetting, x = x + 'a' reads the old x
    safe = _proven_kinds(value_node, env) if value_node is not None else frozenset()
    _forget_facts(env, var_key)
    if value_node is None:
        return
    if safe:
        env[f"__safe__:{var_key}"] = safe
    if _is_lit_expr(value_node, env):
        env[f"__lit__:{var_key}"] = True
    if _has_lit_head(value_node, env):
        env[f"__head__:{var_key}"] = True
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
    if _is_lxml_xxe_parser(value_node, aliases):
        env[f"__xxe_on__:{var_key}"] = True
    tail = ctor.rsplit(".", 1)[-1]
    if tail and (tail[0].isupper() or ctor in env.get("__meta__:repo_classes", ())):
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

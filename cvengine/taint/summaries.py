#Summaries.py  Cross-function and cross-file summaries
# Which params reach a sink, which functions return taint, and repo-wide call-site checks.
import ast
import os
from collections import defaultdict

from cvengine.taint.common import (
    ALL_KINDS,
    AMBIGUOUS_FUNC_NAMES,
    IGNORED_PARAMS,
    MAX_INTERPROC_ROUNDS,
    RULE_TO_KIND,
    SOURCE_RETURN,
    SinkSummary,
    _call_arg_for_param,
    _call_name,
    _defusedxml_aliases,
    _file_meta,
    _module_dotted,
    collect_import_aliases,
    resolve_call_name,
)
from cvengine.taint.sources import _is_entry_point_func, is_config_param_name
from cvengine.taint.consts import (
    _collect_module_consts,
    _const_default_params,
    _eval_const_expr,
    _is_lit_expr,
    collect_local_const_vars,
    is_safe_const_expr,
)
from cvengine.taint.flow import _escape_sets, _join_envs
from cvengine.taint.guards import PROOF_KINDS, _proven_kinds
from cvengine.taint.walk import _walk_stmts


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
                    # keep just the real origin, or f() -> g() -> f() recursion grows the name every round
                    item = (SOURCE_RETURN, tr[0].split("() returns ")[-1], kd, rel_path)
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
                item = (slots[p_name], p_name, kd, rel_path)  # file kept so imports only match their own module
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


def _block_returns_only_literals(stmts, env):
    """True only when EVERY control-flow path through stmts exits via `return <literal expr>`."""
    for stmt in stmts:
        if isinstance(stmt, ast.Return):
            return stmt.value is not None and _is_lit_expr(stmt.value, env)
        if isinstance(stmt, ast.Assign):
            is_lit = _is_lit_expr(stmt.value, env)
            ok_c, cval = _eval_const_expr(stmt.value, env)
            for t in stmt.targets:
                if isinstance(t, ast.Name):
                    env.pop(f"__lit__:{t.id}", None)
                    env.pop(f"__const__:{t.id}", None)
                    if is_lit:
                        env[f"__lit__:{t.id}"] = True
                    if ok_c and isinstance(cval, (int, float, bool, str)):
                        env[f"__const__:{t.id}"] = cval
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
            env.pop(f"__lit__:{stmt.target.id}", None)
            env.pop(f"__const__:{stmt.target.id}", None)
            if stmt.value is not None and _is_lit_expr(stmt.value, env):
                env[f"__lit__:{stmt.target.id}"] = True
        elif isinstance(stmt, ast.If):
            ok_cond, cval = _eval_const_expr(stmt.test, env)
            if ok_cond:
                taken = stmt.body if bool(cval) else stmt.orelse
                if _block_returns_only_literals(taken, env):
                    return True
                continue
            b_env = dict(env)
            e_env = dict(env)
            b_ret = _block_returns_only_literals(stmt.body, b_env)
            e_ret = _block_returns_only_literals(stmt.orelse, e_env) if stmt.orelse else False
            if b_ret and e_ret:
                return True
            if b_ret:
                env.clear()
                env.update(e_env)
            elif e_ret:
                env.clear()
                env.update(b_env)
            else:
                merged = {k: v for k, v in env.items() if k.startswith("__meta__:")}
                for k in set(b_env) & set(e_env):
                    if k.startswith("__lit__:") and b_env[k] and e_env[k]:
                        merged[k] = True
                    elif k.startswith("__const__:") and type(b_env[k]) is type(e_env[k]) and b_env[k] == e_env[k]:
                        merged[k] = b_env[k]
                env.clear()
                env.update(merged)
        elif isinstance(stmt, (ast.Pass, ast.Import, ast.ImportFrom)):
            continue
        elif isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant):
            continue
        else:
            return False
    return False


def _func_returns_only_literals(func):
    if isinstance(func, ast.AsyncFunctionDef):
        return False
    for node in ast.walk(func):
        if isinstance(node, (ast.Yield, ast.YieldFrom)):
            return False
    env = dict(_escape_sets(func))
    return _block_returns_only_literals(func.body, env)


def _func_proven_kinds(func):
    """Kinds every `return` of func is positively proven clean for (literal, escaped, keep-only re.sub...),
    no matter what you pass in. Not 'no taint seen': a helper returning clean(x) + db_row() proves nothing."""
    if isinstance(func, ast.AsyncFunctionDef) or any(isinstance(n, (ast.Yield, ast.YieldFrom)) for n in ast.walk(func)):
        return frozenset()
    rets, todo = [], list(func.body)
    while todo:
        n = todo.pop()
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue  # a nested def's returns aren't this function's
        if isinstance(n, ast.Return):
            rets.append(n)
        todo.extend(ast.iter_child_nodes(n))
    if not rets:
        return frozenset()
    kinds = frozenset(PROOF_KINDS)
    for r in rets:
        if r.value is not None:
            kinds &= _proven_kinds(r.value, {})
    return kinds


def _collect_lit_return_funcs(parsed_files):
    """(lit_keys, repo_classes). lit_keys: import paths of repo functions/methods that ALWAYS return a pure literal.
    Keyed by where they really live (helpers.util.get_x, helpers.util.Wrap.get_x), never by bare name:
    a third-party get_payload() isn't ours just because we wrote one with the same name.
    Each key also gets its shorter module suffixes (src/helpers/util.py is imported as helpers.util),
    and every def landing on a key has to agree, or the key's out.
    Stubs (`def db_row(): ...`) don't return, so they're out. A subclass overriding non-literally poisons the base."""
    seen_all = defaultdict(int)
    seen_lit = defaultdict(int)
    clean = {}  # key -> kinds EVERY def under that key is proven to return clean for
    class_bases = defaultdict(set)
    non_lit_class_meths = defaultdict(set)
    tails = {}

    classes = set()
    for rel_path, _lines, tree in parsed_files:
        mod_parts = _module_dotted(rel_path).split(".")
        for node in tree.body:
            if isinstance(node, ast.ClassDef):
                classes.update(".".join(mod_parts[i:] + [node.name]) for i in range(len(mod_parts)))
                for b in node.bases:
                    if isinstance(b, ast.Name):
                        class_bases[node.name].add(b.id)
                    elif isinstance(b, ast.Attribute):
                        class_bases[node.name].add(b.attr)

        for cls_name, func in _iter_functions(tree):
            is_lit = _func_returns_only_literals(func)
            proven = _func_proven_kinds(func)
            if cls_name and not is_lit:
                non_lit_class_meths[cls_name].add(func.name)
            tail = f"{cls_name}.{func.name}" if cls_name else func.name
            for i in range(len(mod_parts)):
                key = ".".join(mod_parts[i:] + [tail])
                tails[key] = tail
                seen_all[key] += 1
                if is_lit:
                    seen_lit[key] += 1
                clean[key] = clean[key] & proven if key in clean else proven

    poisoned = set()
    for cls_name, meths in non_lit_class_meths.items():
        stack = list(class_bases.get(cls_name, ()))
        visited = {cls_name}
        while stack:
            base = stack.pop()
            if base in visited:
                continue
            visited.add(base)
            poisoned.update(f"{base}.{m}" for m in meths)
            stack.extend(class_bases.get(base, ()))

    lit = frozenset(k for k, n in seen_all.items() if seen_lit[k] == n and tails[k] not in poisoned)
    clean = {k: v for k, v in clean.items() if v and tails[k] not in poisoned}
    return lit, frozenset(classes), clean  # classes: so lowercase repo classes (request_wrapper) still get a type

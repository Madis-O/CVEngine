#Walk.py  Statement walker
# Walks a function body in order: branches, loops, try, match, with. Merges envs where paths join.
import ast

from cvengine.explain import rule_metadata
from cvengine.taint.common import ALL_KINDS, IGNORED_PARAMS, TaintFinding, _attr_key, _merge_taint, _node_cached
from cvengine.taint.sources import (
    _is_entry_point_func,
    _route_kind,
    _xss_return_body,
    _static_route,
    is_config_param_name,
)
from cvengine.taint.consts import _const_match_case, _eval_const_expr, _is_lit_expr
from cvengine.taint.guards import (
    _apply_validated,
    _forget_facts,
    _guarded_path_vars,
    _guarded_url_vars,
    _proven_kinds,
    _validated_kinds,
)
from cvengine.taint.flow import (
    _assign_target,
    _block_exits,
    _clear_const_subkeys,
    _clear_dict_subkeys,
    _escape_sets,
    _expr_taint,
    _handle_container_mutation,
    _join_envs,
)
from cvengine.taint.sinks import _check_session_write, _check_sink_call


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
    # walk once (same order both loops: walruses first, then calls), and keep it, summary rounds revisit every expr
    nodes = _node_cached(expr, "walk", lambda e: list(ast.walk(e)))
    for sub in nodes:
        if isinstance(sub, ast.NamedExpr):
            _expr_taint(sub, env, return_summaries, lambdas, aliases)
    for child in nodes:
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
            still_lit = head = False
            safe = frozenset()
            if isinstance(stmt.target, ast.Name):
                still_lit = env.get(f"__lit__:{stmt.target.id}") and _is_lit_expr(stmt.value, env)
                head = env.get(f"__head__:{stmt.target.id}") and isinstance(stmt.op, ast.Add)
                if isinstance(stmt.op, ast.Add):
                    # stays safe only if what we append is proven too (cmd += db_row() kills it)
                    safe = frozenset(env.get(f"__safe__:{stmt.target.id}", ())) & _proven_kinds(stmt.value, env)
                _forget_facts(env, stmt.target.id)
            t1 = _expr_taint(stmt.target, env, return_summaries, lambdas, aliases)
            t2 = _expr_taint(stmt.value, env, return_summaries, lambdas, aliases)
            trace, kinds = _merge_taint([t1, t2])
            if trace:
                _assign_target(stmt.target, None, trace, kinds, env, lambdas, stmt.lineno, return_summaries, aliases)
            # restore after the assign, it wipes facts. Appending keeps the head, appending literals keeps it literal.
            if still_lit:
                env[f"__lit__:{stmt.target.id}"] = True
            if head:
                env[f"__head__:{stmt.target.id}"] = True
            if safe:
                env[f"__safe__:{stmt.target.id}"] = safe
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
                body = _xss_return_body(stmt.value, is_web_route, aliases) if is_web_route and not building_summaries else None
                if body is not None and body is not stmt.value:
                    tr, kd = _expr_taint(body, env, return_summaries, lambdas, aliases)  # just the part that's rendered
                if body is not None and tr and "html" in kd:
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
            guarded_urls = _guarded_url_vars(stmt.test, env, True)
            guarded_urls_else = _guarded_url_vars(stmt.test, env, False)
            body_exits = _block_exits(stmt.body)
            else_exits = _block_exits(stmt.orelse) if stmt.orelse else False

            body_env = dict(env)
            body_lams = dict(lambdas)
            _apply_validated(body_env, _validated_kinds(stmt.test, True, env))
            if guarded and not body_exits:
                for var in guarded:
                    if var in body_env:
                        t, k = body_env[var]
                        body_env[var] = (t, k - {"path"})
            if guarded_urls:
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
            _apply_validated(else_env, _validated_kinds(stmt.test, False, env))
            if guarded and body_exits:
                for var in guarded:
                    if var in else_env:
                        t, k = else_env[var]
                        else_env[var] = (t, k - {"path"})
            if guarded_urls_else:
                for var in guarded_urls_else:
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
            handler_ends = []
            for handler in stmt.handlers:
                h_env = dict(handler_base)
                _walk_stmts(
                    handler.body, h_env, rel_path, lines, findings,
                    sink_summaries, return_summaries, return_collector, safe_xml_aliases,
                    dict(try_lams), current_func, building_summaries, aliases, is_web_route,
                )
                handler_ends.append(h_env)
                if not _block_exits(handler.body):
                    exit_envs.append(h_env)
            if exit_envs:
                merged = _join_envs(exit_envs)
                env.clear()
                env.update(merged)
                lambdas.update(try_lams)
            if stmt.finalbody:
                # finally runs on EVERY way out (normal exit, return/raise mid-try, raise in a handler),
                # so check its sinks against all of them, not just the normal path
                fin_env = _join_envs(exit_envs + handler_ends + [handler_base])
                _walk_stmts(
                    stmt.finalbody, fin_env, rel_path, lines, findings,
                    sink_summaries, return_summaries, return_collector, safe_xml_aliases,
                    dict(lambdas), current_func, building_summaries, aliases, is_web_route,
                )
                # then its effects carry on along the normal path
                _walk_stmts(
                    stmt.finalbody, env, rel_path, lines, [],
                    sink_summaries, return_summaries, None, safe_xml_aliases,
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
            # a nested def has its own loops and trys, it must not feed the outer ones
            for k in ("__meta__:trysnaps", "__meta__:breaks", "__meta__:conts"):
                nested_env.pop(k, None)
            _walk_stmts(
                stmt.body, nested_env, rel_path, lines, findings,
                sink_summaries, return_summaries, None, safe_xml_aliases,
                dict(lambdas), stmt.name, building_summaries, aliases, _route_kind(stmt, env),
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

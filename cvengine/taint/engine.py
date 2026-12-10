#Engine.py  Entry points: run the analysis on a tree, a source string, or a whole repo
# Glues the pieces together and dedupes findings.
import ast
import os

from cvengine.taint.common import (
    ALL_KINDS,
    IGNORED_PARAMS,
    SKIP_DIRS,
    _defusedxml_aliases,
    _file_meta,
    collect_import_aliases,
)
from cvengine.taint.sources import _is_entry_point_func, _is_web_route_func, _static_route, is_config_param_name
from cvengine.taint.flow import _escape_sets
from cvengine.taint.sinks import _split_proven
from cvengine.taint.walk import _walk_stmts
from cvengine.taint.summaries import (
    _build_class_self_envs,
    _converge_summaries,
    _iter_functions,
    analyze_repo_call_sites,
)


def _analyze_tree_pass(tree, lines, rel_path, sink_summaries=None, return_summaries=None, safe_params=None):
    findings = []
    safe_xml = _defusedxml_aliases(tree)
    aliases = collect_import_aliases(tree)

    top_stmts = [s for s in tree.body if not isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))]
    if top_stmts:
        _walk_stmts(
            top_stmts, dict(_file_meta(tree)), rel_path, lines, findings,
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

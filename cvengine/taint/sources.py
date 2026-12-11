#Sources.py  Where untrusted input comes from
# Request objects, web route handlers, entry points, and config-looking params we trust.
import ast
import re

from cvengine.taint.common import (
    ALL_KINDS,
    CONFIG_BASE_NAMES,
    CONFIG_PARAM_PREFIXES,
    CONFIG_PARAM_SUFFIXES,
    ENV_VAR_KINDS,
    IGNORED_PARAMS,
    _attr_key,
    _call_name,
    _kwarg,
)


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


# Route params the framework only ever hands over as numbers: nothing to inject, nothing to reflect.
NUMERIC_ANNOTATIONS = {"int", "float", "bool"}
FLASK_NUMERIC_PARAM = re.compile(r"<(?:int|float)(?:\([^)]*\))?:(\w+)>")  # <int:id>, <int(signed=True):id>
STARLETTE_NUMERIC_PARAM = re.compile(r"\{(\w+):(?:int|float)\}")  # {id:int}
# Return values that send a file, not markup we built. A bad path there is path-traversal, its own rule.
FILE_RESPONSE_CALLS = {"send_file", "send_from_directory", "FileResponse"}


def _is_numeric_annotation(ann):
    if isinstance(ann, ast.Name):
        return ann.id in NUMERIC_ANNOTATIONS
    if isinstance(ann, ast.Subscript) and isinstance(ann.value, (ast.Name, ast.Attribute)):
        wrapper = ann.value.id if isinstance(ann.value, ast.Name) else ann.value.attr
        first = ann.slice.elts[0] if isinstance(ann.slice, ast.Tuple) and ann.slice.elts else ann.slice
        return wrapper in ("Annotated", "Optional") and _is_numeric_annotation(first)  # Annotated[int, Path()]
    if isinstance(ann, ast.BinOp) and isinstance(ann.op, ast.BitOr):  # int | None
        sides = (ann.left, ann.right)
        return any(_is_numeric_annotation(x) for x in sides) and all(
            _is_numeric_annotation(x) or (isinstance(x, ast.Constant) and x.value is None) for x in sides
        )
    return False


def _numeric_route_params(func_node, typed_framework):
    """Params of a route handler that can only arrive as numbers.
    Flask <int:id>/<float:x> and Starlette {id:int} converters 404 anything else before we're called.
    Annotations count only in FastAPI/Starlette files (typed_framework), they validate them. Flask ignores them."""
    out = set()
    for dec in getattr(func_node, "decorator_list", ()):
        if not isinstance(dec, ast.Call) or _call_name(dec).lower().rsplit(".", 1)[-1] not in WEB_ROUTE_DECORATORS:
            continue
        rule = dec.args[0] if dec.args else (_kwarg(dec, "rule") or _kwarg(dec, "path"))
        if isinstance(rule, ast.Constant) and isinstance(rule.value, str):
            out.update(FLASK_NUMERIC_PARAM.findall(rule.value))
            out.update(STARLETTE_NUMERIC_PARAM.findall(rule.value))
    if typed_framework:
        args = func_node.args.posonlyargs + func_node.args.args + func_node.args.kwonlyargs
        out.update(a.arg for a in args if a.annotation is not None and _is_numeric_annotation(a.annotation))
    return out


def _is_file_response_expr(expr, aliases=None):
    return isinstance(expr, ast.Call) and _call_name(expr, aliases).rsplit(".", 1)[-1] in FILE_RESPONSE_CALLS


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

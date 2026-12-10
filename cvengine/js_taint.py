#Js_taint.py  Intraprocedural + cross-file JavaScript / TypeScript dataflow taint analyzer
# Tracks Express/Fastify/Next.js untrusted sources (including ES6 destructuring and cross-file helper calls) through sanitizers into sinks.
from collections import defaultdict, namedtuple
import os
import re

from cvengine.explain import rule_metadata
from cvengine.taint import TaintFinding

JsSinkSummary = namedtuple(
    "JsSinkSummary",
    ["func_name", "rel_path", "param_idx", "param_name", "is_obj_param", "kind", "finding"],
)

RULE_TO_KIND = {
    "code-exec": "code",
    "os-shell-exec": "shell",
    "ssti-template": "ssti",
    "sql-injection": "sql",
    "path-traversal": "path",
    "ssrf-request": "ssrf",
    "open-redirect": "redirect",
    "nosql-injection": "nosql",
    "prototype-pollution": "proto",
}

AMBIGUOUS_JS_FUNCS = {
    "get", "set", "run", "fetch", "open", "read", "write", "send", "load", "save",
    "query", "render", "handle", "process", "update", "delete", "create", "init",
    "main", "parse", "format", "check", "validate", "find", "search", "exec",
    "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS",
}

IGNORED_JS_PARAMS = {
    "req", "request", "res", "response", "next", "ctx", "context", "db", "pool",
    "conn", "client", "supabase", "logger", "log", "config", "cfg", "opts", "options",
}

JS_SINK_HINTS = (
    "eval", "Function", "vm.", "exec", "ejs.", "pug.", "nunjucks.", "handlebars.",
    ".query(", ".execute(", ".raw(", "fs.", "sendFile", "download(", "fetch(",
    "axios", "got.", "needle.", "http.get", "https.get", "redirect(",
    "findOne(", ".find(", "deleteOne(", "updateOne(", "merge(", "deepmerge", "extend(",
)

JS_EXPORT_FUNC_RE = re.compile(
    r"(?:export\s+(?:default\s+)?)?(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(([^)]{0,400})\)"
    r"|export\s+const\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:async\s*)?\(([^)]{0,400})\)"
)
JS_CALL_RE = re.compile(r"(?<![.\w])([A-Za-z_$][A-Za-z0-9_$]*)\s*\(")

SKIP_DIRS = {
    ".git", ".venv", "venv", "env", "__pycache__", "node_modules",
    "build", "dist", "tests", "test", "docs", "examples", ".next", "coverage", "vendor",
}

JS_EXTS = (".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs")
MAX_FILE_BYTES = 512 * 1024

ALL_KINDS = frozenset({"path", "shell", "sql", "code", "ssrf", "html", "ssti", "redirect", "nosql", "proto"})

# Untrusted HTTP/CLI sources in JS/TS servers (Express, Fastify, Koa, Next.js App Router)
SOURCE_RE = re.compile(
    r"\b(?:req|request)\.(?:body|query|params|headers|cookies)\b(?:\.[A-Za-z0-9_$]+|\[\s*['\"][^'\"]+['\"]\s*\])?|"
    r"\b(?:ctx\.request\.body|ctx\.query|ctx\.params|searchParams\.get\s*\([^)]*\)|"
    r"(?:req|request)\.(?:json|formData|text)\s*\(\s*\)|(?:req|request)\.nextUrl\.searchParams|"
    r"await\s+params\b|await\s+(?:cookies|headers)\s*\(\s*\)|process\.argv)\b"
)

# Variable declarations: const/let/var foo = expr  OR  const { a, b: alias } = expr
DESTRUCTURE_RE = re.compile(r"^\s*(?:const|let|var)\s*\{\s*([^}]+)\}\s*(?::[^=]+)?=\s*(.+?);?\s*$")
VAR_DECL_RE = re.compile(r"^\s*(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=]+)?=\s*(.+?);?\s*$")
REASSIGN_RE = re.compile(r"^\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*(\+?=)\s*(.+?);?\s*$")
IDENT_RE = re.compile(r"\b([A-Za-z_$][A-Za-z0-9_$]*)\b")

# Sanitizers
FULL_SAN_RE = re.compile(r"\b(?:parseInt|parseFloat|Number|Boolean|Math\.(?:floor|ceil|round|abs))\s*\(")
PATH_SAN_RE = re.compile(r"\bpath\.basename\s*\(")
HTML_SAN_RE = re.compile(r"\b(?:DOMPurify\.sanitize|escapeHtml|validator\.escape|encodeURIComponent)\s*\(")
PROTO_GUARD_RE = re.compile(r"__proto__|Object\.hasOwn|hasOwnProperty")
PATH_GUARD_RE = re.compile(r"\b([A-Za-z_$][A-Za-z0-9_$]*)\.startsWith\s*\(")
PATH_CANON_RE = re.compile(r"\bpath\.(?:resolve|normalize)\s*\(")

# Sinks: (rule, kind, regex capturing sink label up to '(', cause, fix)
SINKS = [
    (
        "code-exec", "code",
        re.compile(r"\b(eval|new\s+Function|vm\.runIn(?:New|This)?Context)\s*\("),
        "Tainted input reaches JS dynamic code execution sink",
        "Never pass untrusted data to eval/Function/vm; use JSON.parse or explicit logic",
    ),
    (
        "os-shell-exec", "shell",
        re.compile(r"((?:\b(?:child_process|cp)\.exec(?:Sync)?|(?<![.\w])exec(?:Sync)?))\s*\("),
        "Tainted input flows into Node.js shell command execution",
        "Use execFile/spawn with an explicit argument array and shell: false",
    ),
    (
        "ssti-template", "ssti",
        re.compile(r"\b(ejs\.render|pug\.render|nunjucks\.renderString|handlebars\.compile)\s*\("),
        "Tainted template string flows into server-side template compiler/renderer (SSTI -> RCE)",
        "Render static template files and pass user data strictly as template context variables",
    ),
    (
        "sql-injection", "sql",
        re.compile(r"\b((?:sequelize|db|pool|conn|connection|client|knex|mysql|pg)\.(?:query|execute|raw))\s*\("),
        "Tainted input interpolated into SQL query string passed to database driver",
        "Use parameterized placeholders ($1 / ?) and pass user values in the params array",
    ),
    (
        "path-traversal", "path",
        re.compile(r"\b(fs\.(?:promises\.)?(?:readFile|writeFile|readFileSync|writeFileSync|createReadStream|createWriteStream|unlink|unlinkSync)|res\.(?:sendFile|download))\s*\("),
        "Tainted path flows into filesystem/download sink without canonical containment check",
        "Resolve with path.resolve() and verify target.startsWith(baseDir + path.sep) or use path.basename()",
    ),
    (
        "ssrf-request", "ssrf",
        re.compile(r"(?<!this\.)\b(fetch|axios(?:\.(?:get|post|put|delete|request))?|got(?:\.(?:get|post))?|needle\.(?:get|post)|https?\.get)\s*\("),
        "Tainted URL flows into outbound server-side HTTP request (SSRF risk)",
        "Allowlist target hosts/schemes and block resolved loopback, private, and cloud metadata IPs",
    ),
    (
        "open-redirect", "redirect",
        re.compile(r"\b(res\.redirect)\s*\("),
        "Tainted request URL flows into res.redirect() (Open Redirect)",
        "Restrict redirects to relative paths starting with '/' (not '//') or an allowlisted host",
    ),
    (
        "nosql-injection", "nosql",
        re.compile(r"\b(\w+\.(?:findOne|find|deleteOne|updateOne))\s*\("),
        "Raw tainted request object/query flows directly into NoSQL query filter",
        "Extract and type-check explicit scalar fields (String(val)) instead of passing req.body/req.query directly",
    ),
    (
        "prototype-pollution", "proto",
        re.compile(r"\b((?:_|lodash)\.merge|deepmerge|extend)\s*\("),
        "Tainted request object passed into recursive merge (Prototype Pollution risk)",
        "Strip __proto__, constructor, and prototype keys or validate against an explicit schema first",
    ),
]


def _strip_comments_preserve_lines(source):
    out = []
    i = 0
    n = len(source)
    in_str = None
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch in ("'", '"', "`"):
            in_str = ch
            out.append(ch)
            i += 1
            continue
        if ch == "/" and nxt == "/":
            while i < n and source[i] != "\n":
                i += 1
            continue
        if ch == "/" and nxt == "*":
            i += 2
            while i + 1 < n and not (source[i] == "*" and source[i + 1] == "/"):
                if source[i] == "\n":
                    out.append("\n")
                i += 1
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _expr_taint(expr, env, lineno):
    if FULL_SAN_RE.search(expr):
        # Only fully sanitized if the outer call wraps the expression
        stripped = expr.strip()
        if FULL_SAN_RE.match(stripped):
            return None, frozenset()

    best_trace = None
    kinds = set()

    src_m = SOURCE_RE.search(expr)
    if src_m:
        best_trace = [f"{src_m.group(0)} (L{lineno})"]
        kinds |= ALL_KINDS

    for m in IDENT_RE.finditer(expr):
        var = m.group(1)
        if var in env:
            tr, kd = env[var]
            if tr and kd:
                if best_trace is None:
                    best_trace = list(tr)
                kinds |= kd

    if not best_trace or not kinds:
        return None, frozenset()

    if PATH_SAN_RE.search(expr):
        kinds.discard("path")
    if HTML_SAN_RE.search(expr):
        kinds.discard("html")
        kinds.discard("redirect")
        if "encodeURIComponent(" in expr:
            kinds.discard("ssrf")
    if not kinds:
        return None, frozenset()
    return best_trace, frozenset(kinds)


def _first_call_arg(expr):
    depth = 0
    in_str = None
    for idx, ch in enumerate(expr):
        if in_str:
            if ch == in_str and (idx == 0 or expr[idx - 1] != "\\"):
                in_str = None
            continue
        if ch in ("'", '"', "`"):
            in_str = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            return expr[:idx]
    return expr


def _is_dynamic_sql_arg(arg_expr):
    # Must interpolate via template literal ${...} or string + concat, not parameterized "SELECT ?" , [val]
    first_arg = _first_call_arg(arg_expr)
    if "`" in first_arg and "${" in first_arg:
        return True
    if "+" in first_arg:
        return True
    # Tainted query variable built earlier (no quotes on first arg)
    s = first_arg.strip()
    if s and not s.startswith(("'", '"', "`")):
        return True
    return False


def _is_raw_nosql_arg(arg_expr, env):
    # Flag .findOne(req.body), $where interpolation, or uncoerced req.body/req.query fields in Mongo filter objects
    if "$where" in arg_expr:
        return True
    first = _first_call_arg(arg_expr).strip()
    if SOURCE_RE.fullmatch(first) or first in env:
        return True
    if first.startswith("{") and SOURCE_RE.search(first) and "String(" not in first:
        return True
    return False


def _split_line_stmts(line):
    # Split multi-statement single-line JS (e.g. "(req, res) => { const { x } = req.query; res.redirect(x); }")
    parts = []
    buf = []
    in_str = None
    brace_depth = 0
    for idx, ch in enumerate(line):
        if in_str:
            buf.append(ch)
            if ch == in_str and (idx == 0 or line[idx - 1] != "\\"):
                in_str = None
            continue
        if ch in ("'", '"', "`"):
            in_str = ch
            buf.append(ch)
            continue
        if ch == ";":
            seg = "".join(buf).strip()
            if seg:
                parts.append(seg)
            buf = []
            continue
        if ch == "{":
            # Only split after `{` when it's a block opener (e.g. `=> {`, `) {`), not destructuring `const { x }`
            prefix = "".join(buf).rstrip()
            if prefix.endswith(("=>", ")")) or prefix in ("else", "try", "do"):
                if prefix:
                    parts.append(prefix + " {")
                buf = []
                continue
            brace_depth += 1
            buf.append(ch)
            continue
        if ch == "}" and brace_depth > 0:
            brace_depth -= 1
            buf.append(ch)
            continue
        buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def _split_call_args(expr):
    args = []
    buf = []
    depth = 0
    in_str = None
    for idx, ch in enumerate(expr):
        if in_str:
            buf.append(ch)
            if ch == in_str and (idx == 0 or expr[idx - 1] != "\\"):
                in_str = None
            continue
        if ch in ("'", '"', "`"):
            in_str = ch
            buf.append(ch)
        elif ch in "([{":
            depth += 1
            buf.append(ch)
        elif ch in ")]}":
            depth = max(0, depth - 1)
            buf.append(ch)
        elif ch == "," and depth == 0:
            args.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        args.append(tail)
    return args


def _extract_balanced_parens(text, open_pos):
    depth = 0
    in_str = None
    for i in range(open_pos, len(text)):
        ch = text[i]
        if in_str:
            if ch == in_str and (i == 0 or text[i - 1] != "\\"):
                in_str = None
            continue
        if ch in ("'", '"', "`"):
            in_str = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[open_pos + 1:i]
    return text[open_pos + 1:]


def _extract_balanced_braces(text, open_pos, max_chars=25000):
    depth = 0
    in_str = None
    end = min(len(text), open_pos + max_chars)
    for i in range(open_pos, end):
        ch = text[i]
        if in_str:
            if ch == in_str and (i == 0 or text[i - 1] != "\\"):
                in_str = None
            continue
        if ch in ("'", '"', "`"):
            in_str = ch
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[open_pos + 1:i]
    return ""


def _parse_js_params(param_str):
    # Returns list of (param_idx, param_name, is_obj_param)
    slots = []
    for idx, raw in enumerate(_split_call_args(param_str)):
        part = raw.strip()
        if not part:
            continue
        if part.startswith("{"):
            inner = part.split("}", 1)[0][1:]
            for field in inner.split(","):
                f = field.split("=", 1)[0].strip()
                if not f:
                    continue
                name = f.split(":", 1)[-1].strip() if ":" in f else f
                if IDENT_RE.fullmatch(name) and name not in IGNORED_JS_PARAMS:
                    slots.append((idx, name, True))
        else:
            name = part.split("=", 1)[0].split(":", 1)[0].lstrip(".").rstrip("?").strip()
            if IDENT_RE.fullmatch(name) and name not in IGNORED_JS_PARAMS:
                slots.append((idx, name, False))
    return slots


def _walk_js_lines(raw_lines, lines, rel_path, initial_env=None, base_lineno=1, has_proto_guard=False, has_path_canon=False, has_child_proc=False, sink_summaries=None):
    findings = []
    scopes = [dict(initial_env or {})]

    def current_env():
        merged = {}
        for sc in scopes:
            merged.update(sc)
        return merged

    for offset, line in enumerate(lines):
        lineno = base_lineno + offset
        if not line.strip():
            continue
        for stripped in _split_line_stmts(line):
            env = current_env()

            # Check path containment guard: if (resolved.startsWith(baseDir))
            if has_path_canon:
                gm = PATH_GUARD_RE.search(stripped)
                if gm:
                    gvar = gm.group(1)
                    for sc in reversed(scopes):
                        if gvar in sc:
                            tr, kd = sc[gvar]
                            sc[gvar] = (tr, kd - {"path"})
                            break

            # 1. Check direct sinks on this statement
            matched_direct = False
            for rule, kind, regex, cause, fix in SINKS:
                if rule == "prototype-pollution" and has_proto_guard:
                    continue
                if rule == "os-shell-exec" and not has_child_proc:
                    continue
                m = regex.search(stripped)
                if not m:
                    continue
                sink_label = m.group(1)
                arg_expr = _extract_balanced_parens(stripped, m.end() - 1)
                if not arg_expr.strip():
                    continue
                if rule == "sql-injection" and not _is_dynamic_sql_arg(arg_expr):
                    continue
                if rule == "nosql-injection" and not _is_raw_nosql_arg(arg_expr, env):
                    continue
                if rule == "prototype-pollution" and sink_label == "extend" and not arg_expr.strip().startswith("true"):
                    continue

                target_expr = _first_call_arg(arg_expr) if rule in ("path-traversal", "ssrf-request", "open-redirect", "sql-injection", "os-shell-exec", "code-exec") else arg_expr
                trace, kinds = _expr_taint(target_expr, env, lineno)
                if trace and kind in kinds:
                    cwe, vector, score = rule_metadata(rule)
                    code = raw_lines[lineno - 1].strip() if 1 <= lineno <= len(raw_lines) else stripped
                    full_trace = " -> ".join(trace + [f"{sink_label}() (L{lineno})"])
                    findings.append(TaintFinding(rule, cwe, vector, rel_path, lineno, code, score, full_trace, cause, fix))
                    matched_direct = True
                    break

            # 1b. Check cross-file helper calls against exported sink summaries
            if not matched_direct and sink_summaries:
                for cm in JS_CALL_RE.finditer(stripped):
                    callee = cm.group(1)
                    summaries = sink_summaries.get(callee)
                    if not summaries:
                        continue
                    arg_body = _extract_balanced_parens(stripped, cm.end() - 1)
                    call_args = _split_call_args(arg_body)
                    for summary in summaries:
                        if summary.rel_path == rel_path and summary.finding.line == lineno:
                            continue
                        if summary.param_idx >= len(call_args):
                            continue
                        target_arg = call_args[summary.param_idx]
                        if summary.is_obj_param and target_arg.startswith("{"):
                            # Extract specific property value if passed as { prop: expr } or shorthand { prop }
                            prop_m = re.search(rf"\b{re.escape(summary.param_name)}\s*:\s*([^,}}]+)", target_arg)
                            if prop_m:
                                target_arg = prop_m.group(1).strip()
                            elif re.search(rf"\b{re.escape(summary.param_name)}\b", target_arg):
                                target_arg = summary.param_name
                            else:
                                continue
                        trace, kinds = _expr_taint(target_arg, env, lineno)
                        if trace and summary.kind in kinds and not trace[0].startswith("param '"):
                            sf = summary.finding
                            code = raw_lines[lineno - 1].strip() if 1 <= lineno <= len(raw_lines) else stripped
                            hop = f"[{summary.rel_path}] {sf.trace}" if summary.rel_path != rel_path else sf.trace
                            full_trace = " -> ".join(trace + [f"{callee}() (L{lineno})", hop])
                            findings.append(TaintFinding(
                                sf.rule, sf.cwe, sf.vector, rel_path, lineno, code, sf.score,
                                full_trace, f"Cross-file JS/TS dataflow: {sf.cause}", sf.fix,
                            ))
                            break

            # 2. Update variable taint in current scope
            dm = DESTRUCTURE_RE.match(stripped)
            if dm:
                fields, rhs = dm.group(1), dm.group(2)
                trace, kinds = _expr_taint(rhs, env, lineno)
                if trace and kinds:
                    for part in fields.split(","):
                        part = part.strip()
                        if not part:
                            continue
                        part = part.split("=", 1)[0].strip()
                        var = part.split(":", 1)[-1].strip() if ":" in part else part
                        if IDENT_RE.fullmatch(var):
                            scopes[-1][var] = (trace + [f"var '{var}' (L{lineno})"], kinds)
            else:
                vm = VAR_DECL_RE.match(stripped)
                if vm:
                    var, rhs = vm.group(1), vm.group(2)
                    trace, kinds = _expr_taint(rhs, env, lineno)
                    if trace and kinds:
                        scopes[-1][var] = (trace + [f"var '{var}' (L{lineno})"], kinds)
                    else:
                        scopes[-1].pop(var, None)
                else:
                    rm = REASSIGN_RE.match(stripped)
                    if rm:
                        var, op, rhs = rm.group(1), rm.group(2), rm.group(3)
                        tr2, kd2 = _expr_taint(rhs, env, lineno)
                        if op == "+=" and var in env:
                            tr1, kd1 = env[var]
                            if tr2:
                                scopes[-1][var] = (tr1 + [f"var '{var}' (L{lineno})"], kd1 | kd2)
                        elif tr2 and kd2:
                            scopes[-1][var] = (tr2 + [f"var '{var}' (L{lineno})"], kd2)
                        else:
                            scopes[-1].pop(var, None)

            # Track block scope depth using brace counts on stripped statement
            opens = stripped.count("{")
            closes = stripped.count("}")
            for _ in range(opens):
                scopes.append({})
            for _ in range(closes):
                if len(scopes) > 1:
                    scopes.pop()

    return findings


def _find_func_body_brace(text, pos, is_arrow):
    # Skip optional TypeScript return type (including nested Promise<{ ... }>) to find the real body '{'
    n = len(text)
    end = min(n, pos + 500)
    i = pos
    while i < end and text[i].isspace():
        i += 1
    if i < end and text[i] == ":":
        i += 1
        angle = 0
        brace = 0
        paren = 0
        while i < end:
            ch = text[i]
            if ch == "<":
                angle += 1
            elif ch == ">" and (i == 0 or text[i - 1] != "="):
                angle = max(0, angle - 1)
            elif ch == "(":
                paren += 1
            elif ch == ")":
                paren = max(0, paren - 1)
            elif ch == "{":
                if not is_arrow and angle == 0 and brace == 0 and paren == 0:
                    return i
                brace += 1
            elif ch == "}":
                brace = max(0, brace - 1)
            elif ch == "=" and i + 1 < end and text[i + 1] == ">" and angle == 0 and brace == 0 and paren == 0:
                if is_arrow:
                    i += 2
                    break
            elif ch == ";" and angle == 0 and brace == 0 and paren == 0:
                return -1
            i += 1
    while i < end and text[i].isspace():
        i += 1
    if is_arrow:
        if text[i:i + 2] == "=>":
            i += 2
            while i < end and text[i].isspace():
                i += 1
    return i if (i < end and text[i] == "{") else -1


def _extract_js_sink_summaries(source, rel_path):
    if ("export " not in source and "module.exports" not in source) or not any(h in source for h in JS_SINK_HINTS):
        return []
    raw_lines = source.splitlines()
    cleaned = _strip_comments_preserve_lines(source)
    has_proto_guard = bool(PROTO_GUARD_RE.search(cleaned))
    has_path_canon = bool(PATH_CANON_RE.search(cleaned))
    has_child_proc = "child_process" in cleaned
    has_cjs = "module.exports" in cleaned
    summaries = []

    for m in JS_EXPORT_FUNC_RE.finditer(cleaned):
        is_arrow = m.group(1) is None
        fn_name = m.group(1) or m.group(3)
        param_str = m.group(2) if not is_arrow else m.group(4)
        if not fn_name or fn_name in AMBIGUOUS_JS_FUNCS:
            continue
        # Only summarize non-exported `function foo()` if CommonJS module.exports is present
        if not is_arrow and not m.group(0).lstrip().startswith("export") and not has_cjs:
            continue
        slots = _parse_js_params(param_str)
        if not slots:
            continue
        brace_pos = _find_func_body_brace(cleaned, m.end(), is_arrow)
        if brace_pos < 0:
            continue
        fn_line = cleaned.count("\n", 0, m.start()) + 1
        body = _extract_balanced_braces(cleaned, brace_pos)
        if not body or not any(h in body for h in JS_SINK_HINTS):
            continue
        body_start_line = cleaned.count("\n", 0, brace_pos) + 1
        init_env = {pname: ([f"param '{pname}' (L{fn_line})"], ALL_KINDS) for _, pname, _ in slots}
        slot_map = {pname: (pidx, is_obj) for pidx, pname, is_obj in slots}
        fn_findings = _walk_js_lines(
            raw_lines, body.splitlines(), rel_path,
            initial_env=init_env, base_lineno=body_start_line,
            has_proto_guard=has_proto_guard, has_path_canon=has_path_canon,
            has_child_proc=has_child_proc,
        )
        for f in fn_findings:
            if not f.trace.startswith("param '"):
                continue
            pname = f.trace.split("'", 2)[1]
            if pname not in slot_map:
                continue
            kind = RULE_TO_KIND.get(f.rule)
            if not kind:
                continue
            pidx, is_obj = slot_map[pname]
            summaries.append(JsSinkSummary(fn_name, rel_path, pidx, pname, is_obj, kind, f))
    return summaries


def analyze_js_taint_source(source, rel_path, sink_summaries=None):
    # Fast C-level skip: files with no HTTP/CLI untrusted sources cannot have source->sink taint
    if not SOURCE_RE.search(source):
        return []
    raw_lines = source.splitlines()
    cleaned = _strip_comments_preserve_lines(source)
    lines = cleaned.splitlines()
    has_proto_guard = bool(PROTO_GUARD_RE.search(cleaned))
    has_path_canon = bool(PATH_CANON_RE.search(cleaned))
    has_child_proc = "child_process" in cleaned

    findings = _walk_js_lines(
        raw_lines, lines, rel_path,
        has_proto_guard=has_proto_guard, has_path_canon=has_path_canon,
        has_child_proc=has_child_proc, sink_summaries=sink_summaries,
    )

    # Dedupe by (rule, file, line)
    seen = set()
    unique = []
    for f in findings:
        key = (f.rule, f.file, f.line)
        if key not in seen:
            seen.add(key)
            unique.append(f)
    return unique


def audit_js_taint(repo_path, only_files=None, file_cache=None):
    repo_path = os.path.abspath(repo_path)
    js_files = []

    if file_cache is not None:
        for rel_path, ext, text in file_cache:
            if ext not in JS_EXTS:
                continue
            norm = rel_path.replace("\\", "/")
            parts = norm.split("/")
            fname = parts[-1]
            if any(p in SKIP_DIRS or p.startswith(".") for p in parts[:-1]):
                continue
            if fname.endswith((".min.js", ".d.ts", ".test.js", ".spec.js", ".test.ts", ".spec.ts")):
                continue
            js_files.append((rel_path, norm, text))
    else:
        for dirpath, dirnames, filenames in os.walk(repo_path):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
            for filename in sorted(filenames):
                if not filename.endswith(JS_EXTS):
                    continue
                if filename.endswith((".min.js", ".d.ts", ".test.js", ".spec.js", ".test.ts", ".spec.ts")):
                    continue
                full_path = os.path.join(dirpath, filename)
                rel_path = os.path.relpath(full_path, repo_path)
                try:
                    if os.path.getsize(full_path) > MAX_FILE_BYTES:
                        continue
                    with open(full_path, encoding="utf-8", errors="replace") as handle:
                        text = handle.read()
                except OSError:
                    continue
                js_files.append((rel_path, rel_path.replace("\\", "/"), text))

    # Pass 1: build cross-file exported sink summaries (dropping colliding bare names across files)
    raw_summaries = defaultdict(list)
    name_files = defaultdict(set)
    for rel_path, _norm, text in js_files:
        for summary in _extract_js_sink_summaries(text, rel_path):
            raw_summaries[summary.func_name].append(summary)
            name_files[summary.func_name].add(rel_path)

    sink_summaries = {
        k: v for k, v in raw_summaries.items()
        if len(name_files.get(k, ())) == 1
    }

    # Pass 2: analyze files with untrusted sources using direct sinks + cross-file summaries
    findings = []
    scanned = 0
    for rel_path, norm, text in js_files:
        if only_files is not None and norm not in only_files:
            continue
        scanned += 1
        findings.extend(analyze_js_taint_source(text, rel_path, sink_summaries))

    findings.sort(key=lambda f: (-f.score, f.file, f.line))
    return scanned, findings

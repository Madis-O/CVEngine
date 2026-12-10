#Js_taint.py  Intraprocedural JavaScript / TypeScript dataflow taint analyzer
# Tracks Express/Fastify/Next.js untrusted sources (including ES6 destructuring) through variables and sanitizers into sinks.
import os
import re

from cvengine.explain import rule_metadata
from cvengine.taint import TaintFinding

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

# Sinks: (rule, kind, regex capturing argument expression, label, cause, fix)
SINKS = [
    (
        "code-exec", "code",
        re.compile(r"\b(eval|new\s+Function|vm\.runIn(?:New|This)?Context)\s*\((.+)\)"),
        "Tainted input reaches JS dynamic code execution sink",
        "Never pass untrusted data to eval/Function/vm; use JSON.parse or explicit logic",
    ),
    (
        "os-shell-exec", "shell",
        re.compile(r"((?:\b(?:child_process|cp)\.exec(?:Sync)?|(?<![.\w])exec(?:Sync)?))\s*\((.+)\)"),
        "Tainted input flows into Node.js shell command execution",
        "Use execFile/spawn with an explicit argument array and shell: false",
    ),
    (
        "ssti-template", "ssti",
        re.compile(r"\b(ejs\.render|pug\.render|nunjucks\.renderString|handlebars\.compile)\s*\((.+)\)"),
        "Tainted template string flows into server-side template compiler/renderer (SSTI -> RCE)",
        "Render static template files and pass user data strictly as template context variables",
    ),
    (
        "sql-injection", "sql",
        re.compile(r"\b((?:sequelize|db|pool|conn|connection|client|knex|mysql|pg)\.(?:query|execute|raw))\s*\((.+)\)"),
        "Tainted input interpolated into SQL query string passed to database driver",
        "Use parameterized placeholders ($1 / ?) and pass user values in the params array",
    ),
    (
        "path-traversal", "path",
        re.compile(r"\b(fs\.(?:promises\.)?(?:readFile|writeFile|readFileSync|writeFileSync|createReadStream|createWriteStream|unlink|unlinkSync)|res\.(?:sendFile|download))\s*\((.+)\)"),
        "Tainted path flows into filesystem/download sink without canonical containment check",
        "Resolve with path.resolve() and verify target.startsWith(baseDir + path.sep) or use path.basename()",
    ),
    (
        "ssrf-request", "ssrf",
        re.compile(r"(?<!this\.)\b(fetch|axios(?:\.(?:get|post|put|delete|request))?|got(?:\.(?:get|post))?|needle\.(?:get|post)|https?\.get)\s*\((.+)\)"),
        "Tainted URL flows into outbound server-side HTTP request (SSRF risk)",
        "Allowlist target hosts/schemes and block resolved loopback, private, and cloud metadata IPs",
    ),
    (
        "open-redirect", "redirect",
        re.compile(r"\b(res\.redirect)\s*\((.+)\)"),
        "Tainted request URL flows into res.redirect() (Open Redirect)",
        "Restrict redirects to relative paths starting with '/' (not '//') or an allowlisted host",
    ),
    (
        "nosql-injection", "nosql",
        re.compile(r"\b(\w+\.(?:findOne|find|deleteOne|updateOne))\s*\((.+)\)"),
        "Raw tainted request object/query flows directly into NoSQL query filter",
        "Extract and type-check explicit scalar fields (String(val)) instead of passing req.body/req.query directly",
    ),
    (
        "prototype-pollution", "proto",
        re.compile(r"\b((?:_|lodash)\.merge|deepmerge|extend)\s*\((.+)\)"),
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


def analyze_js_taint_source(source, rel_path):
    # Fast C-level skip: files with no HTTP/CLI untrusted sources cannot have source->sink taint
    if not SOURCE_RE.search(source):
        return []
    raw_lines = source.splitlines()
    cleaned = _strip_comments_preserve_lines(source)
    lines = cleaned.splitlines()
    has_proto_guard = bool(PROTO_GUARD_RE.search(cleaned))
    has_path_canon = bool(PATH_CANON_RE.search(cleaned))
    has_child_proc = "child_process" in cleaned

    findings = []
    # Scope stack of dicts {var: (trace, kinds)} following brace depth
    scopes = [{}]

    def current_env():
        merged = {}
        for sc in scopes:
            merged.update(sc)
        return merged

    for lineno, line in enumerate(lines, 1):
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

            # 1. Check sinks on this statement
            for rule, kind, regex, cause, fix in SINKS:
                if rule == "prototype-pollution" and has_proto_guard:
                    continue
                if rule == "os-shell-exec" and not has_child_proc:
                    continue
                m = regex.search(stripped)
                if not m:
                    continue
                sink_label, arg_expr = m.group(1), m.group(2)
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
    findings = []
    scanned = 0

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
            if only_files is not None and norm not in only_files:
                continue
            scanned += 1
            findings.extend(analyze_js_taint_source(text, rel_path))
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
                if only_files is not None and rel_path.replace("\\", "/") not in only_files:
                    continue
                try:
                    if os.path.getsize(full_path) > MAX_FILE_BYTES:
                        continue
                    with open(full_path, encoding="utf-8", errors="replace") as handle:
                        source = handle.read()
                except OSError:
                    continue
                scanned += 1
                findings.extend(analyze_js_taint_source(source, rel_path))

    findings.sort(key=lambda f: (-f.score, f.file, f.line))
    return scanned, findings

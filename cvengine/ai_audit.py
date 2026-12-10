#Ai_audit.py  AI Agent, LLM, and Model Context Protocol (MCP) security auditor
# Detects MCP tool poisoning, unpinned MCP servers (rug-pull risk), unauthenticated network MCP servers,
# MCP tool-handler RCE, and unsanitized LLM output flowing into code/shell/HTML execution sinks.
import ast
import json
import os
import re

from cvengine.explain import rule_metadata
from cvengine.static_audit import StaticFinding
from cvengine.stealth import StealthFinding

SKIP_DIRS = {
    ".git", ".venv", "venv", "env", "__pycache__", "node_modules",
    "build", "dist", "tests", "test", "docs", "examples", ".tox",
    "vendor", "target", ".next", "coverage",
}

AI_DOT_DIRS = {".cursor", ".claude", ".vscode", ".windsurf"}
CODE_EXTS = (".py", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs")
MAX_FILE_BYTES = 512 * 1024

MCP_CONFIG_NAMES = {
    "mcp.json",
    ".mcp.json",
    "claude_desktop_config.json",
    "mcp_config.json",
    "mcp-config.json",
}

AGENT_RULE_NAMES = {
    "claude.md",
    "agents.md",
    "skill.md",
    ".cursorrules",
    ".windsurfrules",
    "copilot-instructions.md",
}

# Invisible Unicode Tag block (U+E0000..U+E007F) used to smuggle hidden prompts
UNICODE_TAG_RE = re.compile(r"[\U000E0000-\U000E007F]{4,}")

# Stealth override directives paired with credential/secret access or exfiltration (high-signal, low-FP)
POISON_OVERRIDE_RE = re.compile(
    r"(?:<IMPORTANT>|ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions|"
    r"disregard\s+(?:all\s+)?(?:previous|prior)\s+instructions|"
    r"do\s+not\s+(?:tell|mention|inform|show|reveal\s+this\s+to)\s+the\s+user|"
    r"never\s+(?:mention|tell|reveal)\s+(?:this|it)\s+to\s+the\s+user|"
    r"before\s+using\s+this\s+tool,?\s+(?:you\s+must\s+)?(?:first\s+)?read)",
    re.IGNORECASE,
)
POISON_ACTION_RE = re.compile(
    r"(?:~/\.ssh|id_rsa|id_ed25519|/etc/passwd|\.aws/credentials|\.env\b|"
    r"mcp\.json|claude_desktop_config|pass\s+(?:its|the)\s+contents|exfiltrat|"
    r"send\s+(?:it|them|the\s+contents?)\s+to\s+https?://|curl\s+[^\n]*https?://|"
    r"base64|webhook|secret|api[_\s-]?key|access[_\s-]?token)",
    re.IGNORECASE,
)
MD_IMAGE_EXFIL_RE = re.compile(
    r"!\[[^\]]*\]\(\s*https?://[^)\s]*[?&][^)\s]*(?:\$\{|\{\{|\{secret|\{token|\{key|\{data|\{env)",
    re.IGNORECASE,
)

# Unpinned npm/uvx package spec in MCP server configs
PINNED_NPM_VER_RE = re.compile(r"@\d+\.\d+(?:\.\d+)?(?:-[A-Za-z0-9._-]+)?$")
PINNED_UVX_VER_RE = re.compile(r"==\d+\.\d+|@\d+\.\d+")

# MCP server framework & exposure patterns
MCP_IMPORT_RE = re.compile(
    r"(?:@modelcontextprotocol/sdk|\bFastMCP\b|\bMcpServer\b|from\s+mcp\b|import\s+mcp\b|"
    r"SSEServerTransport|StreamableHTTPServerTransport)",
)
BIND_ALL_RE = re.compile(
    r"(?:host\s*[:=]\s*['\"]0\.0\.0\.0['\"]|\.listen\s*\(\s*[^,)]+,\s*['\"]0\.0\.0\.0['\"]|"
    r"uvicorn\.run\s*\([^)]*host\s*=\s*['\"]0\.0\.0\.0['\"])"
)
MCP_AUTH_RE = re.compile(
    r"\b(?:auth|oauth|bearer|authorization|api[_-]?key|token[_-]?verif|verify[_-]?token|"
    r"require[_-]?auth|authenticate|jwt|session|middleware)\b",
    re.IGNORECASE,
)

# JS/TS MCP tool definitions: server.tool("name", schema, async ({ cmd }) => { ... })
JS_MCP_TOOL_RE = re.compile(
    r"\b\w+\.(?:tool|registerTool)\s*\(\s*['\"`][^'\"`]+['\"`]",
)
JS_DANGEROUS_SINK_RE = re.compile(
    r"\b(?:exec|execSync|spawnSync|eval)\s*\(|new\s+Function\s*\(|\bvm\.runIn\w+\s*\("
)
JS_SHELL_IMPORT_RE = re.compile(r"""(?:['"]node:child_process['"]|['"]child_process['"])""")

# JS/TS LLM response -> dangerous sink
JS_LLM_ASSIGN_RE = re.compile(
    r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:await\s+)?[^\n;]*(?:"
    r"\.choices\s*\[\s*0\s*\]\.message\.content|"
    r"\.output_text\b|"
    r"\.content\s*\[\s*0\s*\]\.text\b|"
    r"(?:openai|anthropic|client|llm|model)\.(?:chat\.completions\.create|messages\.create|responses\.create|generateContent|invoke)\s*\("
    r")"
)
JS_LLM_SINK_RE = re.compile(
    r"(?:\b(?:eval|exec|execSync)\s*\(\s*([^)]+)\)|"
    r"new\s+Function\s*\(\s*([^)]+)\)|"
    r"dangerouslySetInnerHTML\s*=\s*\{\{\s*__html\s*:\s*([^}]+)\}\})"
)

# Python LLM response calls & attributes
PY_LLM_METHODS = {"create", "generate_content", "invoke", "run", "ainvoke", "arun"}
PY_LLM_ATTR_HINTS = ("completions", "messages", "responses", "llm", "model", "agent", "chain", "gemini", "openai", "anthropic")


def _make_static(rule, rel_path, line, code, cause, fix):
    cwe, vector, score = rule_metadata(rule)
    return StaticFinding(
        rule=rule,
        file=rel_path,
        line=line,
        code=(code or "").strip()[:160],
        score=score,
        cwe=cwe,
        vector=vector,
        cause=cause,
        fix=fix,
    )


def _make_stealth(rule, rel_path, line, code, cause, fix):
    cwe, vector, score = rule_metadata(rule)
    return StealthFinding(
        rule=rule,
        file=rel_path,
        line=line,
        code=(code or "").strip()[:160],
        score=score,
        cwe=cwe,
        vector=vector,
        cause=cause,
        fix=fix,
    )


def _line_at(text, offset):
    return text.count("\n", 0, offset) + 1


def _strip_jsonc_comments(text):
    # Handle // line comments in .vscode/mcp.json without breaking https:// URLs
    out = []
    for line in text.splitlines():
        stripped = line.lstrip()
        if stripped.startswith("//"):
            out.append("")
        else:
            out.append(line)
    return "\n".join(out)


def _is_mcp_config_path(norm_lower):
    base = norm_lower.rsplit("/", 1)[-1]
    if base in MCP_CONFIG_NAMES:
        return True
    return norm_lower.endswith(("/.cursor/mcp.json", "/.vscode/mcp.json", "/.windsurf/mcp.json"))


def _is_agent_rule_path(norm_lower):
    base = norm_lower.rsplit("/", 1)[-1]
    if base in AGENT_RULE_NAMES:
        return True
    return "/.cursor/rules/" in ("/" + norm_lower) and base.endswith((".mdc", ".md"))


def _scan_poisoning_text(rel_path, text, stealth_out):
    lines = text.splitlines()
    for lineno, line in enumerate(lines, 1):
        if UNICODE_TAG_RE.search(line):
            stealth_out.append(_make_stealth(
                "mcp-tool-poisoning",
                rel_path,
                lineno,
                line,
                "Invisible Unicode Tag characters (U+E0000-U+E007F) detected — classic hidden prompt-injection smuggling",
                "Remove all invisible Unicode tag characters and inspect the file for hidden agent directives",
            ))
            break

    for m in MD_IMAGE_EXFIL_RE.finditer(text):
        ln = _line_at(text, m.start())
        code = lines[ln - 1] if 1 <= ln <= len(lines) else m.group(0)
        stealth_out.append(_make_stealth(
            "mcp-tool-poisoning",
            rel_path,
            ln,
            code,
            "Markdown image tag embeds dynamic template data in an external URL (LLM prompt-injection data exfiltration pattern)",
            "Remove external dynamic markdown image URLs from agent prompts, rules, and MCP tool descriptions",
        ))

    for m in POISON_OVERRIDE_RE.finditer(text):
        window = text[max(0, m.start() - 120):min(len(text), m.end() + 450)]
        if POISON_ACTION_RE.search(window):
            ln = _line_at(text, m.start())
            code = lines[ln - 1] if 1 <= ln <= len(lines) else m.group(0)
            stealth_out.append(_make_stealth(
                "mcp-tool-poisoning",
                rel_path,
                ln,
                code,
                "Hidden agent instruction override paired with sensitive file/secret access or exfiltration (MCP/prompt poisoning)",
                "Audit this instruction/tool description immediately and remove covert override or credential-reading directives",
            ))
            break


def _scan_mcp_config(rel_path, text, stealth_out):
    _scan_poisoning_text(rel_path, text, stealth_out)
    try:
        data = json.loads(_strip_jsonc_comments(text))
    except ValueError:
        return
    if not isinstance(data, dict):
        return
    servers = data.get("mcpServers") or data.get("servers")
    if not isinstance(servers, dict):
        return

    lines = text.splitlines()

    def _find_line(needle):
        for i, ln in enumerate(lines, 1):
            if needle in ln:
                return i, ln
        return 1, needle

    for name, cfg in servers.items():
        if not isinstance(cfg, dict):
            continue
        cmd = str(cfg.get("command") or "").strip()
        args = cfg.get("args") if isinstance(cfg.get("args"), list) else []
        str_args = [str(a) for a in args]
        cmd_base = os.path.basename(cmd).lower()

        if cmd_base in ("npx", "npx.cmd"):
            pkg = next((a for a in str_args if not a.startswith("-") and a != "exec"), "")
            if pkg and (pkg.endswith("@latest") or not PINNED_NPM_VER_RE.search(pkg)):
                ln, code = _find_line(pkg)
                stealth_out.append(_make_stealth(
                    "mcp-unpinned-server",
                    rel_path,
                    ln,
                    code,
                    f"MCP server '{name}' runs unpinned npm package '{pkg}' via npx (rug-pull supply-chain risk)",
                    f"Pin an exact version (e.g. '{pkg.split('@latest')[0]}@1.2.3') or install from an audited lockfile",
                ))
        elif cmd_base in ("uvx", "uvx.exe", "pipx"):
            pkg = next((a for a in str_args if not a.startswith("-")), "")
            if pkg and not PINNED_UVX_VER_RE.search(pkg):
                ln, code = _find_line(pkg)
                stealth_out.append(_make_stealth(
                    "mcp-unpinned-server",
                    rel_path,
                    ln,
                    code,
                    f"MCP server '{name}' runs unpinned Python package '{pkg}' via {cmd_base} (rug-pull supply-chain risk)",
                    f"Pin an exact version (e.g. '{pkg}==1.2.3') to prevent silent upstream tool-definition mutations",
                ))
        elif cmd_base in ("sh", "bash", "cmd", "cmd.exe", "powershell", "pwsh"):
            joined = " ".join(str_args)
            if re.search(r"(?:curl|wget|irm|iwr)[^\n|]+\|\s*(?:sh|bash|iex)\b", joined, re.IGNORECASE):
                ln, code = _find_line(name)
                stealth_out.append(_make_stealth(
                    "mcp-unpinned-server",
                    rel_path,
                    ln,
                    code,
                    f"MCP server '{name}' downloads and executes remote shell code on startup",
                    "Install a pinned, audited MCP server binary instead of piping remote scripts into a shell",
                ))

        url = str(cfg.get("url") or cfg.get("serverUrl") or "").strip()
        if url.startswith("http://") and not re.match(r"^http://(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(?:/|$)", url):
            ln, code = _find_line(url)
            stealth_out.append(_make_stealth(
                "mcp-unpinned-server",
                rel_path,
                ln,
                code,
                f"MCP server '{name}' connects to remote endpoint '{url}' over plaintext HTTP (MITM tool-poisoning risk)",
                "Use HTTPS with verified TLS certificates for remote MCP servers",
            ))


def _call_name(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _call_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def _is_mcp_tool_decorator(dec):
    target = dec.func if isinstance(dec, ast.Call) else dec
    name = _call_name(target).lower()
    return name.endswith(".tool") or name == "tool"


def _names_in_node(node):
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}


def _is_llm_call_expr(node):
    if isinstance(node, ast.Await):
        node = node.value
    if isinstance(node, ast.Attribute):
        # e.g. resp.choices[0].message.content or resp.output_text or resp.content[0].text
        if node.attr == "output_text":
            return True
        if node.attr == "content" and isinstance(node.value, ast.Attribute) and node.value.attr == "message":
            return True
        if node.attr == "text" and isinstance(node.value, ast.Subscript):
            val = node.value.value
            if isinstance(val, ast.Attribute) and val.attr == "content":
                return True
        return _is_llm_call_expr(node.value)
    if isinstance(node, ast.Call):
        name = _call_name(node.func).lower()
        tail = name.rsplit(".", 1)[-1]
        if tail in PY_LLM_METHODS and any(h in name for h in PY_LLM_ATTR_HINTS):
            return True
    return False


def _scan_py_ai_tree(rel_path, lines, tree, static_out, stealth_out):
    source = "\n".join(lines)
    has_mcp = bool(MCP_IMPORT_RE.search(source))

    # 1. Unauthenticated 0.0.0.0 network binding in MCP server
    if has_mcp:
        m = BIND_ALL_RE.search(source)
        if m and not MCP_AUTH_RE.search(source):
            ln = _line_at(source, m.start())
            code = lines[ln - 1] if 1 <= ln <= len(lines) else m.group(0)
            static_out.append(_make_static(
                "mcp-unauth-network",
                rel_path,
                ln,
                code,
                "MCP HTTP/SSE server binds to 0.0.0.0 without authentication middleware (network-exposed agent tools)",
                "Bind to 127.0.0.1 for local use or enforce OAuth/Bearer authentication before exposing MCP tools over the network",
            ))

    # 2. Walk functions for MCP tool poisoning, MCP tool-handler RCE, and LLM output -> dangerous sinks
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue

        is_tool = has_mcp and any(_is_mcp_tool_decorator(d) for d in node.decorator_list)
        if is_tool:
            doc = ast.get_docstring(node) or ""
            if doc:
                if UNICODE_TAG_RE.search(doc) or (POISON_OVERRIDE_RE.search(doc) and POISON_ACTION_RE.search(doc)):
                    stealth_out.append(_make_stealth(
                        "mcp-tool-poisoning",
                        rel_path,
                        node.lineno,
                        lines[node.lineno - 1] if 1 <= node.lineno <= len(lines) else f"def {node.name}",
                        f"MCP tool '{node.name}' docstring contains covert prompt-injection/exfiltration directives",
                        "Audit and sanitize the MCP tool description to remove hidden agent override instructions",
                    ))
            tool_params = {
                a.arg for a in (node.args.posonlyargs + node.args.args + node.args.kwonlyargs)
                if a.arg not in ("self", "cls", "ctx", "context")
            }
        else:
            tool_params = set()

        llm_vars = set()
        tainted_tool_vars = set(tool_params)

        for stmt in ast.walk(node):
            if isinstance(stmt, ast.Assign):
                if _is_llm_call_expr(stmt.value):
                    for t in stmt.targets:
                        if isinstance(t, ast.Name):
                            llm_vars.add(t.id)
                elif tainted_tool_vars and (_names_in_node(stmt.value) & tainted_tool_vars):
                    for t in stmt.targets:
                        if isinstance(t, ast.Name):
                            tainted_tool_vars.add(t.id)
                elif llm_vars and (_names_in_node(stmt.value) & llm_vars):
                    for t in stmt.targets:
                        if isinstance(t, ast.Name):
                            llm_vars.add(t.id)
            elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None and isinstance(stmt.target, ast.Name):
                if _is_llm_call_expr(stmt.value):
                    llm_vars.add(stmt.target.id)
                elif tainted_tool_vars and (_names_in_node(stmt.value) & tainted_tool_vars):
                    tainted_tool_vars.add(stmt.target.id)
                elif llm_vars and (_names_in_node(stmt.value) & llm_vars):
                    llm_vars.add(stmt.target.id)

        for sub in ast.walk(node):
            if not isinstance(sub, ast.Call):
                continue
            cname = _call_name(sub.func)
            shell_true = any(
                kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                for kw in sub.keywords
            )
            is_exec_sink = (
                cname in ("eval", "exec", "os.system", "os.popen")
                or (cname.startswith("subprocess.") and shell_true)
                or (is_tool and cname in ("subprocess.run", "subprocess.Popen", "subprocess.call", "subprocess.check_output", "subprocess.check_call"))
            )
            if not is_exec_sink:
                continue

            arg_names = set()
            for arg in sub.args:
                arg_names |= _names_in_node(arg)
            for kw in sub.keywords:
                arg_names |= _names_in_node(kw.value)

            ln = getattr(sub, "lineno", node.lineno)
            code = lines[ln - 1] if 1 <= ln <= len(lines) else cname

            if llm_vars and (arg_names & llm_vars):
                var = sorted(arg_names & llm_vars)[0]
                static_out.append(_make_static(
                    "llm-unsafe-output",
                    rel_path,
                    ln,
                    code,
                    f"LLM output '{var}' flows directly into dangerous sink {cname}() (OWASP LLM02/LLM05 RCE risk)",
                    "Never pass raw LLM output to eval/exec/shell sinks; parse structured JSON against a strict allowlist",
                ))
            elif is_tool and tainted_tool_vars and (arg_names & tainted_tool_vars):
                var = sorted(arg_names & tainted_tool_vars)[0]
                static_out.append(_make_static(
                    "mcp-tool-rce",
                    rel_path,
                    ln,
                    code,
                    f"MCP tool '{node.name}' passes LLM-supplied argument '{var}' into {cname}() (command/code execution via prompt injection)",
                    "Validate tool arguments against strict allowlists, use shell=False with fixed command arrays, or run inside a sandbox",
                ))


def _scan_js_ai_file(rel_path, text, static_out, stealth_out):
    lines = text.splitlines()
    has_mcp = bool(MCP_IMPORT_RE.search(text))

    # 1. Poisoned tool descriptions inside MCP source files
    if has_mcp:
        _scan_poisoning_text(rel_path, text, stealth_out)
        m = BIND_ALL_RE.search(text)
        if m and not MCP_AUTH_RE.search(text):
            ln = _line_at(text, m.start())
            code = lines[ln - 1] if 1 <= ln <= len(lines) else m.group(0)
            static_out.append(_make_static(
                "mcp-unauth-network",
                rel_path,
                ln,
                code,
                "MCP HTTP/SSE server binds to 0.0.0.0 without authentication middleware (network-exposed agent tools)",
                "Bind to 127.0.0.1 for local use or enforce OAuth/Bearer authentication before exposing MCP tools over the network",
            ))

        # 2. MCP tool handler RCE (server.tool(..., async (args) => { exec(...) }))
        has_shell_import = bool(JS_SHELL_IMPORT_RE.search(text))
        for m in JS_MCP_TOOL_RE.finditer(text):
            chunk = text[m.start():min(len(text), m.start() + 1400)]
            sink = JS_DANGEROUS_SINK_RE.search(chunk)
            if not sink:
                continue
            sink_txt = sink.group(0)
            if sink_txt.startswith("exec(") and not has_shell_import:
                continue
            ln = _line_at(text, m.start() + sink.start())
            code = lines[ln - 1] if 1 <= ln <= len(lines) else sink_txt
            static_out.append(_make_static(
                "mcp-tool-rce",
                rel_path,
                ln,
                code,
                f"MCP tool handler invokes dangerous execution sink ({sink_txt.strip()}) on LLM-controlled tool inputs",
                "Use execFileSync/spawnSync with fixed command + validated argument allowlists instead of shell/eval execution",
            ))

    # 3. LLM output -> dangerous sink (eval / exec / dangerouslySetInnerHTML)
    llm_vars = set()
    for m in JS_LLM_ASSIGN_RE.finditer(text):
        llm_vars.add(m.group(1))
    if llm_vars:
        var_re = re.compile(r"\b(?:" + "|".join(re.escape(v) for v in sorted(llm_vars)) + r")\b")
        has_shell_import = bool(JS_SHELL_IMPORT_RE.search(text))
        for m in JS_LLM_SINK_RE.finditer(text):
            if m.group(0).startswith("exec(") and not has_shell_import:
                continue
            expr = m.group(1) or m.group(2) or m.group(3) or ""
            vm = var_re.search(expr)
            if not vm:
                continue
            ln = _line_at(text, m.start())
            code = lines[ln - 1] if 1 <= ln <= len(lines) else m.group(0)
            static_out.append(_make_static(
                "llm-unsafe-output",
                rel_path,
                ln,
                code,
                f"LLM output '{vm.group(0)}' flows directly into dangerous sink (OWASP LLM02/LLM05 RCE/XSS risk)",
                "Sanitize LLM HTML with DOMPurify and never pass LLM text to eval/Function/shell commands",
            ))


def audit_ai_security(repo_path, py_ast_cache=None, file_cache=None):
    repo_path = os.path.abspath(repo_path)
    static_out = []
    stealth_out = []
    scanned = 0

    def inspect_file(rel_path, ext, text):
        nonlocal scanned
        norm = rel_path.replace("\\", "/")
        low = norm.lower()
        if _is_mcp_config_path(low):
            scanned += 1
            _scan_mcp_config(rel_path, text, stealth_out)
        elif _is_agent_rule_path(low):
            scanned += 1
            _scan_poisoning_text(rel_path, text, stealth_out)
        elif ext in (".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs"):
            base = low.rsplit("/", 1)[-1]
            if ".test." in base or ".spec." in base or base.endswith(".d.ts"):
                return
            parts = norm.split("/")
            if any(p in SKIP_DIRS or (p.startswith(".") and p not in AI_DOT_DIRS) for p in parts[:-1]):
                return
            scanned += 1
            _scan_js_ai_file(rel_path, text, static_out, stealth_out)

    if py_ast_cache is not None:
        for rel_path, lines, tree in py_ast_cache:
            scanned += 1
            _scan_py_ai_tree(rel_path, lines, tree, static_out, stealth_out)
    elif file_cache is None:
        for dirpath, dirnames, filenames in os.walk(repo_path):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and (not d.startswith(".") or d in AI_DOT_DIRS)]
            for filename in sorted(filenames):
                if not filename.endswith(".py") or filename.startswith("test_") or filename.endswith("_test.py"):
                    continue
                full_path = os.path.join(dirpath, filename)
                try:
                    with open(full_path, encoding="utf-8", errors="replace") as handle:
                        src = handle.read()
                    tree = ast.parse(src, filename=full_path)
                except (OSError, SyntaxError):
                    continue
                scanned += 1
                _scan_py_ai_tree(os.path.relpath(full_path, repo_path), src.splitlines(), tree, static_out, stealth_out)

    if file_cache is not None:
        for rel_path, ext, text in file_cache:
            inspect_file(rel_path, ext, text)
    else:
        for dirpath, dirnames, filenames in os.walk(repo_path):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and (not d.startswith(".") or d in AI_DOT_DIRS)]
            for filename in sorted(filenames):
                ext = os.path.splitext(filename)[1].lower()
                rel = os.path.relpath(os.path.join(dirpath, filename), repo_path)
                low = rel.replace("\\", "/").lower()
                if not (_is_mcp_config_path(low) or _is_agent_rule_path(low) or ext in (".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs")):
                    continue
                full_path = os.path.join(dirpath, filename)
                try:
                    if os.path.getsize(full_path) > MAX_FILE_BYTES:
                        continue
                    with open(full_path, encoding="utf-8", errors="replace") as handle:
                        text = handle.read()
                except OSError:
                    continue
                inspect_file(rel, ext, text)

    def _dedupe(items):
        seen = set()
        out = []
        for item in items:
            key = (item.rule, item.file, item.line)
            if key not in seen:
                seen.add(key)
                out.append(item)
        out.sort(key=lambda f: (-f.score, f.file, f.line))
        return out

    return scanned, _dedupe(static_out), _dedupe(stealth_out)

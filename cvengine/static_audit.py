#Static_audit.py  Offline Python AST security sink + ReDoS analyzer (+ Bandit & multi-language Semgrep wrappers)
# Flags risky sinks, XXE, ReDoS regexes (Python + JS/TS), and auto-wraps Bandit and Semgrep when installed.
import ast
from collections import namedtuple
from concurrent.futures import ThreadPoolExecutor
import json
import os
import re
import shutil
import subprocess

from cvengine.explain import cvss_score, rule_metadata
from cvengine.redos import verify_redos
from cvengine.taint import (
    STDLIB_XML_PARSE,
    _shell_flag_cmd_arg,
    analyze_repo_call_sites,
    collect_import_aliases,
    collect_local_const_vars,
    is_safe_const_expr,
    resolve_call_name,
    xxe_feature_toggle,
)

StaticFinding = namedtuple(
    "StaticFinding",
    ["rule", "cwe", "vector", "file", "line", "code", "score", "cause", "fix"],
)

SKIP_DIRS = {
    ".git", ".venv", "venv", "env", "__pycache__", "node_modules",
    "build", "dist", "tests", "test", "__tests__", "__mocks__", "e2e",
    "docs", "examples", "fixtures", "testdata", "benchmarks", ".tox", "vendor", "target",
}

SQL_KEYWORDS = ("select ", "insert ", "update ", "delete ", "drop ", "union ")
RE_FUNCS = {"re.compile", "re.match", "re.search", "re.fullmatch", "re.findall", "re.finditer", "re.sub", "re.split"}
HTTP_FUNCS = {
    "requests.get", "requests.post", "requests.put", "requests.delete", "requests.head", "requests.request",
    "urllib.request.urlopen", "urlopen", "httpx.get", "httpx.post", "httpx.request",
}

# Nested quantifiers like (a+)+, (\w+)*, (.*x){2,} or overlapping alternation under repetition
REDOS_NESTED = re.compile(r"\((?:[^()\\]|\\.)*[+*](?:[^()\\]|\\.)*\)\s*(?:[+*]|\{\s*\d+\s*,)")
REDOS_ALT_REPEAT = re.compile(r"\((?:[^()|\\]|\\.)+\|(?:[^()|\\]|\\.)+\)\s*(?:[+*]|\{\s*[2-9]\d*\s*,)")
JS_REGEX_LIT = re.compile(r"(?<![:\w/])/(?![/*])((?:\\.|[^/\\\r\n])+)/[gimsuy]*")
JS_NEW_REGEXP = re.compile(r"""new\s+RegExp\(\s*['"]((?:\\.|[^'"\\\r\n])+)['"]""")

JS_LINE_RULES = [
    ("code-exec", re.compile(r"(?:(?<![.\w])eval|\b(?:window|global|globalThis)\.eval|\bnew\s+Function)\s*\("),
     "Dynamic JavaScript code execution via eval/Function",
     "Avoid eval/new Function on untrusted input; use JSON.parse or a safe parser"),
    ("obfuscated-exec", re.compile(r"""(?:global|globalThis|window|this)\s*\[\s*['"](?:eval|Function)['"]\s*\]|(?:eval|Function)\s*\([^)]*(?:atob|Buffer\.from|String\.fromCharCode)"""),
     "Obfuscated JavaScript dynamic code execution (bracket/base64/charCode evasion)",
     "Audit immediately for hidden backdoor or remove obfuscated dynamic execution"),
    ("nosql-injection", re.compile(r"""\$where\s*:\s*(?:`[^`]*\$\{|['"][^'"]*['"]\s*\+|\w+\s*\+)"""),
     "MongoDB $where operator built with dynamic string interpolation (NoSQL JS injection)",
     "Replace $where with typed MongoDB query operators and validate input types"),
    ("open-redirect", re.compile(r"\bres\.redirect\s*\([^)]*\breq\.(?:query|body|params)\b"),
     "Express res.redirect() uses untrusted request input directly (Open Redirect)",
     "Validate redirect targets against an allowlist of relative paths or trusted hosts"),
    ("prototype-pollution", re.compile(r"(?:\b(?:_|lodash|deepmerge|merge)\.(?:merge|defaultsDeep|set)\s*\([^)]*\breq\.(?:body|query|params)\b|\bextend\s*\(\s*true\s*,[^)]*\breq\.(?:body|query|params)\b|\[\s*(?:key|prop|k)\s*\]\s*\[\s*(?:subkey|key2|k2|p)\s*\]\s*=)"),
     "Potential JavaScript Prototype Pollution via unsafe deep merge or nested dynamic property write",
     "Block __proto__, constructor, and prototype keys (or use Object.create(null) / Map) before merging untrusted objects"),
    ("ssrf-request", re.compile(r"(?<!this\.)\b(?:needle|axios|got|superagent|request|http|https)\.(?:get|post|put|delete|head|request)\s*\(\s*(?!['\"`])|\bfetch\s*\(\s*(?!['\"`])"),
     "Outbound Node.js HTTP request takes a dynamic URL (verify SSRF protection if user-controlled)",
     "Allowlist target hosts/schemes and block resolved private, loopback, and metadata IPs"),
    ("os-shell-exec", re.compile(r"(?:\b(?:child_process|cp)\.exec(?:Sync)?|(?<![.\w])exec(?:Sync)?)\s*\("),
     "Shell command execution in Node.js (command injection risk if input is untrusted)",
     "Use execFile/spawn with an argument array and shell: false"),
    ("xss-template", re.compile(r"(?:dangerouslySetInnerHTML|\.(?:innerHTML|outerHTML)\s*=(?!\s*['\"]\s*['\"]\s*(?:;|$))|document\.write\s*\()"),
     "Unsanitized HTML sink (potential XSS)",
     "Use textContent/safe templating or sanitize with DOMPurify before rendering HTML"),
    ("tls-no-verify", re.compile(r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0"),
     "TLS certificate verification disabled in Node.js",
     "Remove rejectUnauthorized: false and validate server certificates"),
]

GO_LINE_RULES = [
    ("tls-no-verify", re.compile(r"InsecureSkipVerify\s*:\s*true"),
     "TLS certificate verification disabled in Go (InsecureSkipVerify: true)",
     "Set InsecureSkipVerify: false or configure a proper RootCAs pool"),
    ("os-shell-exec", re.compile(r"""exec\.Command\(\s*["'](?:sh|bash|/bin/sh|cmd)["']\s*,\s*["']-c["']|\bexec\.Command\(\s*(?!["'`])[A-Za-z_][A-Za-z0-9_.\[\]]*\s*(?:,|\))|\bexec\.CommandContext\(\s*[^,]+,\s*(?!["'`])[A-Za-z_][A-Za-z0-9_.\[\]]*\s*(?:,|\))"""),
     "Shell or dynamic-binary command execution via exec.Command/CommandContext (command injection risk)",
     "Pass a constant executable literal (e.g. exec.Command(\"/usr/bin/tool\", arg)) instead of a shell or user-controlled command"),
    ("sql-injection", re.compile(r'(?i)\.(?:Query|QueryRow|Exec)(?:Context)?\s*\([^)\n]*(?:fmt\.Sprintf\s*\(\s*["`][^"`]*(?:SELECT|INSERT|UPDATE|DELETE)|["`][^"`]*(?:SELECT|INSERT|UPDATE|DELETE)[^"`]*["`]\s*\+\s*[A-Za-z_])'),
     "Go SQL query built via fmt.Sprintf() or string concatenation",
     "Use parameterized placeholders ($1 / ?) and pass values as separate arguments to Query/Exec"),
    ("ssrf-request", re.compile(r'\bhttp\.(?:Get|Post|Head)\s*\(\s*(?!")|\bhttp\.NewRequest(?:WithContext)?\s*\([^,]+,\s*(?!")'),
     "Go outbound HTTP request takes a dynamic URL (verify SSRF host/IP allowlisting)",
     "Allowlist schemes/hosts and validate resolved IPs are not loopback, private, or cloud metadata"),
    ("xss-template", re.compile(r"\btemplate\.(?:HTML|JS|URL)\s*\("),
     "Unescaped html/template type cast bypasses Go auto-escaping (XSS risk)",
     "Pass raw strings to html/template so auto-escaping applies, or sanitize strictly first"),
    ("weak-hash", re.compile(r"\b(?:md5|sha1)\.(?:New|Sum)\s*\("),
     "Weak cryptographic hash (MD5/SHA1) used in Go",
     "Use crypto/sha256 or crypto/sha512 (or bcrypt/argon2 for passwords)"),
]

GO_HTTP_SOURCE = re.compile(r"\b(?:r\.URL\.Query|r\.FormValue|mux\.Vars|c\.Param|c\.Query)\s*\(")
GO_FILE_SINK = re.compile(r'\b(?:os\.ReadFile|ioutil\.ReadFile|os\.Open|http\.ServeFile)\s*\(\s*(?!")')
GO_REDIRECT_SINK = re.compile(r'\bhttp\.Redirect\s*\([^,]+,[^,]+,(?!\s*(?:"/(?!/)|`/(?!/)|"[^"]*"\s*,))')
GO_PATH_GUARD = re.compile(r"strings\.HasPrefix|filepath\.Rel|filepath\.Base")
GO_SQL_ASSIGN = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*:?=\s*(.+)$")
GO_SQL_DYNAMIC = re.compile(r'(?i)(?:fmt\.Sprintf\s*\(\s*["`][^"`]*(?:SELECT|INSERT|UPDATE|DELETE)|["`][^"`]*(?:SELECT|INSERT|UPDATE|DELETE)[^"`]*["`]\s*\+\s*[A-Za-z_])')
GO_SQL_EXEC_VAR = re.compile(r"\.(?:Query|QueryRow|Exec)(?:Context)?\s*\(\s*(?:[A-Za-z_][A-Za-z0-9_.]*\s*,\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*(?:,|\))")

C_LINE_RULES = [
    ("buffer-overflow", re.compile(r'\b(?:gets|strcpy|strcat|sprintf|vsprintf)\s*\(|\b(?:scanf|sscanf|fscanf)\s*\([^;\n]*"[^"]*%s'),
     "Unbounded C/C++ string copy/format/read function (stack/heap buffer overflow risk)",
     "Replace with bounded alternatives (fgets, strncpy/strlcpy, snprintf, or width-limited scanf) and verify buffer lengths"),
    ("format-string", re.compile(r'\bprintf\s*\(\s*(?!")[A-Za-z_][A-Za-z0-9_.\->\[\]]*\s*\)|\b(?:fprintf|dprintf|syslog)\s*\([^,]+,\s*(?!")[A-Za-z_][A-Za-z0-9_.\->\[\]]*\s*\)|\bsnprintf\s*\([^,]+,[^,]+,\s*(?!")[A-Za-z_][A-Za-z0-9_.\->\[\]]*\s*\)'),
     "Non-literal format string passed to C/C++ printf-family function (format string vulnerability)",
     'Always pass a constant format literal such as printf("%s", user_str)'),
    ("os-shell-exec", re.compile(r'\b(?:system|popen)\s*\(\s*(?!")'),
     "Dynamic shell command execution via C/C++ system()/popen() (command injection risk)",
     "Use execve()/posix_spawn() with an explicit argv array instead of invoking /bin/sh"),
    ("insecure-temp", re.compile(r"\b(?:mktemp|tmpnam|tempnam)\s*\("),
     "Insecure C/C++ temporary filename generator (TOCTOU race condition)",
     "Use mkstemp() with restrictive umask permissions"),
]

PHP_LINE_RULES = [
    ("code-exec", re.compile(r"\b(?:eval|create_function)\s*\(|(?<!\\)\bassert\s*\(\s*\$[A-Za-z_][A-Za-z0-9_\[\]'\"->]*\s*(?:,|\))"),
     "Dynamic PHP code execution via eval/assert/create_function",
     "Remove eval/assert on dynamic input and use explicit logic or safe parsing"),
    ("unsafe-deserialize", re.compile(r"\bunserialize\s*\((?![^)]*allowed_classes['\"]\s*=>\s*false)"),
     "PHP unserialize() on untrusted data leads to PHP object injection / RCE",
     "Use json_decode() or pass ['allowed_classes' => false] to unserialize()"),
    ("os-shell-exec", re.compile(r"\b(?:shell_exec|exec|system|passthru|popen|proc_open)\s*\(.*\$"),
     "PHP shell command execution with variable input (command injection risk)",
     "Avoid shell calls or strictly escape every argument with escapeshellarg()"),
    ("xxe-xml", re.compile(r"\bLIBXML_NOENT\b"),
     "PHP XML parser enables LIBXML_NOENT entity substitution (XXE risk)",
     "Remove LIBXML_NOENT when parsing untrusted XML"),
    ("path-traversal", re.compile(r"\b(?:include|include_once|require|require_once)\s*\(?[^;]*\$_(?:GET|POST|REQUEST|COOKIE)"),
     "Dynamic PHP file inclusion from HTTP request input (LFI/RFI)",
     "Map user input through a strict static allowlist of permitted files"),
    ("sql-injection", re.compile(r"(?i)(?:SELECT|INSERT|UPDATE|DELETE)\b[^;\n]*\$_(?:GET|POST|REQUEST|COOKIE)"),
     "PHP SQL query directly interpolates HTTP request superglobal",
     "Use PDO or mysqli prepared statements with bound parameters"),
    ("tls-no-verify", re.compile(r"CURLOPT_SSL_VERIFYPEER\s*(?:,|=>)\s*(?:false|0)\b", re.IGNORECASE),
     "cURL TLS certificate verification disabled in PHP",
     "Keep CURLOPT_SSL_VERIFYPEER enabled (true) and configure a CA bundle"),
    ("weak-hash", re.compile(r"\b(?:md5|sha1)\s*\(\s*\$"),
     "Weak hash (md5/sha1) used in PHP",
     "Use password_hash() for passwords or hash('sha256', ...) for integrity"),
]

PHP_SOURCE_RE = re.compile(r"\$_(?:GET|POST|REQUEST|COOKIE)\b|file_get_contents\s*\(\s*['\"]php://input['\"]\s*\)")
PHP_ASSIGN_RE = re.compile(r"^\s*(\$[A-Za-z_][A-Za-z0-9_]*)\s*(\.?=)\s*(.+?);?\s*$")
PHP_VAR_RE = re.compile(r"\$[A-Za-z_][A-Za-z0-9_]*")
PHP_FULL_SAN_RE = re.compile(r"\(\s*(?:int|integer|float|double|bool|boolean)\s*\)|\b(?:intval|floatval|boolval)\s*\(|FILTER_VALIDATE_INT")
PHP_PATH_SAN_RE = re.compile(r"\bbasename\s*\(")
PHP_SHELL_SAN_RE = re.compile(r"\bescapeshell(?:arg|cmd)\s*\(")
PHP_HTML_SAN_RE = re.compile(r"\b(?:htmlspecialchars|htmlentities|strip_tags)\s*\(")
PHP_TAINT_SINKS = [
    ("sql-injection", "sql", re.compile(r"(?i)\b(?:mysqli_query|mysql_query|pg_query)\s*\(|->\s*(?:query|exec)\s*\("),
     "Tainted PHP request variable flows into SQL query without prepared statements",
     "Use PDO/mysqli prepared statements ($stmt = $pdo->prepare(...); $stmt->execute([$val]))"),
    ("path-traversal", "path", re.compile(r"\b(?:include|include_once|require|require_once|readfile|file_get_contents|fopen)\s*\(?"),
     "Tainted PHP request variable flows into file read/inclusion sink (LFI/Path Traversal)",
     "Restrict filenames with basename() + an explicit allowlist or realpath() prefix verification"),
    ("ssrf-request", "ssrf", re.compile(r"\bcurl_setopt\s*\([^,]+,\s*CURLOPT_URL\s*,"),
     "Tainted PHP request variable flows into cURL target URL (SSRF risk)",
     "Allowlist schemes/hosts and block resolved private, loopback, and cloud metadata IPs"),
    ("open-redirect", "redirect", re.compile(r"""(?i)\bheader\s*\(\s*['"]Location\s*:"""),
     "Tainted PHP request variable flows into Location header (Open Redirect)",
     "Allowlist redirect hosts or restrict redirects to relative application paths"),
    ("xss-template", "html", re.compile(r"^\s*(?:echo|print)\b"),
     "Tainted PHP request variable echoed directly to HTML response without escaping (XSS)",
     "Escape output with htmlspecialchars($val, ENT_QUOTES, 'UTF-8')"),
]

JAVA_LINE_RULES = [
    ("unsafe-deserialize", re.compile(r"\bObjectInputStream\b.*\.readObject\s*\(|\breadObject\s*\(\s*\)"),
     "Java ObjectInputStream.readObject() deserialization (gadget-chain RCE risk)",
     "Use JSON/Protobuf or apply a strict ObjectInputFilter allowlist"),
    ("os-shell-exec", re.compile(r"Runtime\.getRuntime\(\)\.exec\s*\("),
     "Java Runtime.exec() command execution (command injection risk if input is untrusted)",
     "Use ProcessBuilder with a fixed String[] argument list and validate inputs"),
    ("sql-injection", re.compile(r'(?i)\.(?:executeQuery|executeUpdate|execute)\s*\(\s*"[^"]*(?:SELECT|INSERT|UPDATE|DELETE)[^"]*"\s*\+'),
     "Java SQL query built via string concatenation",
     "Use PreparedStatement with ? parameter placeholders"),
    ("xxe-xml", re.compile(r"(?:DocumentBuilderFactory|SAXParserFactory|XMLInputFactory)\.newInstance\s*\(\s*\)"),
     "Java XML parser instantiated without XXE / DTD protections in file",
     "Set http://apache.org/xml/features/disallow-doctype-decl to true (or disable external entities/DTDs)"),
    ("archive-extractall", re.compile(r"(?:new\s+File\s*\([^;\n]*\.getName\s*\(\s*\)|Paths\.get\s*\([^;\n]*\.getName\s*\(\s*\)|\.resolve\s*\([^;\n]*\.getName\s*\(\s*\))"),
     "Java archive entry name joined directly into file path without canonical containment check (Zip Slip)",
     "Verify target.getCanonicalPath().startsWith(destDir.getCanonicalPath() + File.separator) before writing"),
    ("ssrf-request", re.compile(r"(?:\b(?:rest|restTemplate|httpClient)\.(?:exchange|getForObject|getForEntity|postForObject|postForEntity)\s*\(\s*(?!\"http)|new\s+URL\s*\(\s*(?!\")[^)]+\)\.open(?:Connection|Stream))"),
     "Java outbound HTTP request takes a dynamic URL (verify SSRF host/IP allowlisting)",
     "Validate URL scheme/host against an allowlist and block resolved loopback, private, and cloud metadata IPs"),
    ("path-traversal", re.compile(r"new\s+(?:FileReader|FileInputStream)\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)"),
     "Java file read relies on raw startsWith() prefix check without canonicalization (bypassable via '../')",
     "Resolve with Path.toRealPath() or File.getCanonicalPath() before checking containment inside the allowed base dir"),
]

JAVA_XXE_GUARD = re.compile(r"disallow-doctype-decl|ACCESS_EXTERNAL_DTD|IS_SUPPORTING_EXTERNAL_ENTITIES|SUPPORT_DTD")
JAVA_ZIP_ENTRY = re.compile(r"\b(?:ZipEntry|JarEntry|TarArchiveEntry|ZipInputStream)\b")
JAVA_ZIP_GUARD = re.compile(r"getCanonicalPath|getCanonicalFile|\.normalize\s*\(\s*\)|toRealPath")
JAVA_SQL_ASSIGN = re.compile(r"^\s*(?:(?:final\s+)?(?:String|var)\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*(\+?=)\s*(.+)$")
JAVA_SQL_DYNAMIC = re.compile(r'(?i)"[^"]*(?:SELECT|INSERT|UPDATE|DELETE)[^"]*"\s*\+\s*[A-Za-z_]|String\.format\s*\(\s*"[^"]*(?:SELECT|INSERT|UPDATE|DELETE)')
JAVA_SQL_EXEC_VAR = re.compile(r"\.(?:executeQuery|executeUpdate|execute)\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)")
JS_CHILD_PROC_RE = re.compile(r"\bchild_process\b")

# Fast C-level substring prefilters (much faster than multi-branch regex alternation in Python)
JS_HINTS = (
    "eval", "Function", "$where", "redirect", "merge", "defaultsDeep", "extend",
    "needle", "axios", "got", "superagent", "request", "http", "fetch",
    "child_process", "dangerouslySetInnerHTML", "innerHTML", "outerHTML",
    "document.write", "rejectUnauthorized", "NODE_TLS_REJECT_UNAUTHORIZED", "RegExp",
)
GO_HINTS = (
    "InsecureSkipVerify", "exec.Command", "Query", "Exec", "http.", "template.",
    "md5.", "sha1.", "archive/", "r.URL.Query", "r.FormValue", "mux.Vars", "c.Param", "c.Query",
)
C_HINTS = (
    "gets(", "strcpy(", "strcat(", "sprintf(", "vsprintf(", "scanf(", "sscanf(", "fscanf(",
    "printf(", "fprintf(", "dprintf(", "syslog(", "snprintf(", "system(", "popen(",
    "mktemp(", "tmpnam(", "tempnam(", "gets ", "strcpy ", "printf ", "system ",
)
PHP_HINTS = (
    "eval", "assert", "create_function", "unserialize", "shell_exec", "exec", "system",
    "passthru", "popen", "proc_open", "libxml_noent", "include", "require", "select",
    "insert", "update", "delete", "curlopt_", "md5", "sha1", "$_get", "$_post",
    "$_request", "$_cookie", "php://input", "mysqli_query", "mysql_query", "pg_query",
    "readfile", "file_get_contents", "fopen", "header", "echo", "print",
)
JAVA_HINTS = (
    "readObject", "Runtime.getRuntime", "executeQuery", "executeUpdate", "execute",
    "DocumentBuilderFactory", "SAXParserFactory", "XMLInputFactory", "getName",
    "rest", "restTemplate", "httpClient", "openConnection", "openStream",
    "FileReader", "FileInputStream",
)
RUST_HINTS = ("danger_accept_invalid_certs", "Command::new")
DOCKER_HINTS = ("privileged", "curl", "wget", "chmod")
GO_ARCHIVE_IMPORT = re.compile(r'"archive/(?:zip|tar)"')
GO_ZIP_SINK = re.compile(r"filepath\.Join\s*\([^)]*\.(?:Name)\b")
GO_ZIP_GUARD = re.compile(r"strings\.HasPrefix|filepath\.Rel")
JS_PROTO_GUARD = re.compile(r"__proto__|Object\.hasOwn|hasOwnProperty")
JS_SSRF_HOST_GUARD = re.compile(r"\bnew\s+URL\s*\(|\.(?:hostname|host)\b")

RUST_LINE_RULES = [
    ("tls-no-verify", re.compile(r"danger_accept_invalid_certs\s*\(\s*true\s*\)"),
     "TLS certificate validation disabled in Rust HTTP client",
     "Remove danger_accept_invalid_certs(true) in production code"),
    ("os-shell-exec", re.compile(r'Command::new\(\s*"(?:sh|bash|/bin/sh|cmd)"\s*\).*\.arg\(\s*"-c"\s*\)'),
     "Shell invocation via Rust Command::new with -c",
     "Invoke the executable directly via Command::new(bin).args([...])"),
]

DOCKER_LINE_RULES = [
    ("container-privileged", re.compile(r"^\s*privileged\s*:\s*true\b", re.IGNORECASE),
     "Container configured with privileged: true (full host capability escalation)",
     "Drop privileged mode and grant only minimal required Linux capabilities"),
    ("supply-chain-pipe", re.compile(r"(?:curl|wget)[^\n|]+\|\s*(?:sh|bash)\b"),
     "Remote script piped directly into shell inside container build",
     "Download pinned artifacts, verify SHA-256 checksums, then execute"),
    ("world-writable", re.compile(r"\bchmod\s+(?:-R\s+)?0?777\b"),
     "World-writable chmod 777 permissions set in container",
     "Use least-privilege permissions (e.g. 755/644 or 700/600)"),
]


def is_redos_pattern(pattern):
    if not pattern or len(pattern) > 500:
        return False
    if REDOS_NESTED.search(pattern):
        return True
    match = REDOS_ALT_REPEAT.search(pattern)
    if match:
        inner = match.group(0).split(")")[0][1:]
        branches = [b.strip() for b in inner.split("|") if b.strip()]
        # Flag if any branch is a prefix/subset of another or uses broad wildcards
        if any(b in (".", ".*", ".+", "\\w", "\\w+", "\\s", "\\S", "\\d") for b in branches):
            return True
        for i, a in enumerate(branches):
            for j, b in enumerate(branches):
                if i != j and (a == b or b.startswith(a)):
                    return True
    return False


def _call_name(node):
    if isinstance(node.func, ast.Name):
        return node.func.id
    if isinstance(node.func, ast.Attribute):
        parts = [node.func.attr]
        cur = node.func.value
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            parts.append(cur.id)
        return ".".join(reversed(parts))
    return ""


def _kwarg(node, name):
    for kw in node.keywords:
        if kw.arg == name:
            return kw.value
    return None


def _is_const_bool(expr, expected):
    return isinstance(expr, ast.Constant) and expr.value is expected


def _is_dynamic_sql(expr):
    if isinstance(expr, ast.JoinedStr):
        text = "".join(v.value for v in expr.values if isinstance(v, ast.Constant) and isinstance(v.value, str))
        return any(k in text.lower() for k in SQL_KEYWORDS)
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, (ast.Mod, ast.Add)):
        if isinstance(expr.left, ast.Constant) and isinstance(expr.left.value, str):
            return any(k in expr.left.value.lower() for k in SQL_KEYWORDS)
    if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute) and expr.func.attr == "format":
        if isinstance(expr.func.value, ast.Constant) and isinstance(expr.func.value.value, str):
            return any(k in expr.func.value.value.lower() for k in SQL_KEYWORDS)
    return False


WEAK_HASH_ALGOS = {"md4", "md5", "sha", "sha1", "sha-1"}
RANDOM_PRNG_FUNCS = {
    "random.random", "random.randint", "random.randrange", "random.choice",
    "random.choices", "random.uniform", "random.normalvariate", "random.gauss",
    "random.getrandbits", "random.randbytes", "random.sample",
}
SEC_RANDOM_CTX_RE = re.compile(
    r"(?<![A-Za-z])(?:cookie|session|mysession|token|secret|password|passwd|auth|csrf|nonce|salt|otp|rememberme|api_key|reset_code)(?![A-Za-z])",
    re.IGNORECASE,
)
LOW_SHELL_VECTOR = "CVSS:3.1/AV:L/AC:H/PR:L/UI:R/S:U/C:L/I:N/A:N"
LOW_SHELL_SCORE = 2.5


def _is_safe_shell_cmd(expr):
    if expr is None:
        return False
    if isinstance(expr, ast.Constant):
        return True
    if isinstance(expr, ast.IfExp):
        return _is_safe_shell_cmd(expr.body) and _is_safe_shell_cmd(expr.orelse)
    if isinstance(expr, ast.Call):
        cname = _call_name(expr)
        if cname in ("shlex.quote", "quote"):
            return True
        if isinstance(expr.func, ast.Attribute) and expr.func.attr == "format" and isinstance(expr.func.value, ast.Constant):
            return all(_is_safe_shell_cmd(a) for a in expr.args) and all(_is_safe_shell_cmd(k.value) for k in expr.keywords)
        return False
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, (ast.Add, ast.Mod)):
        if isinstance(expr.op, ast.Mod) and isinstance(expr.right, ast.Tuple):
            return _is_safe_shell_cmd(expr.left) and all(_is_safe_shell_cmd(el) for el in expr.right.elts)
        return _is_safe_shell_cmd(expr.left) and _is_safe_shell_cmd(expr.right)
    if isinstance(expr, ast.JoinedStr):
        return all(
            isinstance(v, ast.Constant) or (isinstance(v, ast.FormattedValue) and _is_safe_shell_cmd(v.value))
            for v in expr.values
        )
    if isinstance(expr, (ast.List, ast.Tuple)):
        return all(_is_safe_shell_cmd(el) for el in expr.elts)
    return False


def _make_finding(rule, rel_path, lineno, code, cause, fix, score_override=None, vector_override=None):
    cwe, vector, score = rule_metadata(rule)
    if vector_override is not None:
        vector = vector_override
    if score_override is not None:
        score = score_override
    return StaticFinding(rule, cwe, vector, rel_path, lineno, code, score, cause, fix)


def _module_const_strings(tree):
    consts = set()
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign) and isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str):
            for target in stmt.targets:
                if isinstance(target, ast.Name):
                    consts.add(target.id)
    return consts


def _walk_shallow(node):
    """Yield AST nodes inside `node` without descending into nested defs/classes."""
    stack = [node]
    while stack:
        cur = stack.pop()
        yield cur
        for child in ast.iter_child_nodes(cur):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            stack.append(child)


def _find_direct_nested_defs(stmts):
    out = []
    stack = list(stmts)
    while stack:
        cur = stack.pop()
        if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            out.append(cur)
            continue
        for child in ast.iter_child_nodes(cur):
            stack.append(child)
    return out


def _collect_class_const_attrs(cls_node, rel_path, outer_consts, safe_params):
    const_attrs = set()
    non_const_attrs = set()
    for child in cls_node.body:
        if not isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        fn_safe = {
            p_name for (rp, cn, fn, p_name) in (safe_params or ())
            if rp == rel_path and cn == cls_node.name and fn == child.name
        }
        local_c = collect_local_const_vars(child.body, outer_consts, fn_safe)
        for sub in _walk_shallow(child):
            if isinstance(sub, ast.Assign):
                safe = is_safe_const_expr(sub.value, local_c, outer_consts)
                for t in sub.targets:
                    if isinstance(t, ast.Attribute) and isinstance(t.value, ast.Name) and t.value.id in ("self", "cls"):
                        key = f"self.{t.attr}"
                        if safe and key not in non_const_attrs:
                            const_attrs.add(key)
                        else:
                            non_const_attrs.add(key)
                            const_attrs.discard(key)
            elif isinstance(sub, ast.AnnAssign) and sub.value is not None:
                safe = is_safe_const_expr(sub.value, local_c, outer_consts)
                t = sub.target
                if isinstance(t, ast.Attribute) and isinstance(t.value, ast.Name) and t.value.id in ("self", "cls"):
                    key = f"self.{t.attr}"
                    if safe and key not in non_const_attrs:
                        const_attrs.add(key)
                    else:
                        non_const_attrs.add(key)
                        const_attrs.discard(key)
    return const_attrs - non_const_attrs


def _iter_scoped_calls(tree, rel_path, mod_consts, safe_params):
    top_stmts = [s for s in tree.body if not isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))]
    top_consts = collect_local_const_vars(top_stmts, mod_consts)
    for stmt in top_stmts:
        for sub in _walk_shallow(stmt):
            if isinstance(sub, ast.Call):
                yield sub, top_consts, mod_consts

    def _walk_def(def_node, cls_name, outer_consts):
        if isinstance(def_node, ast.ClassDef):
            cls_attrs = _collect_class_const_attrs(def_node, rel_path, outer_consts, safe_params)
            cls_consts = outer_consts | cls_attrs
            body_stmts = [s for s in def_node.body if not isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))]
            for stmt in body_stmts:
                for sub in _walk_shallow(stmt):
                    if isinstance(sub, ast.Call):
                        yield sub, cls_consts, outer_consts
            for child in def_node.body:
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    yield from _walk_def(child, def_node.name, cls_consts)
        else:
            fn_safe = {
                p_name for (rp, cn, fn, p_name) in (safe_params or ())
                if rp == rel_path and cn == cls_name and fn == def_node.name
            }
            local_c = collect_local_const_vars(def_node.body, outer_consts, fn_safe)
            for stmt in def_node.body:
                if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    continue
                for sub in _walk_shallow(stmt):
                    if isinstance(sub, ast.Call):
                        yield sub, local_c, outer_consts
            for nested in _find_direct_nested_defs(def_node.body):
                yield from _walk_def(nested, None, outer_consts | local_c)

    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            yield from _walk_def(node, None, mod_consts | top_consts)


def _is_html_sanitized(expr, aliases=None):
    if isinstance(expr, ast.Call):
        raw = _call_name(expr)
        resolved = resolve_call_name(raw, aliases) if aliases else raw
        if resolved in ("html.escape", "markupsafe.escape", "bleach.clean", "nh3.clean") or raw in ("escape", "html.escape", "bleach.clean", "nh3.clean"):
            return True
    return False


def _audit_ast(tree, rel_path, lines, safe_params=None, mod_consts=None):
    findings = []
    if mod_consts is None:
        mod_consts = _module_const_strings(tree)
    aliases = collect_import_aliases(tree)
    # Stdlib XML only does XXE if this file switches external entities on somewhere
    xxe_switched_on = any((xxe_feature_toggle(n) or (None, False))[1] for n in ast.walk(tree))

    def add(rule, lineno, cause, fix, score_override=None, vector_override=None):
        code = lines[lineno - 1].strip() if 1 <= lineno <= len(lines) else ""
        findings.append(_make_finding(rule, rel_path, lineno, code, cause, fix, score_override=score_override, vector_override=vector_override))

    for node, local_consts, outer_consts in _iter_scoped_calls(tree, rel_path, mod_consts, safe_params):
        if isinstance(node, ast.Call):
            raw_name = _call_name(node)
            name = resolve_call_name(raw_name, aliases) if aliases else raw_name

            if name in ("eval", "exec"):
                obfuscated = any(
                    isinstance(sub, ast.Call)
                    and _call_name(sub) in (
                        "base64.b64decode", "b64decode", "codecs.decode", "zlib.decompress",
                        "bytes.fromhex", "compile", "__import__",
                    )
                    for sub in ast.walk(node)
                )
                if obfuscated:
                    add(
                        "obfuscated-exec",
                        node.lineno,
                        f"Obfuscated dynamic code execution: decoded/decompressed payload passed to {name}()",
                        "Audit immediately for hidden/supply-chain backdoor and remove dynamic execution",
                    )
                else:
                    add(
                        "code-exec",
                        node.lineno,
                        f"Dynamic code execution via {name}()",
                        "Avoid eval/exec on untrusted input; use ast.literal_eval() or explicit parsing",
                    )
            elif name == "__import__" and node.args and not isinstance(node.args[0], ast.Constant):
                add(
                    "obfuscated-exec",
                    node.lineno,
                    "Dynamic __import__() with non-literal module name (import obfuscation / evasion)",
                    "Use static import statements or validate against a strict module allowlist",
                )
            elif name == "getattr" and node.args and isinstance(node.args[0], ast.Name) and node.args[0].id in ("__builtins__", "builtins"):
                add(
                    "obfuscated-exec",
                    node.lineno,
                    "Indirect builtin lookup via getattr(__builtins__, ...) (evasion pattern)",
                    "Call functions directly instead of dynamically resolving builtins",
                )
            elif name in ("render_template_string", "flask.render_template_string") and node.args and not is_safe_const_expr(node.args[0], local_consts, outer_consts):
                add(
                    "ssti-template",
                    node.lineno,
                    "Dynamic template string passed to render_template_string() (Server-Side Template Injection)",
                    "Use render_template() with a static template file and pass user data as template variables",
                )
            elif name in (
                "pickle.loads", "pickle.load", "cPickle.loads", "cPickle.load",
                "marshal.loads", "shelve.open", "joblib.load",
                "dill.loads", "dill.load", "cloudpickle.loads", "cloudpickle.load",
            ):
                add(
                    "unsafe-deserialize",
                    node.lineno,
                    f"Unsafe deserialization via {name}() allows arbitrary code execution",
                    "Use safetensors, JSON, or a safe schema-validated format instead of pickle-based loaders",
                )
            elif name == "torch.load" and not _is_const_bool(_kwarg(node, "weights_only"), True):
                add(
                    "unsafe-deserialize",
                    node.lineno,
                    "torch.load() without weights_only=True uses pickle and allows RCE on untrusted model weights",
                    "Pass weights_only=True to torch.load() or migrate model checkpoints to safetensors",
                )
            elif name in ("numpy.load", "np.load") and _is_const_bool(_kwarg(node, "allow_pickle"), True):
                add(
                    "unsafe-deserialize",
                    node.lineno,
                    f"{name}(allow_pickle=True) executes arbitrary pickle payloads when loading untrusted .npy/.npz files",
                    "Keep allow_pickle=False (default) when loading untrusted array files",
                )
            elif name in ("yaml.load", "yaml.unsafe_load"):
                loader = _kwarg(node, "Loader")
                safe_loader = (
                    name == "yaml.load"
                    and loader is not None
                    and isinstance(loader, (ast.Name, ast.Attribute))
                    and getattr(loader, "attr", getattr(loader, "id", "")) in ("SafeLoader", "CSafeLoader", "BaseLoader")
                )
                if not safe_loader:
                    add(
                        "unsafe-yaml",
                        node.lineno,
                        f"{name}() without SafeLoader can instantiate arbitrary Python objects",
                        "Use yaml.safe_load() or pass Loader=yaml.SafeLoader",
                    )
            elif name in ("os.system", "os.popen"):
                arg0 = node.args[0] if node.args else (_kwarg(node, "command") or _kwarg(node, "cmd"))
                is_const_cmd = is_safe_const_expr(arg0, local_consts, outer_consts) or (
                    isinstance(arg0, ast.IfExp)
                    and isinstance(arg0.body, ast.Constant)
                    and isinstance(arg0.orelse, ast.Constant)
                )
                if not is_const_cmd:
                    add(
                        "os-shell-exec",
                        node.lineno,
                        f"Shell command execution via {name}()",
                        "Use subprocess.run([...], shell=False) with an explicit argument list",
                    )
            elif name.startswith("subprocess.") and _is_const_bool(_kwarg(node, "shell"), True):
                cmd_arg = node.args[0] if node.args else _kwarg(node, "args")
                if _is_safe_shell_cmd(cmd_arg) or is_safe_const_expr(cmd_arg, local_consts, outer_consts):
                    add(
                        "subprocess-shell",
                        node.lineno,
                        f"{name}() invoked with shell=True on a constant or shlex.quote()-escaped command (low risk)",
                        "Prefer passing command arguments as a list with shell=False for defense in depth",
                        score_override=LOW_SHELL_SCORE,
                        vector_override=LOW_SHELL_VECTOR,
                    )
                else:
                    add(
                        "subprocess-shell",
                        node.lineno,
                        f"{name}() invoked with shell=True",
                        "Pass command arguments as a list with shell=False to prevent command injection",
                    )
            elif name.startswith("subprocess."):
                cmd_arg = node.args[0] if node.args else _kwarg(node, "args")
                shell_el = _shell_flag_cmd_arg(cmd_arg)
                if shell_el is not None and not _is_safe_shell_cmd(shell_el) and not is_safe_const_expr(shell_el, local_consts, outer_consts):
                    add(
                        "subprocess-shell",
                        node.lineno,
                        f"{name}() invokes shell -c with a dynamic command string",
                        "Invoke the target executable directly without wrapping in sh/bash -c",
                    )
            elif name.endswith(".execute") and node.args and _is_dynamic_sql(node.args[0]):
                if not is_safe_const_expr(node.args[0], local_consts, outer_consts):
                    add(
                        "sql-injection",
                        node.lineno,
                        "SQL query built with string formatting/concatenation",
                        "Use parameterized queries (e.g. cursor.execute(sql, params)) instead of string formatting",
                    )
            elif _is_const_bool(_kwarg(node, "verify"), False) and (
                name in HTTP_FUNCS
                or any(tok in name.lower() for tok in ("request", "http", "session", "client", "get", "post", "put", "delete", "patch", "head", "fetch", "ssl", "tls"))
            ):
                add(
                    "tls-no-verify",
                    node.lineno,
                    f"TLS certificate verification disabled (verify=False) in {name}()",
                    "Remove verify=False or point verify to a valid CA bundle",
                )
            elif name in ("hashlib.md5", "hashlib.sha1"):
                add(
                    "weak-hash",
                    node.lineno,
                    f"Weak hash algorithm {name}()",
                    "Use SHA-256/SHA-3 for integrity, or argon2/bcrypt/scrypt for passwords",
                )
            elif name == "hashlib.new" and node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                if node.args[0].value.strip().lower() in WEAK_HASH_ALGOS:
                    add(
                        "weak-hash",
                        node.lineno,
                        f"Weak hash algorithm hashlib.new('{node.args[0].value}')",
                        "Use SHA-256/SHA-384/SHA-512 for integrity, or argon2/bcrypt/scrypt for passwords",
                    )
            elif name in RANDOM_PRNG_FUNCS:
                ctx_txt = "\n".join(lines[max(0, node.lineno - 5):min(len(lines), node.lineno + 5)])
                if SEC_RANDOM_CTX_RE.search(ctx_txt):
                    add(
                        "weak-random",
                        node.lineno,
                        f"Non-cryptographic PRNG {name}() used in security/session/token context",
                        "Use Python's secrets module (secrets.token_urlsafe / secrets.randbelow) for security-sensitive values",
                    )
            elif name.endswith(".set_cookie") and _is_const_bool(_kwarg(node, "secure"), False):
                add(
                    "insecure-cookie",
                    node.lineno,
                    "Cookie created with secure=False (can be transmitted over unencrypted HTTP)",
                    "Set secure=True, httponly=True, and samesite='Lax' (or 'Strict') on cookies",
                )
            elif name == "tempfile.mktemp":
                add(
                    "insecure-temp",
                    node.lineno,
                    "tempfile.mktemp() is vulnerable to race conditions (TOCTOU)",
                    "Use tempfile.NamedTemporaryFile() or tempfile.mkstemp()",
                )
            elif (name.endswith(".extractall") or name.endswith(".extract")) and _kwarg(node, "filter") is None:
                if name.endswith(".extractall") or any(tok in name.lower() for tok in ("tar", "zip", "archive")):
                    add(
                        "archive-extractall",
                        node.lineno,
                        f"{name}() without path validation/filter (potential ZipSlip / TarSlip path traversal)",
                        "Validate archive member paths stay inside destination dir (or pass filter='data' in Python 3.12+)",
                    )
            elif name == "shutil.unpack_archive":
                add(
                    "archive-extractall",
                    node.lineno,
                    "shutil.unpack_archive() on untrusted archives can write outside target dir (ZipSlip/TarSlip)",
                    "Inspect archive member paths before extracting or use tarfile with filter='data'",
                )
            elif name == "ssl._create_unverified_context":
                add(
                    "tls-unverified-ctx",
                    node.lineno,
                    "Unverified SSL context disables certificate validation",
                    "Use ssl.create_default_context()",
                )
            elif name in HTTP_FUNCS:
                if name.endswith(".request"):
                    url_arg = node.args[1] if len(node.args) > 1 else _kwarg(node, "url")
                else:
                    url_arg = node.args[0] if node.args else _kwarg(node, "url")
                if url_arg is not None and not is_safe_const_expr(url_arg, local_consts, outer_consts):
                    add(
                        "ssrf-request",
                        node.lineno,
                        f"Outbound HTTP request {name}() takes a dynamic URL (verify SSRF protection if user-controlled)",
                        "Validate URL scheme (http/https only), resolve DNS, and block private/loopback/link-local IP ranges",
                    )
            elif name.endswith("Environment") and _is_const_bool(_kwarg(node, "autoescape"), False):
                add(
                    "xss-template",
                    node.lineno,
                    f"Template {name}() created with autoescape=False (XSS risk)",
                    "Enable autoescape=True (or select_autoescape()) when rendering HTML templates",
                )
            elif (
                name in ("mark_safe", "django.utils.safestring.mark_safe", "Markup", "markupsafe.Markup")
                and node.args
                and not is_safe_const_expr(node.args[0], local_consts, outer_consts)
                and not _is_html_sanitized(node.args[0], aliases)
            ):
                add(
                    "xss-template",
                    node.lineno,
                    f"Dynamic content passed to {name}() bypasses HTML escaping (XSS risk)",
                    "Avoid marking untrusted data safe; sanitize with bleach/nh3 or let template escaping handle it",
                )
            elif name == "jwt.decode":
                verify_arg = _kwarg(node, "verify")
                opts_arg = _kwarg(node, "options")
                opts_disabled = (
                    isinstance(opts_arg, ast.Dict)
                    and any(
                        isinstance(k, ast.Constant) and k.value == "verify_signature" and _is_const_bool(v, False)
                        for k, v in zip(opts_arg.keys, opts_arg.values)
                    )
                )
                if _is_const_bool(verify_arg, False) or opts_disabled:
                    add(
                        "jwt-no-verify",
                        node.lineno,
                        "JWT decoded with signature verification disabled (authentication bypass)",
                        "Always verify JWT signatures with an explicit allowed algorithms list",
                    )
            elif name.endswith(".run") and _is_const_bool(_kwarg(node, "debug"), True):
                add(
                    "debug-enabled",
                    node.lineno,
                    f"Server started with debug=True in {name}() (exposes interactive debugger/tracebacks)",
                    "Disable debug mode in production and control it via environment configuration",
                )
            elif name == "os.chmod" and len(node.args) >= 2 and isinstance(node.args[1], ast.Constant) and node.args[1].value == 0o777:
                add(
                    "world-writable",
                    node.lineno,
                    "os.chmod() sets world-writable 0o777 permissions",
                    "Use least-privilege permissions such as 0o600 or 0o700",
                )
            elif (
                (name in STDLIB_XML_PARSE and xxe_switched_on)
                or (name.endswith("XMLParser") and _is_const_bool(_kwarg(node, "resolve_entities"), True))
            ):
                add(
                    "xxe-xml",
                    node.lineno,
                    f"XML parsing via {name}() with external entity resolution switched on (XXE)",
                    "Leave feature_external_ges off / resolve_entities=False, or use defusedxml",
                )
            elif name in RE_FUNCS and node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                pattern = node.args[0].value
                if is_redos_pattern(pattern):
                    proof = verify_redos(pattern)
                    if proof.get("verified"):
                        detail = f"{proof['ms']}ms at len={proof['sample_len']}, {proof['growth']}x growth"
                        add(
                            "redos-regex",
                            node.lineno,
                            f"Verified ReDoS in {name}() — super-linear backtracking ({detail})",
                            "Rewrite the regex without nested quantifiers, use atomic/possessive groups, or cap input length",
                        )

    return findings


JS_FRONTEND_HINTS = (
    "/client/", "/frontend/", "/web/static/", "/public/", "/components/",
    "/pages/", "/hooks/", "/mobile/", "/views/", "/store/", "/ui/",
)


JS_FETCH_DEF_RE = re.compile(r"(?:^|[{;]\s*)(?:export\s+)?(?:(?:async|public|private|protected|static|override)\s+)*(?:function\s+)?fetch\s*\([^)]*\)\s*(?::[^{]+)?\{")


def _audit_js_file(rel_path, text_or_lines):
    full_text = text_or_lines if isinstance(text_or_lines, str) else "".join(text_or_lines)
    if not any(h in full_text for h in JS_HINTS) and not JS_REGEX_LIT.search(full_text):
        return []
    lines = full_text.splitlines() if isinstance(text_or_lines, str) else text_or_lines
    findings = []
    norm_rel = "/" + rel_path.replace("\\", "/").lower()
    is_frontend = norm_rel.endswith((".jsx", ".tsx")) or any(h in norm_rel for h in JS_FRONTEND_HINTS)
    has_proto_guard = bool(JS_PROTO_GUARD.search(full_text))
    has_child_proc = bool(JS_CHILD_PROC_RE.search(full_text))
    in_block = False
    for lineno, line in enumerate(lines, 1):
        stripped = line.strip()
        if in_block:
            if "*/" in stripped:
                in_block = False
            continue
        if stripped.startswith("/*"):
            if "*/" not in stripped[2:]:
                in_block = True
            continue
        if stripped.startswith(("//", "*")):
            continue
        for rule, regex, cause, fix in JS_LINE_RULES:
            if rule == "ssrf-request":
                if is_frontend or JS_FETCH_DEF_RE.search(stripped):
                    continue
                window_txt = "\n".join(lines[max(0, lineno - 12):lineno])
                if "new URL(" in window_txt and (".hostname" in window_txt or ".host" in window_txt):
                    continue
            if rule == "prototype-pollution" and has_proto_guard:
                continue
            if rule == "os-shell-exec" and not has_child_proc:
                continue
            if regex.search(line):
                findings.append(_make_finding(rule, rel_path, lineno, stripped, cause, fix))
        for regex in (JS_REGEX_LIT, JS_NEW_REGEXP):
            for match in regex.finditer(line):
                pattern = match.group(1)
                if is_redos_pattern(pattern):
                    proof = verify_redos(pattern)
                    if proof.get("verified"):
                        detail = f"{proof['ms']}ms at len={proof['sample_len']}, {proof['growth']}x growth"
                        findings.append(
                            _make_finding(
                                "redos-regex",
                                rel_path,
                                lineno,
                                stripped,
                                f"Verified JS/TS ReDoS — super-linear backtracking ({detail})",
                                "Rewrite the regex without nested quantifiers or bound input length before matching",
                            )
                        )
                    break
    return findings


def _audit_line_rules(rel_path, lines, rules, comment_prefixes=("//",)):
    findings = []
    for lineno, line in enumerate(lines, 1):
        stripped = line.strip()
        if any(stripped.startswith(p) for p in comment_prefixes):
            continue
        for rule, regex, cause, fix in rules:
            if regex.search(line):
                findings.append(_make_finding(rule, rel_path, lineno, stripped, cause, fix))
    return findings


def _audit_go_file(rel_path, text_or_lines):
    full_text = text_or_lines if isinstance(text_or_lines, str) else "".join(text_or_lines)
    if not any(h in full_text for h in GO_HINTS):
        return []
    lines = full_text.splitlines() if isinstance(text_or_lines, str) else text_or_lines
    findings = _audit_line_rules(rel_path, lines, GO_LINE_RULES, ("//",))
    seen = {(f.rule, f.line) for f in findings}
    check_zip = bool(GO_ARCHIVE_IMPORT.search(full_text) and not GO_ZIP_GUARD.search(full_text))
    check_http = bool(GO_HTTP_SOURCE.search(full_text))
    check_http_path = bool(check_http and not GO_PATH_GUARD.search(full_text))
    tainted_sql_vars = set()

    for lineno, line in enumerate(lines, 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("//"):
            continue

        # Track multi-line dynamic SQL variables (e.g. query := fmt.Sprintf("SELECT ...", in) -> db.Exec(query))
        am = GO_SQL_ASSIGN.match(stripped)
        if am:
            var, rhs = am.group(1), am.group(2).strip()
            if GO_SQL_DYNAMIC.search(rhs):
                tainted_sql_vars.add(var)
            elif rhs.startswith(('"', "`")) and "+" not in rhs:
                tainted_sql_vars.discard(var)

        em = GO_SQL_EXEC_VAR.search(stripped)
        if em and em.group(1) in tainted_sql_vars and ("sql-injection", lineno) not in seen:
            seen.add(("sql-injection", lineno))
            findings.append(_make_finding(
                "sql-injection",
                rel_path,
                lineno,
                stripped,
                f"Go SQL query variable '{em.group(1)}' built via fmt.Sprintf/concatenation passed to Query/Exec",
                "Use parameterized placeholders ($1 / ?) and pass values as separate arguments to Query/Exec",
            ))

        if check_zip and GO_ZIP_SINK.search(line):
            findings.append(_make_finding(
                "archive-extractall",
                rel_path,
                lineno,
                stripped,
                "Go archive member name joined via filepath.Join() without prefix/Rel traversal check (Zip/Tar Slip)",
                "Clean the joined path and verify strings.HasPrefix(dest, filepath.Clean(base)+string(os.PathSeparator))",
            ))
        elif check_http_path and GO_FILE_SINK.search(line):
            findings.append(_make_finding(
                "path-traversal",
                rel_path,
                lineno,
                stripped,
                "Go HTTP handler reads file path without filepath.Base/HasPrefix/Rel traversal guard",
                "Use filepath.Base() or clean and verify strings.HasPrefix(dest, baseDir + string(os.PathSeparator))",
            ))
        elif check_http and GO_REDIRECT_SINK.search(line):
            findings.append(_make_finding(
                "open-redirect",
                rel_path,
                lineno,
                stripped,
                "Go http.Redirect() uses dynamic target URL in HTTP handler (Open Redirect risk)",
                "Validate redirect URLs against a host allowlist or restrict to relative paths",
            ))
    return findings


def _audit_c_file(rel_path, text_or_lines):
    full_text = text_or_lines if isinstance(text_or_lines, str) else "".join(text_or_lines)
    if not any(h in full_text for h in C_HINTS):
        return []
    lines = full_text.splitlines() if isinstance(text_or_lines, str) else text_or_lines
    findings = []
    in_block = False
    for lineno, line in enumerate(lines, 1):
        stripped = line.strip()
        if in_block:
            if "*/" in stripped:
                in_block = False
            continue
        if stripped.startswith("/*"):
            if "*/" not in stripped[2:]:
                in_block = True
            continue
        if stripped.startswith(("//", "*", "#include", "#define")):
            continue
        for rule, regex, cause, fix in C_LINE_RULES:
            if regex.search(line):
                findings.append(_make_finding(rule, rel_path, lineno, stripped, cause, fix))
    return findings


def _audit_php_file(rel_path, text_or_lines):
    full_text = text_or_lines if isinstance(text_or_lines, str) else "".join(text_or_lines)
    low = full_text.lower()
    if not any(h in low for h in PHP_HINTS):
        return []
    lines = full_text.splitlines() if isinstance(text_or_lines, str) else text_or_lines
    findings = []
    seen = set()
    tainted = {}  # $var -> set of active kinds
    all_kinds = {"sql", "path", "shell", "ssrf", "redirect", "html"}
    in_block = False
    numeric_guarded_vars = set()

    def emit(rule, lineno, code, cause, fix):
        key = (rule, lineno)
        if key not in seen:
            seen.add(key)
            findings.append(_make_finding(rule, rel_path, lineno, code, cause, fix))

    for lineno, line in enumerate(lines, 1):
        stripped = line.strip()
        if in_block:
            if "*/" in stripped:
                in_block = False
            continue
        if stripped.startswith("/*"):
            if "*/" not in stripped[2:]:
                in_block = True
            continue
        if not stripped or stripped.startswith(("//", "#", "*")):
            continue

        # Recognize is_numeric($x) / ctype_digit($x) guards (e.g. validated IP octets)
        for nm in re.finditer(r"\b(?:is_numeric|ctype_digit)\s*\(\s*(\$[A-Za-z_][A-Za-z0-9_]*)", stripped):
            numeric_guarded_vars.add(nm.group(1))
            tainted.pop(nm.group(1), None)

        # Direct line rules (skip os-shell-exec if escapeshellarg or numeric-validated var is used)
        for rule, regex, cause, fix in PHP_LINE_RULES:
            if rule == "os-shell-exec":
                if PHP_SHELL_SAN_RE.search(stripped):
                    continue
                rhs_part = stripped.split("=", 1)[-1] if "=" in stripped else stripped
                used_vars = set(PHP_VAR_RE.findall(rhs_part))
                if used_vars and used_vars.issubset(numeric_guarded_vars):
                    continue
            if regex.search(line):
                emit(rule, lineno, stripped, cause, fix)

        # Variable-tracking taint sinks
        for rule, kind, sink_re, cause, fix in PHP_TAINT_SINKS:
            if not sink_re.search(stripped):
                continue
            if rule == "path-traversal" and PHP_PATH_SAN_RE.search(stripped):
                continue
            if rule == "xss-template" and PHP_HTML_SAN_RE.search(stripped):
                continue
            if rule == "sql-injection" and "prepare(" in stripped:
                continue
            has_direct = bool(PHP_SOURCE_RE.search(stripped))
            vars_used = PHP_VAR_RE.findall(stripped)
            if has_direct or any(kind in tainted.get(v, ()) for v in vars_used):
                if rule == "path-traversal" and "php://input" in stripped:
                    continue
                emit(rule, lineno, stripped, cause, fix)

        # Track PHP variable assignments ($x = $_GET['id'], $q = "SELECT ... $x", etc.)
        am = PHP_ASSIGN_RE.match(stripped)
        if am:
            var, op, rhs = am.group(1), am.group(2), am.group(3)
            if PHP_FULL_SAN_RE.search(rhs):
                tainted.pop(var, None)
                numeric_guarded_vars.add(var)
                continue
            rhs_vars = set(PHP_VAR_RE.findall(rhs))
            if rhs_vars and rhs_vars.issubset(numeric_guarded_vars) and not PHP_SOURCE_RE.search(rhs):
                tainted.pop(var, None)
                numeric_guarded_vars.add(var)
                continue
            numeric_guarded_vars.discard(var)
            kinds = set(tainted.get(var, ())) if op == ".=" else set()
            if PHP_SOURCE_RE.search(rhs):
                kinds |= all_kinds
            for used in PHP_VAR_RE.findall(rhs):
                if used in tainted:
                    kinds |= tainted[used]
            if PHP_PATH_SAN_RE.search(rhs):
                kinds.discard("path")
            if PHP_SHELL_SAN_RE.search(rhs):
                kinds.discard("shell")
            if PHP_HTML_SAN_RE.search(rhs):
                kinds.discard("html")
            if kinds:
                tainted[var] = kinds
            else:
                tainted.pop(var, None)

    return findings


def _is_java_literal_concat(lines, idx, line):
    after_plus = line.split("+", 1)[1].strip() if "+" in line else ""
    if after_plus.startswith('"'):
        return "+" not in after_plus[1:]
    if not after_plus:
        for nxt in lines[idx:idx + 3]:
            s = nxt.strip()
            if not s or s.startswith("//"):
                continue
            return s.startswith('"') and not re.search(r'"\s*\+\s*[A-Za-z_]', s)
    return False


def _audit_java_file(rel_path, text_or_lines):
    full_text = text_or_lines if isinstance(text_or_lines, str) else "".join(text_or_lines)
    if not any(h in full_text for h in JAVA_HINTS):
        return []
    lines = full_text.splitlines() if isinstance(text_or_lines, str) else text_or_lines
    findings = []
    seen = set()
    has_xxe_guard = bool(JAVA_XXE_GUARD.search(full_text))
    is_zip_file = bool(JAVA_ZIP_ENTRY.search(full_text))
    has_zip_guard = bool(JAVA_ZIP_GUARD.search(full_text))
    tainted_sql_vars = set()

    for lineno, line in enumerate(lines, 1):
        stripped = line.strip()
        if not stripped or any(stripped.startswith(p) for p in ("//", "/*", "*")):
            continue

        # Track multi-line SQL variables built with + or String.format()
        am = JAVA_SQL_ASSIGN.match(stripped)
        if am:
            var, op, rhs = am.group(1), am.group(2), am.group(3).strip()
            if JAVA_SQL_DYNAMIC.search(rhs) or (op == "+=" and var in tainted_sql_vars and re.search(r"\+\s*[A-Za-z_]", rhs)):
                tainted_sql_vars.add(var)
            elif op == "=" and rhs.startswith('"') and not re.search(r'"\s*\+\s*[A-Za-z_]', rhs) and not rhs.rstrip().endswith("+"):
                tainted_sql_vars.discard(var)

        em = JAVA_SQL_EXEC_VAR.search(stripped)
        if em and em.group(1) in tainted_sql_vars and ("sql-injection", lineno) not in seen:
            seen.add(("sql-injection", lineno))
            findings.append(_make_finding(
                "sql-injection",
                rel_path,
                lineno,
                stripped,
                f"Java SQL query variable '{em.group(1)}' built via string concatenation passed to executeQuery/executeUpdate",
                "Use PreparedStatement with ? parameter placeholders",
            ))

        for rule, regex, cause, fix in JAVA_LINE_RULES:
            if rule == "xxe-xml" and has_xxe_guard:
                continue
            if rule == "archive-extractall" and (not is_zip_file or has_zip_guard):
                continue
            if rule == "path-traversal" and has_zip_guard:
                continue
            match = regex.search(line)
            if match:
                if rule == "path-traversal":
                    var = match.group(1)
                    if not re.search(rf"\b{re.escape(var)}\.startsWith\s*\(", full_text):
                        continue
                if rule == "sql-injection" and _is_java_literal_concat(lines, lineno, line):
                    continue
                if (rule, lineno) not in seen:
                    seen.add((rule, lineno))
                    findings.append(_make_finding(rule, rel_path, lineno, stripped, cause, fix))
    return findings


def _safe_rel(raw_file, repo_path):
    try:
        return os.path.relpath(raw_file, repo_path) if raw_file else ""
    except ValueError:
        return raw_file


def _run_bandit(repo_path):
    bandit = shutil.which("bandit")
    if bandit is None:
        return []
    try:
        proc = subprocess.run(
            [bandit, "-r", repo_path, "-f", "json", "-q"],
            capture_output=True,
            text=True,
            timeout=60,
        )
        data = json.loads(proc.stdout)
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return []

    sev_vectors = {
        "HIGH": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L",
        "MEDIUM": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
        "LOW": "CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N",
    }
    findings = []
    for item in data.get("results", []):
        vec = sev_vectors.get(item.get("issue_severity", "LOW"), sev_vectors["LOW"])
        cwe_id = (item.get("issue_cwe") or {}).get("id")
        cwe = f"CWE-{cwe_id}" if cwe_id else "CWE-20"
        findings.append(
            StaticFinding(
                rule=f"bandit:{item.get('test_id', 'B000')}",
                cwe=cwe,
                vector=vec,
                file=_safe_rel(item.get("filename", ""), repo_path),
                line=item.get("line_number", 0),
                code=(item.get("code") or "").strip().splitlines()[0] if item.get("code") else "",
                score=cvss_score(vec),
                cause=item.get("issue_text", "Bandit security finding"),
                fix=item.get("more_info", "Review Bandit recommendation and harden sink"),
            )
        )
    return findings


def _run_semgrep(repo_path):
    engine = shutil.which("opengrep") or shutil.which("semgrep")
    if engine is None:
        return []
    engine_name = os.path.basename(engine).split(".")[0]
    try:
        proc = subprocess.run(
            [engine, "--config", "auto", "--json", "--quiet", repo_path],
            capture_output=True,
            text=True,
            timeout=120,
        )
        data = json.loads(proc.stdout)
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return []

    sev_vectors = {
        "ERROR": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "WARNING": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
        "INFO": "CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N",
    }
    findings = []
    for item in data.get("results", []):
        extra = item.get("extra") or {}
        meta = extra.get("metadata") or {}
        raw_cwe = meta.get("cwe")
        if isinstance(raw_cwe, list) and raw_cwe:
            cwe = str(raw_cwe[0]).split(":")[0].strip()
        elif isinstance(raw_cwe, str) and raw_cwe:
            cwe = raw_cwe.split(":")[0].strip()
        else:
            cwe = "CWE-20"
        vec = sev_vectors.get(extra.get("severity", "WARNING"), sev_vectors["WARNING"])
        rule_short = item.get("check_id", engine_name).split(".")[-1]
        findings.append(
            StaticFinding(
                rule=f"{engine_name}:{rule_short}",
                cwe=cwe,
                vector=vec,
                file=_safe_rel(item.get("path", ""), repo_path),
                line=(item.get("start") or {}).get("line", 0),
                code=(extra.get("lines") or "").strip().splitlines()[0] if extra.get("lines") else "",
                score=cvss_score(vec),
                cause=extra.get("message", f"{engine_name} security finding"),
                fix=extra.get("fix") or f"Review {engine_name} finding and remediate the vulnerable pattern",
            )
        )
    return findings


def _dispatch_static_text(rel_path, filename, text, findings):
    low_name = filename.lower()
    if low_name.endswith((".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs")):
        if any(s in low_name for s in (".test.", ".spec.")) or low_name.endswith(".d.ts"):
            return False
        findings.extend(_audit_js_file(rel_path, text))
        return True
    if filename.endswith(".go") and not filename.endswith("_test.go"):
        findings.extend(_audit_go_file(rel_path, text))
        return True
    if filename.endswith(".php"):
        findings.extend(_audit_php_file(rel_path, text))
        return True
    if filename.endswith((".c", ".h", ".cc", ".cpp", ".cxx", ".hpp")):
        findings.extend(_audit_c_file(rel_path, text))
        return True
    if filename.endswith(".java") and not filename.endswith("Test.java"):
        findings.extend(_audit_java_file(rel_path, text))
        return True
    if filename.endswith(".rs"):
        if any(h in text for h in RUST_HINTS):
            findings.extend(_audit_line_rules(rel_path, text.splitlines(), RUST_LINE_RULES, ("//",)))
        return True
    if filename.startswith("Dockerfile") or (
        filename.startswith("docker-compose") and filename.endswith((".yml", ".yaml"))
    ):
        low = text.lower()
        if any(h in low for h in DOCKER_HINTS):
            findings.extend(_audit_line_rules(rel_path, text.splitlines(), DOCKER_LINE_RULES, ("#",)))
        return True
    return False


PY_FALLBACK_RULES = [
    (
        "os-shell-exec",
        re.compile(r"\bos\.(?:system|popen)\s*\((?!\s*['\"][^'\"]*['\"]\s*\))"),
        "Shell command execution via os.system/os.popen() (regex fallback on unparsed Python)",
        "Use subprocess.run([...], shell=False) with an explicit argument list",
    ),
    (
        "code-exec",
        re.compile(r"(?<![.\w])(?:eval|exec)\s*\("),
        "Dynamic code execution via eval/exec() (regex fallback on unparsed Python)",
        "Avoid eval/exec on untrusted input; use ast.literal_eval() or explicit parsing",
    ),
    (
        "unsafe-deserialize",
        re.compile(r"\b(?:pickle|cPickle|marshal|dill|cloudpickle)\.loads?\s*\(|\bjoblib\.load\s*\(|\btorch\.load\s*\((?![^)]*weights_only\s*=\s*True)"),
        "Unsafe pickle-based deserialization allows arbitrary code execution (regex fallback)",
        "Use JSON, safetensors, or weights_only=True instead of untrusted pickle loaders",
    ),
    (
        "unsafe-yaml",
        re.compile(r"\byaml\.(?:unsafe_load|load)\s*\((?![^)]*(?:SafeLoader|CSafeLoader|BaseLoader))"),
        "yaml.load() without SafeLoader can instantiate arbitrary Python objects (regex fallback)",
        "Use yaml.safe_load() or pass Loader=yaml.SafeLoader",
    ),
    (
        "ssti-template",
        re.compile(r"\brender_template_string\s*\((?!\s*['\"][^'\"]*['\"]\s*\))"),
        "Dynamic template string passed to render_template_string() (regex fallback)",
        "Use render_template() with a static template file and pass data as variables",
    ),
    (
        "weak-hash",
        re.compile(r"""\bhashlib\.(?:md5|sha1)\s*\(|\bhashlib\.new\s*\(\s*['"](?:md4|md5|sha|sha1|sha-1)['"]""", re.IGNORECASE),
        "Weak cryptographic hash (MD5/SHA1) detected (regex fallback on unparsed Python)",
        "Use SHA-256/SHA-384/SHA-512 for integrity, or argon2/bcrypt/scrypt for passwords",
    ),
    (
        "insecure-cookie",
        re.compile(r"\.set_cookie\s*\([^)]*\bsecure\s*=\s*False\b"),
        "Cookie set with secure=False (regex fallback on unparsed Python)",
        "Set secure=True, httponly=True, and samesite='Lax' on cookies",
    ),
]
PY_FALLBACK_SUBPROC = re.compile(r"\bsubprocess\.\w+\s*\([^\n]*\bshell\s*=\s*True\b")
PY_FALLBACK_SAFE_SUBPROC = re.compile(
    r"\bsubprocess\.\w+\s*\(\s*(?:['\"][^'\"]*['\"]\s*,|[^\n]*\bshlex\.quote\s*\()"
)
PY_FALLBACK_RANDOM_RE = re.compile(
    r"\brandom\.(?:random|randint|randrange|choice|choices|uniform|normalvariate|gauss|getrandbits|randbytes|sample)\s*\("
)
PY_FALLBACK_SET_COOKIE_MULTI_RE = re.compile(
    r"\.set_cookie\s*\((?:[^()]{0,300})\bsecure\s*=\s*False\b", re.DOTALL
)


def _scan_python_text_fallback(rel_path, text, findings):
    # Regex fallback when ast.parse() fails (e.g. Python 3.10+ match/case on 3.9, Python 2, or truncated large files)
    lines = text.splitlines()
    seen_cookie_lines = set()
    for lineno, raw in enumerate(lines, 1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if PY_FALLBACK_SUBPROC.search(stripped):
            if PY_FALLBACK_SAFE_SUBPROC.search(stripped):
                findings.append(_make_finding(
                    "subprocess-shell",
                    rel_path,
                    lineno,
                    stripped[:160],
                    "subprocess invoked with shell=True on a constant/shlex.quote() command (regex fallback, low risk)",
                    "Prefer passing command arguments as a list with shell=False",
                    score_override=LOW_SHELL_SCORE,
                    vector_override=LOW_SHELL_VECTOR,
                ))
            else:
                findings.append(_make_finding(
                    "subprocess-shell",
                    rel_path,
                    lineno,
                    stripped[:160],
                    "subprocess invoked with shell=True (regex fallback on unparsed Python)",
                    "Pass command arguments as a list with shell=False to prevent command injection",
                ))
        if PY_FALLBACK_RANDOM_RE.search(stripped):
            ctx = "\n".join(lines[max(0, lineno - 5):min(len(lines), lineno + 5)])
            if SEC_RANDOM_CTX_RE.search(ctx):
                findings.append(_make_finding(
                    "weak-random",
                    rel_path,
                    lineno,
                    stripped[:160],
                    "Non-cryptographic PRNG random.*() used in security/session/token context (regex fallback)",
                    "Use Python's secrets module (secrets.token_urlsafe / secrets.randbelow) for security-sensitive values",
                ))
        for rule, pat, cause, fix in PY_FALLBACK_RULES:
            if pat.search(stripped):
                if rule == "insecure-cookie":
                    seen_cookie_lines.add(lineno)
                findings.append(_make_finding(rule, rel_path, lineno, stripped[:160], cause, fix))
    for m in PY_FALLBACK_SET_COOKIE_MULTI_RE.finditer(text):
        lineno = text.count("\n", 0, m.start()) + 1
        if lineno not in seen_cookie_lines:
            seen_cookie_lines.add(lineno)
            code = lines[lineno - 1].strip() if 1 <= lineno <= len(lines) else ".set_cookie(..., secure=False)"
            findings.append(_make_finding(
                "insecure-cookie",
                rel_path,
                lineno,
                code[:160],
                "Cookie set with secure=False (regex fallback on unparsed Python)",
                "Set secure=True, httponly=True, and samesite='Lax' on cookies",
            ))


def audit_python_static(repo_path, use_external=True, py_ast_cache=None, file_cache=None, include_vendored=False):
    repo_path = os.path.abspath(repo_path)
    findings = []
    scanned = 0
    skip_dirs = {".git", ".venv", "venv", "env", "__pycache__", ".tox", ".mypy_cache"} if include_vendored else SKIP_DIRS

    cached_py = set()
    parsed_py = []
    if py_ast_cache is not None:
        for rel_path, lines, tree in py_ast_cache:
            cached_py.add(rel_path)
            parsed_py.append((rel_path, lines, tree))
            scanned += 1

    if file_cache is not None:
        for rel_path, _ext, text in file_cache:
            norm = rel_path.replace("\\", "/")
            parts = norm.split("/")
            filename = parts[-1]
            if any(p in skip_dirs or p.startswith(".") for p in parts[:-1]):
                continue
            if not include_vendored and (filename.startswith("test_") or filename.endswith("_test.py")):
                continue
            if filename.endswith(".py"):
                if rel_path in cached_py:
                    continue
                clean_text = text.lstrip("\ufeff")
                try:
                    tree = ast.parse(clean_text, filename=os.path.join(repo_path, rel_path))
                except SyntaxError:
                    scanned += 1
                    _scan_python_text_fallback(rel_path, clean_text, findings)
                    continue
                scanned += 1
                parsed_py.append((rel_path, clean_text.splitlines(), tree))
            elif _dispatch_static_text(rel_path, filename, text, findings):
                scanned += 1
    else:
        for dirpath, dirnames, filenames in os.walk(repo_path):
            dirnames[:] = [d for d in dirnames if d not in skip_dirs and not d.startswith(".")]
            for filename in sorted(filenames):
                if not include_vendored and (filename.startswith("test_") or filename.endswith("_test.py")):
                    continue
                full_path = os.path.join(dirpath, filename)
                rel_path = os.path.relpath(full_path, repo_path)

                if filename.endswith(".py"):
                    if rel_path in cached_py:
                        continue
                    try:
                        with open(full_path, encoding="utf-8-sig", errors="replace") as handle:
                            source = handle.read(512 * 1024)
                    except OSError:
                        continue
                    try:
                        tree = ast.parse(source, filename=full_path)
                    except SyntaxError:
                        scanned += 1
                        _scan_python_text_fallback(rel_path, source, findings)
                        continue
                    scanned += 1
                    parsed_py.append((rel_path, source.splitlines(), tree))
                elif (
                    filename.endswith((".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs", ".php", ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".rs"))
                    or (filename.endswith(".go") and (include_vendored or not filename.endswith("_test.go")))
                    or (filename.endswith(".java") and (include_vendored or not filename.endswith("Test.java")))
                    or filename.startswith("Dockerfile")
                    or (filename.startswith("docker-compose") and filename.endswith((".yml", ".yaml")))
                ):
                    try:
                        with open(full_path, encoding="utf-8-sig", errors="replace") as handle:
                            text = handle.read(512 * 1024)
                    except OSError:
                        continue
                    if _dispatch_static_text(rel_path, filename, text, findings):
                        scanned += 1

    if parsed_py:
        safe_params, mod_consts_by_file = analyze_repo_call_sites(parsed_py)
        for rel_path, lines, tree in parsed_py:
            findings.extend(_audit_ast(tree, rel_path, lines, safe_params=safe_params, mod_consts=mod_consts_by_file.get(rel_path)))

    if use_external:
        ext_runners = []
        if shutil.which("bandit"):
            ext_runners.append(_run_bandit)
        if shutil.which("opengrep") or shutil.which("semgrep"):
            ext_runners.append(_run_semgrep)
        if ext_runners:
            existing = {(f.file, f.line) for f in findings}
            with ThreadPoolExecutor(max_workers=len(ext_runners)) as pool:
                batches = list(pool.map(lambda fn: fn(repo_path), ext_runners))
            for batch in batches:
                for item in batch:
                    if (item.file, item.line) not in existing:
                        findings.append(item)
                        existing.add((item.file, item.line))

    findings.sort(key=lambda f: (-f.score, f.file, f.line))
    return scanned, findings

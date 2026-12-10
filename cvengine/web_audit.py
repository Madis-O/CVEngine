#Web_audit.py  High-signal web, auth-consistency, JWT, CORS, upload hardening, and JS archive/sandbox auditor
# Catches real-world CVE classes single-line linters miss: route auth outliers, JWT/CORS flaws, upload hardening drift, and JS archive/sandbox bugs.
import ast
import os
import re

from cvengine.explain import rule_metadata
from cvengine.static_audit import StaticFinding

SKIP_DIRS = {
    ".git", ".venv", "venv", "env", "__pycache__", "node_modules",
    "build", "dist", "tests", "test", "docs", "examples", ".tox",
    "vendor", "target", ".next", "coverage",
}

JS_EXTS = (".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs")
MAX_FILE_BYTES = 512 * 1024

# Route auth-outlier detection
AUTH_TOKEN_RE = re.compile(
    r"\b(?:auth|authenticate|authenticated|requireAuth|requiresAuth|ensureAuth|verifyToken|"
    r"verifyJwt|verifySession|isAdmin|requireAdmin|adminOnly|protect|passport|jwtAuth|"
    r"checkAuth|checkRole|requireRole|requirePermission|authorize|rbac|loggedIn|authGuard|"
    r"authMiddleware|tokenRequired|login_required|jwt_required|require_auth|requires_auth|"
    r"auth_required|admin_required|permission_required|roles_required|token_required|"
    r"get_current_user|current_user|current_active_user|verify_token|verify_api_key|"
    r"api_key_auth|bearer_auth)\b",
    re.IGNORECASE,
)

PUBLIC_PATH_RE = re.compile(
    r"(?:^|/)(?:login|signin|sign-in|logout|signout|sign-out|register|signup|sign-up|"
    r"health|healthz|live|livez|ready|readyz|ping|status|metrics|version|info|"
    r"callback|webhooks?|oauth|sso|oidc|saml|public|assets|static|favicon|"
    r"forgot|reset-password|verify-email|confirm|csrf|swagger|docs|redoc|openapi|"
    r"well-known|manifest|robots\.txt|sitemap|invite|accept-invite|refresh|token)(?:/|$|\?|:)",
    re.IGNORECASE,
)

# Express / Fastify route declarations: router.get('/path', mw1, handler)
JS_ROUTER_USE_AUTH_RE = re.compile(
    r"\b(?:router|app)\.use\s*\([^;\n]*" + AUTH_TOKEN_RE.pattern,
    re.IGNORECASE,
)
JS_ROUTE_CALL_RE = re.compile(
    r"\b(?:router|app)\.(get|post|put|patch|delete)\s*\(\s*['\"`]([^'\"`]+)['\"`]\s*,",
    re.IGNORECASE,
)

# JWT & Auth-Crypto rules (JS/TS)
JS_JWT_DECODE_RE = re.compile(r"\b(?:jwt\.decode|decodeJwt|jsonwebtoken\.decode)\s*\(")
JS_JWT_VERIFY_RE = re.compile(r"\b(?:jwt\.verify|jwtVerify|jsonwebtoken\.verify|verifyJwt)\s*\(")
JS_JWT_AUTH_DECISION_RE = re.compile(
    r"(?:req\.user\s*=|\.(?:role|roles|admin|isAdmin|is_admin|groups|permissions|scope)\b|"
    r"role\s*===?\s*['\"]admin['\"]|promote|grantAdmin)"
)
JS_JWT_NONE_ALG_RE = re.compile(r"algorithms\s*:\s*\[[^\]]*['\"]none['\"]", re.IGNORECASE)
JS_JWT_MIXED_ALG_RE = re.compile(
    r"algorithms\s*:\s*\[(?=[^\]]*['\"]HS(?:256|384|512)['\"])(?=[^\]]*['\"](?:RS|ES|PS)(?:256|384|512)['\"])[^\]]*\]"
)
JS_JWT_FALLBACK_SECRET_RE = re.compile(
    r"(?:JWT_SECRET|JWT_KEY|TOKEN_SECRET|SESSION_SECRET|AUTH_SECRET)\s*(?:\|\||\?\?)\s*['\"][^'\"]{3,}['\"]"
    r"|(?:jwt\.(?:sign|verify))\s*\([^;\n]*(?:process\.env\.[A-Z0-9_]+\s*(?:\|\||\?\?)\s*['\"][^'\"]{3,}['\"])"
)

# CORS credential reflection (JS/TS)
JS_CORS_ORIGIN_CRED_RE = re.compile(
    r"cors\s*\(\s*\{[^}]{0,300}(?:origin\s*:\s*(?:true|['\"]\*['\"])[^}]{0,200}credentials\s*:\s*true"
    r"|credentials\s*:\s*true[^}]{0,200}origin\s*:\s*(?:true|['\"]\*['\"]))",
    re.DOTALL,
)
JS_CORS_HEADER_REFLECT_RE = re.compile(
    r"Access-Control-Allow-Origin['\"]\s*,\s*(?:req\.headers\.origin|req\.get\s*\(\s*['\"]origin['\"]\s*\)|['\"]\*['\"])",
    re.IGNORECASE,
)
JS_CORS_CREDS_HEADER_RE = re.compile(
    r"Access-Control-Allow-Credentials['\"]\s*,\s*(?:['\"]true['\"]|true)",
    re.IGNORECASE,
)

# Upload & File-Serve Hardening Drift (JS/TS)
JS_MULTER_RE = re.compile(r"\bmulter\s*\(")
JS_UNANCHORED_IMG_RE = re.compile(r"/([^/\n]*?(?:jpeg|jpg|png|gif|webp)[^/\n]*?)/[a-z]*")
JS_DANGEROUS_UPLOAD_RE = re.compile(
    r"(?:fileFilter|allowedTypes|allowedExtensions|MIME_TYPES)[^\n]{0,200}(?:image/svg\+xml|text/html|\bsvg\b|\bhtml\b)",
    re.IGNORECASE,
)
JS_MAGIC_BYTE_GUARD_RE = re.compile(
    r"\b(?:isAllowedImageBuffer|getImageExtension|fileTypeFromBuffer|file-type|fromBuffer|sharp\s*\(|magic|startsWith\s*\(\s*b\s*,|0xff\s*,\s*0xd8)\b"
)
JS_SENDFILE_RE = re.compile(r"\bres\.sendFile\s*\(([^)]+)\)")
JS_NOSNIFF_RE = re.compile(r"X-Content-Type-Options|nosniff|uploadsStaticOptions|uploadsSecurityHeaders|helmet\s*\(", re.IGNORECASE)
JS_STRONG_PATH_GUARD_RE = re.compile(r"\b(?:isSafePathSegment|path\.basename|path\.resolve)\b")

# JS/TS Archive slip, deprecated sandbox escapes, unsafe deserialization, static SSTI
JS_ARCHIVE_SLIP_RE = re.compile(
    r"\.extractAllTo(?:Async)?\s*\(|\bunzipper\.Extract\s*\(|\btar\.(?:x|extract)\s*\("
)
JS_ARCHIVE_GUARD_RE = re.compile(r"preservePaths\s*:\s*false|\.\.|startsWith|path\.resolve")
JS_VM2_RE = re.compile(r"""(?:require\s*\(\s*['"]vm2['"]\s*\)|from\s+['"]vm2['"])""")
JS_NODE_SERIALIZE_RE = re.compile(r"""\b(?:node-serialize|serialize\.unserialize)\b""")
JS_UNSAFE_YAML_RE = re.compile(r"\b(?:DEFAULT_FULL_SCHEMA|jsyaml\.load\s*\([^)]*schema\s*:\s*\w*FULL)\b")
JS_STATIC_SSTI_RE = re.compile(
    r"\b(?:ejs\.render|pug\.render|nunjucks\.renderString|handlebars\.compile)\s*\(\s*(?!['\"`])[A-Za-z_$][A-Za-z0-9_$.]*"
)

# Bearer token forwarding to unvalidated dynamic URL (SSRF + credential leak)
JS_BEARER_FETCH_RE = re.compile(
    r"\b(?:fetch|axios(?:\.(?:get|post|put|patch|delete|request))?)\s*\(\s*([A-Za-z_$][A-Za-z0-9_$.]*)\s*,\s*\{[^}]{0,350}Authorization['\"]?\s*:\s*(?:`Bearer\s+\$\{|['\"]Bearer\s+['\"]\s*\+)",
    re.DOTALL,
)
JS_URL_HOST_GUARD_RE = re.compile(
    r"\b(?:new\s+URL\s*\(|\.hostname\b|\.origin\b|outboundUrlPolicy|createGuardedDispatcher|ALLOWED_HOSTS|allowedHosts|isAllowedUrl|validateUrl)\b"
)

# Client-bundle secret exposure (NEXT_PUBLIC_ / VITE_ / REACT_APP_)
CLIENT_SECRET_ENV_RE = re.compile(
    r"\b(?:NEXT_PUBLIC|VITE|REACT_APP)_[A-Z0-9_]*(?:SECRET|PRIVATE_KEY|SERVICE_ROLE|API_SECRET|DB_PASSWORD|TOKEN_SECRET|ADMIN_KEY|SIGNING_KEY)[A-Z0-9_]*\b"
)

# Unconditional GraphQL introspection / playground enabled
GRAPHQL_INTROSPECT_RE = re.compile(
    r"\b(?:introspection|playground|graphiql)\s*:\s*true\b"
)
GRAPHQL_ENV_GUARD_RE = re.compile(r"NODE_ENV|IS_DEV|DEBUG|development|production", re.IGNORECASE)

# Next.js App Router API routes (cross-file mutating route auth-outlier detection)
NEXT_MUTATING_EXPORT_RE = re.compile(r"\bexport\s+(?:async\s+)?function\s+(POST|PUT|PATCH|DELETE)\b|\bexport\s+const\s+(POST|PUT|PATCH|DELETE)\s*=")
NEXT_AUTH_CALL_RE = re.compile(
    r"\b(?:getSession|getServerSession|getSessionUser|currentUser|auth\s*\(|"
    r"requireAuth|requireAdmin|requireTemplateAdmin|verifyToken|verifyJwt|"
    r"authenticate|checkAuth|withAuth|validateSession|verifyWebhook|verifySignature|"
    r"CRON_SECRET|x-api-key|authorization)\b",
    re.IGNORECASE,
)

# Go web/auth rules (Gin, Echo, Chi, Gorilla Mux)
GO_ROUTER_USE_AUTH_RE = re.compile(r"\.(?:Use|Group)\s*\([^;\n]*" + AUTH_TOKEN_RE.pattern, re.IGNORECASE)
GO_ROUTE_CALL_RE = re.compile(
    r"(?:(\.\s*With\s*\([^)]+\)\s*))?\.\s*(GET|POST|PUT|PATCH|DELETE|Get|Post|Put|Patch|Delete|HandleFunc)\s*\(\s*\"([^\"]+)\"\s*,\s*([^\n]+)"
)
GO_JWT_UNVERIFIED_RE = re.compile(r"\bParseUnverified\s*\(")
GO_JWT_VERIFIED_RE = re.compile(r"\b(?:jwt\.Parse|ParseWithClaims)\s*\(")
GO_CORS_WILD_RE = re.compile(r"AllowAllOrigins\s*:\s*true|AllowOrigins\s*:\s*\[\]string\s*\{\s*\"\*\"\s*\}")
GO_CORS_CRED_RE = re.compile(r"AllowCredentials\s*:\s*true")
GO_WEB_HINTS = ("HandleFunc", ".GET(", ".POST(", ".PUT(", ".DELETE(", ".Get(", ".Post(", ".Put(", ".Delete(", "ParseUnverified", "AllowCredentials")

# PHP web/auth rules (Laravel, Symfony, extract())
PHP_LARAVEL_GROUP_AUTH_RE = re.compile(r"Route::middleware\s*\([^)]*(?:auth|sanctum|jwt|admin|verified|can:)", re.IGNORECASE)
PHP_LARAVEL_ROUTE_RE = re.compile(r"Route::(get|post|put|patch|delete)\s*\(\s*['\"]([^'\"]+)['\"]([^\n;]*)", re.IGNORECASE)
PHP_SYMFONY_CLASS_GRANT_RE = re.compile(r"#\[IsGranted\b[^\]]*\][\s\S]{0,200}\bclass\s+[A-Za-z_]", re.IGNORECASE)
PHP_SYMFONY_ROUTE_RE = re.compile(r"#\[Route\s*\(\s*['\"]([^'\"]+)['\"]")
PHP_SYMFONY_GRANT_RE = re.compile(r"#\[IsGranted\b")
PHP_EXTRACT_SUPERGLOBAL_RE = re.compile(r"\bextract\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)\b(?![^)]*EXTR_SKIP)")
PHP_LARAVEL_RAW_SQL_RE = re.compile(r"\b(?:DB::raw|whereRaw|orWhereRaw|orderByRaw|selectRaw|havingRaw)\s*\(\s*\"[^\"]*\$[A-Za-z_]")
PHP_WEB_HINTS = ("Route::", "#[Route", "extract(", "DB::raw", "whereRaw", "orderByRaw", "selectRaw", "havingRaw")

# Fast C-level prefilters
JS_WEB_HINTS = (
    "router.", "app.", "jwt", "decodeJwt", "JWT_SECRET", "SESSION_SECRET", "TOKEN_SECRET",
    "AUTH_SECRET", "cors(", "Access-Control-Allow-", "multer", "sendFile", "extractAllTo",
    "unzipper", "tar.", "vm2", "node-serialize", "unserialize", "DEFAULT_FULL_SCHEMA",
    "ejs.render", "pug.render", "nunjucks.renderString", "handlebars.compile",
    "Authorization", "NEXT_PUBLIC_", "VITE_", "REACT_APP_",
    "introspection", "playground", "graphiql",
)

PY_ROUTE_DECORATORS = {"get", "post", "put", "patch", "delete", "route", "api_route"}
PY_SECRET_NAMES = ("JWT_SECRET", "JWT_KEY", "SECRET_KEY", "TOKEN_SECRET", "AUTH_SECRET", "SESSION_SECRET")


def _make(rule, rel_path, lineno, code, cause, fix):
    cwe, vector, score = rule_metadata(rule)
    return StaticFinding(rule, cwe, vector, rel_path, lineno, code.strip()[:160], score, cause, fix)


def _line_at(text, pos):
    return text.count("\n", 0, pos) + 1


def _extract_balanced_call(text, open_paren_pos, max_chars=500):
    depth = 0
    in_str = None
    end = min(len(text), open_paren_pos + max_chars)
    for i in range(open_paren_pos, end):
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
                return text[open_paren_pos:i + 1]
    return text[open_paren_pos:end]


def _scan_js_web_file(rel_path, text, findings):
    # Skip frontend/UI components when checking server-side route/auth/CORS/upload rules
    norm = "/" + rel_path.replace("\\", "/").lower()
    is_frontend = any(
        tok in norm
        for tok in ("/frontend/", "/client/", "/web/static/", "/components/", "/pages/", "/public/", "/mobile/")
    )
    if not any(h in text for h in JS_WEB_HINTS):
        return

    lines = None

    def get_line(lineno):
        nonlocal lines
        if lines is None:
            lines = text.splitlines()
        return lines[lineno - 1] if 1 <= lineno <= len(lines) else ""

    # 1. Express/Fastify route auth-consistency outlier check
    if not is_frontend and not JS_ROUTER_USE_AUTH_RE.search(text):
        routes = []
        for m in JS_ROUTE_CALL_RE.finditer(text):
            method = m.group(1).upper()
            path = m.group(2)
            paren_pos = text.find("(", m.start())
            call_src = _extract_balanced_call(text, paren_pos, max_chars=400)
            # Only inspect middleware arguments before the handler arrow/function body
            head = call_src.split("=>", 1)[0].split("function", 1)[0]
            has_auth = bool(AUTH_TOKEN_RE.search(head))
            routes.append((_line_at(text, m.start()), method, path, has_auth))

        non_public = [(ln, mth, p, ok) for ln, mth, p, ok in routes if not PUBLIC_PATH_RE.search(p)]
        if len(non_public) >= 3:
            authed = sum(1 for _, _, _, ok in non_public if ok)
            if authed >= 2 and (authed / len(non_public)) >= 0.75:
                for lineno, method, path, has_auth in non_public:
                    if not has_auth:
                        findings.append(_make(
                            "missing-auth-middleware",
                            rel_path,
                            lineno,
                            get_line(lineno),
                            f"Route {method} '{path}' omits auth middleware while {authed}/{len(non_public)} sibling routes in this router enforce auth",
                            "Add the router's authentication/authorization middleware or explicitly document why this endpoint is public",
                        ))

    # 2. JWT verification & algorithm flaws
    if "jwt" in text.lower() or "decodeJwt" in text:
        if JS_JWT_DECODE_RE.search(text) and not JS_JWT_VERIFY_RE.search(text):
            for m in JS_JWT_DECODE_RE.finditer(text):
                ln = _line_at(text, m.start())
                local_window = "\n".join(get_line(i) for i in range(max(1, ln - 1), ln + 13))
                if JS_JWT_AUTH_DECISION_RE.search(local_window):
                    findings.append(_make(
                        "jwt-no-verify",
                        rel_path,
                        ln,
                        get_line(ln),
                        "Unverified JWT decode (jwt.decode / decodeJwt) used directly in role/auth decision with no jwt.verify() in file",
                        "Verify token signatures with jwt.verify() / jwtVerify() and an explicit algorithms allowlist before trusting claims",
                    ))
                    break
        for m in JS_JWT_NONE_ALG_RE.finditer(text):
            ln = _line_at(text, m.start())
            findings.append(_make(
                "jwt-alg-confusion",
                rel_path,
                ln,
                get_line(ln),
                "JWT verification permits 'none' algorithm (signature bypass)",
                "Remove 'none' from the allowed algorithms array and pin a single expected signing algorithm",
            ))
        for m in JS_JWT_MIXED_ALG_RE.finditer(text):
            ln = _line_at(text, m.start())
            findings.append(_make(
                "jwt-alg-confusion",
                rel_path,
                ln,
                get_line(ln),
                "JWT algorithms allowlist mixes symmetric (HS*) and asymmetric (RS*/ES*) algorithms (algorithm confusion risk)",
                "Restrict JWT verification to a single algorithm family matching your key type",
            ))

    for m in JS_JWT_FALLBACK_SECRET_RE.finditer(text):
        ln = _line_at(text, m.start())
        findings.append(_make(
            "jwt-weak-secret",
            rel_path,
            ln,
            get_line(ln),
            "Hardcoded fallback secret used for JWT/session signing when environment variable is unset",
            "Fail fast on startup if the signing secret env var is missing instead of falling back to a hardcoded literal",
        ))

    # 3. CORS credential reflection / wildcard with credentials
    if not is_frontend:
        for m in JS_CORS_ORIGIN_CRED_RE.finditer(text):
            ln = _line_at(text, m.start())
            findings.append(_make(
                "cors-credentials-wildcard",
                rel_path,
                ln,
                get_line(ln),
                "CORS enables credentials: true with wildcard/reflected origin (cross-origin credentialed data theft)",
                "Configure an explicit allowlist of trusted origins whenever credentials: true is enabled",
            ))
        if JS_CORS_CREDS_HEADER_RE.search(text):
            for m in JS_CORS_HEADER_REFLECT_RE.finditer(text):
                ln = _line_at(text, m.start())
                findings.append(_make(
                    "cors-credentials-wildcard",
                    rel_path,
                    ln,
                    get_line(ln),
                    "Access-Control-Allow-Origin reflects req.headers.origin or '*' alongside Access-Control-Allow-Credentials: true",
                    "Validate the Origin header against an explicit allowlist before setting Access-Control-Allow-Origin with credentials",
                ))

    # 4. Upload & file-serve hardening drift (multer + res.sendFile)
    if not is_frontend and JS_MULTER_RE.search(text):
        has_magic = bool(JS_MAGIC_BYTE_GUARD_RE.search(text))
        if not has_magic and "fileFilter" in text:
            for m in JS_UNANCHORED_IMG_RE.finditer(text):
                pat = m.group(1)
                if not (pat.startswith("^") and pat.endswith("$")):
                    ln = _line_at(text, m.start())
                    findings.append(_make(
                        "unsafe-file-upload",
                        rel_path,
                        ln,
                        get_line(ln),
                        "Multer fileFilter uses an unanchored extension regex without magic-byte verification (allows spoofed uploads)",
                        "Anchor extension checks (e.g. /^\\.(?:jpe?g|png|gif|webp)$/) and verify real file magic bytes before persisting",
                    ))
                    break
        for m in JS_DANGEROUS_UPLOAD_RE.finditer(text):
            ln = _line_at(text, m.start())
            findings.append(_make(
                "unsafe-file-upload",
                rel_path,
                ln,
                get_line(ln),
                "File upload filter permits active scriptable content types (SVG/HTML) (stored XSS risk)",
                "Reject SVG/HTML uploads or serve stored uploads from a separate sandbox domain with Content-Disposition: attachment and nosniff",
            ))

    if not is_frontend and "sendFile" in text and not JS_NOSNIFF_RE.search(text):
        if "includes('..')" in text or 'includes("..")' in text or "upload" in text.lower() or "avatar" in text.lower():
            for m in JS_SENDFILE_RE.finditer(text):
                arg = m.group(1)
                if "headers" in arg or "Options" in arg:
                    continue
                weak_guard = ("includes('..')" in text or 'includes("..")' in text) and not JS_STRONG_PATH_GUARD_RE.search(text)
                ln = _line_at(text, m.start())
                detail = (
                    "res.sendFile() serves uploaded file with only a weak '..' check and no X-Content-Type-Options: nosniff header"
                    if weak_guard
                    else "res.sendFile() serves user/uploaded file without X-Content-Type-Options: nosniff or Content-Disposition hardening"
                )
                findings.append(_make(
                    "unsafe-file-upload",
                    rel_path,
                    ln,
                    get_line(ln),
                    detail,
                    "Validate path containment with path.resolve() + startsWith(baseDir + path.sep) and set X-Content-Type-Options: nosniff",
                ))

    # 5. JS/TS archive extraction (Zip/Tar Slip), deprecated vm2 sandbox, node-serialize, unsafe YAML, static SSTI
    if not is_frontend:
        if JS_ARCHIVE_SLIP_RE.search(text) and not JS_ARCHIVE_GUARD_RE.search(text):
            for m in JS_ARCHIVE_SLIP_RE.finditer(text):
                ln = _line_at(text, m.start())
                findings.append(_make(
                    "archive-extractall",
                    rel_path,
                    ln,
                    get_line(ln),
                    "Archive extraction without path traversal guard (Zip Slip / Tar Slip risk)",
                    "Validate every extracted entry resolves inside the destination directory (and disable preservePaths for tar)",
                ))
        for m in JS_VM2_RE.finditer(text):
            ln = _line_at(text, m.start())
            findings.append(_make(
                "code-exec",
                rel_path,
                ln,
                get_line(ln),
                "Deprecated 'vm2' sandbox imported (multiple critical sandbox-escape RCE CVEs)",
                "Replace vm2 with isolated-vm or OS-level container/process sandboxing",
            ))
        for m in JS_NODE_SERIALIZE_RE.finditer(text):
            ln = _line_at(text, m.start())
            findings.append(_make(
                "unsafe-deserialize",
                rel_path,
                ln,
                get_line(ln),
                "node-serialize unserialize() executes arbitrary JS IIFEs during deserialization (RCE)",
                "Replace node-serialize with JSON.parse() and explicit schema validation",
            ))
        for m in JS_UNSAFE_YAML_RE.finditer(text):
            ln = _line_at(text, m.start())
            findings.append(_make(
                "unsafe-yaml",
                rel_path,
                ln,
                get_line(ln),
                "js-yaml configured with unsafe/full schema that can instantiate executable JS functions",
                "Use js-yaml v4+ default safe schema (JSON_SCHEMA / DEFAULT_SCHEMA) without function tags",
            ))
        for m in JS_STATIC_SSTI_RE.finditer(text):
            ln = _line_at(text, m.start())
            prev_ctx = "\n".join(get_line(i) for i in range(max(1, ln - 3), ln + 1))
            if "handlebars.compile" in m.group(0) and ("readFile" in prev_ctx or "readFileSync" in prev_ctx or "readFileAsString" in prev_ctx):
                continue
            findings.append(_make(
                "ssti-template",
                rel_path,
                ln,
                get_line(ln),
                "Dynamic template string passed to JS template renderer (verify SSTI protection)",
                "Render static template files and pass untrusted data only as template context variables",
            ))

        # 6. Bearer token forwarded to unvalidated dynamic URL (SSRF + credential exfiltration)
        if "Authorization" in text and "Bearer" in text and not JS_URL_HOST_GUARD_RE.search(text):
            for m in JS_BEARER_FETCH_RE.finditer(text):
                url_var = m.group(1)
                # Ignore uppercase constant URLs like OPENAI_API_URL
                if url_var.isupper():
                    continue
                # Ignore variables directly initialized from a hardcoded literal or uppercase API base constant
                if re.search(rf"\b(?:const|let|var)\s+{re.escape(url_var)}\s*=\s*(?:['\"]https?://|`\$\{{[A-Z0-9_]+\}})", text):
                    continue
                ln = _line_at(text, m.start())
                findings.append(_make(
                    "ssrf-token-leak",
                    rel_path,
                    ln,
                    get_line(ln),
                    f"Authorization Bearer token forwarded to unvalidated dynamic URL '{url_var}' (SSRF + credential leak risk)",
                    "Validate URL with new URL(), require https:, disable/re-validate redirects, and pin hostname to an explicit allowlist before attaching Bearer tokens",
                ))

        # 7. Unconditional GraphQL introspection / playground enabled
        if "introspection" in text or "playground" in text or "graphiql" in text:
            for m in GRAPHQL_INTROSPECT_RE.finditer(text):
                ln = _line_at(text, m.start())
                ctx = "\n".join(get_line(i) for i in range(max(1, ln - 2), ln + 3))
                if not GRAPHQL_ENV_GUARD_RE.search(ctx):
                    findings.append(_make(
                        "graphql-misconfig",
                        rel_path,
                        ln,
                        get_line(ln),
                        "GraphQL introspection/playground unconditionally enabled (schema exposure in production)",
                        "Gate introspection/playground behind an environment check (e.g. process.env.NODE_ENV !== 'production')",
                    ))

    # 8. Client-bundle secret exposure (NEXT_PUBLIC_ / VITE_ / REACT_APP_) — applies to all JS/TS files
    if "NEXT_PUBLIC_" in text or "VITE_" in text or "REACT_APP_" in text:
        for m in CLIENT_SECRET_ENV_RE.finditer(text):
            ln = _line_at(text, m.start())
            findings.append(_make(
                "client-secret-leak",
                rel_path,
                ln,
                get_line(ln),
                f"Sensitive env var '{m.group(0)}' uses a public client-bundle prefix (leaks secret to every browser visitor)",
                "Remove the NEXT_PUBLIC_/VITE_/REACT_APP_ prefix so the secret stays strictly server-side",
            ))


def _py_call_name(node):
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


def _py_kw(node, name):
    for kw in node.keywords:
        if kw.arg == name:
            return kw.value
    return None


def _py_is_const_bool(expr, expected):
    return isinstance(expr, ast.Constant) and expr.value is expected


def _py_node_has_auth_token(node):
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name) and AUTH_TOKEN_RE.search(sub.id):
            return True
        if isinstance(sub, ast.Attribute) and AUTH_TOKEN_RE.search(sub.attr):
            return True
    return False


def _scan_py_web_tree(rel_path, lines, tree, findings):
    def get_line(lineno):
        return lines[lineno - 1] if 1 <= lineno <= len(lines) else ""

    # Check if module creates an APIRouter with router-level auth dependencies
    router_has_auth = False
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and _py_call_name(node).endswith("APIRouter"):
            deps = _py_kw(node, "dependencies")
            if deps is not None and _py_node_has_auth_token(deps):
                router_has_auth = True
                break

    # 1. FastAPI / Flask route auth-consistency outlier detection
    routes = []
    if not router_has_auth:
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            route_info = None
            has_auth = False
            for dec in node.decorator_list:
                if isinstance(dec, ast.Call):
                    dname = _py_call_name(dec)
                    tail = dname.rsplit(".", 1)[-1]
                    if tail in PY_ROUTE_DECORATORS and dec.args and isinstance(dec.args[0], ast.Constant) and isinstance(dec.args[0].value, str):
                        route_info = (node.lineno, tail.upper(), dec.args[0].value)
                        deps = _py_kw(dec, "dependencies")
                        if deps is not None and _py_node_has_auth_token(deps):
                            has_auth = True
                    elif _py_node_has_auth_token(dec):
                        has_auth = True
                elif _py_node_has_auth_token(dec):
                    has_auth = True
            if route_info is None:
                continue
            # Check FastAPI Depends(...) / Security(...) in defaults or Annotated[...]
            if not has_auth:
                for sub in ast.walk(node.args):
                    if isinstance(sub, ast.Call) and _py_call_name(sub).rsplit(".", 1)[-1] in ("Depends", "Security"):
                        if _py_node_has_auth_token(sub):
                            has_auth = True
                            break
            routes.append((*route_info, has_auth))

        non_public = [(ln, mth, p, ok) for ln, mth, p, ok in routes if not PUBLIC_PATH_RE.search(p)]
        if len(non_public) >= 3:
            authed = sum(1 for _, _, _, ok in non_public if ok)
            if authed >= 2 and (authed / len(non_public)) >= 0.75:
                for lineno, method, path, has_auth in non_public:
                    if not has_auth:
                        findings.append(_make(
                            "missing-auth-middleware",
                            rel_path,
                            lineno,
                            get_line(lineno),
                            f"Route {method} '{path}' omits auth decorator/Depends while {authed}/{len(non_public)} sibling routes enforce auth",
                            "Add the router's authentication dependency/decorator or explicitly mark why this route is public",
                        ))

    # 2. Python JWT alg-confusion, hardcoded fallback secrets, CORS wildcard+credentials, unsafe uploads
    django_cors_all = False
    django_cors_creds = False
    django_cors_line = 0

    for node in ast.walk(tree):
        # Django settings CORS_ALLOW_ALL_ORIGINS = True + CORS_ALLOW_CREDENTIALS = True
        if isinstance(node, ast.Assign):
            for tgt in node.targets:
                if isinstance(tgt, ast.Name):
                    if tgt.id in ("CORS_ALLOW_ALL_ORIGINS", "CORS_ORIGIN_ALLOW_ALL") and _py_is_const_bool(node.value, True):
                        django_cors_all = True
                        django_cors_line = node.lineno
                    elif tgt.id == "CORS_ALLOW_CREDENTIALS" and _py_is_const_bool(node.value, True):
                        django_cors_creds = True

            # Hardcoded fallback secret: os.getenv("JWT_SECRET", "changeme") or os.environ.get("SECRET_KEY") or "dev"
            if isinstance(node.value, ast.BoolOp) and isinstance(node.value.op, ast.Or) and len(node.value.values) >= 2:
                first, second = node.value.values[0], node.value.values[-1]
                if isinstance(second, ast.Constant) and isinstance(second.value, str) and len(second.value) >= 3:
                    if isinstance(first, ast.Call) and _py_call_name(first) in ("os.getenv", "os.environ.get") and first.args:
                        if isinstance(first.args[0], ast.Constant) and isinstance(first.args[0].value, str):
                            if any(tok in first.args[0].value.upper() for tok in PY_SECRET_NAMES):
                                findings.append(_make(
                                    "jwt-weak-secret",
                                    rel_path,
                                    node.lineno,
                                    get_line(node.lineno),
                                    f"Hardcoded fallback secret used when {first.args[0].value} env var is unset",
                                    "Fail fast if the signing secret env var is missing instead of falling back to a hardcoded default",
                                ))

        if not isinstance(node, ast.Call):
            continue
        cname = _py_call_name(node)

        # os.getenv("JWT_SECRET", "default-secret")
        if cname in ("os.getenv", "os.environ.get") and len(node.args) >= 2:
            if (
                isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str)
                and isinstance(node.args[1], ast.Constant) and isinstance(node.args[1].value, str)
                and len(node.args[1].value) >= 3
                and any(tok in node.args[0].value.upper() for tok in PY_SECRET_NAMES)
            ):
                findings.append(_make(
                    "jwt-weak-secret",
                    rel_path,
                    node.lineno,
                    get_line(node.lineno),
                    f"Hardcoded fallback secret in {cname}({node.args[0].value!r}, ...) weakens JWT/session signing",
                    "Require the secret environment variable to be explicitly set with high entropy instead of a hardcoded default",
                ))

        # jwt.decode(..., algorithms=["none"]) or mixed HS* + RS*/ES*
        if cname == "jwt.decode":
            algs = _py_kw(node, "algorithms")
            if isinstance(algs, (ast.List, ast.Tuple, ast.Set)):
                vals = [e.value for e in algs.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)]
                low_vals = [v.lower() for v in vals]
                has_hs = any(v.upper().startswith("HS") for v in vals)
                has_asym = any(v.upper().startswith(("RS", "ES", "PS")) for v in vals)
                if "none" in low_vals:
                    findings.append(_make(
                        "jwt-alg-confusion",
                        rel_path,
                        node.lineno,
                        get_line(node.lineno),
                        "jwt.decode() permits 'none' algorithm (unsigned token bypass)",
                        "Remove 'none' from algorithms and specify a single expected signing algorithm",
                    ))
                elif has_hs and has_asym:
                    findings.append(_make(
                        "jwt-alg-confusion",
                        rel_path,
                        node.lineno,
                        get_line(node.lineno),
                        "jwt.decode() mixes symmetric (HS*) and asymmetric (RS*/ES*) algorithms (algorithm confusion risk)",
                        "Restrict algorithms to one family matching the verification key type",
                    ))

        # FastAPI / Starlette CORSMiddleware(allow_origins=["*"], allow_credentials=True)
        if cname.endswith("add_middleware") or cname.endswith("CORSMiddleware"):
            is_cors = cname.endswith("CORSMiddleware") or (
                node.args and any(
                    isinstance(sub, ast.Name) and sub.id == "CORSMiddleware"
                    for sub in ast.walk(node.args[0])
                )
            )
            if is_cors and _py_is_const_bool(_py_kw(node, "allow_credentials"), True):
                origins = _py_kw(node, "allow_origins")
                has_wild = isinstance(origins, (ast.List, ast.Tuple)) and any(
                    isinstance(e, ast.Constant) and e.value == "*" for e in origins.elts
                )
                origin_regex = _py_kw(node, "allow_origin_regex")
                wild_regex = isinstance(origin_regex, ast.Constant) and origin_regex.value in (".*", "^.*$", "https?://.*")
                if has_wild or wild_regex:
                    findings.append(_make(
                        "cors-credentials-wildcard",
                        rel_path,
                        node.lineno,
                        get_line(node.lineno),
                        "CORSMiddleware combines allow_credentials=True with wildcard origin (cross-origin credential exposure)",
                        "Specify an explicit list of trusted frontend origins when allow_credentials=True",
                    ))

        # Flask / FastAPI direct unsanitized upload filename save: file.save(os.path.join(..., file.filename))
        if cname.endswith(".save") and node.args:
            arg_src = ast.dump(node.args[0])
            if "attr='filename'" in arg_src and "secure_filename" not in arg_src and "basename" not in arg_src:
                findings.append(_make(
                    "unsafe-file-upload",
                    rel_path,
                    node.lineno,
                    get_line(node.lineno),
                    "Uploaded file saved using raw client-supplied .filename without secure_filename()/basename() sanitization",
                    "Generate a random UUID filename or sanitize with werkzeug.utils.secure_filename() and verify path containment",
                ))

    if django_cors_all and django_cors_creds:
        findings.append(_make(
            "cors-credentials-wildcard",
            rel_path,
            django_cors_line,
            get_line(django_cors_line),
            "Django enables CORS_ALLOW_ALL_ORIGINS=True together with CORS_ALLOW_CREDENTIALS=True",
            "Replace CORS_ALLOW_ALL_ORIGINS with an explicit CORS_ALLOWED_ORIGINS allowlist",
        ))


def _scan_go_web_file(rel_path, text, findings):
    if not any(h in text for h in GO_WEB_HINTS):
        return
    lines = text.splitlines()

    def get_line(ln):
        return lines[ln - 1] if 1 <= ln <= len(lines) else ""

    # 1. Go router auth-consistency outlier check
    if not GO_ROUTER_USE_AUTH_RE.search(text):
        routes = []
        for m in GO_ROUTE_CALL_RE.finditer(text):
            with_clause, method, path, rest = m.group(1) or "", m.group(2).upper(), m.group(3), m.group(4)
            has_auth = bool(AUTH_TOKEN_RE.search(with_clause) or AUTH_TOKEN_RE.search(rest))
            routes.append((_line_at(text, m.start()), method, path, has_auth))
        non_public = [r for r in routes if not PUBLIC_PATH_RE.search(r[2])]
        if len(non_public) >= 3:
            authed = sum(1 for _, _, _, ok in non_public if ok)
            if authed >= 2 and (authed / len(non_public)) >= 0.75:
                for ln, method, path, has_auth in non_public:
                    if not has_auth:
                        findings.append(_make(
                            "missing-auth-middleware",
                            rel_path,
                            ln,
                            get_line(ln),
                            f"Go route {method} '{path}' omits auth middleware while {authed}/{len(non_public)} sibling routes enforce auth",
                            "Wrap this handler with the router's authentication middleware or document why it is public",
                        ))

    # 2. Go jwt.ParseUnverified without jwt.Parse/ParseWithClaims
    if GO_JWT_UNVERIFIED_RE.search(text) and not GO_JWT_VERIFIED_RE.search(text):
        m = GO_JWT_UNVERIFIED_RE.search(text)
        ln = _line_at(text, m.start())
        local = "\n".join(get_line(i) for i in range(max(1, ln - 1), ln + 13))
        if re.search(r"\b(?:role|admin|user|sub|groups|claims|permission)\b", local, re.IGNORECASE):
            findings.append(_make(
                "jwt-no-verify",
                rel_path,
                ln,
                get_line(ln),
                "Go JWT parsed with ParseUnverified() without cryptographic signature verification",
                "Use jwt.Parse() or jwt.ParseWithClaims() with explicit keyfunc and signing method validation",
            ))

    # 3. Go CORS wildcard + credentials
    if GO_CORS_CRED_RE.search(text):
        m = GO_CORS_WILD_RE.search(text)
        if m:
            ln = _line_at(text, m.start())
            findings.append(_make(
                "cors-credentials-wildcard",
                rel_path,
                ln,
                get_line(ln),
                "Go CORS config enables AllowCredentials: true with wildcard origin '*'",
                "Replace wildcard '*' with an explicit allowlist of trusted origins when AllowCredentials is true",
            ))


def _scan_php_web_file(rel_path, text, findings):
    if not any(h in text for h in PHP_WEB_HINTS):
        return
    lines = text.splitlines()

    def get_line(ln):
        return lines[ln - 1] if 1 <= ln <= len(lines) else ""

    # 1. Laravel route auth-consistency outlier
    if "Route::" in text and not PHP_LARAVEL_GROUP_AUTH_RE.search(text):
        routes = []
        for m in PHP_LARAVEL_ROUTE_RE.finditer(text):
            method, path, tail = m.group(1).upper(), m.group(2), m.group(3)
            has_auth = bool(re.search(r"->middleware\s*\([^)]*(?:auth|sanctum|jwt|admin|verified|can:)", tail, re.IGNORECASE))
            routes.append((_line_at(text, m.start()), method, path, has_auth))
        non_public = [r for r in routes if not PUBLIC_PATH_RE.search(r[2])]
        if len(non_public) >= 3:
            authed = sum(1 for _, _, _, ok in non_public if ok)
            if authed >= 2 and (authed / len(non_public)) >= 0.75:
                for ln, method, path, has_auth in non_public:
                    if not has_auth:
                        findings.append(_make(
                            "missing-auth-middleware",
                            rel_path,
                            ln,
                            get_line(ln),
                            f"Laravel route {method} '{path}' omits auth middleware while {authed}/{len(non_public)} sibling routes enforce auth",
                            "Attach ->middleware('auth') (or move into an authenticated route group)",
                        ))

    # 2. Symfony #[Route] / #[IsGranted] controller auth-consistency outlier
    if "#[Route" in text and not PHP_SYMFONY_CLASS_GRANT_RE.search(text):
        routes = []
        for m in PHP_SYMFONY_ROUTE_RE.finditer(text):
            path = m.group(1)
            ln = _line_at(text, m.start())
            # Skip class-level #[Route('/api/...')] right above `class Foo`
            after = "\n".join(get_line(i) for i in range(ln, min(len(lines) + 1, ln + 5)))
            if re.search(r"^\s*(?:final\s+|abstract\s+)?class\s+", after, re.MULTILINE):
                continue
            # Collect contiguous attribute lines around #[Route] (stopping at function/brace boundaries)
            attr_lines = [get_line(ln)]
            for i in range(ln - 1, max(0, ln - 5), -1):
                s = get_line(i).strip()
                if not s or s.startswith("#["):
                    attr_lines.append(s)
                else:
                    break
            for i in range(ln + 1, min(len(lines) + 1, ln + 5)):
                s = get_line(i).strip()
                if not s or s.startswith("#["):
                    attr_lines.append(s)
                else:
                    break
            has_auth = bool(PHP_SYMFONY_GRANT_RE.search("\n".join(attr_lines)))
            routes.append((ln, "ROUTE", path, has_auth))
        non_public = [r for r in routes if not PUBLIC_PATH_RE.search(r[2])]
        if len(non_public) >= 3:
            authed = sum(1 for _, _, _, ok in non_public if ok)
            if authed >= 2 and (authed / len(non_public)) >= 0.75:
                for ln, method, path, has_auth in non_public:
                    if not has_auth:
                        findings.append(_make(
                            "missing-auth-middleware",
                            rel_path,
                            ln,
                            get_line(ln),
                            f"Symfony route '{path}' omits #[IsGranted] while {authed}/{len(non_public)} sibling actions enforce it",
                            "Add #[IsGranted(...)] on the action or controller class (or explicitly document why it is public)",
                        ))

    # 3. PHP extract($_GET/$_POST/$_REQUEST) variable overwrite
    for m in PHP_EXTRACT_SUPERGLOBAL_RE.finditer(text):
        ln = _line_at(text, m.start())
        findings.append(_make(
            "code-exec",
            rel_path,
            ln,
            get_line(ln),
            "PHP extract() called directly on HTTP superglobal without EXTR_SKIP (arbitrary local variable overwrite)",
            "Access specific validated keys from $_POST/$_GET directly instead of calling extract()",
        ))

    # 4. Laravel DB::raw / whereRaw / orderByRaw / selectRaw variable interpolation
    for m in PHP_LARAVEL_RAW_SQL_RE.finditer(text):
        ln = _line_at(text, m.start())
        findings.append(_make(
            "sql-injection",
            rel_path,
            ln,
            get_line(ln),
            "Laravel raw SQL query method interpolates PHP variable directly into double-quoted SQL string",
            "Use parameter bindings: ->whereRaw('col = ?', [$val]) instead of interpolating variables",
        ))


def _check_nextjs_route_outliers(next_routes, findings):
    # Cross-file Next.js App Router API auth consistency: compare sibling app/api/**/route.{ts,js} files
    non_public = [r for r in next_routes if not PUBLIC_PATH_RE.search(r[0].replace("\\", "/"))]
    if len(non_public) < 3:
        return
    authed = sum(1 for _, _, _, has_auth, _ in non_public if has_auth)
    if authed >= 2 and (authed / len(non_public)) >= 0.75:
        for rel_path, lineno, method, has_auth, code in non_public:
            if not has_auth and method:
                findings.append(_make(
                    "missing-auth-middleware",
                    rel_path,
                    lineno,
                    code,
                    f"Next.js API route ({method}) has no session/auth check while {authed}/{len(non_public)} sibling API routes enforce auth",
                    "Verify the user session and account permissions at the start of this Route Handler or document why it is intentionally public",
                ))


def audit_web_security(repo_path, py_ast_cache=None, file_cache=None):
    repo_path = os.path.abspath(repo_path)
    findings = []
    scanned = 0
    next_routes = []

    def inspect_js(rel_path, text):
        _scan_js_web_file(rel_path, text, findings)
        norm = "/" + rel_path.replace("\\", "/").lower()
        if "/api/" in norm and norm.endswith(("/route.ts", "/route.js")):
            has_auth = bool(NEXT_AUTH_CALL_RE.search(text) or AUTH_TOKEN_RE.search(text))
            mut_m = NEXT_MUTATING_EXPORT_RE.search(text)
            if mut_m:
                method = mut_m.group(1) or mut_m.group(2)
                ln = _line_at(text, mut_m.start())
                code = text.splitlines()[ln - 1] if ln >= 1 else ""
                next_routes.append((rel_path, ln, method, has_auth, code))
            else:
                next_routes.append((rel_path, 1, "", has_auth, ""))

    if py_ast_cache is not None:
        for rel_path, lines, tree in py_ast_cache:
            scanned += 1
            _scan_py_web_tree(rel_path, lines, tree, findings)
    elif file_cache is None:
        for dirpath, dirnames, filenames in os.walk(repo_path):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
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
                _scan_py_web_tree(os.path.relpath(full_path, repo_path), src.splitlines(), tree, findings)

    if file_cache is not None:
        for rel_path, ext, text in file_cache:
            parts = rel_path.replace("\\", "/").split("/")
            base = parts[-1].lower()
            if any(p in SKIP_DIRS or p.startswith(".") for p in parts[:-1]):
                continue
            if ext in JS_EXTS:
                if ".test." in base or ".spec." in base or base.endswith(".d.ts"):
                    continue
                scanned += 1
                inspect_js(rel_path, text)
            elif ext == ".go" and not base.endswith("_test.go"):
                scanned += 1
                _scan_go_web_file(rel_path, text, findings)
            elif ext == ".php":
                scanned += 1
                _scan_php_web_file(rel_path, text, findings)
    else:
        for dirpath, dirnames, filenames in os.walk(repo_path):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
            for filename in sorted(filenames):
                ext = os.path.splitext(filename)[1].lower()
                low = filename.lower()
                is_js = ext in JS_EXTS and ".test." not in low and ".spec." not in low and not low.endswith(".d.ts")
                is_go = ext == ".go" and not low.endswith("_test.go")
                is_php = ext == ".php"
                if not (is_js or is_go or is_php):
                    continue
                full_path = os.path.join(dirpath, filename)
                try:
                    if os.path.getsize(full_path) > MAX_FILE_BYTES:
                        continue
                    with open(full_path, encoding="utf-8", errors="replace") as handle:
                        text = handle.read()
                except OSError:
                    continue
                rel = os.path.relpath(full_path, repo_path)
                scanned += 1
                if is_js:
                    inspect_js(rel, text)
                elif is_go:
                    _scan_go_web_file(rel, text, findings)
                else:
                    _scan_php_web_file(rel, text, findings)

    _check_nextjs_route_outliers(next_routes, findings)

    seen = set()
    unique = []
    for f in findings:
        key = (f.rule, f.file, f.line)
        if key not in seen:
            seen.add(key)
            unique.append(f)

    unique.sort(key=lambda f: (-f.score, f.file, f.line))
    return scanned, unique

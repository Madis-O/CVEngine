#Stealth.py  Hidden, obfuscated, and supply-chain threat detector
# Catches Trojan Source BiDi chars, malicious setup.py/package.json install hooks, GitHub Actions script injection, encoded payloads, and exfil webhooks.
import ast
import base64
import codecs
from collections import namedtuple
import io
import json
import os
import re
import tokenize
import unicodedata

from cvengine.explain import rule_metadata
from cvengine.taint import collect_import_aliases, resolve_call_name

StealthFinding = namedtuple(
    "StealthFinding",
    ["rule", "cwe", "vector", "file", "line", "code", "score", "cause", "fix"],
)

SKIP_DIRS = {
    ".git", ".venv", "venv", "env", "__pycache__", "node_modules",
    "build", "dist", "vendor", "target", "benchmarks", ".tox", ".mypy_cache",
}

CODE_EXTS = {
    ".py", ".pth", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs", ".go", ".php",
    ".java", ".rs", ".rb", ".sh", ".bash", ".zsh", ".ps1", ".yml", ".yaml", ".json",
    ".c", ".h", ".cc", ".cpp", ".hpp", ".cs", ".sol", ".swift", ".kt", ".sql",
}

MAX_FILE_BYTES = 512 * 1024
SCRIPT_HEX_EXTS = {".py", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs", ".php", ".rb", ".sh", ".bash", ".zsh", ".ps1"}

# Trojan Source Unicode BiDi overrides (CVE-2021-42574), zero-width & mixed-script homoglyph spoofing
BIDI_OVERRIDE_RE = re.compile(r"[\u202a-\u202e\u2066-\u2069]")
BIDI_RE = re.compile(r"[\u202a-\u202e\u2066-\u2069\u200e\u200f]")
ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200d\u2060]")
EMOJI_ZWJ_RE = re.compile(
    r"[\U00010000-\U0010ffff\u2600-\u27bf\u0600-\u06ff\u0900-\u0dff][\u200c\u200d]|"
    r"[\u200c\u200d][\U00010000-\U0010ffff\u2600-\u27bf\ufe0f\u0600-\u06ff\u0900-\u0dff]"
)
HOMOGLYPH_IDENT_RE = re.compile(
    r"(?<!\\)(?<!\w)(?:[A-Za-z_]+[\u0370-\u03ff\u0400-\u04ff][\w\u0370-\u03ff\u0400-\u04ff]*|"
    r"[\u0370-\u03ff\u0400-\u04ff]+[A-Za-z_][\w\u0370-\u03ff\u0400-\u04ff]*)"
)
MATH_UNIT_RE = re.compile(r"^[μµΔΩΣΠλθσ][A-Za-z0-9_]{1,2}$")
LOCALE_PATH_HINTS = ("/locales/", "/locale/", "/i18n/", "/translations/", "/l10n/", "-locales/", "_locales/")
HEX_BYTE_RE = re.compile(r"\\x([0-9a-fA-F]{2})")


def _is_locale_path(norm_rel):
    low = "/" + norm_rel.lower()
    if any(h in low for h in LOCALE_PATH_HINTS):
        return True
    base = os.path.basename(low)
    return ".locale." in base or base.startswith("locale_") or base.endswith("_locale.ts") or base.endswith("_locale.js")


def _is_printable_hex_payload(match_text):
    vals = [int(h, 16) for h in HEX_BYTE_RE.findall(match_text)]
    if not vals:
        return False
    printable = sum(1 for b in vals if 32 <= b <= 126 or b in (9, 10, 13))
    return (printable / len(vals)) >= 0.75

# Obfuscation & hidden payload patterns
HEX_ESCAPE_CHAIN = re.compile(r"(?:\\x[0-9a-fA-F]{2}){8,}")
CHR_CHAIN = re.compile(r"(?:chr\(\s*\d+\s*\)\s*(?:\+|,)\s*){5,}")
BASE64_PIPE = re.compile(r"base64\s+(?:-d|--decode)[^\n|]*\|\s*(?:sh|bash|zsh|python|perl|node)\b", re.IGNORECASE)
PS_ENCODED = re.compile(r"\b(?:powershell|pwsh)(?:\.exe)?\s+[^\n]*(?:-e(?:nc(?:odedcommand)?)?\s+[A-Za-z0-9+/=]{20,}|DownloadString|Invoke-Expression|\bIEX\b)", re.IGNORECASE)
EXFIL_WEBHOOK = re.compile(r"https://(?:discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+|hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+|api\.telegram\.org/bot[0-9]+:[A-Za-z0-9_-]+/)")
PY_SUSPICIOUS_IMPORT = re.compile(r"""__import__\(\s*['"](?:os|subprocess|socket|urllib|urllib\.request|http\.client|pty|ctypes)['"]\s*\)""")
JS_SPLIT_EVASION = re.compile(
    r"""(?:\b(?:globalThis|global|window|this)\s*\[\s*['"][A-Za-z_]{1,8}['"]\s*\+\s*['"][A-Za-z_]{1,8}['"]\s*\]|"""
    r"""\brequire\s*\(\s*['"]child_?['"]\s*\+\s*['"]_?process['"]\s*\))"""
)
PEP263_CODING_RE = re.compile(r"coding[:=]\s*([-\w.]+)", re.IGNORECASE)
SAFE_PY_ENCODINGS = {
    "utf-8", "utf8", "utf_8", "utf-8-sig", "ascii", "us-ascii",
    "latin-1", "latin1", "latin_1", "iso-8859-1", "iso8859-1", "iso8859_1",
    "cp1252", "utf-16", "utf-16-le", "utf-16-be", "utf-32",
}
STEALTH_PAYLOAD_HINTS = (
    "\\x", "chr(", "base64", "powershell", "pwsh",
    "discord.com/api/webhooks", "discordapp.com/api/webhooks",
    "hooks.slack.com/services", "api.telegram.org/bot", "__import__(",
    "child_", "globalthis[", "window[", "global[",
)
EXFIL_SOURCE_HINTS = ("os.environ", "process.env.GITHUB_", "process.env.AWS_", "/.ssh/", "/.aws/credentials", "/etc/passwd")

# Malicious npm lifecycle hooks (inline commands + referenced local scripts)
NPM_HOOKS = ("preinstall", "install", "postinstall", "prepare", "preuninstall")
NPM_RISKY_CMD = re.compile(r"(?:\bcurl\b|\bwget\b|\bbase64\b|\bpowershell\b|\bpwsh\b|\bnc\b|\bncat\b|node\s+-e\b|python[3]?\s+-c\b|/dev/tcp/)", re.IGNORECASE)
NPM_SCRIPT_REF = re.compile(r"\b(?:node|python3?|sh|bash)\s+([./A-Za-z0-9_-]+\.(?:js|mjs|cjs|py|sh))\b")
HOOK_SCRIPT_RISKY = re.compile(
    r"(?:https?\s*\.\s*(?:get|request)|fetch\s*\(|axios\.|net\.connect|child_process|os\.system|subprocess\.|"
    r"urllib\.request|requests\.(?:get|post)|process\.env\.GITHUB_|fs\.writeFile(?:Sync)?)"
)

# GuardDog-style two-punch behavioral exfiltration correlation
EXFIL_SOURCE_RE = re.compile(r"(?:os\.environ|process\.env\.GITHUB_|process\.env\.AWS_|/\.ssh/|/\.aws/credentials|/etc/passwd)")
# Credential files only ever show up as string paths, so these get matched on the raw text
EXFIL_CRED_PATH_RE = re.compile(r"(?:/\.ssh/|/\.aws/credentials|/etc/passwd)")
EXFIL_ENCODE_RE = re.compile(r"(?:base64\.b64encode|Buffer\.from\([^)]*\)\.toString\(\s*['\"](?:base64|hex)['\"]|btoa\s*\()")
EXFIL_NETWORK_RE = re.compile(r"(?:requests\.post|urllib\.request\.urlopen|https?\.request|fetch\s*\(|socket\.create_connection|\.connect\s*\()")

# GitHub Actions untrusted expression injection, Pwn Requests, unpinned actions & excessive perms
GHA_UNTRUSTED_EXPR = re.compile(
    r"\$\{\{\s*github\.event\.(?:issue\.(?:title|body)|pull_request\.(?:title|body|head\.(?:ref|label))|"
    r"comment\.body|review\.body|review_comment\.body|discussion\.(?:title|body)|"
    r"commits\[\d+\]\.(?:message|author\.(?:name|email))|head_commit\.message)|"
    r"\$\{\{\s*github\.head_ref\s*\}\}"
)
GHA_PR_TARGET = re.compile(r"\bpull_request_target\b")
GHA_UNTRUSTED_CHECKOUT = re.compile(
    r"ref\s*:\s*['\"]?\$\{\{\s*(?:github\.event\.pull_request\.head\.(?:sha|ref)|github\.head_ref)\s*\}\}"
)
GHA_ENV_INJECT = re.compile(
    r"\$\{\{\s*(?:github\.event\.|github\.head_ref|inputs\.)[^}]+\}\}[^\n]*>>\s*\"?\$\{?GITHUB_(?:ENV|PATH)\}?"
)
GHA_USES_RE = re.compile(r"^(?:-\s+)?uses\s*:\s*['\"]?([A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+)@([^\s'\"#]+)")
GHA_FULL_SHA = re.compile(r"^[0-9a-fA-F]{40}$")
GHA_TRUSTED_OWNERS = {"actions", "github", "dependabot"}
GHA_WRITE_ALL = re.compile(r"^permissions\s*:\s*write-all\b")

SETUP_DANGEROUS_CALLS = {
    "os.system", "os.popen", "subprocess.run", "subprocess.Popen", "subprocess.call",
    "subprocess.check_output", "subprocess.check_call", "eval", "exec",
    "urllib.request.urlopen", "urlopen", "requests.get", "requests.post",
    "socket.socket", "socket.create_connection", "base64.b64decode", "b64decode",
}

PY_AST_STEALTH_HINTS = (
    "importlib", "import_module", "__import__", "eval", "exec", "builtins",
    "getattr", "globals", "__globals__", "__subclasses__", "FunctionType", "marshal",
    "rot_13", "rot13", "attrgetter", "methodcaller", "sys.modules", "modules[", "modules.get",
    "pydoc", "locate", "load_module", "f_builtins", "f_globals", "_getframe",
    "__self__", "decompress", "CDLL", "cdll", "InteractiveInterpreter", "InteractiveConsole",
    "runsource", "runcode", "pty",
)

DANGEROUS_DYNAMIC_MODS = {
    "os", "subprocess", "pty", "shutil", "socket", "ctypes", "builtins",
    "sys", "posix", "nt", "marshal", "pickle", "urllib", "urllib.request",
    "http.client", "code", "runpy", "webbrowser", "commands", "popen2",
}

DANGEROUS_DYNAMIC_ATTRS = {
    "system", "popen", "eval", "exec", "Popen", "run", "call",
    "check_output", "check_call", "__import__", "loads", "load",
    "spawn", "spawnl", "spawnlp", "execv", "execve", "execl",
    "create_subprocess_shell", "__dict__", "__builtins__", "__globals__",
    "modules", "f_builtins", "f_globals",
}

BUILTIN_CFUNC_NAMES = frozenset({
    "len", "print", "abs", "chr", "ord", "open", "id", "min", "max", "sum",
    "repr", "hex", "oct", "bin", "dir", "vars", "type", "iter", "next",
    "map", "zip", "any", "all", "isinstance", "issubclass", "getattr",
    "setattr", "hasattr", "delattr", "callable", "hash", "input", "round",
    "sorted", "pow", "divmod", "compile", "eval", "exec", "globals", "locals",
})

NFKC_IDENT_RE = re.compile(r"[^\x00-\x7f]+")
FIRST_CLASS_DANGEROUS = {"eval", "exec", "__import__"}
BUILTINS_NAMES = {"builtins", "__builtins__"}
MAX_FOLD_LEN = 512


def _fold_str(node, const_env=None, aliases=None, depth=0, const_lists=None):
    """Pure-static constant string folder for detecting obfuscated Python strings."""
    if node is None or depth > 12:
        return None
    if isinstance(node, ast.Constant):
        if isinstance(node.value, str):
            return node.value if len(node.value) <= MAX_FOLD_LEN else None
        if isinstance(node.value, bytes) and len(node.value) <= MAX_FOLD_LEN:
            try:
                return node.value.decode("utf-8", errors="ignore")
            except Exception:
                return None
        return None
    if isinstance(node, ast.Name) and const_env and node.id in const_env:
        return const_env[node.id]
    if isinstance(node, ast.BinOp):
        if isinstance(node.op, ast.Add):
            left = _fold_str(node.left, const_env, aliases, depth + 1, const_lists)
            right = _fold_str(node.right, const_env, aliases, depth + 1, const_lists)
            if left is not None and right is not None and len(left) + len(right) <= MAX_FOLD_LEN:
                return left + right
        elif isinstance(node.op, ast.Mult):
            left = _fold_str(node.left, const_env, aliases, depth + 1, const_lists)
            if left is not None and isinstance(node.right, ast.Constant) and isinstance(node.right.value, int):
                if 0 <= node.right.value <= 64 and len(left) * node.right.value <= MAX_FOLD_LEN:
                    return left * node.right.value
        elif isinstance(node.op, ast.Mod):
            fmt = _fold_str(node.left, const_env, aliases, depth + 1, const_lists)
            if fmt is not None:
                if isinstance(node.right, ast.Tuple):
                    vals = [_fold_str(e, const_env, aliases, depth + 1, const_lists) for e in node.right.elts]
                    if all(v is not None for v in vals):
                        try:
                            out = fmt % tuple(vals)
                            return out if len(out) <= MAX_FOLD_LEN else None
                        except Exception:
                            return None
                else:
                    v = _fold_str(node.right, const_env, aliases, depth + 1, const_lists)
                    if v is not None:
                        try:
                            out = fmt % v
                            return out if len(out) <= MAX_FOLD_LEN else None
                        except Exception:
                            return None
        return None
    if isinstance(node, ast.Subscript):
        base = _fold_str(node.value, const_env, aliases, depth + 1, const_lists)
        if base is None:
            return None
        if isinstance(node.slice, ast.Slice):
            vals = []
            for bound in (node.slice.lower, node.slice.upper, node.slice.step):
                if bound is None:
                    vals.append(None)
                elif isinstance(bound, ast.Constant) and isinstance(bound.value, int):
                    vals.append(bound.value)
                elif isinstance(bound, ast.UnaryOp) and isinstance(bound.op, ast.USub) and isinstance(bound.operand, ast.Constant) and isinstance(bound.operand.value, int):
                    vals.append(-bound.operand.value)
                else:
                    return None
            try:
                return base[slice(*vals)]
            except Exception:
                return None
        idx_val = None
        if isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, int):
            idx_val = node.slice.value
        elif isinstance(node.slice, ast.UnaryOp) and isinstance(node.slice.op, ast.USub) and isinstance(node.slice.operand, ast.Constant) and isinstance(node.slice.operand.value, int):
            idx_val = -node.slice.operand.value
        if idx_val is not None:
            try:
                return base[idx_val]
            except Exception:
                return None
        return None
    if isinstance(node, ast.JoinedStr):
        parts = []
        for v in node.values:
            if isinstance(v, ast.Constant) and isinstance(v.value, str):
                parts.append(v.value)
            elif isinstance(v, ast.FormattedValue):
                fv = _fold_str(v.value, const_env, aliases, depth + 1, const_lists)
                if fv is None:
                    return None
                parts.append(fv)
            else:
                return None
        out = "".join(parts)
        return out if len(out) <= MAX_FOLD_LEN else None
    if isinstance(node, ast.Call):
        raw = _call_name(node)
        name = resolve_call_name(raw, aliases) if aliases else raw
        if raw == "chr" and len(node.args) == 1 and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, int):
            if 0 <= node.args[0].value <= 0x10FFFF:
                return chr(node.args[0].value)
        if raw in ("bytes", "bytearray") and len(node.args) == 1 and isinstance(node.args[0], (ast.List, ast.Tuple)):
            if all(isinstance(e, ast.Constant) and isinstance(e.value, int) and 0 <= e.value <= 255 for e in node.args[0].elts):
                if len(node.args[0].elts) <= MAX_FOLD_LEN:
                    return bytes(e.value for e in node.args[0].elts).decode("utf-8", errors="ignore")
        if isinstance(node.func, ast.Attribute) and node.func.attr == "format":
            fmt = _fold_str(node.func.value, const_env, aliases, depth + 1, const_lists)
            if fmt is not None:
                fargs = [_fold_str(a, const_env, aliases, depth + 1, const_lists) for a in node.args]
                fkwargs = {kw.arg: _fold_str(kw.value, const_env, aliases, depth + 1, const_lists) for kw in node.keywords if kw.arg}
                if all(a is not None for a in fargs) and all(v is not None for v in fkwargs.values()):
                    try:
                        out = fmt.format(*fargs, **fkwargs)
                        return out if len(out) <= MAX_FOLD_LEN else None
                    except Exception:
                        return None
        if isinstance(node.func, ast.Attribute) and node.func.attr == "join" and len(node.args) == 1:
            sep = _fold_str(node.func.value, const_env, aliases, depth + 1, const_lists)
            if sep is not None:
                arg0 = node.args[0]
                if isinstance(arg0, ast.Name) and const_lists and arg0.id in const_lists:
                    out = sep.join(const_lists[arg0.id])
                    return out if len(out) <= MAX_FOLD_LEN else None
                if isinstance(arg0, (ast.List, ast.Tuple)):
                    items = [_fold_str(e, const_env, aliases, depth + 1, const_lists) for e in arg0.elts]
                    if all(i is not None for i in items):
                        out = sep.join(items)
                        return out if len(out) <= MAX_FOLD_LEN else None
                elif isinstance(arg0, ast.Call) and _call_name(arg0) == "reversed" and len(arg0.args) == 1:
                    inner = _fold_str(arg0.args[0], const_env, aliases, depth + 1, const_lists)
                    if inner is not None:
                        return sep.join(reversed(inner))
                elif isinstance(arg0, ast.Call) and _call_name(arg0) == "map" and len(arg0.args) == 2:
                    if isinstance(arg0.args[0], ast.Name) and arg0.args[0].id == "chr" and isinstance(arg0.args[1], (ast.List, ast.Tuple)):
                        if all(isinstance(e, ast.Constant) and isinstance(e.value, int) and 0 <= e.value <= 0x10FFFF for e in arg0.args[1].elts):
                            out = sep.join(chr(e.value) for e in arg0.args[1].elts)
                            return out if len(out) <= MAX_FOLD_LEN else None
                elif isinstance(arg0, (ast.ListComp, ast.GeneratorExp)):
                    if len(arg0.generators) == 1:
                        gen = arg0.generators[0]
                        if isinstance(gen.target, ast.Name) and isinstance(gen.iter, (ast.List, ast.Tuple)):
                            if isinstance(arg0.elt, ast.Call) and _call_name(arg0.elt) == "chr" and len(arg0.elt.args) == 1:
                                if isinstance(arg0.elt.args[0], ast.Name) and arg0.elt.args[0].id == gen.target.id:
                                    if all(isinstance(e, ast.Constant) and isinstance(e.value, int) and 0 <= e.value <= 0x10FFFF for e in gen.iter.elts):
                                        out = sep.join(chr(e.value) for e in gen.iter.elts)
                                        return out if len(out) <= MAX_FOLD_LEN else None
        if isinstance(node.func, ast.Attribute) and node.func.attr == "decode":
            inner = _fold_str(node.func.value, const_env, aliases, depth + 1, const_lists)
            if inner is not None:
                return inner
        if name in ("bytes.fromhex", "bytearray.fromhex") and len(node.args) == 1:
            hx = _fold_str(node.args[0], const_env, aliases, depth + 1, const_lists)
            if hx is not None:
                try:
                    return bytes.fromhex(hx).decode("utf-8", errors="ignore")
                except Exception:
                    return None
        if name in ("base64.b64decode", "b64decode", "base64.b32decode", "b32decode", "base64.b16decode", "b16decode", "base64.b85decode", "b85decode", "base64.a85decode", "a85decode") and len(node.args) == 1:
            raw_enc = _fold_str(node.args[0], const_env, aliases, depth + 1, const_lists)
            if raw_enc is not None:
                dec_fn = {
                    "b64decode": base64.b64decode,
                    "b32decode": base64.b32decode,
                    "b16decode": base64.b16decode,
                    "b85decode": base64.b85decode,
                    "a85decode": base64.a85decode,
                }.get(name.rsplit(".", 1)[-1])
                if dec_fn:
                    try:
                        return dec_fn(raw_enc).decode("utf-8", errors="ignore")
                    except Exception:
                        return None
        if name in ("codecs.decode", "decode") and len(node.args) >= 2:
            txt = _fold_str(node.args[0], const_env, aliases, depth + 1, const_lists)
            enc = _fold_str(node.args[1], const_env, aliases, depth + 1, const_lists)
            if txt is not None and enc:
                el = enc.lower()
                try:
                    if el in ("rot_13", "rot13"):
                        return codecs.decode(txt, "rot_13")
                    if el in ("hex", "hex_codec"):
                        return bytes.fromhex(txt).decode("utf-8", errors="ignore")
                    if el in ("base64", "base64_codec"):
                        return base64.b64decode(txt).decode("utf-8", errors="ignore")
                except Exception:
                    return None
        if isinstance(node.func, ast.Attribute) and node.func.attr in ("lower", "upper", "strip", "replace"):
            base = _fold_str(node.func.value, const_env, aliases, depth + 1, const_lists)
            if base is not None:
                if node.func.attr == "lower":
                    return base.lower()
                if node.func.attr == "upper":
                    return base.upper()
                if node.func.attr == "strip" and not node.args:
                    return base.strip()
                if node.func.attr == "replace" and len(node.args) == 2:
                    a0 = _fold_str(node.args[0], const_env, aliases, depth + 1, const_lists)
                    a1 = _fold_str(node.args[1], const_env, aliases, depth + 1, const_lists)
                    if a0 is not None and a1 is not None:
                        out = base.replace(a0, a1)
                        return out if len(out) <= MAX_FOLD_LEN else None
    return None


def _is_obfuscated_str_expr(node, const_env=None):
    """True if expr constructs a string via concat/slice/join/chr/decode rather than a plain literal."""
    if isinstance(node, ast.Constant):
        return False
    if isinstance(node, ast.Name) and const_env and node.id in const_env:
        return True
    if isinstance(node, (ast.BinOp, ast.Subscript)):
        return True
    if isinstance(node, ast.Call):
        raw = _call_name(node)
        if raw in ("chr", "bytes", "bytearray", "bytes.fromhex", "bytearray.fromhex", "base64.b64decode", "b64decode", "codecs.decode"):
            return True
        if isinstance(node.func, ast.Attribute) and node.func.attr in ("join", "decode", "replace", "format"):
            return True
    return False


def _is_builtins_ref(node, aliases=None, builtins_vars=None, const_env=None):
    if isinstance(node, ast.Name):
        if node.id in BUILTINS_NAMES:
            return True
        if aliases and aliases.get(node.id) in BUILTINS_NAMES:
            return True
        if builtins_vars and node.id in builtins_vars:
            return True
    if isinstance(node, ast.Attribute):
        if node.attr in ("__builtins__", "f_builtins"):
            return True
        if node.attr == "__dict__":
            return _is_builtins_ref(node.value, aliases, builtins_vars, const_env)
        # CPython trick: print.__self__ / len.__self__ resolves directly to the `builtins` module
        if node.attr == "__self__" and isinstance(node.value, ast.Name) and node.value.id in BUILTIN_CFUNC_NAMES:
            return True
    if isinstance(node, ast.Subscript):
        if isinstance(node.value, ast.Call) and _call_name(node.value) in ("globals", "locals", "vars"):
            folded = _fold_str(node.slice, const_env, aliases)
            if folded == "__builtins__":
                return True
        if isinstance(node.value, ast.Attribute) and node.value.attr in ("__globals__", "f_globals"):
            folded = _fold_str(node.slice, const_env, aliases)
            if folded == "__builtins__":
                return True
        if isinstance(node.value, ast.Attribute) and node.value.attr == "modules":
            base_mod = resolve_call_name(node.value.value.id, aliases) if isinstance(node.value.value, ast.Name) else ""
            if base_mod == "sys" and _fold_str(node.slice, const_env, aliases) in BUILTINS_NAMES:
                return True
    if isinstance(node, ast.Call):
        raw = _call_name(node)
        resolved = resolve_call_name(raw, aliases) if aliases else raw
        if resolved in ("__import__", "importlib.import_module") and node.args:
            folded = _fold_str(node.args[0], const_env, aliases)
            if folded in BUILTINS_NAMES:
                return True
        if raw == "vars" and node.args and _is_builtins_ref(node.args[0], aliases, builtins_vars, const_env):
            return True
        if isinstance(node.func, ast.Attribute) and node.func.attr == "get" and node.args:
            if isinstance(node.func.value, ast.Attribute) and node.func.value.attr == "modules":
                base_mod = resolve_call_name(node.func.value.value.id, aliases) if isinstance(node.func.value.value, ast.Name) else ""
                if base_mod == "sys" and _fold_str(node.args[0], const_env, aliases) in BUILTINS_NAMES:
                    return True
            if isinstance(node.func.value, ast.Call) and _call_name(node.func.value) in ("globals", "locals", "vars"):
                if _fold_str(node.args[0], const_env, aliases) == "__builtins__":
                    return True
    return False


def _scan_python_ast_stealth(tree, rel_path, lines):
    """AST-powered anti-evasion detector for Python dynamic imports, first-class eval/exec, and builtins introspection."""
    findings = []
    aliases = collect_import_aliases(tree)
    const_env = {}
    const_lists = {}
    builtins_vars = set()

    parent_map = {}
    for parent in ast.walk(tree):
        for child in ast.iter_child_nodes(parent):
            parent_map[child] = parent

    for _ in range(2):
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign):
                folded = _fold_str(node.value, const_env, aliases, 0, const_lists)
                is_bi = _is_builtins_ref(node.value, aliases, builtins_vars, const_env)
                list_items = None
                if isinstance(node.value, (ast.List, ast.Tuple)):
                    els = [_fold_str(e, const_env, aliases, 0, const_lists) for e in node.value.elts]
                    if els and all(e is not None for e in els):
                        list_items = els
                for t in node.targets:
                    if isinstance(t, ast.Name):
                        if folded is not None:
                            const_env[t.id] = folded
                        if list_items is not None:
                            const_lists[t.id] = list_items
                        if is_bi:
                            builtins_vars.add(t.id)
            elif isinstance(node, ast.AugAssign) and isinstance(node.op, ast.Add) and isinstance(node.target, ast.Name):
                if node.target.id in const_env:
                    rhs = _fold_str(node.value, const_env, aliases, 0, const_lists)
                    if rhs is not None and len(const_env[node.target.id]) + len(rhs) <= MAX_FOLD_LEN:
                        const_env[node.target.id] = const_env[node.target.id] + rhs

    def add(lineno, cause, fix="Replace dynamic/obfuscated dispatch with explicit static imports and direct calls"):
        code = lines[lineno - 1] if 1 <= lineno <= len(lines) else ""
        findings.append(_make("obfuscated-exec", rel_path, lineno, code, cause, fix))

    def _check_namespace_lookup(container, key_node, parent_node, lineno):
        if _is_builtins_ref(container, aliases, builtins_vars, const_env):
            add(
                lineno,
                "Direct lookup into builtins/__builtins__ namespace (eval/exec evasion technique)",
            )
            return True
        if isinstance(container, ast.Call) and _call_name(container) in ("globals", "locals", "vars"):
            folded_key = _fold_str(key_node, const_env, aliases, 0, const_lists)
            if folded_key in ("__builtins__", "eval", "exec", "__import__"):
                add(
                    lineno,
                    f"Dynamic lookup of '{folded_key}' via {_call_name(container)}() (evasion technique)",
                )
                return True
        if isinstance(container, ast.Attribute) and container.attr in ("__globals__", "f_globals"):
            folded_key = _fold_str(key_node, const_env, aliases, 0, const_lists)
            if folded_key in ("__builtins__", "eval", "exec", "__import__") or _is_obfuscated_str_expr(key_node, const_env):
                add(
                    lineno,
                    f"Indirect builtin/symbol lookup via .{container.attr}[{folded_key or '...'}!r] (sandbox escape / evasion)",
                )
                return True
        if isinstance(container, ast.Attribute) and container.attr == "modules":
            base_mod = resolve_call_name(container.value.id, aliases) if isinstance(container.value, ast.Name) else ""
            if base_mod == "sys":
                folded_key = _fold_str(key_node, const_env, aliases, 0, const_lists)
                chained_danger = isinstance(parent_node, ast.Attribute) and parent_node.attr in DANGEROUS_DYNAMIC_ATTRS
                if folded_key in BUILTINS_NAMES:
                    add(
                        lineno,
                        f"Indirect builtins lookup via sys.modules['{folded_key}'] (evasion technique)",
                    )
                    return True
                if folded_key in DANGEROUS_DYNAMIC_MODS and (not isinstance(key_node, ast.Constant) or chained_danger):
                    add(
                        lineno,
                        f"Dynamic/obfuscated module access via sys.modules['{folded_key}'] (import evasion)",
                    )
                    return True
                if _is_obfuscated_str_expr(key_node, const_env):
                    add(
                        lineno,
                        "Obfuscated module lookup via sys.modules (import evasion)",
                    )
                    return True
        return False

    for node in ast.walk(tree):
        # 0. `from builtins import eval as e` / `from builtins import __import__ as imp`
        if isinstance(node, ast.ImportFrom) and node.module in BUILTINS_NAMES:
            for a in node.names:
                if a.name in FIRST_CLASS_DANGEROUS:
                    alias_txt = f" as {a.asname}" if a.asname else ""
                    add(
                        node.lineno,
                        f"Direct import of dangerous builtin 'from {node.module} import {a.name}{alias_txt}' (aliasing evasion)",
                        f"Remove aliased import of '{a.name}' and avoid dynamic code execution",
                    )

        # 1. Dynamic / obfuscated importlib, __import__, pydoc.locate, __loader__.load_module
        elif isinstance(node, ast.Call):
            raw = _call_name(node)
            name = resolve_call_name(raw, aliases) if aliases else raw

            if name in ("importlib.import_module", "importlib.__import__", "__import__") and node.args:
                arg0 = node.args[0]
                folded = _fold_str(arg0, const_env, aliases, 0, const_lists)
                parent = parent_map.get(node)
                chained_danger = isinstance(parent, ast.Attribute) and parent.attr in DANGEROUS_DYNAMIC_ATTRS
                if folded is not None and (folded in DANGEROUS_DYNAMIC_MODS or folded.split(".")[0] in DANGEROUS_DYNAMIC_MODS):
                    if isinstance(arg0, ast.Constant):
                        add(
                            node.lineno,
                            f"Dynamic {name}('{folded}') loads sensitive execution/OS module (static-scanner evasion)",
                        )
                    else:
                        add(
                            node.lineno,
                            f"Obfuscated {name}() resolves at runtime to sensitive module '{folded}' (evasion technique)",
                        )
                elif _is_obfuscated_str_expr(arg0, const_env):
                    add(
                        node.lineno,
                        f"Obfuscated module expression passed to {name}() (dynamic import evasion)",
                    )
                elif chained_danger:
                    add(
                        node.lineno,
                        f"Dynamic {name}() chained directly into sensitive attribute '.{parent.attr}'",
                    )
            elif name in ("pydoc.locate", "pydoc.safeimport") and node.args:
                arg0 = node.args[0]
                folded = _fold_str(arg0, const_env, aliases, 0, const_lists)
                root_mod = folded.split(".")[0] if folded else ""
                if root_mod in DANGEROUS_DYNAMIC_MODS or (folded in DANGEROUS_DYNAMIC_ATTRS) or _is_obfuscated_str_expr(arg0, const_env):
                    add(
                        node.lineno,
                        f"Dynamic symbol resolution via {name}('{folded or '...'}') (stealth import/execution bypass)",
                    )
            elif isinstance(node.func, ast.Attribute) and node.func.attr == "load_module" and node.args:
                arg0 = node.args[0]
                folded = _fold_str(arg0, const_env, aliases, 0, const_lists)
                root_mod = folded.split(".")[0] if folded else ""
                if root_mod in DANGEROUS_DYNAMIC_MODS or _is_obfuscated_str_expr(arg0, const_env):
                    add(
                        node.lineno,
                        f"Loader-based module import via .load_module('{folded or '...'}') (import evasion)",
                    )
            elif name in ("zlib.decompress", "bz2.decompress", "lzma.decompress", "gzip.decompress") and node.args:
                has_decoder = any(
                    isinstance(sub, ast.Call)
                    and resolve_call_name(_call_name(sub), aliases) in ("base64.b64decode", "b64decode", "bytes.fromhex", "bytearray.fromhex", "codecs.decode")
                    for sub in ast.walk(node.args[0])
                )
                if has_decoder:
                    add(
                        node.lineno,
                        f"Compressed + encoded payload decoded via {name}(b64decode/fromhex(...)) (common supply-chain dropper)",
                        "Decode and inspect the compressed payload immediately; remove hidden blobs from source",
                    )

            # 2. builtins / __builtins__ introspection: dir(builtins), vars(builtins), getattr(builtins, ...)
            elif raw == "dir" and node.args and _is_builtins_ref(node.args[0], aliases, builtins_vars, const_env):
                add(
                    node.lineno,
                    "Introspection of builtins namespace via dir(builtins/__builtins__) (common eval/exec lookup evasion)",
                )
            elif raw == "vars" and node.args and _is_builtins_ref(node.args[0], aliases, builtins_vars, const_env):
                add(
                    node.lineno,
                    "Dynamic lookup into builtins namespace via vars(builtins/__builtins__) (evasion technique)",
                )
            elif raw == "getattr" and len(node.args) >= 2:
                obj_arg, attr_arg = node.args[0], node.args[1]
                folded_attr = _fold_str(attr_arg, const_env, aliases, 0, const_lists)
                if _is_builtins_ref(obj_arg, aliases, builtins_vars, const_env):
                    label = f"'{folded_attr}'" if folded_attr else "dynamic attribute"
                    add(
                        node.lineno,
                        f"Indirect builtin resolution via getattr(builtins/__builtins__, {label}) (evasion technique)",
                    )
                elif not isinstance(attr_arg, ast.Constant) and folded_attr in DANGEROUS_DYNAMIC_ATTRS:
                    add(
                        node.lineno,
                        f"Obfuscated getattr() resolves at runtime to dangerous attribute '{folded_attr}' (evasion technique)",
                    )
                elif isinstance(obj_arg, ast.Call) and resolve_call_name(_call_name(obj_arg), aliases) in ("importlib.import_module", "__import__"):
                    add(
                        node.lineno,
                        "Dynamic attribute lookup on dynamically imported module via getattr(import_module(...), ...)",
                    )
            elif name in ("operator.attrgetter", "attrgetter", "operator.methodcaller", "methodcaller") and node.args:
                folded_attr = _fold_str(node.args[0], const_env, aliases, 0, const_lists)
                if folded_attr in DANGEROUS_DYNAMIC_ATTRS and (
                    not isinstance(node.args[0], ast.Constant)
                    or folded_attr in ("eval", "exec", "system", "popen", "__import__", "Popen")
                ):
                    add(
                        node.lineno,
                        f"Dynamic callable resolution via {name}('{folded_attr}') (evasion technique)",
                    )
            elif name in ("types.FunctionType", "FunctionType") and node.args:
                if any(isinstance(sub, ast.Call) and resolve_call_name(_call_name(sub), aliases) in ("marshal.loads", "compile") for sub in ast.walk(node.args[0])):
                    add(
                        node.lineno,
                        "Dynamic bytecode execution via types.FunctionType(marshal.loads/compile(...)) (stealth payload)",
                    )
            elif name in ("codecs.decode", "decode") and len(node.args) >= 2:
                enc = _fold_str(node.args[1], const_env, aliases, 0, const_lists)
                if enc and enc.lower() in ("rot_13", "rot13"):
                    folded = _fold_str(node, const_env, aliases, 0, const_lists)
                    if folded and (folded in DANGEROUS_DYNAMIC_ATTRS or folded in DANGEROUS_DYNAMIC_MODS or any(k in folded for k in ("import ", "os.system", "eval(", "exec("))):
                        add(
                            node.lineno,
                            f"ROT13-obfuscated string decodes to sensitive symbol/payload '{folded[:40]}'",
                        )
            elif name == "pty.spawn":
                add(
                    node.lineno,
                    "Direct shell/PTY spawn via pty.spawn() (common reverse-shell / stealth exec technique)",
                )
            elif isinstance(node.func, ast.Attribute) and node.func.attr in ("system", "popen", "execve") and isinstance(node.func.value, ast.Call):
                ctor = resolve_call_name(_call_name(node.func.value), aliases)
                if ctor in ("ctypes.CDLL", "ctypes.cdll.LoadLibrary", "CDLL"):
                    add(
                        node.lineno,
                        f"C-library shell execution via {ctor}(...).{node.func.attr}() (bypasses os/subprocess checks)",
                    )
            elif isinstance(node.func, ast.Attribute) and node.func.attr in ("runsource", "runcode") and isinstance(node.func.value, ast.Call):
                ctor = resolve_call_name(_call_name(node.func.value), aliases)
                if ctor in ("code.InteractiveInterpreter", "code.InteractiveConsole", "InteractiveInterpreter", "InteractiveConsole"):
                    add(
                        node.lineno,
                        f"Dynamic Python execution via {ctor}().{node.func.attr}() (eval/exec bypass)",
                    )
            elif isinstance(node.func, ast.Attribute) and node.func.attr == "get" and node.args:
                _check_namespace_lookup(node.func.value, node.args[0], parent_map.get(node), node.lineno)

        # 3. Direct builtins / globals / sys.modules subscript access
        elif isinstance(node, ast.Subscript):
            _check_namespace_lookup(node.value, node.slice, parent_map.get(node), node.lineno)

        # 4. MRO / __subclasses__() sandbox escape & direct builtins.eval / b.exec / print.__self__.exec
        elif isinstance(node, ast.Attribute):
            if node.attr == "__subclasses__":
                add(
                    node.lineno,
                    "Class hierarchy traversal via __subclasses__() (Python sandbox escape / stealth payload pattern)",
                )
            elif node.attr in FIRST_CLASS_DANGEROUS and _is_builtins_ref(node.value, aliases, builtins_vars, const_env):
                add(
                    node.lineno,
                    f"Indirect dangerous builtin access '.{node.attr}' on builtins namespace (aliasing / evasion)",
                )

        # 5. First-class eval / exec / __import__ passed around as a value
        elif isinstance(node, ast.Name) and node.id in FIRST_CLASS_DANGEROUS and isinstance(node.ctx, ast.Load):
            parent = parent_map.get(node)
            if isinstance(parent, ast.Call) and parent.func is node:
                continue
            if isinstance(parent, ast.Compare):
                continue
            if isinstance(parent, (ast.Tuple, ast.List, ast.Set)) and isinstance(parent_map.get(parent), ast.Compare):
                continue
            add(
                node.lineno,
                f"Dangerous builtin '{node.id}' referenced/passed as a first-class value (aliasing / higher-order evasion)",
                f"Do not alias, store, or pass '{node.id}' as a value; remove dynamic code execution",
            )

    return findings


def _make(rule, rel_path, lineno, code, cause, fix):
    cwe, vector, score = rule_metadata(rule)
    snippet = code.strip()[:160]
    return StealthFinding(rule, cwe, vector, rel_path, lineno, snippet, score, cause, fix)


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


def _scan_setup_py(full_path, rel_path, text, lines):
    findings = []
    try:
        tree = ast.parse(text, filename=full_path)
    except SyntaxError:
        return findings
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = _call_name(node)
            if name in SETUP_DANGEROUS_CALLS:
                code = lines[node.lineno - 1] if 1 <= node.lineno <= len(lines) else ""
                findings.append(_make(
                    "supply-chain-hook",
                    rel_path,
                    node.lineno,
                    code,
                    f"Install-time execution risk: setup.py calls {name}() during pip install",
                    "Audit setup.py carefully; replace imperative install hooks with declarative pyproject.toml metadata",
                ))
    return findings


def _scan_package_json_hooks(full_path, rel_path, text):
    findings = []
    try:
        data = json.loads(text)
    except ValueError:
        return findings
    scripts = data.get("scripts")
    if not isinstance(scripts, dict):
        return findings
    pkg_dir = os.path.dirname(full_path)
    for hook in NPM_HOOKS:
        cmd = scripts.get(hook)
        if not isinstance(cmd, str):
            continue
        if NPM_RISKY_CMD.search(cmd):
            findings.append(_make(
                "supply-chain-hook",
                rel_path,
                1,
                f'"{hook}": "{cmd}"',
                f"Suspicious npm lifecycle hook '{hook}' executes shell/network/inline code on install",
                "Inspect the install script for supply-chain backdoors and run npm install --ignore-scripts if untrusted",
            ))
            continue
        # GuardDog-style follow-through: inspect local script invoked by install hook
        ref_m = NPM_SCRIPT_REF.search(cmd)
        if ref_m:
            script_rel = ref_m.group(1)
            script_path = os.path.normpath(os.path.join(pkg_dir, script_rel))
            if script_path.startswith(pkg_dir) and os.path.isfile(script_path):
                try:
                    with open(script_path, encoding="utf-8-sig", errors="ignore") as sh:
                        script_body = sh.read(65536)
                except OSError:
                    script_body = ""
                hit = HOOK_SCRIPT_RISKY.search(script_body)
                if hit:
                    findings.append(_make(
                        "supply-chain-hook",
                        rel_path,
                        1,
                        f'"{hook}": "{cmd}" -> {hit.group(0)}',
                        f"npm lifecycle hook '{hook}' runs {script_rel} which performs network/shell/workspace-tampering ({hit.group(0)})",
                        "Audit the referenced install script for credential exfiltration or build backdoors before installing",
                    ))
    return findings


GHA_COMPROMISED_SHAS = {
    "0e58ed8671d6b60d0890c21b07f8835ace038e67",  # tj-actions/changed-files CVE-2025-30066
}
GHA_COMPROMISED_UNPINNED = {
    "tj-actions/changed-files": "CVE-2025-30066 (runner secret-dump supply-chain attack)",
    "tj-actions/eslint-changed-files": "CVE-2025-30066 related tj-actions compromise",
    "reviewdog/action-setup": "CVE-2025-30154 (mutable v1 tag compromise)",
}
GHA_PRIVILEGED_CACHE_TRIGGER = re.compile(
    r"(?:\bpull_request_target\b|\bworkflow_run\b|\brelease\s*:|\bpublish\b|"
    r"pypa/gh-action-pypi-publish|npm\s+publish|twine\s+upload|gh\s+release\s+create)",
    re.IGNORECASE,
)
GHA_CACHE_SAFE_MODE = re.compile(r"cache-mode\s*:\s*['\"]?(?:none|write|write-only)['\"]?", re.IGNORECASE)


def _scan_github_workflow(rel_path, lines):
    findings = []
    full_text = "\n".join(lines)
    has_pr_target = bool(GHA_PR_TARGET.search(full_text))
    has_priv_cache_ctx = bool(GHA_PRIVILEGED_CACHE_TRIGGER.search(full_text))
    has_upload_artifact = "actions/upload-artifact@" in full_text
    in_run_block = False
    run_indent = 0
    for lineno, raw in enumerate(lines, 1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        if in_run_block and indent <= run_indent:
            in_run_block = False

        if GHA_WRITE_ALL.match(stripped):
            findings.append(_make(
                "gha-excessive-perms",
                rel_path,
                lineno,
                stripped,
                "GitHub Actions workflow grants broad permissions: write-all to GITHUB_TOKEN",
                "Follow least privilege: set permissions: {} at workflow level and grant only needed scopes per job",
            ))

        uses_m = GHA_USES_RE.match(stripped)
        if uses_m:
            action_ref, tag = uses_m.group(1), uses_m.group(2)
            action_low = action_ref.lower()
            tag_low = tag.lower()
            owner = action_low.split("/", 1)[0]
            step_window = "\n".join(lines[lineno:min(len(lines), lineno + 10)])

            if tag_low in GHA_COMPROMISED_SHAS or (action_low in GHA_COMPROMISED_UNPINNED and not GHA_FULL_SHA.match(tag)):
                advisory = GHA_COMPROMISED_UNPINNED.get(action_low, "known compromised GitHub Action commit")
                findings.append(_make(
                    "gha-compromised-action",
                    rel_path,
                    lineno,
                    stripped,
                    f"Workflow references compromised/high-risk action '{action_ref}@{tag}' ({advisory})",
                    "Remove or migrate to a verified clean commit SHA and rotate any secrets exposed to this workflow",
                ))
            elif owner not in GHA_TRUSTED_OWNERS and not GHA_FULL_SHA.match(tag):
                findings.append(_make(
                    "gha-unpinned-action",
                    rel_path,
                    lineno,
                    stripped,
                    f"Third-party GitHub Action '{action_ref}@{tag}' is pinned to a mutable tag/branch instead of a 40-char commit SHA",
                    "Pin third-party actions to a full immutable 40-char commit SHA (e.g. uses: owner/repo@<sha> # v1.2.3)",
                ))

            # Zizmor artipacked: actions/checkout without persist-credentials: false in artifact-uploading workflow
            if action_low == "actions/checkout" and has_upload_artifact:
                if not re.search(r"persist-credentials\s*:\s*false", step_window, re.IGNORECASE):
                    findings.append(_make(
                        "gha-artipacked",
                        rel_path,
                        lineno,
                        stripped,
                        "actions/checkout persists git credentials on disk in a workflow that uploads build artifacts (artipacked leak risk)",
                        "Add `persist-credentials: false` under `with:` on actions/checkout unless git push is explicitly required",
                    ))

            # Zizmor cache-poisoning: actions/cache (not save-only) in privileged or release workflow
            if has_priv_cache_ctx and action_low in ("actions/cache", "actions/cache/restore"):
                if not GHA_CACHE_SAFE_MODE.search(step_window):
                    findings.append(_make(
                        "gha-cache-poisoning",
                        rel_path,
                        lineno,
                        stripped,
                        "Privileged or release workflow restores from shared GitHub Actions cache (cache poisoning / Cacheract risk)",
                        "Disable cache restoration in release/privileged workflows (or set cache-mode: none / isolate untrusted builds)",
                    ))

        if has_pr_target and GHA_UNTRUSTED_CHECKOUT.search(stripped):
            findings.append(_make(
                "gha-pwn-request",
                rel_path,
                lineno,
                stripped,
                "GitHub Actions Pwn Request: pull_request_target workflow checks out untrusted PR head code with write/secrets context",
                "Never checkout PR head code inside pull_request_target; use pull_request trigger or isolate untrusted code in an unprivileged workflow",
            ))

        if re.match(r"^(?:-\s+)?run\s*:", stripped):
            after = stripped.split(":", 1)[1].strip()
            if after in ("|", ">", "|-", ">-"):
                in_run_block = True
                run_indent = indent
            elif GHA_ENV_INJECT.search(after):
                findings.append(_make(
                    "gha-script-injection",
                    rel_path,
                    lineno,
                    stripped,
                    "Untrusted GitHub workflow value appended directly to GITHUB_ENV/GITHUB_PATH (env injection -> RCE)",
                    "Validate/sanitize values and use multiline EOF delimiters with an env: variable instead of direct ${{ ... }}",
                ))
            elif GHA_UNTRUSTED_EXPR.search(after):
                findings.append(_make(
                    "gha-script-injection",
                    rel_path,
                    lineno,
                    stripped,
                    "Untrusted GitHub event expression interpolated directly into workflow run: shell command",
                    "Pass the value through an env: variable and quote \"$VAR\" in the shell script instead of ${{ ... }}",
                ))
            continue

        if in_run_block and GHA_ENV_INJECT.search(stripped):
            findings.append(_make(
                "gha-script-injection",
                rel_path,
                lineno,
                stripped,
                "Untrusted GitHub workflow value appended directly to GITHUB_ENV/GITHUB_PATH (env injection -> RCE)",
                "Pass via env: and sanitize newlines before writing to GITHUB_ENV or GITHUB_PATH",
            ))
        elif in_run_block and GHA_UNTRUSTED_EXPR.search(stripped):
            findings.append(_make(
                "gha-script-injection",
                rel_path,
                lineno,
                stripped,
                "Untrusted GitHub event expression interpolated directly into workflow run: script block",
                "Assign ${{ ... }} to a step env: variable and reference \"$ENV_VAR\" safely in shell",
            ))
    return findings


def _scan_stealth_file(full_path, rel_path, ext, text, findings, py_tree=None):
    filename = os.path.basename(rel_path)
    norm_rel = rel_path.replace("\\", "/")
    lines = None

    def get_lines():
        nonlocal lines
        if lines is None:
            lines = text.splitlines()
        return lines

    if filename == "setup.py":
        findings.extend(_scan_setup_py(full_path, rel_path, text, get_lines()))
    elif ext == ".pth":
        # Python executes any line in a .pth file starting with `import ` automatically on startup!
        for lineno, raw_line in enumerate(get_lines(), 1):
            stripped = raw_line.strip()
            if stripped.startswith(("import ", "import\t")):
                findings.append(_make(
                    "supply-chain-hook",
                    rel_path,
                    lineno,
                    stripped,
                    "Malicious/startup .pth persistence: Python auto-executes lines starting with 'import' on interpreter startup",
                    "Remove executable 'import' lines from .pth files; .pth files should only list plain directory paths",
                ))
        return
    elif filename == "package.json":
        findings.extend(_scan_package_json_hooks(full_path, rel_path, text))
    elif norm_rel.startswith(".github/workflows/") and ext in (".yml", ".yaml"):
        findings.extend(_scan_github_workflow(rel_path, get_lines()))

    # Skip self-tests when checking pattern signatures (Python + JS/TS test/spec/e2e files)
    low_rel = "/" + norm_rel.lower()
    low_name = filename.lower()
    is_test = (
        low_name.startswith("test_")
        or low_name.endswith(("_test.py", "_test.go", ".spec.ts", ".spec.js", ".spec.tsx", ".test.ts", ".test.js", ".test.tsx"))
        or any(d in low_rel for d in ("/tests/", "/__tests__/", "/e2e/"))
    )

    # Python AST anti-evasion pass (reuses py_ast_cache when available; normalizes NFKC for PEP 3131 evasion)
    if not is_test and ext == ".py":
        # Check PEP 263 exotic encoding cookie on lines 1-2 (e.g. `# coding: rot_13` / `raw_unicode_escape`)
        py_lines = get_lines()
        for lineno, hdr in enumerate(py_lines[:2], 1):
            cm = PEP263_CODING_RE.search(hdr)
            if cm:
                enc_name = cm.group(1).strip().lower()
                if enc_name not in SAFE_PY_ENCODINGS:
                    findings.append(_make(
                        "obfuscated-exec",
                        rel_path,
                        lineno,
                        hdr,
                        f"Exotic PEP 263 Python source encoding cookie '{enc_name}' (hides entire file payload from scanners)",
                        "Use standard UTF-8 encoding and inspect the decoded file contents immediately",
                    ))
        hint_text = text if text.isascii() else unicodedata.normalize("NFKC", text)
        if any(h in hint_text for h in PY_AST_STEALTH_HINTS):
            tree = py_tree
            if tree is None:
                try:
                    tree = ast.parse(text.lstrip("\ufeff"), filename=full_path)
                except SyntaxError:
                    tree = None
            if tree is not None:
                findings.extend(_scan_python_ast_stealth(tree, rel_path, get_lines()))
        if not text.isascii():
            # Catch PEP 3131 NFKC-spoofed Unicode identifiers (e.g. fullwidth `ｅｖａｌ` -> `eval`)
            for lineno, line in enumerate(get_lines(), 1):
                if line.isascii() or line.lstrip().startswith("#"):
                    continue
                for m in NFKC_IDENT_RE.finditer(line):
                    raw_tok = m.group(0)
                    norm_tok = unicodedata.normalize("NFKC", raw_tok)
                    if norm_tok != raw_tok and norm_tok.isascii() and norm_tok.isidentifier():
                        findings.append(_make(
                            "trojan-source",
                            rel_path,
                            lineno,
                            repr(line.strip()),
                            f"PEP 3131 NFKC Unicode identifier spoofing: {raw_tok!r} normalizes to ASCII identifier '{norm_tok}'",
                            "Replace non-ASCII NFKC-normalized characters with plain ASCII identifiers and audit for hidden execution",
                        ))
                        break

    # GuardDog-style behavioral correlation: sensitive env/cred access + encoding + outbound network in same file
    if not is_test and ext in (".py", ".js", ".ts", ".mjs", ".cjs") and any(h in text for h in EXFIL_SOURCE_HINTS):
        # Python: only real code counts, not names sitting in strings/comments (sink tables, docs, linters)
        code = _py_code_only(text) if ext == ".py" else text
        src_m = EXFIL_SOURCE_RE.search(code) or EXFIL_CRED_PATH_RE.search(text)
        if src_m and EXFIL_ENCODE_RE.search(code):
            net_m = EXFIL_NETWORK_RE.search(code)
            if net_m:
                line_no = code[:net_m.start()].count("\n") + 1
                ls = get_lines()
                findings.append(_make(
                    "supply-chain-exfil",
                    rel_path,
                    line_no,
                    ls[line_no - 1] if 1 <= line_no <= len(ls) else "",
                    f"Behavioral exfiltration combo: file accesses sensitive data ({src_m.group(0)}), encodes it, and sends outbound traffic ({net_m.group(0)})",
                    "Inspect this file for credential/environment exfiltration or supply-chain malware",
                ))

    # Fast C-level bypass: plain ASCII files never have Unicode BiDi/zero-width/homoglyph attacks
    needs_unicode = (not text.isascii()) and (not is_test)
    is_locale = _is_locale_path(norm_rel)
    needs_payload = False
    if not is_test:
        low = text.lower()
        needs_payload = any(h in low for h in STEALTH_PAYLOAD_HINTS)
    if not needs_unicode and not needs_payload:
        return

    for lineno, line in enumerate(get_lines(), 1):
        if needs_unicode and not line.isascii():
            bidi_match = BIDI_OVERRIDE_RE.search(line) if (ext == ".json" or is_locale) else BIDI_RE.search(line)
            if bidi_match:
                findings.append(_make(
                    "trojan-source",
                    rel_path,
                    lineno,
                    repr(line.strip()),
                    "Hidden Unicode BiDi override character detected (Trojan Source CVE-2021-42574)",
                    "Remove all invisible bidirectional control characters and inspect the true execution order",
                ))
            elif not is_locale and ZERO_WIDTH_RE.search(line) and ext not in (".yml", ".yaml", ".json") and not EMOJI_ZWJ_RE.search(line):
                findings.append(_make(
                    "trojan-source",
                    rel_path,
                    lineno,
                    repr(line.strip()),
                    "Invisible zero-width Unicode character embedded in source code",
                    "Strip zero-width characters and verify identifiers/strings weren't spoofing another symbol",
                ))
            elif not is_locale and ext not in (".yml", ".yaml", ".json"):
                match = HOMOGLYPH_IDENT_RE.search(line)
                if match and not MATH_UNIT_RE.match(match.group(0)):
                    findings.append(_make(
                        "trojan-source",
                        rel_path,
                        lineno,
                        repr(match.group(0)),
                        f"Mixed-script homoglyph identifier {match.group(0)!r} mixes Latin with Cyrillic/Greek characters",
                        "Replace confusable non-ASCII characters with plain ASCII identifiers and audit for shadowed functions",
                    ))

        if not needs_payload:
            continue

        # Skip pure Python comment lines for regex payload checks (Trojan Source BiDi still runs above!)
        if ext == ".py" and line.lstrip().startswith("#"):
            continue

        if ext in SCRIPT_HEX_EXTS:
            hex_m = HEX_ESCAPE_CHAIN.search(line)
            if hex_m and _is_printable_hex_payload(hex_m.group(0)):
                findings.append(_make(
                    "obfuscated-exec",
                    rel_path,
                    lineno,
                    line,
                    "Long hex-escaped byte/string sequence (common payload obfuscation technique)",
                    "Decode and inspect the literal contents; replace obfuscated strings with plain readable code",
                ))
        if CHR_CHAIN.search(line):
            findings.append(_make(
                "obfuscated-exec",
                rel_path,
                lineno,
                line,
                "chr() concatenation chain used to hide strings or function names",
                "Decode the constructed string and verify it is not hiding eval/exec/shell commands",
            ))
        if BASE64_PIPE.search(line):
            findings.append(_make(
                "obfuscated-exec",
                rel_path,
                lineno,
                line,
                "Base64-decoded payload piped directly into an interpreter/shell",
                "Decode and inspect the payload immediately; remove obfuscated shell execution",
            ))
        if PS_ENCODED.search(line):
            findings.append(_make(
                "obfuscated-exec",
                rel_path,
                lineno,
                line,
                "Encoded or download-and-execute PowerShell command detected",
                "Decode the PowerShell payload and verify legitimacy; never run encoded commands in build scripts",
            ))
        if EXFIL_WEBHOOK.search(line):
            findings.append(_make(
                "exfil-webhook",
                rel_path,
                lineno,
                line,
                "Hardcoded Discord/Slack/Telegram webhook URL (credential leak or data exfiltration channel)",
                "Rotate/revoke the webhook URL and verify no sensitive host/env data is being sent to it",
            ))
        if ext == ".py" and PY_SUSPICIOUS_IMPORT.search(line):
            findings.append(_make(
                "obfuscated-exec",
                rel_path,
                lineno,
                line,
                "Inline __import__() of OS/network/execution module (common static-scanner evasion)",
                "Use normal top-level imports and audit why the call was obscured",
            ))
        if ext in (".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs") and JS_SPLIT_EVASION.search(line):
            findings.append(_make(
                "obfuscated-exec",
                rel_path,
                lineno,
                line,
                "Split-string JavaScript/Node.js evasion (bracket eval or split child_process require)",
                "Replace obfuscated property/require concatenation with explicit static imports and audit for backdoors",
            ))


def _py_code_only(text):
    """Same text with string and comment contents blanked to spaces (newlines kept, so offsets/lines line up).
    Falls back to the raw text if it doesn't tokenize, fail loud rather than go blind."""
    try:
        toks = list(tokenize.generate_tokens(io.StringIO(text).readline))
    except (tokenize.TokenError, SyntaxError, IndentationError):
        return text
    starts = [0]
    for ln in text.splitlines(keepends=True):
        starts.append(starts[-1] + len(ln))
    out = list(text)
    for tok in toks:
        if tok.type not in (tokenize.STRING, tokenize.COMMENT) and tok.type != getattr(tokenize, "FSTRING_MIDDLE", -1):
            continue
        if tok.type == tokenize.STRING and "f" in tok.string.split(tok.string[-1], 1)[0].lower():
            continue  # pre-3.12 an f-string is one STRING token, keep it or {os.environ} inside goes blind
        (sr, sc), (er, ec) = tok.start, tok.end
        a = starts[sr - 1] + sc
        b = starts[er - 1] + ec
        for i in range(a, min(b, len(out))):
            if out[i] != "\n":
                out[i] = " "
    return "".join(out)


def scan_stealth(repo_path, file_cache=None, py_ast_cache=None):
    repo_path = os.path.abspath(repo_path)
    findings = []
    scanned = 0
    ast_by_rel = {rel: tree for rel, _lines, tree in py_ast_cache} if py_ast_cache else {}

    if file_cache is not None:
        for rel_path, ext, text in file_cache:
            if ext not in CODE_EXTS:
                continue
            scanned += 1
            _scan_stealth_file(os.path.join(repo_path, rel_path), rel_path, ext, text, findings, py_tree=ast_by_rel.get(rel_path))
    else:
        for dirpath, dirnames, filenames in os.walk(repo_path):
            # Allow .github/workflows while skipping other dot-dirs like .git/.venv
            dirnames[:] = [
                d for d in dirnames
                if d not in SKIP_DIRS and (not d.startswith(".") or d == ".github")
            ]
            for filename in sorted(filenames):
                ext = os.path.splitext(filename)[1].lower()
                if ext not in CODE_EXTS:
                    continue
                full_path = os.path.join(dirpath, filename)
                try:
                    with open(full_path, encoding="utf-8-sig", errors="ignore") as handle:
                        text = handle.read(MAX_FILE_BYTES)
                except OSError:
                    continue
                scanned += 1
                rel_path = os.path.relpath(full_path, repo_path)
                _scan_stealth_file(full_path, rel_path, ext, text, findings, py_tree=ast_by_rel.get(rel_path))

    # Dedupe by (rule, file, line)
    seen = set()
    unique = []
    for f in findings:
        key = (f.rule, f.file, f.line)
        if key not in seen:
            seen.add(key)
            unique.append(f)

    unique.sort(key=lambda f: (-f.score, f.file, f.line))
    return scanned, unique

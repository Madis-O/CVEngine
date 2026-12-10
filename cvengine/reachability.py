#Reachability.py  Static direct-import reachability analyzer for vulnerable dependencies
# Cross-references OSV findings against actual source imports (Python AST, JS/TS, Go, Rust, PHP, Ruby, Java)
# to distinguish directly imported [DIRECT] packages from unused/transitive [TRANSITIVE] ones.
import ast
import re
from collections import defaultdict

JS_EXTS = (".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs")
SKIP_DIRS = {
    ".git", ".venv", "venv", "env", "__pycache__", "node_modules",
    "build", "dist", "tests", "test", "__tests__", "e2e", "docs",
    "examples", ".tox", "vendor", "target", ".next", "coverage",
}

# Common PyPI distribution name -> top-level Python import module aliases
PYPI_IMPORT_ALIASES = {
    "pyyaml": ("yaml",),
    "pillow": ("pil",),
    "beautifulsoup4": ("bs4",),
    "scikit-learn": ("sklearn",),
    "opencv-python": ("cv2",),
    "opencv-python-headless": ("cv2",),
    "opencv-contrib-python": ("cv2",),
    "python-jose": ("jose",),
    "pyjwt": ("jwt",),
    "python-dotenv": ("dotenv",),
    "python-multipart": ("multipart", "python_multipart"),
    "pycryptodome": ("crypto",),
    "pycryptodomex": ("cryptodome",),
    "python-dateutil": ("dateutil",),
    "psycopg2-binary": ("psycopg2",),
    "mysqlclient": ("mysqldb",),
    "attrs": ("attr", "attrs"),
    "pyopenssl": ("openssl",),
    "pynacl": ("nacl",),
    "pymysql": ("pymysql",),
    "python-ldap": ("ldap",),
    "python-magic": ("magic",),
    "google-auth": ("google",),
    "google-cloud-storage": ("google",),
    "djangorestframework": ("rest_framework",),
    "flask-cors": ("flask_cors",),
    "flask-login": ("flask_login",),
    "uvicorn": ("uvicorn",),
    "starlette": ("starlette",),
    "ruamel.yaml": ("ruamel",),
    "markupsafe": ("markupsafe",),
    "protobuf": ("google",),
}

JS_IMPORT_RE = re.compile(
    r"""(?:(?:import|export)\s+(?:[^'"]+\s+from\s+)?|require\s*\(\s*|import\s*\(\s*)['"]([^'"\n]+)['"]"""
)
GO_IMPORT_STR_RE = re.compile(r'"([A-Za-z0-9._-]+/[A-Za-z0-9._/-]+)"')
RUST_USE_RE = re.compile(r"^\s*(?:pub\s+)?(?:use|extern\s+crate)\s+([A-Za-z_][A-Za-z0-9_]*)\b", re.MULTILINE)
PHP_USE_RE = re.compile(r"^\s*use\s+([A-Za-z_][A-Za-z0-9_\\]+)", re.MULTILINE)
RUBY_REQ_RE = re.compile(r"""^\s*require\s+['"]([^'"]+)['"]""", re.MULTILINE)
JAVA_IMPORT_RE = re.compile(r"^\s*import\s+(?:static\s+)?([A-Za-z0-9_.]+)", re.MULTILINE)


def _line_at(text, offset):
    return text.count("\n", 0, offset) + 1


def _is_skipped_app_file(rel_path):
    norm = rel_path.replace("\\", "/")
    parts = norm.split("/")
    base = parts[-1].lower()
    if any(p in SKIP_DIRS or p.startswith(".") for p in parts[:-1]):
        return True
    if base.startswith("test_") or base.endswith(("_test.py", "_test.go", ".d.ts")):
        return True
    if ".test." in base or ".spec." in base:
        return True
    return False


def _npm_package_from_spec(spec):
    if not spec or spec.startswith((".", "/", "node:", "http://", "https://")):
        return ""
    if spec.startswith("@"):
        parts = spec.split("/")
        return f"{parts[0]}/{parts[1]}".lower() if len(parts) >= 2 else ""
    return spec.split("/", 1)[0].lower()


def _pypi_candidate_modules(pkg_name):
    low = (pkg_name or "").strip().lower()
    if not low:
        return ()
    cands = {low.replace("-", "_"), low.replace("-", "_").split(".", 1)[0]}
    if low in PYPI_IMPORT_ALIASES:
        cands.update(PYPI_IMPORT_ALIASES[low])
    if low.startswith("python-") and len(low) > 7:
        cands.add(low[7:].replace("-", "_"))
    return tuple(cands)


def build_import_index(file_cache=None, py_ast_cache=None):
    # Returns {"ecosystems": set(...), "PyPI": {mod: [loc]}, "npm": {pkg: [loc]}, ...}
    index = {
        "ecosystems": set(),
        "PyPI": defaultdict(list),
        "npm": defaultdict(list),
        "Go": defaultdict(list),
        "crates.io": defaultdict(list),
        "Packagist": defaultdict(list),
        "RubyGems": defaultdict(list),
        "Maven": defaultdict(list),
    }

    def _add(eco, key, loc):
        bucket = index[eco][key]
        if len(bucket) < 5 and loc not in bucket:
            bucket.append(loc)

    if py_ast_cache:
        for rel_path, _lines, tree in py_ast_cache:
            if _is_skipped_app_file(rel_path):
                continue
            index["ecosystems"].add("PyPI")
            norm = rel_path.replace("\\", "/")
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".", 1)[0].lower()
                        _add("PyPI", top, f"{norm}:{node.lineno}")
                elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                    top = node.module.split(".", 1)[0].lower()
                    _add("PyPI", top, f"{norm}:{node.lineno}")

    if file_cache:
        for rel_path, ext, text in file_cache:
            if _is_skipped_app_file(rel_path):
                continue
            norm = rel_path.replace("\\", "/")
            if ext in JS_EXTS:
                index["ecosystems"].add("npm")
                for m in JS_IMPORT_RE.finditer(text):
                    pkg = _npm_package_from_spec(m.group(1))
                    if pkg:
                        _add("npm", pkg, f"{norm}:{_line_at(text, m.start())}")
            elif ext == ".go":
                index["ecosystems"].add("Go")
                for m in GO_IMPORT_STR_RE.finditer(text):
                    _add("Go", m.group(1).lower(), f"{norm}:{_line_at(text, m.start())}")
            elif ext == ".rs":
                index["ecosystems"].add("crates.io")
                for m in RUST_USE_RE.finditer(text):
                    _add("crates.io", m.group(1).lower(), f"{norm}:{_line_at(text, m.start())}")
            elif ext == ".php":
                index["ecosystems"].add("Packagist")
                for m in PHP_USE_RE.finditer(text):
                    segs = [s.lower() for s in m.group(1).strip("\\").split("\\") if s]
                    if len(segs) >= 2:
                        _add("Packagist", f"{segs[0]}/{segs[1]}", f"{norm}:{_line_at(text, m.start())}")
                    if segs:
                        _add("Packagist", segs[0], f"{norm}:{_line_at(text, m.start())}")
            elif ext == ".rb":
                index["ecosystems"].add("RubyGems")
                for m in RUBY_REQ_RE.finditer(text):
                    top = m.group(1).split("/", 1)[0].lower()
                    _add("RubyGems", top, f"{norm}:{_line_at(text, m.start())}")
            elif ext in (".java", ".kt"):
                index["ecosystems"].add("Maven")
                for m in JAVA_IMPORT_RE.finditer(text):
                    _add("Maven", m.group(1).lower(), f"{norm}:{_line_at(text, m.start())}")

    return index


def _lookup_dep_imports(dep, index):
    eco = dep.get("ecosystem", "")
    name = (dep.get("name") or "").strip().lower()
    if not eco or eco not in index["ecosystems"] or not name:
        return None, []

    hits = []
    if eco == "PyPI":
        for mod in _pypi_candidate_modules(name):
            hits.extend(index["PyPI"].get(mod, ()))
    elif eco == "npm":
        hits.extend(index["npm"].get(name, ()))
    elif eco == "Go":
        for imp_path, locs in index["Go"].items():
            if imp_path == name or imp_path.startswith(name + "/"):
                hits.extend(locs)
    elif eco == "crates.io":
        hits.extend(index["crates.io"].get(name.replace("-", "_"), ()))
    elif eco == "Packagist":
        vendor = name.split("/", 1)[0]
        hits.extend(index["Packagist"].get(name, ()))
        if not hits:
            hits.extend(index["Packagist"].get(vendor, ()))
    elif eco == "RubyGems":
        hits.extend(index["RubyGems"].get(name, ()))
        if not hits:
            hits.extend(index["RubyGems"].get(name.replace("-", "_"), ()))
    elif eco == "Maven":
        group = name.split(":", 1)[0]
        for imp_path, locs in index["Maven"].items():
            if imp_path == group or imp_path.startswith(group + "."):
                hits.extend(locs)
    else:
        return None, []

    unique = []
    for loc in hits:
        if loc not in unique:
            unique.append(loc)
        if len(unique) >= 3:
            break
    return bool(unique), unique


def annotate_dep_reachability(dep_findings, file_cache=None, py_ast_cache=None):
    if not dep_findings:
        return dep_findings
    index = build_import_index(file_cache=file_cache, py_ast_cache=py_ast_cache)
    for dep in dep_findings:
        reachable, locs = _lookup_dep_imports(dep, index)
        dep["reachable"] = reachable
        dep["imported_at"] = locs
    # Prioritize actively exploited (CISA KEV) and directly imported vulnerable packages above unused transitive ones
    dep_findings.sort(
        key=lambda row: (
            0 if row.get("kev") else 1,
            0 if row.get("reachable") is True else 1,
            -row.get("score", 0.0),
            -(row.get("epss") or 0.0),
        )
    )
    return dep_findings

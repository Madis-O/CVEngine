#Project.py  Recursive multi-ecosystem dependency & lockfile scanner
# Reads requirements.txt, poetry.lock, Pipfile.lock, uv.lock, package.json, package-lock.json, composer.lock/json, go.mod, Cargo.lock, Gemfile.lock, pom.xml, and Gradle build/catalog files.
import json
import os
import re
from collections import namedtuple
import xml.etree.ElementTree as ET
from cvengine.discover import DiscoverError

Unpinned = namedtuple("Unpinned", ["name", "version", "reason"])

SKIP_DIRS = {
    ".git", ".venv", "venv", "env", "__pycache__", "node_modules",
    "build", "dist", "vendor", "target", ".tox", ".mypy_cache",
}

LINE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(.*)$")
PINNED = re.compile(r"^===?\s*([^\s,*]+)$")
EXACT_SEMVER = re.compile(r"^v?(\d+\.\d+(?:\.\d+)?(?:[-+][A-Za-z0-9.-]+)?)$")
GO_REQUIRE = re.compile(r"^\s*([^\s/]+(?:/[^\s]+)+)\s+(v[^\s]+)")
TOML_PKG = re.compile(r'\[\[package\]\](.*?)(?=\[\[package\]\]|\Z)', re.DOTALL)
TOML_NAME = re.compile(r'^\s*name\s*=\s*"([^"]+)"', re.MULTILINE)
TOML_VER = re.compile(r'^\s*version\s*=\s*"([^"]+)"', re.MULTILINE)
GEM_SPEC = re.compile(r"^\s{4}([A-Za-z0-9_.-]+)\s+\(([^)\s]+)\)\s*$")
GRADLE_DEP = re.compile(
    r"""^\s*(?:implementation|api|compileOnly|runtimeOnly|classpath|compile|runtime|annotationProcessor)\s*(?:\(\s*)?['"]([A-Za-z0-9._-]+):([A-Za-z0-9._-]+):([^'"\s]+)['"]"""
)
TOML_KV = re.compile(r"""^\s*([A-Za-z0-9_.-]+)\s*=\s*['"]([^'"]+)['"]""")
TOML_LIB_MODULE = re.compile(r"""module\s*=\s*['"]([A-Za-z0-9._-]+:[A-Za-z0-9._-]+)['"]""")
TOML_LIB_GROUP = re.compile(r"""group\s*=\s*['"]([A-Za-z0-9._-]+)['"]""")
TOML_LIB_NAME = re.compile(r"""name\s*=\s*['"]([A-Za-z0-9._-]+)['"]""")
TOML_LIB_VER = re.compile(r"""\bversion\s*=\s*['"]([^'"]+)['"]""")
TOML_LIB_VER_REF = re.compile(r"""version\.ref\s*=\s*['"]([^'"]+)['"]""")


def read_requirements(path):
    try:
        with open(path, encoding="utf-8-sig") as handle:
            text = handle.read()
    except (OSError, UnicodeDecodeError):
        raise DiscoverError("folder", f"couldn't read {path}")
    packages = []
    skipped = []
    for line in re.sub(r"\\[ \t]*\n", " ", text).splitlines():
        line = re.split(r"(?:^|\s)#", line)[0]
        line = line.split(";")[0]
        line = re.split(r"\s--", line)[0].strip()
        if not line or line.startswith("-") or "://" in line or line.startswith((".", "/")):
            continue
        match = LINE.match(line)
        if not match:
            continue
        name, spec = match.group(1), match.group(2).strip()
        pinned = PINNED.match(spec)
        if pinned:
            packages.append((name, pinned.group(1), "PyPI"))
        else:
            skipped.append(Unpinned(name, spec or "any", "no exact version pinned"))
    return packages, skipped


def _read_toml_lock(path, ecosystem):
    try:
        with open(path, encoding="utf-8-sig") as handle:
            text = handle.read()
    except (OSError, UnicodeDecodeError):
        raise DiscoverError("folder", f"couldn't read {path}")
    packages = []
    for block in TOML_PKG.findall(text):
        n = TOML_NAME.search(block)
        v = TOML_VER.search(block)
        if n and v:
            packages.append((n.group(1), v.group(1), ecosystem))
    return packages, []


def read_poetry_lock(path):
    return _read_toml_lock(path, "PyPI")


def read_uv_lock(path):
    return _read_toml_lock(path, "PyPI")


def read_cargo_lock(path):
    return _read_toml_lock(path, "crates.io")


def read_pipfile_lock(path):
    try:
        with open(path, encoding="utf-8-sig") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        raise DiscoverError("folder", f"couldn't parse {path}")
    packages = []
    for section in ("default", "develop"):
        deps = data.get(section)
        if not isinstance(deps, dict):
            continue
        for name, info in deps.items():
            ver = (info or {}).get("version", "") if isinstance(info, dict) else ""
            if ver.startswith("=="):
                packages.append((name, ver[2:].strip(), "PyPI"))
    return packages, []


def read_package_json(path):
    try:
        with open(path, encoding="utf-8-sig") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        raise DiscoverError("folder", f"couldn't parse {path}")
    packages = []
    skipped = []
    for section in ("dependencies", "devDependencies"):
        deps = data.get(section)
        if not isinstance(deps, dict):
            continue
        for name, spec in deps.items():
            if not isinstance(spec, str):
                continue
            exact = EXACT_SEMVER.match(spec.strip())
            if exact:
                packages.append((name, exact.group(1), "npm"))
            else:
                skipped.append(Unpinned(name, spec.strip() or "any", "range version not exact"))
    return packages, skipped


def read_package_lock(path):
    try:
        with open(path, encoding="utf-8-sig") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        raise DiscoverError("folder", f"couldn't parse {path}")
    packages = []
    # npm lockfile v2/v3 ("packages")
    pkgs_map = data.get("packages")
    if isinstance(pkgs_map, dict):
        for key, info in pkgs_map.items():
            if not key or not isinstance(info, dict) or "version" not in info:
                continue
            name = info.get("name")
            if not name and "node_modules/" in key:
                name = key.split("node_modules/")[-1]
            if name:
                packages.append((name, str(info["version"]), "npm"))
        return packages, []
    # npm lockfile v1 ("dependencies")
    deps = data.get("dependencies")
    if isinstance(deps, dict):
        for name, info in deps.items():
            if isinstance(info, dict) and "version" in info:
                packages.append((name, str(info["version"]), "npm"))
    return packages, []


def _split_npm_name_ver(token):
    # Parse '@scope/pkg@1.2.3(peer)' or 'pkg@1.2.3' or '/pkg/1.2.3' -> (name, version)
    cleaned = token.strip().strip("'\"").lstrip("/")
    if "(" in cleaned:
        cleaned = cleaned.split("(", 1)[0]
    if "_" in cleaned and "@" not in cleaned and "/" in cleaned:
        cleaned = cleaned.split("_", 1)[0]
    if cleaned.startswith("@"):
        idx = cleaned.find("@", 1)
        if idx > 1:
            return cleaned[:idx], cleaned[idx + 1:]
        parts = cleaned.split("/")
        if len(parts) >= 3:
            return f"{parts[0]}/{parts[1]}", parts[2]
        return "", ""
    if "@" in cleaned:
        name, ver = cleaned.rsplit("@", 1)
        return name, ver
    if "/" in cleaned:
        name, ver = cleaned.rsplit("/", 1)
        return name, ver
    return "", ""


def read_pnpm_lock(path):
    try:
        with open(path, encoding="utf-8-sig") as handle:
            lines = handle.readlines()
    except OSError:
        raise DiscoverError("folder", f"couldn't read {path}")
    packages = []
    seen = set()
    in_packages = False
    for raw in lines:
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        stripped = raw.strip()
        if indent == 0:
            in_packages = stripped == "packages:"
            continue
        if not in_packages or indent != 2 or not stripped.endswith(":"):
            continue
        key = stripped[:-1].strip()
        name, ver = _split_npm_name_ver(key)
        if name and ver and ver[0].isdigit() and (name, ver) not in seen:
            seen.add((name, ver))
            packages.append((name, ver, "npm"))
    return packages, []


def read_yarn_lock(path):
    try:
        with open(path, encoding="utf-8-sig") as handle:
            lines = handle.readlines()
    except OSError:
        raise DiscoverError("folder", f"couldn't read {path}")
    packages = []
    seen = set()
    cur_name = ""
    ver_re = re.compile(r'^\s+version(?::\s*|\s+)"?([^"\s]+)"?')
    for raw in lines:
        stripped = raw.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("__metadata"):
            continue
        if not raw.startswith((" ", "\t")) and stripped.endswith(":"):
            first = stripped[:-1].split(",", 1)[0].strip().strip("'\"")
            if first.startswith("@"):
                idx = first.find("@", 1)
                cur_name = first[:idx] if idx > 1 else ""
            elif "@" in first:
                cur_name = first.split("@", 1)[0]
            else:
                cur_name = ""
            continue
        if cur_name:
            m = ver_re.match(raw)
            if m:
                ver = m.group(1).strip("'\"")
                if ver and ver[0].isdigit() and (cur_name, ver) not in seen:
                    seen.add((cur_name, ver))
                    packages.append((cur_name, ver, "npm"))
                cur_name = ""
    return packages, []


def read_bun_lock(path):
    try:
        with open(path, encoding="utf-8-sig") as handle:
            raw = handle.read()
        # Bun 1.2+ text lockfile is JSONC with trailing commas
        cleaned = re.sub(r",(\s*[}\]])", r"\1", raw)
        data = json.loads(cleaned)
    except (OSError, ValueError):
        raise DiscoverError("folder", f"couldn't parse {path}")
    packages = []
    seen = set()
    pkgs = data.get("packages")
    if isinstance(pkgs, dict):
        for entry in pkgs.values():
            if not isinstance(entry, list) or not entry or not isinstance(entry[0], str):
                continue
            name, ver = _split_npm_name_ver(entry[0])
            if name and ver and ver[0].isdigit() and (name, ver) not in seen:
                seen.add((name, ver))
                packages.append((name, ver, "npm"))
    return packages, []


def read_nuget_lock(path):
    try:
        with open(path, encoding="utf-8-sig") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        raise DiscoverError("folder", f"couldn't parse {path}")
    packages = []
    seen = set()
    deps = data.get("dependencies")
    if isinstance(deps, dict):
        for tfm_pkgs in deps.values():
            if not isinstance(tfm_pkgs, dict):
                continue
            for name, info in tfm_pkgs.items():
                if not isinstance(info, dict):
                    continue
                ver = str(info.get("resolved") or "").strip()
                if name and ver and (name, ver) not in seen:
                    seen.add((name, ver))
                    packages.append((name, ver, "NuGet"))
    return packages, []


CSPROJ_PKGREF_RE = re.compile(
    r"<PackageReference\b([^>]*)/?>",
    re.IGNORECASE,
)


def read_csproj(path):
    try:
        with open(path, encoding="utf-8-sig") as handle:
            text = handle.read()
    except OSError:
        raise DiscoverError("folder", f"couldn't read {path}")
    packages = []
    skipped = []
    seen = set()
    for m in CSPROJ_PKGREF_RE.finditer(text):
        attrs = m.group(1)
        inc_m = re.search(r'\bInclude\s*=\s*["\']([^"\']+)["\']', attrs, re.IGNORECASE)
        ver_m = re.search(r'\bVersion\s*=\s*["\']([^"\']+)["\']', attrs, re.IGNORECASE)
        if not inc_m:
            continue
        name = inc_m.group(1).strip()
        if not ver_m:
            skipped.append(Unpinned(name, "unpinned", "no Version attribute in csproj"))
            continue
        ver = ver_m.group(1).strip()
        if ver.startswith("$(") or "*" in ver or "[" in ver or "(" in ver:
            skipped.append(Unpinned(name, ver, "dynamic or range version"))
            continue
        if (name, ver) not in seen:
            seen.add((name, ver))
            packages.append((name, ver, "NuGet"))
    return packages, skipped


def read_composer_lock(path):
    try:
        with open(path, encoding="utf-8-sig") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        raise DiscoverError("folder", f"couldn't parse {path}")
    packages = []
    for section in ("packages", "packages-dev"):
        for item in data.get(section) or []:
            if isinstance(item, dict) and item.get("name") and item.get("version"):
                packages.append((item["name"], str(item["version"]).lstrip("v"), "Packagist"))
    return packages, []


def read_composer_json(path):
    try:
        with open(path, encoding="utf-8-sig") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        raise DiscoverError("folder", f"couldn't parse {path}")
    packages = []
    skipped = []
    for section in ("require", "require-dev"):
        deps = data.get(section)
        if not isinstance(deps, dict):
            continue
        for name, spec in deps.items():
            if "/" not in name or not isinstance(spec, str):
                continue
            exact = EXACT_SEMVER.match(spec.strip())
            if exact:
                packages.append((name, exact.group(1), "Packagist"))
            else:
                skipped.append(Unpinned(name, spec.strip() or "any", "range version not exact"))
    return packages, skipped


def read_go_mod(path):
    try:
        with open(path, encoding="utf-8-sig") as handle:
            lines = handle.readlines()
    except (OSError, UnicodeDecodeError):
        raise DiscoverError("folder", f"couldn't read {path}")
    packages = []
    in_block = False
    for raw in lines:
        line = raw.split("//")[0].strip()
        if not line:
            continue
        if line.startswith("require ("):
            in_block = True
            continue
        if in_block and line == ")":
            in_block = False
            continue
        if line.startswith("require "):
            line = line[len("require "):].strip()
        elif not in_block:
            continue
        match = GO_REQUIRE.match(line)
        if match:
            packages.append((match.group(1), match.group(2), "Go"))
    return packages, []


def read_gemfile_lock(path):
    try:
        with open(path, encoding="utf-8-sig") as handle:
            lines = handle.readlines()
    except (OSError, UnicodeDecodeError):
        raise DiscoverError("folder", f"couldn't read {path}")
    packages = []
    in_specs = False
    for line in lines:
        stripped = line.strip()
        if stripped == "specs:":
            in_specs = True
            continue
        if in_specs and not line.startswith(" "):
            in_specs = False
        if in_specs:
            match = GEM_SPEC.match(line)
            if match:
                packages.append((match.group(1), match.group(2), "RubyGems"))
    return packages, []


POM_PROP = re.compile(r"\$\{([^}]+)\}")
POM_MAX_PARENTS = 10  # parent chain depth we follow on disk


def _load_pom(path):
    """Parse one pom.xml safely. Returns (root, ns) or raises DiscoverError."""
    try:
        with open(path, encoding="utf-8-sig", errors="replace") as handle:
            raw = handle.read(2 * 1024 * 1024)
    except OSError:
        raise DiscoverError("folder", f"couldn't parse {path}")
    # Reject DTD/entity declarations up front to prevent XXE / Billion Laughs XML bombs on untrusted repos
    if re.search(r"<!\s*(?:DOCTYPE|ENTITY)\b", raw, re.IGNORECASE):
        raise DiscoverError("folder", f"refused XML with DOCTYPE/ENTITY in {path}")
    try:
        root = ET.fromstring(raw)  # cvengine: ignore[xxe-xml]
    except ET.ParseError:
        raise DiscoverError("folder", f"couldn't parse {path}")
    ns = root.tag.split("}")[0] + "}" if root.tag.startswith("{") else ""
    return root, ns


def _pom_text(node, ns, tag):
    el = node.find(f"{ns}{tag}") if node is not None else None
    return (el.text or "").strip() if el is not None and el.text else ""


def _pom_chain(path):
    """This pom plus the parents we can find on disk, child first. A parent only counts if its
    groupId:artifactId matches what the child declares (relativePath defaults to ../pom.xml)."""
    chain, seen = [], set()
    cur = os.path.realpath(path)
    while cur and cur not in seen and len(chain) <= POM_MAX_PARENTS:
        seen.add(cur)
        try:
            root, ns = _load_pom(cur)
        except DiscoverError:
            if not chain:
                raise
            break
        chain.append((root, ns))
        parent = root.find(f"{ns}parent")
        if parent is None:
            break
        rel = parent.find(f"{ns}relativePath")
        if rel is not None and not (rel.text or "").strip():
            break  # <relativePath/>: parent comes from a repository, not this tree
        rel_path = (rel.text or "").strip() if rel is not None else "../pom.xml"
        nxt = os.path.normpath(os.path.join(os.path.dirname(cur), rel_path))
        if os.path.isdir(nxt):
            nxt = os.path.join(nxt, "pom.xml")
        if not os.path.isfile(nxt):
            break
        try:
            proot, pns = _load_pom(nxt)
        except DiscoverError:
            break
        want = (_pom_text(parent, ns, "groupId"), _pom_text(parent, ns, "artifactId"))
        have = (_pom_text(proot, pns, "groupId") or _pom_text(proot.find(f"{pns}parent"), pns, "groupId"),
                _pom_text(proot, pns, "artifactId"))
        if want != have:
            break  # some other pom sits there, not our parent
        cur = os.path.realpath(nxt)
    return chain


def _pom_context(chain):
    """Merged properties and dependencyManagement versions, child wins over parent."""
    props, mgmt = {}, {}
    for root, ns in reversed(chain):  # root-most parent first, child overrides
        parent = root.find(f"{ns}parent")
        pver = _pom_text(parent, ns, "version")
        version = _pom_text(root, ns, "version") or pver
        group = _pom_text(root, ns, "groupId") or _pom_text(parent, ns, "groupId")
        for key, val in (("project.version", version), ("version", version), ("pom.version", version),
                         ("project.groupId", group), ("project.artifactId", _pom_text(root, ns, "artifactId")),
                         ("project.parent.version", pver), ("parent.version", pver)):
            if val:
                props[key] = val
        block = root.find(f"{ns}properties")
        if block is not None:
            for el in block:
                if isinstance(el.tag, str) and el.text and el.text.strip():
                    props[el.tag.split("}")[-1]] = el.text.strip()
        dm = root.find(f"{ns}dependencyManagement")
        if dm is not None:
            for dep in dm.findall(f".//{ns}dependency"):
                g, a, v = _pom_text(dep, ns, "groupId"), _pom_text(dep, ns, "artifactId"), _pom_text(dep, ns, "version")
                if g and a and v:
                    mgmt[(g, a)] = v
    return props, mgmt


def _pom_resolve(value, props):
    # ${a} -> value, nested ${${x}.version} style chains get a few rounds, then we give up
    for _ in range(5):
        if "${" not in value:
            return value
        value = POM_PROP.sub(lambda m: props.get(m.group(1).strip(), m.group(0)), value)
    return value


def read_pom_xml(path):
    chain = _pom_chain(path)
    root, ns = chain[0]
    props, mgmt = _pom_context(chain)
    packages = []
    skipped = []
    for dep in root.findall(f".//{ns}dependency"):
        g = _pom_resolve(_pom_text(dep, ns, "groupId"), props)
        a = _pom_resolve(_pom_text(dep, ns, "artifactId"), props)
        if not g or not a or "${" in g or "${" in a:
            continue
        coord = f"{g}:{a}"
        raw = _pom_text(dep, ns, "version") or mgmt.get((g, a), "") or mgmt.get(
            (_pom_text(dep, ns, "groupId"), _pom_text(dep, ns, "artifactId")), "")
        ver = _pom_resolve(raw, props)
        if ver and "${" not in ver and not ver.startswith(("[", "(")):
            packages.append((coord, ver, "Maven"))
        elif not raw:
            skipped.append(Unpinned(coord, "inherited", "version comes from a parent POM or BOM not in this repo"))
        elif "${" in ver:
            skipped.append(Unpinned(coord, raw, "property not defined in this POM or its parents"))
        else:
            skipped.append(Unpinned(coord, ver, "Maven version range"))
    return packages, skipped


def read_gradle(path):
    try:
        with open(path, encoding="utf-8-sig") as handle:
            lines = handle.readlines()
    except (OSError, UnicodeDecodeError):
        raise DiscoverError("folder", f"couldn't read {path}")
    packages = []
    skipped = []
    for raw in lines:
        line = raw.split("//")[0].strip()
        if not line:
            continue
        match = GRADLE_DEP.match(line)
        if not match:
            continue
        coord = f"{match.group(1)}:{match.group(2)}"
        ver = match.group(3).strip()
        if "$" in ver or ver.endswith("+") or ver.startswith("[") or ver.startswith("("):
            skipped.append(Unpinned(coord, ver, "dynamic or variable Gradle version"))
        else:
            packages.append((coord, ver, "Maven"))
    return packages, skipped


def read_gradle_catalog(path):
    try:
        with open(path, encoding="utf-8-sig") as handle:
            lines = handle.readlines()
    except (OSError, UnicodeDecodeError):
        raise DiscoverError("folder", f"couldn't read {path}")
    versions = {}
    packages = []
    skipped = []
    section = ""
    for raw in lines:
        line = raw.split("#")[0].strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip()
            continue
        if section == "versions":
            m = TOML_KV.match(line)
            if m:
                versions[m.group(1)] = m.group(2)
        elif section == "libraries":
            if "=" not in line:
                continue
            rhs = line.split("=", 1)[1].strip()
            if rhs.startswith(("'", '"')):
                val = rhs.strip("'\" ")
                parts = val.split(":")
                if len(parts) == 3 and parts[2]:
                    packages.append((f"{parts[0]}:{parts[1]}", parts[2], "Maven"))
                continue
            mod = TOML_LIB_MODULE.search(rhs)
            if mod:
                coord = mod.group(1)
            else:
                g = TOML_LIB_GROUP.search(rhs)
                n = TOML_LIB_NAME.search(rhs)
                if not (g and n):
                    continue
                coord = f"{g.group(1)}:{n.group(1)}"
            ver_m = TOML_LIB_VER.search(rhs)
            ref_m = TOML_LIB_VER_REF.search(rhs)
            ver = ver_m.group(1) if ver_m else (versions.get(ref_m.group(1), "") if ref_m else "")
            if ver:
                packages.append((coord, ver, "Maven"))
            else:
                skipped.append(Unpinned(coord, "unresolved", "unresolved Gradle catalog version"))
    return packages, skipped


# Lockfiles take precedence over loose manifests in the same directory
LOCK_PRECEDENCE = {
    "package-lock.json": "package.json",
    "pnpm-lock.yaml": "package.json",
    "yarn.lock": "package.json",
    "bun.lock": "package.json",
    "composer.lock": "composer.json",
    "packages.lock.json": "*.csproj",
}

READERS = {
    "requirements.txt": read_requirements,
    "poetry.lock": read_poetry_lock,
    "Pipfile.lock": read_pipfile_lock,
    "uv.lock": read_uv_lock,
    "package-lock.json": read_package_lock,
    "pnpm-lock.yaml": read_pnpm_lock,
    "yarn.lock": read_yarn_lock,
    "bun.lock": read_bun_lock,
    "package.json": read_package_json,
    "packages.lock.json": read_nuget_lock,
    "composer.lock": read_composer_lock,
    "composer.json": read_composer_json,
    "go.mod": read_go_mod,
    "Cargo.lock": read_cargo_lock,
    "Gemfile.lock": read_gemfile_lock,
    "pom.xml": read_pom_xml,
    "build.gradle": read_gradle,
    "build.gradle.kts": read_gradle,
    "libs.versions.toml": read_gradle_catalog,
}


def read_project(folder):
    folder = os.path.expanduser(folder)
    if not os.path.isdir(folder):
        raise DiscoverError("folder", f"{folder} isn't a folder")
    seen_pkgs = {}
    skipped = []
    found = False

    for dirpath, dirnames, filenames in os.walk(folder):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
        files_set = set(filenames)
        # If a lockfile is present in this directory, skip its looser manifest sibling
        suppressed = {manifest for lock, manifest in LOCK_PRECEDENCE.items() if lock in files_set}
        for filename, reader in READERS.items():
            if filename in files_set and filename not in suppressed:
                found = True
                path = os.path.join(dirpath, filename)
                try:
                    more, less = reader(path)
                except DiscoverError:
                    continue
                for pkg in more:
                    seen_pkgs[pkg] = None
                skipped += less
        if "*.csproj" not in suppressed:
            for filename in sorted(filenames):
                if filename.lower().endswith(".csproj"):
                    found = True
                    try:
                        more, less = read_csproj(os.path.join(dirpath, filename))
                    except DiscoverError:
                        continue
                    for pkg in more:
                        seen_pkgs[pkg] = None
                    skipped += less

    if not found:
        raise DiscoverError("folder", f"no dependency files in {folder}")
    return list(seen_pkgs.keys()), skipped

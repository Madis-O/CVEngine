#Project.py  Recursive multi-ecosystem dependency & lockfile scanner
# Reads requirements.txt, poetry.lock, Pipfile.lock, uv.lock, package.json, package-lock.json, composer.lock/json, go.mod, Cargo.lock, Gemfile.lock, and pom.xml.
import json
import os
import re
from collections import namedtuple
import xml.etree.ElementTree as ET
from discover import DiscoverError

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


def read_pom_xml(path):
    try:
        tree = ET.parse(path)
        root = tree.getroot()
    except (OSError, ET.ParseError):
        raise DiscoverError("folder", f"couldn't parse {path}")
    ns = ""
    if root.tag.startswith("{"):
        ns = root.tag.split("}")[0] + "}"
    packages = []
    skipped = []
    for dep in root.findall(f".//{ns}dependency"):
        g = dep.find(f"{ns}groupId")
        a = dep.find(f"{ns}artifactId")
        v = dep.find(f"{ns}version")
        if g is None or a is None or not g.text or not a.text:
            continue
        coord = f"{g.text.strip()}:{a.text.strip()}"
        ver = (v.text or "").strip() if v is not None else ""
        if ver and not ver.startswith("${"):
            packages.append((coord, ver, "Maven"))
        else:
            skipped.append(Unpinned(coord, ver or "inherited", "version uses property or parent POM"))
    return packages, skipped


# Lockfiles take precedence over loose manifests in the same directory
LOCK_PRECEDENCE = {
    "package-lock.json": "package.json",
    "composer.lock": "composer.json",
}

READERS = {
    "requirements.txt": read_requirements,
    "poetry.lock": read_poetry_lock,
    "Pipfile.lock": read_pipfile_lock,
    "uv.lock": read_uv_lock,
    "package-lock.json": read_package_lock,
    "package.json": read_package_json,
    "composer.lock": read_composer_lock,
    "composer.json": read_composer_json,
    "go.mod": read_go_mod,
    "Cargo.lock": read_cargo_lock,
    "Gemfile.lock": read_gemfile_lock,
    "pom.xml": read_pom_xml,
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

    if not found:
        raise DiscoverError("folder", f"no dependency files in {folder}")
    return list(seen_pkgs.keys()), skipped

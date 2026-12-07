#Project.py  Read a project folder's dependency files (requirements.txt, package.json, go.mod)
import json
import os
import re
from collections import namedtuple
from discover import DiscoverError

Unpinned = namedtuple("Unpinned", ["name", "version", "reason"])

LINE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(.*)$")
PINNED = re.compile(r"^===?\s*([^\s,*]+)$")
NPM_EXACT = re.compile(r"^v?(\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?)$")
GO_REQUIRE = re.compile(r"^\s*([^\s/]+(?:/[^\s]+)+)\s+(v[^\s]+)")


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
            spec = spec.strip()
            exact = NPM_EXACT.match(spec)
            if exact:
                packages.append((name, exact.group(1), "npm"))
            else:
                skipped.append(Unpinned(name, spec or "any", "range version not exact"))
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


# Same plugin registry pattern as discover.py
READERS = {
    "requirements.txt": read_requirements,
    "package.json": read_package_json,
    "go.mod": read_go_mod,
}


def read_project(folder):
    folder = os.path.expanduser(folder)
    if not os.path.isdir(folder):
        raise DiscoverError("folder", f"{folder} isn't a folder")
    packages = []
    skipped = []
    found = False
    for filename, reader in READERS.items():
        path = os.path.join(folder, filename)
        if os.path.isfile(path):
            found = True
            more, less = reader(path)
            packages += more
            skipped += less
    if not found:
        raise DiscoverError("folder", f"no dependency files in {folder}")
    return packages, skipped

#Menu.py  Interactive terminal UX for CVEngine
# Clean arrow-key menus with inline descriptions, subtle styling, back navigation, and export picker.
import os
import platform
import shutil
import sys
import questionary
from questionary import Choice, Style

THEME = Style([
    ("qmark", "fg:#d97757 bold"),
    ("question", "bold"),
    ("pointer", "fg:#d97757 bold"),
    ("highlighted", "bold"),
    ("selected", "fg:#d97757"),
    ("answer", "fg:#6bbf8e bold"),
    ("instruction", "fg:#777777"),
    ("desc", "fg:#808080"),
])

PTR = "❯"
HINT = "↑/↓ move · enter select · ctrl-c quit"


def _item(label, desc, value):
    return Choice(
        title=[("", f"{label:<22}"), ("class:desc", desc)],
        value=value,
    )


def show_banner(version="0.2.0"):
    cwd = os.getcwd()
    home = os.path.expanduser("~")
    if cwd.startswith(home):
        cwd = "~" + cwd[len(home):]
    if sys.stdout.isatty():
        print(f"\n\033[1;38;2;217;119;87m╭─ CVEngine\033[0m \033[90mv{version}\033[0m")
        print(f"\033[90m╰─ OSV · taint · static · ReDoS · hunt  |  {cwd}\033[0m\n")
    else:
        print(f"CVEngine v{version} | {cwd}")


def choose_scan():
    while True:
        kind = questionary.select(
            "Select action",
            choices=[
                _item("Full Repo Audit", "Secrets, taint, static, ReDoS, hunt & deps", "audit"),
                _item("Scan Project Folder", "Check lockfiles across 7 ecosystems via OSV", "folder"),
                _item("Scan Installed", "Check pip, npm, apt, or rpm on this machine", "packages"),
                _item("Hunt a Repo", "Sandboxed Hypothesis crash fuzzing (Python)", "hunt"),
                _item("Lookup Package", "Check a single PyPI package & version", "package"),
                Choice(title=[("class:desc", "Exit")], value=None),
            ],
            qmark=PTR,
            pointer=PTR,
            instruction=HINT,
            style=THEME,
        ).ask()

        if kind != "packages":
            return kind

        pkg_choices = [
            _item("pip", "Python packages in current environment", "pip"),
            _item("npm", "Global Node.js packages", "npm"),
        ]
        if platform.system() == "Linux":
            if shutil.which("dpkg-query"):
                pkg_choices.append(_item("apt", "Debian / Ubuntu system packages", "apt"))
            if shutil.which("rpm"):
                pkg_choices.append(_item("rpm", "Rocky / AlmaLinux system packages", "rpm"))
        pkg_choices.append(Choice(title=[("class:desc", "← Back")], value="__back__"))

        picked = questionary.select(
            "Package ecosystem",
            choices=pkg_choices,
            qmark=PTR,
            pointer=PTR,
            instruction=HINT,
            style=THEME,
        ).ask()

        if picked == "__back__":
            continue
        return picked


def choose_folder():
    return questionary.path(
        "Project folder",
        default=".",
        qmark=PTR,
        style=THEME,
    ).ask()


def choose_repo():
    return questionary.text(
        "Repo path or git URL",
        default=".",
        qmark=PTR,
        style=THEME,
    ).ask()


def choose_package():
    name = questionary.text("PyPI package name", qmark=PTR, style=THEME).ask()
    if not name or not name.strip():
        return None, None
    version = questionary.text("Version (e.g. 3.0.0)", qmark=PTR, style=THEME).ask()
    if not version or not version.strip():
        return None, None
    return name.strip(), version.strip()


def choose_audit_export():
    kind = questionary.select(
        "Export report",
        choices=[
            _item("Terminal only", "Print findings here, no file written", None),
            _item("Markdown report", "Ticket-ready summary (.md)", "md"),
            _item("GHSA / CVE draft", "Disclosure template with CWE & CVSS 3.1 (.md)", "advisory"),
            _item("SARIF 2.1.0", "GitHub Code Scanning / SIEM format (.sarif)", "sarif"),
            _item("JSON report", "Machine-readable full output (.json)", "json"),
        ],
        qmark=PTR,
        pointer=PTR,
        instruction=HINT,
        style=THEME,
    ).ask()

    if not kind:
        return None, None, None

    defaults = {
        "md": "cvengine-report.md",
        "json": "cvengine-report.json",
        "advisory": "cvengine-advisory.md",
        "sarif": "cvengine.sarif",
    }
    path = questionary.text(
        "Output file",
        default=defaults[kind],
        qmark=PTR,
        style=THEME,
    ).ask()
    if not path or not path.strip():
        return None, None, None
    path = path.strip()
    if kind in ("md", "json"):
        return path, None, None
    if kind == "advisory":
        return None, path, None
    return None, None, path

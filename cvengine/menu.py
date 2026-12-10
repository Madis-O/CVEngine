#Menu.py  Interactive terminal UX for CVEngine
# Clean arrow-key menus with inline descriptions, Esc-to-back support, export picker, and persistent Settings.
import os
import platform
import shutil
import sys
import questionary
from prompt_toolkit.key_binding import KeyBindings, merge_key_bindings
from questionary import Choice, Style

from cvengine.config import reset_config, save_config
from cvengine.display import UI_THEMES, accent, get_theme, muted, set_theme, warn

ESC = "__esc__"


def _esc_bindings():
    kb = KeyBindings()

    @kb.add("escape", eager=True)
    def _on_escape(event):
        event.app.exit(result=ESC)

    return kb


_ESC_KB = _esc_bindings()


def _ask(question):
    if hasattr(question, "application"):
        question.application.key_bindings = merge_key_bindings(
            [question.application.key_bindings, _ESC_KB]
        )
        question.application.ttimeoutlen = 0.05
        question.application.timeoutlen = 0.05
    return question.ask()


def _style():
    ui = UI_THEMES.get(get_theme())
    if not ui:
        return Style([])
    return Style([
        ("qmark", f"fg:{ui['accent_hex']} bold"),
        ("question", "bold"),
        ("pointer", f"fg:{ui['accent_hex']} bold"),
        ("highlighted", "bold"),
        ("selected", f"fg:{ui['accent_hex']}"),
        ("answer", f"fg:{ui['answer_hex']}"),
        ("instruction", f"fg:{ui['muted_hex']}"),
        ("desc", f"fg:{ui['muted_hex']}"),
    ])


PTR = "❯"
HINT = "↑/↓ move · enter select · esc back · ctrl-c quit"


def _item(label, desc, value):
    return Choice(
        title=[("", f"{label:<19}"), ("class:desc", desc)],
        value=value,
    )


def show_banner(version="0.2.0"):
    cwd = os.getcwd()
    home = os.path.expanduser("~")
    if cwd.startswith(home):
        cwd = "~" + cwd[len(home):]
    if sys.stdout.isatty():
        print(f"\n{accent('╭─ CVEngine')} {muted(f'v{version}')}")
        print(f"{muted(f'╰─ OSV · taint · static · ReDoS · hunt  |  {cwd}')}\n")
    else:
        print(f"CVEngine v{version} | {cwd}")


def choose_scan():
    while True:
        kind = _ask(questionary.select(
            "Action",
            choices=[
                _item("Full Repo Audit", "Secrets, taint, static, hunt & deps", "audit"),
                _item("Project Folder", "Lockfiles across 7 ecosystems (OSV)", "folder"),
                _item("Installed Packages", "pip, npm, apt, or rpm on this host", "packages"),
                _item("Hunt a Repo", "Sandboxed Python crash fuzzing", "hunt"),
                _item("Lookup Package", "Single PyPI package & version", "package"),
                _item("Update CVEngine", "Pull latest build from GitHub", "update"),
                _item("Settings", "Theme, examples, sandbox & exports", "settings"),
                Choice(title=[("class:desc", "Exit")], value="__exit__"),
            ],
            qmark=PTR,
            pointer=PTR,
            instruction=HINT,
            style=_style(),
        ))

        if kind in (None, ESC, "__exit__"):
            return None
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

        picked = _ask(questionary.select(
            "Package ecosystem",
            choices=pkg_choices,
            qmark=PTR,
            pointer=PTR,
            instruction=HINT,
            style=_style(),
        ))

        if picked in (ESC, "__back__"):
            continue
        return picked


def choose_settings(cfg):
    while True:
        deps_label = "On" if cfg["check_deps"] else "Off (offline)"
        sandbox_label = "auto (strict)" if cfg["sandbox"] == "auto" else "unsafe (scrubbed env + rlimits)"
        fail_label = cfg["fail_on"] or "none"

        choice = _ask(questionary.select(
            "Settings (saved to ~/.cvengine.json)",
            choices=[
                _item("Color theme", f"Current: {cfg['theme']} (dark / light / mono)", "theme"),
                _item("Hunt examples", f"Current: {cfg['examples']} per target", "examples"),
                _item("OSV dep checks", f"Current: {deps_label}", "check_deps"),
                _item("Hunt sandbox", f"Current: {sandbox_label}", "sandbox"),
                _item("Default export", f"Current: {cfg['default_export']}", "default_export"),
                _item("CI fail-on gate", f"Current: {fail_label}", "fail_on"),
                _item("Reset defaults", "Restore factory settings", "reset"),
                Choice(title=[("class:desc", "← Back")], value="__back__"),
            ],
            qmark=PTR,
            pointer=PTR,
            instruction=HINT,
            style=_style(),
        ))

        if choice in (None, ESC, "__back__"):
            return cfg

        if choice == "theme":
            picked = _ask(questionary.select(
                "Color theme (NO_COLOR env overrides to mono)",
                choices=[
                    _item("dark", "High-contrast palette for dark terminals", "dark"),
                    _item("light", "High-contrast palette for light/glare screens", "light"),
                    _item("mono", "No ANSI colors, plain text labels only", "mono"),
                ],
                qmark=PTR,
                pointer=PTR,
                instruction=HINT,
                style=_style(),
            ))
            if picked not in (None, ESC):
                cfg["theme"] = picked
                set_theme(picked)
                save_config(cfg)
        elif choice == "examples":
            picked = _ask(questionary.select(
                "Hypothesis examples per hunt target",
                choices=[
                    _item("25", "Fast quick-check", 25),
                    _item("50", "Balanced default", 50),
                    _item("100", "Thorough", 100),
                    _item("250", "Deep stress test", 250),
                ],
                qmark=PTR,
                pointer=PTR,
                instruction=HINT,
                style=_style(),
            ))
            if picked not in (None, ESC):
                cfg["examples"] = picked
                save_config(cfg)
        elif choice == "check_deps":
            cfg["check_deps"] = not cfg["check_deps"]
            save_config(cfg)
        elif choice == "sandbox":
            picked = _ask(questionary.select(
                "Hunt sandbox mode",
                choices=[
                    _item("auto (strict)", "Require firejail/docker/podman; warn if missing", "auto"),
                    _item("unsafe (opt-in)", "Allow host run with scrubbed env + rlimits only", "unsafe"),
                ],
                qmark=PTR,
                pointer=PTR,
                instruction=HINT,
                style=_style(),
            ))
            if picked not in (None, ESC):
                cfg["sandbox"] = picked
                save_config(cfg)
        elif choice == "default_export":
            picked = _ask(questionary.select(
                "Default audit report export",
                choices=[
                    _item("ask", "Ask after picking repo", "ask"),
                    _item("none", "Terminal output only", "none"),
                    _item("md", "Markdown report (cvengine-report.md)", "md"),
                    _item("advisory", "GHSA / CVE draft (cvengine-advisory.md)", "advisory"),
                    _item("sarif", "SARIF 2.1.0 (cvengine.sarif)", "sarif"),
                    _item("json", "JSON report (cvengine-report.json)", "json"),
                ],
                qmark=PTR,
                pointer=PTR,
                instruction=HINT,
                style=_style(),
            ))
            if picked not in (None, ESC):
                cfg["default_export"] = picked
                save_config(cfg)
        elif choice == "fail_on":
            picked = _ask(questionary.select(
                "Exit with code 2 when finding reaches",
                choices=[
                    _item("none", "Never fail exit code on findings", "__none__"),
                    _item("critical", "CVSS >= 9.0", "critical"),
                    _item("high", "CVSS >= 7.0", "high"),
                    _item("medium", "CVSS >= 4.0", "medium"),
                    _item("low", "CVSS >= 0.1", "low"),
                ],
                qmark=PTR,
                pointer=PTR,
                instruction=HINT,
                style=_style(),
            ))
            if picked not in (None, ESC):
                cfg["fail_on"] = None if picked == "__none__" else picked
                save_config(cfg)
        elif choice == "reset":
            cfg = reset_config()
            set_theme(cfg["theme"])


def confirm_unsafe_hunt():
    print(f"\n{warn('WARNING:')} No firejail/docker/podman sandbox detected.")
    print(muted("Hunting imports target Python modules on your host (scrubbed env + rlimits only).") + "\n")
    ans = _ask(questionary.confirm(
        "Run anyway against a trusted local repo?",
        default=False,
        qmark=PTR,
        style=_style(),
    ))
    return ans is True


def choose_folder():
    val = _ask(questionary.path(
        "Project folder ('.' for cwd, esc to go back)",
        default="",
        qmark=PTR,
        style=_style(),
    ))
    if not val or val == ESC or not val.strip():
        return None
    return val.strip()


def choose_repo():
    val = _ask(questionary.text(
        "Repo path or git URL ('.' for cwd, esc to go back)",
        default="",
        qmark=PTR,
        style=_style(),
    ))
    if not val or val == ESC or not val.strip():
        return None
    return val.strip()


def choose_package():
    name = _ask(questionary.text(
        "PyPI package name (esc to go back)",
        qmark=PTR,
        style=_style(),
    ))
    if not name or name == ESC or not name.strip():
        return None, None
    version = _ask(questionary.text("Version (e.g. 3.0.0)", qmark=PTR, style=_style()))
    if not version or version == ESC or not version.strip():
        return None, None
    return name.strip(), version.strip()


def resolve_export_preset(preset):
    defaults = {
        "md": ("cvengine-report.md", None, None),
        "json": ("cvengine-report.json", None, None),
        "advisory": (None, "cvengine-advisory.md", None),
        "sarif": (None, None, "cvengine.sarif"),
    }
    return defaults.get(preset, (None, None, None))


def choose_audit_export(default_export="ask"):
    if default_export and default_export != "ask":
        return resolve_export_preset(default_export)

    kind = _ask(questionary.select(
        "Export report",
        choices=[
            _item("Terminal only", "Print findings here, no file written", "__none__"),
            _item("Markdown report", "Ticket-ready summary (.md)", "md"),
            _item("GHSA / CVE draft", "Disclosure template with CWE & CVSS 3.1 (.md)", "advisory"),
            _item("SARIF 2.1.0", "GitHub Code Scanning / SIEM format (.sarif)", "sarif"),
            _item("JSON report", "Machine-readable full output (.json)", "json"),
        ],
        qmark=PTR,
        pointer=PTR,
        instruction=HINT,
        style=_style(),
    ))

    if not kind or kind in (ESC, "__none__"):
        return None, None, None

    defaults = {
        "md": "cvengine-report.md",
        "json": "cvengine-report.json",
        "advisory": "cvengine-advisory.md",
        "sarif": "cvengine.sarif",
    }
    path = _ask(questionary.text(
        "Output file",
        default=defaults[kind],
        qmark=PTR,
        style=_style(),
    ))
    if not path or path == ESC or not path.strip():
        return None, None, None
    path = path.strip()
    if kind in ("md", "json"):
        return path, None, None
    if kind == "advisory":
        return None, path, None
    return None, None, path

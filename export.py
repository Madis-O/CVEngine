#Export.py  Export audit results to ticket-ready Markdown or JSON
# Turns an AuditResult dict into a clean report file you can attach to a ticket or disclosure.
import json
import os


def _serialize(result):
    return {
        "target": result["target"],
        "timestamp": result["timestamp"],
        "secrets": {
            "scanned": result["secrets"]["scanned"],
            "findings": [f._asdict() for f in result["secrets"]["findings"]],
        },
        "static": {
            "scanned": result["static"]["scanned"],
            "findings": [f._asdict() for f in result["static"]["findings"]],
        },
        "hunt": {
            "tested": result["hunt"]["tested"],
            "note": result["hunt"]["note"],
            "findings": [f._asdict() for f in result["hunt"]["findings"]],
        },
        "deps": result["deps"],
    }


def _to_markdown(result):
    secrets = result["secrets"]["findings"]
    static = result["static"]["findings"]
    crashes = result["hunt"]["findings"]
    deps = result["deps"]["findings"]
    total = len(secrets) + len(static) + len(crashes) + len(deps)

    lines = [
        f"# CVEngine Security Audit — `{result['target']}`",
        "",
        f"**Generated:** {result['timestamp']}  ",
        f"**Total findings:** {total} "
        f"({len(secrets)} secrets, {len(static)} static, {len(crashes)} dynamic crashes, {len(deps)} vulnerable deps)",
        "",
    ]

    if secrets:
        lines.append("## Hardcoded Secrets")
        lines.append("")
        for f in secrets:
            lines.append(f"- **[{f.score:.1f}] `{f.rule}`** — `{f.file}:{f.line}` (`{f.match}`)")
            lines.append(f"  - **Cause:** {f.cause}")
            lines.append(f"  - **Fix:** {f.fix}")
        lines.append("")

    if static:
        lines.append("## Static Security Findings")
        lines.append("")
        for f in static:
            lines.append(f"- **[{f.score:.1f}] `{f.rule}`** — `{f.file}:{f.line}`")
            if f.code:
                lines.append(f"  - **Code:** `{f.code}`")
            lines.append(f"  - **Cause:** {f.cause}")
            lines.append(f"  - **Fix:** {f.fix}")
        lines.append("")

    if crashes:
        lines.append("## Dynamic Crash Candidates (Hypothesis)")
        lines.append("")
        for f in crashes:
            loc = f"{f.file}:{f.line}" if f.line else f.file
            lines.append(f"- **[{f.score:.1f}] `{f.exc_type}`** — `{f.func}` (`{loc}`)")
            lines.append(f"  - **Repro:** `{f.repro}`")
            if f.code:
                lines.append(f"  - **Code:** `{f.code}`")
            lines.append(f"  - **Cause:** {f.cause}")
            lines.append(f"  - **Fix:** {f.fix}")
        lines.append("")

    if deps:
        lines.append("## Vulnerable Dependencies (OSV)")
        lines.append("")
        for d in deps:
            upgrade = f" → `{d['fix']}`" if d["fix"] else ""
            lines.append(
                f"- **[{d['score']:.1f}]** `{d['name']} {d['version']}`{upgrade} ({d['count']} advisories)"
            )
        lines.append("")

    if total == 0:
        lines.append("No findings reported.")
        lines.append("")

    return "\n".join(lines)


def export_report(result, out_path):
    out_path = os.path.abspath(os.path.expanduser(out_path))
    parent = os.path.dirname(out_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as handle:
        if out_path.lower().endswith(".json"):
            json.dump(_serialize(result), handle, indent=2)
            handle.write("\n")
        else:
            handle.write(_to_markdown(result))
    return out_path

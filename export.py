#Export.py  Export audit results to Markdown, JSON, or GHSA/CVE advisory drafts
# Turns findings into clean ticket reports or copy-pasteable GitHub Security Advisory (GHSA) drafts.
import json
import os


def _serialize(result):
    return {
        "target": result["target"],
        "commit": result.get("commit", ""),
        "remote": result.get("remote", ""),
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


def _severity_label(score):
    if score >= 9.0:
        return "Critical"
    if score >= 7.0:
        return "High"
    if score >= 4.0:
        return "Medium"
    return "Low"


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
    ]
    if result.get("commit"):
        lines.append(f"**Commit:** `{result['commit']}`  ")
    lines.append(
        f"**Total findings:** {total} "
        f"({len(secrets)} secrets, {len(static)} static, {len(crashes)} dynamic crashes, {len(deps)} vulnerable deps)"
    )
    lines.append("")

    if secrets:
        lines.append("## Hardcoded Secrets")
        lines.append("")
        for f in secrets:
            lines.append(f"- **[{f.score:.1f}] `{f.rule}` ({f.cwe})** — `{f.file}:{f.line}` (`{f.match}`)")
            lines.append(f"  - **CVSS 3.1:** `{f.vector}`")
            lines.append(f"  - **Cause:** {f.cause}")
            lines.append(f"  - **Fix:** {f.fix}")
        lines.append("")

    if static:
        lines.append("## Static Security Findings")
        lines.append("")
        for f in static:
            lines.append(f"- **[{f.score:.1f}] `{f.rule}` ({f.cwe})** — `{f.file}:{f.line}`")
            lines.append(f"  - **CVSS 3.1:** `{f.vector}`")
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
            lines.append(f"- **[{f.score:.1f}] `{f.exc_type}` ({f.cwe})** — `{f.func}` (`{loc}`)")
            lines.append(f"  - **CVSS 3.1:** `{f.vector}`")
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


def _advisory_candidates(result):
    items = []
    for f in result["static"]["findings"]:
        items.append({
            "title": f"{f.rule} in {f.file}:{f.line}",
            "cwe": f.cwe,
            "score": f.score,
            "vector": f.vector,
            "location": f"{f.file}:{f.line}",
            "code": f.code,
            "repro": "",
            "cause": f.cause,
            "fix": f.fix,
            "kind": "static",
        })
    for f in result["hunt"]["findings"]:
        loc = f"{f.file}:{f.line}" if f.line else f.file
        items.append({
            "title": f"{f.exc_type} in {f.func}",
            "cwe": f.cwe,
            "score": f.score,
            "vector": f.vector,
            "location": loc,
            "code": f.code,
            "repro": f.repro,
            "cause": f.cause,
            "fix": f.fix,
            "kind": "dynamic",
        })
    for f in result["secrets"]["findings"]:
        items.append({
            "title": f"Hardcoded {f.rule} in {f.file}:{f.line}",
            "cwe": f.cwe,
            "score": f.score,
            "vector": f.vector,
            "location": f"{f.file}:{f.line}",
            "code": f.match,
            "repro": "",
            "cause": f.cause,
            "fix": f.fix,
            "kind": "secret",
        })
    items.sort(key=lambda x: -x["score"])
    return items


def _to_advisory_markdown(result):
    candidates = _advisory_candidates(result)
    repo = result.get("remote") or result["target"]
    commit = result.get("commit") or "<verify commit/tag>"

    lines = [
        f"# GHSA / CVE Advisory Drafts — `{repo}`",
        "",
        f"> **Draft generated:** {result['timestamp']} | **Commit:** `{commit}`  ",
        "> **Before submitting:** manually verify each candidate crosses a real security/trust boundary, "
        "confirm it affects the latest release, and check the project's `SECURITY.md`.",
        "",
    ]

    if not candidates:
        lines.append("No advisory candidates found.")
        lines.append("")
        return "\n".join(lines)

    for idx, item in enumerate(candidates, 1):
        sev = _severity_label(item["score"])
        lines.extend([
            "---",
            "",
            f"## Candidate {idx}: {item['title']}",
            "",
            f"- **Severity:** {sev} ({item['score']:.1f})",
            f"- **CVSS v3.1 Vector:** `{item['vector']}`",
            f"- **Weakness (CWE):** `{item['cwe']}`",
            f"- **Affected Target / Commit:** `{repo}` @ `{commit}`",
            f"- **Location:** `{item['location']}`",
            "",
            "### Summary",
            f"{item['cause']}.",
            "",
            "### Details",
        ])
        if item["code"]:
            lines.extend([
                f"Vulnerable code at `{item['location']}`:",
                "```",
                item["code"],
                "```",
                "",
            ])
        if item["repro"]:
            lines.extend([
                "### Minimal Reproducer",
                "```python",
                item["repro"],
                "```",
                "",
            ])
        lines.extend([
            "### Impact",
            f"Verify who can reach `{item['location']}` with untrusted input and describe the concrete impact "
            "(e.g., denial of service, arbitrary file write, code execution, or credential exposure).",
            "",
            "### Suggested Remediation",
            f"{item['fix']}.",
            "",
        ])

    return "\n".join(lines)


def _write_file(out_path, content):
    out_path = os.path.abspath(os.path.expanduser(out_path))
    parent = os.path.dirname(out_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as handle:
        handle.write(content)
    return out_path


def export_report(result, out_path):
    if out_path.lower().endswith(".json"):
        return _write_file(out_path, json.dumps(_serialize(result), indent=2) + "\n")
    return _write_file(out_path, _to_markdown(result))


def export_advisory(result, out_path):
    return _write_file(out_path, _to_advisory_markdown(result))

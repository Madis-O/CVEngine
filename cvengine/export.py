#Export.py  Export audit results to Markdown, JSON, GHSA/CVE advisory drafts, or SARIF 2.1.0
# Turns findings into ticket reports, copy-pasteable GHSA drafts, or CI/SOC SARIF 2.1.0 feeds.
import json
import os

from cvengine import __version__ as VERSION
from cvengine.display import severity_tag

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"


def _serialize(result):
    stealth = result.get("stealth") or {"scanned": 0, "findings": []}
    taint = result.get("taint") or {"scanned": 0, "findings": []}
    return {
        "target": result["target"],
        "commit": result.get("commit", ""),
        "remote": result.get("remote", ""),
        "timestamp": result["timestamp"],
        "secrets": {
            "scanned": result["secrets"]["scanned"],
            "findings": [f._asdict() for f in result["secrets"]["findings"]],
        },
        "stealth": {
            "scanned": stealth["scanned"],
            "findings": [f._asdict() for f in stealth["findings"]],
        },
        "taint": {
            "scanned": taint["scanned"],
            "findings": [f._asdict() for f in taint["findings"]],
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


def _sarif_level(score):
    if score >= 7.0:
        return "error"
    if score >= 4.0:
        return "warning"
    return "note"


def _to_markdown(result):
    secrets = result["secrets"]["findings"]
    stealth = (result.get("stealth") or {}).get("findings", [])
    taint = (result.get("taint") or {}).get("findings", [])
    static = result["static"]["findings"]
    crashes = result["hunt"]["findings"]
    deps = result["deps"]["findings"]
    total = len(secrets) + len(stealth) + len(taint) + len(static) + len(crashes) + len(deps)

    lines = [
        f"# CVEngine Security Audit — `{result['target']}`",
        "",
        f"**Generated:** {result['timestamp']}  ",
    ]
    if result.get("commit"):
        lines.append(f"**Commit:** `{result['commit']}`  ")
    lines.append(
        f"**Total findings:** {total} "
        f"({len(secrets)} secrets, {len(stealth)} stealth/supply-chain, {len(taint)} taint/dataflow, "
        f"{len(static)} static, {len(crashes)} dynamic crashes, {len(deps)} vulnerable deps)"
    )
    lines.append("")

    if secrets:
        lines.append("## Hardcoded Secrets")
        lines.append("")
        for f in secrets:
            lines.append(f"- **{severity_tag(f.score)} [{f.score:.1f}] `{f.rule}` ({f.cwe})** — `{f.file}:{f.line}` (`{f.match}`)")
            lines.append(f"  - **CVSS 3.1:** `{f.vector}`")
            lines.append(f"  - **Cause:** {f.cause}")
            lines.append(f"  - **Fix:** {f.fix}")
        lines.append("")

    if stealth:
        lines.append("## Stealth / Supply-Chain Threats")
        lines.append("")
        for f in stealth:
            lines.append(f"- **{severity_tag(f.score)} [{f.score:.1f}] `{f.rule}` ({f.cwe})** — `{f.file}:{f.line}`")
            lines.append(f"  - **CVSS 3.1:** `{f.vector}`")
            if f.code:
                lines.append(f"  - **Code:** `{f.code}`")
            lines.append(f"  - **Cause:** {f.cause}")
            lines.append(f"  - **Fix:** {f.fix}")
        lines.append("")

    if taint:
        lines.append("## Taint / Dataflow Findings")
        lines.append("")
        for f in taint:
            lines.append(f"- **{severity_tag(f.score)} [{f.score:.1f}] `{f.rule}` ({f.cwe})** — `{f.file}:{f.line}`")
            lines.append(f"  - **CVSS 3.1:** `{f.vector}`")
            lines.append(f"  - **Dataflow:** `{f.trace}`")
            if f.code:
                lines.append(f"  - **Code:** `{f.code}`")
            lines.append(f"  - **Cause:** {f.cause}")
            lines.append(f"  - **Fix:** {f.fix}")
        lines.append("")

    if static:
        lines.append("## Static Security Findings")
        lines.append("")
        for f in static:
            lines.append(f"- **{severity_tag(f.score)} [{f.score:.1f}] `{f.rule}` ({f.cwe})** — `{f.file}:{f.line}`")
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
            lines.append(f"- **{severity_tag(f.score)} [{f.score:.1f}] `{f.exc_type}` ({f.cwe})** — `{f.func}` (`{loc}`)")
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
            upgrade = f" → fix: `{d['fix']}`" if d["fix"] else ""
            reach = ""
            if d.get("reachable") is True:
                locs = d.get("imported_at") or []
                reach = f" — **DIRECT** (`{locs[0]}`)" if locs else " — **DIRECT**"
            elif d.get("reachable") is False:
                reach = " — *transitive*"
            lines.append(
                f"- **{severity_tag(d['score'])} [{d['score']:.1f}]** `{d['name']} {d['version']}`{upgrade} ({d['count']} advisories){reach}"
            )
        lines.append("")

    if total == 0:
        lines.append("No findings reported.")
        lines.append("")

    return "\n".join(lines)


def _advisory_candidates(result):
    items = []
    for f in (result.get("stealth") or {}).get("findings", []):
        items.append({
            "rule": f.rule,
            "title": f"{f.rule} in {f.file}:{f.line}",
            "cwe": f.cwe,
            "score": f.score,
            "vector": f.vector,
            "file": f.file,
            "line": f.line,
            "location": f"{f.file}:{f.line}",
            "code": f.code,
            "trace": "",
            "repro": "",
            "cause": f.cause,
            "fix": f.fix,
        })
    for f in (result.get("taint") or {}).get("findings", []):
        items.append({
            "rule": f.rule,
            "title": f"{f.rule} in {f.file}:{f.line}",
            "cwe": f.cwe,
            "score": f.score,
            "vector": f.vector,
            "file": f.file,
            "line": f.line,
            "location": f"{f.file}:{f.line}",
            "code": f.code,
            "trace": f.trace,
            "repro": "",
            "cause": f.cause,
            "fix": f.fix,
        })
    for f in result["static"]["findings"]:
        items.append({
            "rule": f.rule,
            "title": f"{f.rule} in {f.file}:{f.line}",
            "cwe": f.cwe,
            "score": f.score,
            "vector": f.vector,
            "file": f.file,
            "line": f.line,
            "location": f"{f.file}:{f.line}",
            "code": f.code,
            "trace": "",
            "repro": "",
            "cause": f.cause,
            "fix": f.fix,
        })
    for f in result["hunt"]["findings"]:
        loc = f"{f.file}:{f.line}" if f.line else f.file
        items.append({
            "rule": f"crash:{f.exc_type}",
            "title": f"{f.exc_type} in {f.func}",
            "cwe": f.cwe,
            "score": f.score,
            "vector": f.vector,
            "file": f.file,
            "line": f.line or 1,
            "location": loc,
            "code": f.code,
            "trace": "",
            "repro": f.repro,
            "cause": f.cause,
            "fix": f.fix,
        })
    for f in result["secrets"]["findings"]:
        items.append({
            "rule": f.rule,
            "title": f"Hardcoded {f.rule} in {f.file}:{f.line}",
            "cwe": f.cwe,
            "score": f.score,
            "vector": f.vector,
            "file": f.file,
            "line": f.line,
            "location": f"{f.file}:{f.line}",
            "code": f.match,
            "trace": "",
            "repro": "",
            "cause": f.cause,
            "fix": f.fix,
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
        tag = severity_tag(item["score"])
        lines.extend([
            "---",
            "",
            f"## Candidate {idx}: {tag} {item['title']}",
            "",
            f"- **Severity:** {tag} {sev} ({item['score']:.1f})",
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
        if item["trace"]:
            lines.extend([
                f"Dataflow trace: `{item['trace']}`",
                "",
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
            "(e.g., denial of service, arbitrary file read/write, code execution, or credential exposure).",
            "",
            "### Suggested Remediation",
            f"{item['fix']}.",
            "",
        ])

    return "\n".join(lines)


def build_sarif(result):
    candidates = _advisory_candidates(result)
    rules_map = {}
    sarif_results = []

    for item in candidates:
        rule_id = item["rule"]
        if rule_id not in rules_map:
            rules_map[rule_id] = {
                "id": rule_id,
                "shortDescription": {"text": item["cause"]},
                "help": {"text": item["fix"]},
                "properties": {
                    "security-severity": f"{item['score']:.1f}",
                    "tags": ["security", item["cwe"]],
                },
            }

        msg_parts = [item["cause"]]
        if item["trace"]:
            msg_parts.append(f"Dataflow: {item['trace']}")
        if item["repro"]:
            msg_parts.append(f"Repro: {item['repro']}")

        uri = item["file"].replace("\\", "/")
        sarif_results.append({
            "ruleId": rule_id,
            "level": _sarif_level(item["score"]),
            "message": {"text": " | ".join(msg_parts)},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": uri},
                    "region": {"startLine": max(1, int(item["line"] or 1))},
                }
            }],
            "properties": {
                "cwe": item["cwe"],
                "cvss-vector": item["vector"],
                "security-severity": f"{item['score']:.1f}",
            },
        })

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "CVEngine",
                    "version": VERSION,
                    "informationUri": "https://github.com/Madis-O/CVEngine",
                    "rules": list(rules_map.values()),
                }
            },
            "results": sarif_results,
        }],
    }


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


def export_sarif(result, out_path):
    return _write_file(out_path, json.dumps(build_sarif(result), indent=2) + "\n")

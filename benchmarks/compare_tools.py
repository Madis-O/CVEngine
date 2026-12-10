#!/usr/bin/env python3
#Compare_tools.py  CVEngine vs Bandit vs Semgrep on OWASP BenchmarkPython
# Runs all three on the same cases and scores them with one table: rule -> bug class by what the rule detects.
# Two views per tool, same rule for everyone: "strict" drops each tool's own low/info notes
# (Bandit LOW, Semgrep INFO, CVEngine downgraded), "all" counts every finding.
"""Usage:
    python benchmarks/compare_tools.py --owasp-dir /tmp/BenchmarkPython
    python benchmarks/compare_tools.py --owasp-dir /tmp/BenchmarkPython --split all --tools cvengine,bandit

Bandit and Semgrep aren't CVEngine deps. Install them in their own venv and pass the binaries
(or have them on PATH). See benchmarks/README.md for the exact setup.
"""
import argparse
from collections import defaultdict
import json
import os
import re
import shutil
import subprocess
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from benchmarks.run_benchmark import _find_owasp_csv, _split_owasp  # noqa: E402
from cvengine import __version__ as CVENGINE_VERSION  # noqa: E402
from cvengine.audit import audit_repo  # noqa: E402
from cvengine.explain import rule_metadata  # noqa: E402

# Scoring by the CWE a tool *prints* would punish bookkeeping, not detection (Bandit tags eval as CWE-78,
# XML parsing as CWE-20). So each tool's rules map to the bug class they actually look for.
CWE_CAT = {
    77: "cmdi", 78: "cmdi", 94: "codeinj", 95: "codeinj", 502: "deserialization", 327: "hash", 328: "hash", 916: "hash",
    90: "ldapi", 22: "pathtraver", 23: "pathtraver", 73: "pathtraver", 601: "redirect", 614: "securecookie", 89: "sqli",
    501: "trustbound", 330: "weakrand", 338: "weakrand", 643: "xpathi", 79: "xss", 80: "xss", 611: "xxe", 776: "xxe", 827: "xxe",
}
BANDIT_CAT = {
    "B102": "codeinj", "B307": "codeinj",
    "B301": "deserialization", "B302": "deserialization", "B403": "deserialization", "B506": "deserialization",
    "B311": "weakrand", "B303": "hash", "B324": "hash", "B608": "sqli",
    "B404": "cmdi", "B602": "cmdi", "B603": "cmdi", "B604": "cmdi", "B605": "cmdi", "B606": "cmdi", "B607": "cmdi",
    "B701": "xss", "B703": "xss", "B704": "xss",
    **{f"B3{n}": "xxe" for n in range(13, 21)},
    **{f"B4{n}": "xxe" for n in ("05", "06", "07", "08", "09", "10")},
}
SEMGREP_RULE_CAT = {"tainted-sql-string": "sqli"}  # tagged CWE-704 but it's a SQLi taint rule
SEMGREP_CONFIGS = ("p/python", "p/flask", "p/security-audit")
CASE_RE = re.compile(r"(BenchmarkTest\d{5})\.py$")


def _case(path):
    m = CASE_RE.search(str(path).replace("\\", "/"))
    return m.group(1) if m else None


def _cwe_cat(text):
    m = re.match(r"CWE-(\d+)", str(text or ""))
    return CWE_CAT.get(int(m.group(1))) if m else None


def _run_json(cmd, what):
    # Bandit exits 1 when it finds stuff, so don't trust the exit code. Trust the JSON or die loud.
    proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    try:
        return json.loads(proc.stdout)
    except ValueError:
        sys.exit(f"{what} gave no JSON (exit {proc.returncode}):\n{proc.stderr[-2000:]}")


def _tool_version(binary):
    proc = subprocess.run([binary, "--version"], capture_output=True, text=True)
    m = re.search(r"\b\d+\.\d+\.\d+\b", proc.stdout + "\n" + proc.stderr)  # first x.y.z is the tool's own
    return m.group(0) if m else "?"


def flags_cvengine(owasp_dir, strict):
    # Whole repo in one go, same input the other tools get. run_benchmark.py scans each case alone instead;
    # the two agree today, if they ever drift that's cross-file bleed worth looking at.
    res = audit_repo(owasp_dir, max_examples=0, check_deps=False)
    out = defaultdict(set)
    for sec in ("taint", "static", "stealth", "secrets"):
        for f in (res.get(sec) or {}).get("findings", []):
            if strict and f.score < rule_metadata(f.rule)[2]:
                continue  # CVEngine itself called it low risk
            case, cat = _case(f.file), _cwe_cat(f.cwe)
            if case and cat:
                out[case].add(cat)
    return out


def flags_bandit(data, strict):
    out = defaultdict(set)
    for r in data.get("results", []):
        if strict and r.get("issue_severity") == "LOW":
            continue  # import notices (B403/B404/B405...) and other "heads up" items
        case, cat = _case(r["filename"]), BANDIT_CAT.get(r["test_id"])
        if case and cat:
            out[case].add(cat)
    return out


def run_bandit(owasp_dir, binary):
    data = _run_json([binary, "-r", owasp_dir, "-f", "json", "-q"], "bandit")
    if data.get("errors"):
        sys.exit(f"bandit failed on {len(data['errors'])} file(s), score would be unfair: {data['errors'][:3]}")
    return data, f"Bandit {_tool_version(binary)}"


def run_semgrep(owasp_dir, binary):
    cmd = [binary, "scan", "--metrics=off", "--json", "-q"]
    for cfg in SEMGREP_CONFIGS:
        cmd += ["--config", cfg]
    data = _run_json(cmd + [owasp_dir], "semgrep")
    if data.get("errors"):
        sys.exit(f"semgrep failed on {len(data['errors'])} item(s), score would be unfair: {data['errors'][:3]}")
    return data, f"Semgrep OSS {_tool_version(binary)}"


def flags_semgrep(data, strict):
    out = defaultdict(set)
    for r in data.get("results", []):
        if strict and r["extra"].get("severity") == "INFO":
            continue
        cat = SEMGREP_RULE_CAT.get(r["check_id"].split(".")[-1])
        cwes = (r["extra"].get("metadata") or {}).get("cwe") or []
        for cwe in [cwes] if isinstance(cwes, str) else cwes:  # sometimes a bare string, not a list
            cat = cat or _cwe_cat(cwe)
        case = _case(r["path"])
        if case and cat:
            out[case].add(cat)
    return out


def _youden(tp, fn, fp, tn):
    return (tp / (tp + fn) if tp + fn else 0.0) - (fp / (fp + tn) if fp + tn else 0.0)


def score(flags, cases):
    per = defaultdict(lambda: [0, 0, 0, 0])  # tp fn fp tn
    for name, cat, vuln, _ in cases:
        hit = cat in flags.get(name, ())
        per[cat][(0 if hit else 1) if vuln else (2 if hit else 3)] += 1
    total = [sum(v[i] for v in per.values()) for i in range(4)]
    cats = {c: _youden(*v) for c, v in per.items()}
    return {"pooled": _youden(*total), "category_avg": sum(cats.values()) / len(cats), "counts": total, "categories": cats}


def main():
    ap = argparse.ArgumentParser(description="CVEngine vs Bandit vs Semgrep on OWASP BenchmarkPython")
    ap.add_argument("--owasp-dir", required=True, help="Cloned OWASP BenchmarkPython repo")
    ap.add_argument("--split", choices=("all", "tune", "holdout"), default="holdout", help="Same halves as run_benchmark.py")
    ap.add_argument("--tools", default="cvengine,bandit,semgrep", help="Comma list")
    ap.add_argument("--bandit", default=shutil.which("bandit"), help="bandit binary (default: PATH)")
    ap.add_argument("--semgrep", default=shutil.which("semgrep"), help="semgrep binary (default: PATH)")
    ap.add_argument("--json", dest="json_out", help="Write scores here")
    args = ap.parse_args()

    owasp_dir = os.path.abspath(args.owasp_dir)
    csv_path = _find_owasp_csv(owasp_dir)
    if not csv_path:
        sys.exit(f"no expectedresults-*.csv under {owasp_dir}")
    rows = []
    with open(csv_path, encoding="utf-8") as h:
        for line in h:
            parts = [p.strip() for p in line.split(",")]
            if len(parts) >= 4 and not parts[0].startswith("#"):
                rows.append((parts[0], parts[1], parts[2] == "true", parts[3]))
    cases = _split_owasp(rows, args.split)

    wanted = [t.strip() for t in args.tools.split(",") if t.strip()]
    results = {}
    for tool in wanted:
        if tool == "cvengine":
            label = f"CVEngine {CVENGINE_VERSION}"
            for view in ("strict", "all"):
                results[f"{label} [{view}]"] = score(flags_cvengine(owasp_dir, view == "strict"), cases)
            continue
        if tool not in ("bandit", "semgrep"):
            sys.exit(f"unknown tool '{tool}'")
        binary = getattr(args, tool)
        if not binary or not os.path.exists(binary):
            sys.exit(f"{tool} not found. Install it (see benchmarks/README.md) or pass --{tool} /path/to/{tool}")
        data, label = (run_bandit if tool == "bandit" else run_semgrep)(owasp_dir, binary)
        flagger = flags_bandit if tool == "bandit" else flags_semgrep
        for view in ("strict", "all"):
            results[f"{label} [{view}]"] = score(flagger(data, view == "strict"), cases)

    print(f"OWASP BenchmarkPython ({os.path.basename(csv_path)}), split={args.split}, {len(cases)} cases, py{sys.version.split()[0]}\n")
    print(f"Semgrep rule packs: {', '.join(SEMGREP_CONFIGS)}\n")
    print(f"{'Tool':34s}{'Youden':>9s}{'Cat avg':>9s}   TP / FN / FP / TN")
    for label, r in results.items():
        print(f"{label:34s}{r['pooled'] * 100:8.1f}%{r['category_avg'] * 100:8.1f}%   {' / '.join(map(str, r['counts']))}")
    labels = list(results)
    print(f"\n{'Category':16s}" + "".join(f"{lbl.split()[0][:8] + ('/s' if 'strict' in lbl else '/a'):>11s}" for lbl in labels))
    for cat in sorted({c for _, c, _, _ in cases}):
        print(f"{cat:16s}" + "".join(f"{results[lbl]['categories'].get(cat, 0.0) * 100:10.1f}%" for lbl in labels))
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as h:
            json.dump({"split": args.split, "cases": len(cases), "results": results}, h, indent=2)


if __name__ == "__main__":
    main()

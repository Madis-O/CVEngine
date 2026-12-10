#!/usr/bin/env python3
"""CVEngine Ground-Truth Benchmark Runner (Curated Corpus + OWASP BenchmarkPython Adapter).

Measures honest Recall (TPR), Precision, False Positive Rate (FPR), F1, and Youden's J
(TPR - FPR, the official OWASP Benchmark score) across the full CVEngine audit pipeline.

Usage:
    python benchmarks/run_benchmark.py
    python benchmarks/run_benchmark.py --json baseline.json
    python benchmarks/run_benchmark.py --compare baseline.json
    python benchmarks/run_benchmark.py --owasp-dir /path/to/BenchmarkPython
"""
import argparse
from collections import defaultdict
import csv
import glob
import hashlib
import json
import os
import shutil
import sys
import tempfile
import time

# Allow running directly as `python benchmarks/run_benchmark.py` without editable install
REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from cvengine.audit import audit_repo
from cvengine.explain import rule_metadata
from cvengine.static_audit import _audit_ast
from cvengine.stealth import scan_stealth
from cvengine.taint import analyze_python_taint_source

BENCH_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_MANIFEST = os.path.join(BENCH_DIR, "manifest.json")

# Map OWASP Benchmark CWE integers to equivalent CVEngine CWE sets
OWASP_CWE_EQUIV = {
    "CWE-22": {"CWE-22", "CWE-23", "CWE-36"},
    "CWE-78": {"CWE-78", "CWE-77"},
    "CWE-79": {"CWE-79", "CWE-80"},
    "CWE-89": {"CWE-89"},
    "CWE-327": {"CWE-327", "CWE-328"},
    "CWE-328": {"CWE-328", "CWE-327"},
    "CWE-502": {"CWE-502"},
    "CWE-601": {"CWE-601"},
    "CWE-611": {"CWE-611"},
    "CWE-918": {"CWE-918"},
    "CWE-94": {"CWE-94", "CWE-95"},
    "CWE-1336": {"CWE-1336", "CWE-94"},
}


def compute_metrics(tp, fn, fp, tn):
    recall = (tp / (tp + fn)) if (tp + fn) else 0.0
    precision = (tp / (tp + fp)) if (tp + fp) else (1.0 if fp == 0 else 0.0)
    fpr = (fp / (fp + tn)) if (fp + tn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    youden = recall - fpr
    return {
        "tp": tp,
        "fn": fn,
        "fp": fp,
        "tn": tn,
        "recall": round(recall * 100.0, 2),
        "precision": round(precision * 100.0, 2),
        "fpr": round(fpr * 100.0, 2),
        "f1": round(f1 * 100.0, 2),
        "youden": round(youden * 100.0, 2),
    }


def _collect_all_findings(res):
    out = []
    for sec in ("secrets", "stealth", "taint", "static"):
        for f in res.get(sec, {}).get("findings", []):
            out.append((sec, f))
    return out


def _is_downgraded(f):
    rule, score = getattr(f, "rule", None), getattr(f, "score", None)
    if not rule or score is None:
        return False
    return score < rule_metadata(rule)[2]


def _matches_expected(findings, expected_rules, expected_cwe):
    exp_rules = set(expected_rules or ())
    exp_cwes = OWASP_CWE_EQUIV.get(expected_cwe, {expected_cwe}) if expected_cwe else set()
    for _sec, f in findings:
        if exp_rules and f.rule in exp_rules:
            return True
        if exp_cwes and getattr(f, "cwe", None) in exp_cwes:
            return True
    return False


def run_corpus_benchmark(manifest_path=DEFAULT_MANIFEST, category_filter=None):
    with open(manifest_path, encoding="utf-8") as h:
        manifest = json.load(h)

    base_dir = os.path.dirname(os.path.abspath(manifest_path))
    cases = manifest.get("cases", [])
    if category_filter:
        cases = [c for c in cases if c.get("category") == category_filter]

    t0 = time.perf_counter()
    by_cat = defaultdict(lambda: [0, 0, 0, 0])  # tp, fn, fp, tn
    misses = []
    false_positives = []
    case_results = []

    for case in cases:
        case_dir = os.path.join(base_dir, case["path"])
        res = audit_repo(case_dir, max_examples=0, check_deps=False)
        findings = _collect_all_findings(res)
        cat = case["category"]
        is_vuln = bool(case["vulnerable"])

        if is_vuln:
            hit = _matches_expected(findings, case.get("expected_rules"), case.get("expected_cwe"))
            if hit:
                by_cat[cat][0] += 1
                outcome = "TP"
            else:
                by_cat[cat][1] += 1
                outcome = "FN"
                misses.append({
                    "id": case["id"],
                    "category": cat,
                    "expected_rules": case.get("expected_rules", []),
                    "expected_cwe": case.get("expected_cwe"),
                    "got": [(sec, f.rule, getattr(f, "cwe", ""), f.file, f.line) for sec, f in findings],
                })
        else:
            if findings:
                by_cat[cat][2] += 1
                outcome = "FP"
                false_positives.append({
                    "id": case["id"],
                    "category": cat,
                    "findings": [
                        {
                            "section": sec,
                            "rule": f.rule,
                            "cwe": getattr(f, "cwe", ""),
                            "file": f.file,
                            "line": f.line,
                            "code": getattr(f, "code", getattr(f, "match", "")),
                        }
                        for sec, f in findings
                    ],
                })
            else:
                by_cat[cat][3] += 1
                outcome = "TN"

        case_results.append({
            "id": case["id"],
            "category": cat,
            "vulnerable": is_vuln,
            "outcome": outcome,
            "finding_count": len(findings),
        })

    elapsed = round(time.perf_counter() - t0, 3)
    tot_tp = sum(v[0] for v in by_cat.values())
    tot_fn = sum(v[1] for v in by_cat.values())
    tot_fp = sum(v[2] for v in by_cat.values())
    tot_tn = sum(v[3] for v in by_cat.values())

    return {
        "mode": "curated_corpus",
        "manifest": os.path.basename(manifest_path),
        "cases_total": len(cases),
        "elapsed_s": elapsed,
        "overall": compute_metrics(tot_tp, tot_fn, tot_fp, tot_tn),
        "categories": {cat: compute_metrics(*counts) for cat, counts in sorted(by_cat.items())},
        "false_negatives": misses,
        "false_positives": false_positives,
        "results": case_results,
    }


def _find_owasp_csv(owasp_dir, explicit_csv=None):
    if explicit_csv and os.path.isfile(explicit_csv):
        return explicit_csv
    candidates = sorted(glob.glob(os.path.join(owasp_dir, "expectedresults-*.csv")))
    if candidates:
        return candidates[-1]
    candidates = sorted(glob.glob(os.path.join(owasp_dir, "**", "expectedresults-*.csv"), recursive=True))
    return candidates[-1] if candidates else None


def _index_owasp_files(owasp_dir):
    by_stem = {}
    for dirpath, dirnames, filenames in os.walk(owasp_dir):
        dirnames[:] = [d for d in dirnames if not d.startswith(".") and d not in ("__pycache__", ".venv", "venv")]
        for fn in filenames:
            if fn.endswith(".py"):
                stem = os.path.splitext(fn)[0]
                by_stem[stem] = os.path.join(dirpath, fn)
    return by_stem


# Tune/holdout split so we stop grading ourselves on cases we tuned against.
# Stratified by (category, vuln) and ordered by hash, so it's stable across runs and machines.
# BenchmarkTest00001-00100 always land in tune, we already tuned on those.
TUNED_ALREADY = 100


def _split_owasp(rows, which):
    if which == "all":
        return rows
    tune = set()
    buckets = defaultdict(list)
    for name, category, is_vuln, _ in rows:
        num = name[-5:]
        if num.isdigit() and int(num) <= TUNED_ALREADY:
            tune.add(name)
        else:
            buckets[(category, is_vuln)].append(name)
    for names in buckets.values():
        names.sort(key=lambda n: hashlib.sha256(n.encode()).hexdigest())
        tune.update(names[::2])
    want_tune = which == "tune"
    return [r for r in rows if (r[0] in tune) == want_tune]


def run_owasp_benchmark(owasp_dir, csv_path=None, category_filter=None, limit=0, split="all"):
    owasp_dir = os.path.abspath(owasp_dir)
    expected_csv = _find_owasp_csv(owasp_dir, csv_path)
    if not expected_csv:
        raise FileNotFoundError(f"Could not find expectedresults-*.csv in {owasp_dir}")

    file_index = _index_owasp_files(owasp_dir)
    helpers_dir = os.path.join(owasp_dir, "helpers")
    helpers_dir = helpers_dir if os.path.isdir(helpers_dir) else None
    rows = []
    with open(expected_csv, encoding="utf-8-sig", newline="") as h:
        reader = csv.reader(h)
        for row in reader:
            if not row or row[0].strip().startswith("#"):
                continue
            if len(row) < 4:
                continue
            test_name = row[0].strip()
            category = row[1].strip().lower()
            is_vuln = row[2].strip().lower() == "true"
            cwe_num = row[3].strip().lstrip("CWE-cwe-")
            expected_cwe = f"CWE-{cwe_num}" if cwe_num.isdigit() else None
            if category_filter and category != category_filter.lower():
                continue
            rows.append((test_name, category, is_vuln, expected_cwe))

    rows = _split_owasp(rows, split)
    if limit and limit > 0:
        rows = rows[:limit]

    t0 = time.perf_counter()
    by_cat = defaultdict(lambda: [0, 0, 0, 0])
    misses = []
    false_positives = []
    missing_files = 0

    for test_name, category, is_vuln, expected_cwe in rows:
        src_path = file_index.get(test_name)
        if not src_path:
            missing_files += 1
            continue
        # One case per temp repo so cases can't pollute each other. Ship the shared helpers/ package along,
        # like a real scan of the app would see it, but only score findings in the case file itself.
        with tempfile.TemporaryDirectory() as tmp:
            case_rel = os.path.relpath(src_path, owasp_dir)
            dst = os.path.join(tmp, case_rel)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            with open(src_path, encoding="utf-8-sig", errors="replace") as src_h:
                content = src_h.read()
            with open(dst, "w", encoding="utf-8") as dst_h:
                dst_h.write(content)
            if helpers_dir:
                shutil.copytree(helpers_dir, os.path.join(tmp, "helpers"), ignore=shutil.ignore_patterns("resources", "__pycache__"))
            res = audit_repo(tmp, max_examples=0, check_deps=False)
            case_norm = case_rel.replace("\\", "/")
            findings = [
                (sec, f) for sec, f in _collect_all_findings(res)
                if str(getattr(f, "file", "")).replace("\\", "/") == case_norm
            ]

        exp_cwes = OWASP_CWE_EQUIV.get(expected_cwe, {expected_cwe}) if expected_cwe else set()
        # In OWASP scoring, only findings matching the test case's target CWE family count for that test case.
        # A finding CVEngine itself downgraded below its rule's base score ("low risk" note) isn't a vuln claim.
        matched = [
            (sec, f) for sec, f in findings
            if (not exp_cwes or getattr(f, "cwe", None) in exp_cwes) and not _is_downgraded(f)
        ]

        if is_vuln:
            if matched:
                by_cat[category][0] += 1
            else:
                by_cat[category][1] += 1
                if len(misses) < 25:
                    misses.append({
                        "id": test_name,
                        "category": category,
                        "expected_cwe": expected_cwe,
                        "got": [(sec, f.rule, getattr(f, "cwe", ""), f.line) for sec, f in findings],
                    })
        else:
            if matched:
                by_cat[category][2] += 1
                if len(false_positives) < 25:
                    false_positives.append({
                        "id": test_name,
                        "category": category,
                        "findings": [
                            {"section": sec, "rule": f.rule, "cwe": getattr(f, "cwe", ""), "line": f.line}
                            for sec, f in matched
                        ],
                    })
            else:
                by_cat[category][3] += 1

    elapsed = round(time.perf_counter() - t0, 3)
    tot_tp = sum(v[0] for v in by_cat.values())
    tot_fn = sum(v[1] for v in by_cat.values())
    tot_fp = sum(v[2] for v in by_cat.values())
    tot_tn = sum(v[3] for v in by_cat.values())

    # Holdout is scores only. If you can see which cases you missed you'll end up tuning on them.
    if split == "holdout":
        misses, false_positives = [], []

    return {
        "mode": "owasp_benchmark",
        "owasp_dir": owasp_dir,
        "csv": os.path.basename(expected_csv),
        "split": split,
        "python": sys.version.split()[0],
        "cases_total": tot_tp + tot_fn + tot_fp + tot_tn,
        "missing_files": missing_files,
        "elapsed_s": elapsed,
        "overall": compute_metrics(tot_tp, tot_fn, tot_fp, tot_tn),
        "categories": {cat: compute_metrics(*counts) for cat, counts in sorted(by_cat.items())},
        "false_negatives": misses,
        "false_positives": false_positives,
    }


def _print_report(report, prev=None):
    ov = report["overall"]
    title = "CVEngine Ground-Truth Benchmark Scorecard"
    if report["mode"] == "owasp_benchmark":
        title += f" (OWASP: {report['csv']}, split={report['split']}, py{report['python']})"
    print(f"\n{title}")
    print("=" * len(title))
    print(f"Cases: {report['cases_total']}  |  Time: {report['elapsed_s']:.2f}s")
    print()
    header = f"{'Category':<18} {'TP':>4} {'FN':>4} {'FP':>4} {'TN':>4} {'Recall':>8} {'Prec':>8} {'FPR':>8} {'F1':>8} {'Score':>8}"
    print(header)
    print("-" * len(header))
    for cat, m in report["categories"].items():
        print(
            f"{cat:<18} {m['tp']:>4} {m['fn']:>4} {m['fp']:>4} {m['tn']:>4} "
            f"{m['recall']:>7.1f}% {m['precision']:>7.1f}% {m['fpr']:>7.1f}% {m['f1']:>7.1f}% {m['youden']:>7.1f}%"
        )
    print("-" * len(header))
    print(
        f"{'OVERALL':<18} {ov['tp']:>4} {ov['fn']:>4} {ov['fp']:>4} {ov['tn']:>4} "
        f"{ov['recall']:>7.1f}% {ov['precision']:>7.1f}% {ov['fpr']:>7.1f}% {ov['f1']:>7.1f}% {ov['youden']:>7.1f}%"
    )
    if report["mode"] == "owasp_benchmark" and report["categories"]:
        # Official OWASP score = plain average of per-category scores, so big easy categories can't carry it
        cat_avg = sum(m["youden"] for m in report["categories"].values()) / len(report["categories"])
        print(f"{'CATEGORY AVG':<18} {'':>44} {cat_avg:>7.1f}%  <- official OWASP style")

    if prev and "overall" in prev:
        po = prev["overall"]
        print("\nDelta vs baseline:")
        for key, label in (("recall", "Recall"), ("precision", "Precision"), ("fpr", "FPR"), ("f1", "F1"), ("youden", "Score")):
            diff = ov[key] - po.get(key, 0.0)
            sign = "+" if diff >= 0 else ""
            print(f"  {label:<10}: {po.get(key, 0.0):5.1f}% -> {ov[key]:5.1f}% ({sign}{diff:.1f}%)")

    if report["false_negatives"]:
        print(f"\nFalse Negatives ({len(report['false_negatives'])} missed):")
        for fn in report["false_negatives"]:
            print(f"  [FN] {fn['id']} ({fn['category']}) expected={fn.get('expected_rules') or fn.get('expected_cwe')} got={fn['got']}")

    if report["false_positives"]:
        print(f"\nFalse Positives ({len(report['false_positives'])} false alarms):")
        for fp in report["false_positives"]:
            items = ", ".join(f"{x['rule']}@{x.get('file', '')}:{x['line']}" for x in fp["findings"])
            print(f"  [FP] {fp['id']} ({fp['category']}) -> {items}")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Run CVEngine ground-truth precision/recall benchmark.")
    parser.add_argument("--manifest", default=DEFAULT_MANIFEST, help="Path to ground-truth manifest.json")
    parser.add_argument("--owasp-dir", default=None, help="Path to cloned OWASP BenchmarkPython repo for independent scoring")
    parser.add_argument("--owasp-csv", default=None, help="Optional explicit path to OWASP expectedresults-*.csv")
    parser.add_argument("--category", default=None, help="Filter to a single category (e.g. py_taint, stealth, sqli)")
    parser.add_argument("--split", choices=("all", "tune", "holdout"), default="all", help="OWASP half to run. Tune on 'tune', report on 'holdout'")
    parser.add_argument("--limit", type=int, default=0, help="Limit number of OWASP cases (0 = all)")
    parser.add_argument("--json", dest="json_out", default=None, help="Write JSON scorecard to this path")
    parser.add_argument("--compare", default=None, help="Compare against a previous JSON scorecard baseline")
    parser.add_argument("--strict", action="store_true", help="Exit non-zero if any FN or FP occurs")
    args = parser.parse_args(argv)

    if args.owasp_dir:
        report = run_owasp_benchmark(args.owasp_dir, csv_path=args.owasp_csv, category_filter=args.category, limit=args.limit, split=args.split)
    else:
        report = run_corpus_benchmark(manifest_path=args.manifest, category_filter=args.category)

    prev = None
    if args.compare and os.path.isfile(args.compare):
        with open(args.compare, encoding="utf-8") as h:
            prev = json.load(h)

    _print_report(report, prev=prev)

    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as h:
            json.dump(report, h, indent=2)
        print(f"\nSaved scorecard JSON -> {args.json_out}")

    if args.strict and (report["overall"]["fn"] > 0 or report["overall"]["fp"] > 0):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

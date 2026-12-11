#!/usr/bin/env python3
#Run_torture.py  Scores CVEngine on the hand-labeled torture corpus (benchmarks/torture/)
# Every labeled line says BAD:<class> or SAFE:<class>. BAD needs a real finding of that class on that line, SAFE needs none.
"""Usage:
    python benchmarks/run_torture.py            # basic + hard, per class, every miss and false alarm listed
    python benchmarks/run_torture.py --strict   # exit 1 on any basic miss or false alarm (hard.py never fails the run)

Labels were written before the first run, from what the code does, not from what CVEngine said.
hard.py holds context traps (HTML attributes, prefix bypasses, arg injection, content types) and is scored apart.
"""
import argparse
import os
import re
import sys
from collections import defaultdict

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from cvengine.audit import audit_repo  # noqa: E402

TORTURE_DIR = os.path.join(REPO_ROOT, "benchmarks", "torture")
HARD_FILES = {"hard.py"}
LABEL_RE = re.compile(r"\b(BAD|SAFE):([a-z]+)\b")
RULE_CLASS = {
    "xss-template": "xss", "sql-injection": "sqli", "os-shell-exec": "cmdi", "subprocess-shell": "cmdi",
    "code-exec": "codeinj", "path-traversal": "path", "ssrf-request": "ssrf", "open-redirect": "redirect",
    "ssti-template": "ssti", "unsafe-deserialize": "deser", "unsafe-yaml": "deser", "xxe-xml": "xxe",
}
CLASSES = set(RULE_CLASS.values())
REAL_SCORE = 4.0  # downgraded proven-safe notes sit at 2.5, they don't count as a claim


def load_labels():
    labels = []  # (file, line, verdict, cls, code)
    for name in sorted(os.listdir(TORTURE_DIR)):
        if not name.endswith(".py"):
            continue
        with open(os.path.join(TORTURE_DIR, name), encoding="utf-8") as h:
            for no, text in enumerate(h, 1):
                if "#" not in text:
                    continue
                for verdict, cls in LABEL_RE.findall(text.split("#", 1)[1]):
                    if cls not in CLASSES:
                        sys.exit(f"{name}:{no} unknown class '{cls}' (know: {', '.join(sorted(CLASSES))})")
                    labels.append((name, no, verdict, cls, text.split("#", 1)[0].strip()))
    if not labels:
        sys.exit(f"no labels found in {TORTURE_DIR}")
    return labels


def claims():
    res = audit_repo(TORTURE_DIR, max_examples=0, check_deps=False)
    out = defaultdict(set)  # (file, line) -> classes CVEngine really claimed there
    for sec in ("taint", "static", "web"):
        for f in (res.get(sec) or {}).get("findings", []):
            cls = RULE_CLASS.get(f.rule)
            if cls and f.score > REAL_SCORE:
                out[(os.path.basename(f.file), f.line)].add(cls)
    return out


def score(labels, got):
    per = defaultdict(lambda: [0, 0, 0, 0])  # cls -> TP FN FP TN
    wrong = []
    for name, no, verdict, cls, code in labels:
        hit = cls in got.get((name, no), ())
        idx = (0 if hit else 1) if verdict == "BAD" else (2 if hit else 3)
        per[cls][idx] += 1
        if idx in (1, 2):
            wrong.append(("MISS" if idx == 1 else "FP  ", name, no, cls, code))
    return per, wrong


def report(title, per, wrong):
    tot = [sum(v[i] for v in per.values()) for i in range(4)]
    print(f"\n== {title}")
    print(f"{'class':10s}{'TP':>5s}{'FN':>5s}{'FP':>5s}{'TN':>5s}{'recall':>9s}{'FPR':>8s}")
    for cls in sorted(per):
        tp, fn, fp, tn = per[cls]
        rec = f"{tp / (tp + fn) * 100:.0f}%" if tp + fn else "-"
        fpr = f"{fp / (fp + tn) * 100:.0f}%" if fp + tn else "-"
        print(f"{cls:10s}{tp:5d}{fn:5d}{fp:5d}{tn:5d}{rec:>9s}{fpr:>8s}")
    tp, fn, fp, tn = tot
    rec, fpr = (tp / (tp + fn) if tp + fn else 0), (fp / (fp + tn) if fp + tn else 0)
    print(f"{'TOTAL':10s}{tp:5d}{fn:5d}{fp:5d}{tn:5d}{rec * 100:8.0f}%{fpr * 100:7.0f}%   Youden {(rec - fpr) * 100:.1f}%")
    for kind, name, no, cls, code in wrong:
        print(f"  {kind} {cls:8s} {name}:{no}  {code[:90]}")
    return tot


def main():
    ap = argparse.ArgumentParser(description="Score CVEngine on the hand-labeled torture corpus")
    ap.add_argument("--strict", action="store_true", help="exit 1 on any basic miss or false alarm")
    args = ap.parse_args()

    labels = load_labels()
    got = claims()
    basic = [x for x in labels if x[0] not in HARD_FILES]
    hard = [x for x in labels if x[0] in HARD_FILES]
    print(f"Torture corpus: {len(labels)} labeled lines ({len(basic)} basic, {len(hard)} hard)")
    tot = report("BASIC", *score(basic, got))
    if hard:
        report("HARD (context traps, never fails the run)", *score(hard, got))
    if args.strict and (tot[1] or tot[2]):
        sys.exit(1)


if __name__ == "__main__":
    main()

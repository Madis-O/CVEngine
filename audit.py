#Audit.py  Full automated repo security audit (secrets + static sinks + dynamic hunt + dependency CVEs)
# Ties all defensive scanners together into one pass over a local or cloned repo.
from datetime import datetime, timezone
import os
import shutil
import subprocess

from discover import DiscoverError
from hunt import HuntError, _rmtree_force, hunt_python, resolve_target
from osv import OSVError, check_reachable, query_many
from project import read_project
from scoring import top_score
from secrets_scan import scan_secrets
from static_audit import audit_python_static
from taint import audit_python_taint
from versions import fix_version

FAIL_THRESHOLDS = {"low": 0.1, "medium": 4.0, "high": 7.0, "critical": 9.0}


def max_finding_score(result):
    scores = []
    for key in ("secrets", "taint", "static", "hunt"):
        section = result.get(key) or {}
        for item in section.get("findings", []):
            scores.append(item.score)
    for dep in (result.get("deps") or {}).get("findings", []):
        scores.append(dep.get("score", 0.0))
    return max(scores) if scores else 0.0


def exceeds_threshold(result, level):
    if not level or level not in FAIL_THRESHOLDS:
        return False
    return max_finding_score(result) >= FAIL_THRESHOLDS[level]


def _audit_deps(repo_path):
    try:
        packages, skipped = read_project(repo_path)
    except DiscoverError:
        return {"scanned": 0, "findings": [], "note": "no dependency manifest found"}

    if not packages:
        return {"scanned": 0, "findings": [], "note": f"{len(skipped)} unpinned packages skipped"}

    try:
        check_reachable()
    except OSVError as err:
        return {"scanned": 0, "findings": [], "note": f"OSV unreachable ({err.reason})"}

    answers = query_many(packages)
    vulns_out = []
    failed = 0
    for (name, version, ecosystem), (vulns, err) in zip(packages, answers):
        if err:
            failed += 1
        elif vulns:
            score = top_score(vulns)
            fix = fix_version(vulns, version, name, ecosystem)
            vulns_out.append(
                {
                    "name": name,
                    "version": version,
                    "ecosystem": ecosystem,
                    "score": score if score is not None else 0.0,
                    "fix": fix,
                    "count": len(vulns),
                }
            )
    vulns_out.sort(key=lambda row: row["score"], reverse=True)
    note = f"{failed} lookups failed" if failed else ""
    return {"scanned": len(packages) - failed, "findings": vulns_out, "note": note}


def _repo_meta(repo_path):
    meta = {"commit": "", "remote": ""}
    git = shutil.which("git")
    if not git or not os.path.exists(os.path.join(repo_path, ".git")):
        return meta
    for key, args in (
        ("commit", [git, "-C", repo_path, "rev-parse", "--short", "HEAD"]),
        ("remote", [git, "-C", repo_path, "remote", "get-url", "origin"]),
    ):
        try:
            proc = subprocess.run(args, capture_output=True, text=True, timeout=5, check=True)
            meta[key] = proc.stdout.strip()
        except (OSError, subprocess.SubprocessError):
            pass
    return meta


def audit_repo(source, max_examples=50, check_deps=True, on_status=None):
    def notify(msg):
        if on_status:
            on_status(msg)

    notify("CVEngine ][ resolving target ...")
    repo_path, is_temp = resolve_target(source)
    try:
        meta = _repo_meta(repo_path)
        notify("CVEngine ][ 1/5 scanning for secrets ...")
        secret_files, secrets = scan_secrets(repo_path)

        notify("CVEngine ][ 2/5 running Python taint/dataflow analysis ...")
        taint_files, taint_findings = audit_python_taint(repo_path)

        notify("CVEngine ][ 3/5 running static security & ReDoS audit ...")
        static_files, raw_static = audit_python_static(repo_path)
        taint_locs = {(f.file, f.line) for f in taint_findings}
        static_findings = [f for f in raw_static if (f.file, f.line) not in taint_locs]

        notify("CVEngine ][ 4/5 running dynamic crash hunt ...")
        hunt_tested = 0
        hunt_findings = []
        hunt_skipped = []
        hunt_note = ""
        try:
            def _hunt_progress(done, total, target):
                notify(f"CVEngine ][ 4/5 hunting {done}/{total} ({target})")

            hunt_tested, hunt_findings, hunt_skipped = hunt_python(
                repo_path,
                on_progress=_hunt_progress,
                max_examples=max_examples,
            )
        except HuntError as err:
            hunt_note = err.reason

        deps = {"scanned": 0, "findings": [], "note": "skipped"}
        if check_deps:
            notify("CVEngine ][ 5/5 checking dependencies against OSV ...")
            deps = _audit_deps(repo_path)

        return {
            "target": source,
            "path": os.path.basename(repo_path) if not is_temp else source,
            "commit": meta["commit"],
            "remote": meta["remote"],
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
            "secrets": {"scanned": secret_files, "findings": secrets},
            "taint": {"scanned": taint_files, "findings": taint_findings},
            "static": {"scanned": static_files, "findings": static_findings},
            "hunt": {
                "tested": hunt_tested,
                "findings": hunt_findings,
                "skipped": hunt_skipped,
                "note": hunt_note,
            },
            "deps": deps,
        }
    finally:
        if is_temp:
            _rmtree_force(repo_path)

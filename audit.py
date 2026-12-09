#Audit.py  Full automated repo security audit (secrets + static sinks + dynamic hunt + dependency CVEs)
# Ties all defensive scanners together into one pass over a local or cloned repo.
import ast
from concurrent.futures import ThreadPoolExecutor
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
from static_audit import SKIP_DIRS as STATIC_SKIP_DIRS, audit_python_static
from stealth import scan_stealth
from taint import audit_python_taint
from versions import fix_version

FAIL_THRESHOLDS = {"low": 0.1, "medium": 4.0, "high": 7.0, "critical": 9.0}


def max_finding_score(result):
    scores = []
    for key in ("secrets", "stealth", "taint", "static", "hunt"):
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


def _parse_python_files(repo_path):
    repo_path = os.path.abspath(repo_path)
    parsed = []
    for dirpath, dirnames, filenames in os.walk(repo_path):
        dirnames[:] = [d for d in dirnames if d not in STATIC_SKIP_DIRS and not d.startswith(".")]
        for filename in sorted(filenames):
            if not filename.endswith(".py") or filename.startswith("test_") or filename.endswith("_test.py"):
                continue
            full_path = os.path.join(dirpath, filename)
            try:
                with open(full_path, encoding="utf-8", errors="replace") as handle:
                    source = handle.read()
                tree = ast.parse(source, filename=full_path)
            except (OSError, SyntaxError):
                continue
            parsed.append((os.path.relpath(full_path, repo_path), source.splitlines(), tree))
    return parsed


def audit_repo(source, max_examples=50, check_deps=True, on_status=None, allow_unsafe=False):
    def notify(msg):
        if on_status:
            on_status(msg)

    notify("CVEngine ][ resolving target ...")
    repo_path, is_temp = resolve_target(source)
    try:
        notify("CVEngine ][ scanning secrets, stealth, taint, static, and deps ...")
        py_ast_cache = _parse_python_files(repo_path)

        with ThreadPoolExecutor(max_workers=6) as pool:
            meta_fut = pool.submit(_repo_meta, repo_path)
            secrets_fut = pool.submit(scan_secrets, repo_path)
            stealth_fut = pool.submit(scan_stealth, repo_path)
            taint_fut = pool.submit(audit_python_taint, repo_path, py_ast_cache)
            static_fut = pool.submit(audit_python_static, repo_path, True, py_ast_cache)
            deps_fut = pool.submit(_audit_deps, repo_path) if check_deps else None

            meta = meta_fut.result()
            secret_files, secrets = secrets_fut.result()
            stealth_files, stealth_findings = stealth_fut.result()
            taint_files, taint_findings = taint_fut.result()
            static_files, raw_static = static_fut.result()
            deps = deps_fut.result() if deps_fut else {"scanned": 0, "findings": [], "note": "skipped"}

        taint_locs = {(f.file, f.line) for f in taint_findings}
        static_findings = [f for f in raw_static if (f.file, f.line) not in taint_locs]

        notify("CVEngine ][ running dynamic crash hunt ...")
        hunt_tested = 0
        hunt_findings = []
        hunt_skipped = []
        hunt_note = ""
        try:
            def _hunt_progress(done, total, target):
                notify(f"CVEngine ][ hunting {done}/{total} ({target})")

            hunt_tested, hunt_findings, hunt_skipped = hunt_python(
                repo_path,
                on_progress=_hunt_progress,
                max_examples=max_examples,
                allow_unsafe=allow_unsafe,
            )
        except HuntError as err:
            hunt_note = err.reason

        return {
            "target": source,
            "path": os.path.basename(repo_path) if not is_temp else source,
            "commit": meta["commit"],
            "remote": meta["remote"],
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
            "secrets": {"scanned": secret_files, "findings": secrets},
            "stealth": {"scanned": stealth_files, "findings": stealth_findings},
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

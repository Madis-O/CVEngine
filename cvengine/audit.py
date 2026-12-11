#Audit.py  Full automated repo security audit (secrets + static sinks + dynamic hunt + dependency CVEs)
# Ties all defensive scanners together into one pass over a local or cloned repo.
import ast
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
import os
import re
import shutil
import subprocess

from cvengine.ai_audit import AI_DOT_DIRS, audit_ai_security
from cvengine.display import sanitize_path
from cvengine.git_audit import NO_EXEC, changed_files_for_diff, scan_git_history
from cvengine.hunt import HuntError, _rmtree_force, hunt_python, resolve_target
from cvengine.iac_audit import audit_iac_security
from cvengine.js_taint import audit_js_taint
from cvengine.reachability import annotate_dep_reachability
from cvengine.secrets_scan import MAX_FILE_BYTES, SKIP_DIRS as SECRET_SKIP_DIRS, SKIP_EXTS as SECRET_SKIP_EXTS, scan_secrets
from cvengine.static_audit import LOW_SHELL_SCORE, LOW_SHELL_VECTOR, SKIP_DIRS as STATIC_SKIP_DIRS, audit_python_static
from cvengine.stealth import scan_stealth
from cvengine.taint import audit_python_taint
from cvengine.web_audit import audit_web_security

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
    from cvengine.discover import DiscoverError
    from cvengine.osv import OSVError, check_reachable, query_many
    from cvengine.project import read_project
    from cvengine.scoring import top_score
    from cvengine.versions import fix_version

    try:
        packages, skipped = read_project(repo_path)
    except DiscoverError:
        return {"scanned": 0, "findings": [], "note": "no dependency manifest found"}

    if not packages:
        return {"scanned": 0, "findings": [], "note": _skipped_note(skipped) if skipped else "no pinned packages found"}

    components = [{"name": n, "version": v, "ecosystem": e} for n, v, e in packages]
    try:
        check_reachable()
    except OSVError as err:
        return {"scanned": 0, "findings": [], "components": components, "note": f"OSV unreachable ({err.reason})"}

    from cvengine.epss import enrich_package_vulns

    answers = query_many(packages)
    vulns_out = []
    vulns_raw = []
    failed = 0
    for (name, version, ecosystem), (vulns, err) in zip(packages, answers):
        if err:
            failed += 1
        elif vulns:
            score = top_score(vulns)
            fix = fix_version(vulns, version, name, ecosystem)
            vulns_raw.append(vulns)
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
    if vulns_out:
        enriched = enrich_package_vulns(vulns_raw)
        for row, info in zip(vulns_out, enriched):
            row["cves"] = info["cves"]
            row["epss"] = info["epss"]
            row["epss_percentile"] = info["epss_percentile"]
            row["kev"] = info["kev"]
    vulns_out.sort(key=lambda row: (0 if row.get("kev") else 1, -row["score"], -(row.get("epss") or 0.0)))
    notes = [f"{failed} lookups failed"] if failed else []
    if skipped:
        notes.append(_skipped_note(skipped))  # never hide these just because some other deps were pinned
    return {"scanned": len(packages) - failed, "findings": vulns_out, "components": components, "note": "; ".join(notes)}


# Languages that only get static regex rules, no deep dataflow (taint covers Python and JS/TS)
STATIC_ONLY_LANGS = {
    ".java": "Java", ".kt": "Kotlin", ".scala": "Scala", ".go": "Go", ".php": "PHP", ".rb": "Ruby",
    ".rs": "Rust", ".c": "C", ".h": "C", ".cc": "C++", ".cpp": "C++", ".hpp": "C++", ".cs": "C#", ".swift": "Swift",
}


def _coverage_note(file_cache, taint_files):
    """Say so when most of the code never got deep dataflow, so a quiet report doesn't read as 'safe'."""
    counts = {}
    for _rel, ext, _text in file_cache:
        lang = STATIC_ONLY_LANGS.get(ext)
        if lang:
            counts[lang] = counts.get(lang, 0) + 1
    other = sum(counts.values())
    if not other or other <= taint_files:
        return ""
    langs = ", ".join(f"{n} {lang}" for lang, n in sorted(counts.items(), key=lambda kv: -kv[1])[:3])
    return (
        f"taint: {taint_files} Python/JS files, but {langs} files got static rules only "
        "(deep dataflow covers Python & JS/TS). A quiet report here is not a clean bill of health"
    )


def _skipped_note(skipped):
    """'12 deps not checked (no pinned version): 9 property not defined..., 3 Maven version range'"""
    reasons = {}
    for item in skipped:
        reasons[item.reason] = reasons.get(item.reason, 0) + 1
    top = ", ".join(f"{n} {r}" for r, n in sorted(reasons.items(), key=lambda kv: -kv[1])[:3])
    return f"{len(skipped)} deps not checked (no pinned version): {top}"


def _repo_meta(repo_path):
    meta = {"commit": "", "remote": ""}
    git = shutil.which("git")
    if not git or not os.path.exists(os.path.join(repo_path, ".git")):
        return meta
    for key, args in (
        ("commit", [git, "-C", repo_path, *NO_EXEC, "rev-parse", "--short", "HEAD"]),
        ("remote", [git, "-C", repo_path, *NO_EXEC, "remote", "get-url", "origin"]),
    ):
        try:
            proc = subprocess.run(args, capture_output=True, text=True, timeout=5, check=True)
            meta[key] = proc.stdout.strip()
        except (OSError, subprocess.SubprocessError):
            pass
    return meta


INTERNAL_ONLY_SKIP_DIRS = {".git", ".venv", "venv", "env", "__pycache__", ".tox", ".mypy_cache"}
NOTABLE_SKIP_DIRS = {"vendor", "node_modules", "tests", "test", "build", "dist", "target", "third_party"}


def _collect_repo_cache(repo_path, include_vendored=False):
    # Single filesystem walk + single read per file shared across secrets, stealth, js_taint, py_taint, and static
    repo_path = os.path.abspath(repo_path)
    file_cache = []
    py_ast_cache = []
    stats = {"truncated": [], "unparsed_py": [], "skipped_dirs": []}
    seen_skip = set()
    walk_skip = INTERNAL_ONLY_SKIP_DIRS if include_vendored else SECRET_SKIP_DIRS
    py_skip = INTERNAL_ONLY_SKIP_DIRS if include_vendored else STATIC_SKIP_DIRS

    for dirpath, dirnames, filenames in os.walk(repo_path):
        kept = []
        for d in dirnames:
            if d in walk_skip:
                if not include_vendored and d in NOTABLE_SKIP_DIRS and d not in seen_skip:
                    seen_skip.add(d)
                    stats["skipped_dirs"].append(d)
                continue
            if d.startswith(".") and d != ".github" and d not in AI_DOT_DIRS:
                continue
            kept.append(d)
        dirnames[:] = kept

        for filename in sorted(filenames):
            ext = os.path.splitext(filename)[1].lower()
            if ext in SECRET_SKIP_EXTS:
                continue
            full_path = os.path.join(dirpath, filename)
            rel_path = os.path.relpath(full_path, repo_path)
            try:
                file_size = os.path.getsize(full_path)
                # Read up to MAX_FILE_BYTES instead of silently skipping large files (prevents comment-padding evasion)
                with open(full_path, encoding="utf-8-sig", errors="replace") as handle:
                    text = handle.read(MAX_FILE_BYTES)
            except OSError:
                continue
            if file_size > MAX_FILE_BYTES:
                stats["truncated"].append(rel_path)
            file_cache.append((rel_path, ext, text))

            if ext == ".py" and (include_vendored or (not filename.startswith("test_") and not filename.endswith("_test.py"))):
                parts = rel_path.replace("\\", "/").split("/")
                if not any(p in py_skip or p.startswith(".") for p in parts[:-1]):
                    try:
                        tree = ast.parse(text, filename=full_path)
                        py_ast_cache.append((rel_path, text.splitlines(), tree))
                    except SyntaxError:
                        stats["unparsed_py"].append(rel_path)
                elif not include_vendored:
                    for p in parts[:-1]:
                        if p in NOTABLE_SKIP_DIRS and p not in seen_skip:
                            seen_skip.add(p)
                            stats["skipped_dirs"].append(p)
    return file_cache, py_ast_cache, stats


def _norm_rel(path):
    return path.replace("\\", "/")


SUPPRESS_RE = re.compile(r"cvengine\s*:\s*ignore(?:\s*\[\s*([^\]]+)\s*\])?", re.IGNORECASE)


def _collect_suppressions(file_cache):
    # Map (norm_rel_path, lineno) -> None (all rules) or set of lowercase rule IDs
    suppressed = {}
    for rel_path, _ext, text in file_cache:
        if "cvengine" not in text.lower():
            continue
        norm = _norm_rel(rel_path)
        for lineno, line in enumerate(text.splitlines(), 1):
            m = SUPPRESS_RE.search(line)
            if not m:
                continue
            rules = None
            if m.group(1):
                rules = {r.strip().lower() for r in m.group(1).split(",") if r.strip()}
            for target_line in (lineno, lineno + 1):
                key = (norm, target_line)
                if key in suppressed:
                    if suppressed[key] is None or rules is None:
                        suppressed[key] = None
                    else:
                        suppressed[key] |= rules
                else:
                    suppressed[key] = None if rules is None else set(rules)
    return suppressed


def _filter_suppressed(findings, suppressed):
    if not suppressed or not findings:
        return findings, 0
    kept = []
    dropped = 0
    for f in findings:
        key = (_norm_rel(f.file), f.line)
        if key in suppressed:
            allowed = suppressed[key]
            if allowed is None or f.rule.lower() in allowed:
                dropped += 1
                continue
        kept.append(f)
    return kept, dropped


def _load_baseline_keys(baseline_path):
    try:
        with open(baseline_path, encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError) as err:
        return None, f"baseline unreadable ({err})"
    keys = set()
    for sec in ("secrets", "stealth", "taint", "static"):
        items = data.get(sec)
        if isinstance(items, dict):
            items = items.get("findings", [])
        if not isinstance(items, list):
            continue
        for item in items:
            if not isinstance(item, dict):
                continue
            rule = item.get("rule", "")
            rel = _norm_rel(item.get("file", ""))
            snip = (item.get("code") or item.get("match") or "").strip()
            keys.add((sec, rule, rel, snip))
    deps = data.get("deps")
    if isinstance(deps, dict):
        deps = deps.get("findings", [])
    if isinstance(deps, list):
        for dep in deps:
            if isinstance(dep, dict):
                keys.add(("deps", dep.get("name", ""), dep.get("version", ""), dep.get("ecosystem", "")))
    return keys, ""


def _filter_baseline(sec, findings, baseline_keys):
    if not baseline_keys or not findings:
        return findings, 0
    kept = []
    dropped = 0
    for f in findings:
        if sec == "deps":
            fp = ("deps", f.get("name", ""), f.get("version", ""), f.get("ecosystem", ""))
        else:
            snip = (getattr(f, "code", "") or getattr(f, "match", "")).strip()
            fp = (sec, f.rule, _norm_rel(f.file), snip)
        if fp in baseline_keys:
            dropped += 1
        else:
            kept.append(f)
    return kept, dropped


def audit_repo(source, max_examples=50, check_deps=True, on_status=None, allow_unsafe=False, diff_ref=None, history_commits=0, baseline_path=None, include_vendored=False):
    def notify(msg):
        if on_status:
            on_status(msg)

    notify("CVEngine ][ resolving target ...")
    repo_path, is_temp = resolve_target(source)
    try:
        extra_notes = []
        only_files = None
        if diff_ref:
            only_files, diff_note = changed_files_for_diff(repo_path, diff_ref)
            if diff_note:
                extra_notes.append(diff_note)

        notify("CVEngine ][ scanning secrets, stealth, taint, static, and deps ...")
        file_cache, py_ast_cache, cache_stats = _collect_repo_cache(repo_path, include_vendored=include_vendored)
        if cache_stats["truncated"]:
            names = ", ".join(sanitize_path(p) for p in cache_stats["truncated"][:3])
            more = f" +{len(cache_stats['truncated']) - 3} more" if len(cache_stats["truncated"]) > 3 else ""
            extra_notes.append(f"truncated {len(cache_stats['truncated'])} large file(s) >512KB (scanned first 512KB: {names}{more})")
        if cache_stats["unparsed_py"]:
            names = ", ".join(sanitize_path(p) for p in cache_stats["unparsed_py"][:3])
            more = f" +{len(cache_stats['unparsed_py']) - 3} more" if len(cache_stats["unparsed_py"]) > 3 else ""
            extra_notes.append(f"unparsed Python (regex fallback): {len(cache_stats['unparsed_py'])} file(s) ({names}{more})")
        if cache_stats["skipped_dirs"]:
            dirs_txt = ", ".join(sorted(cache_stats["skipped_dirs"]))
            extra_notes.append(f"skipped dirs: {dirs_txt} (pass --include-vendored to scan)")

        with ThreadPoolExecutor(max_workers=11) as pool:
            meta_fut = pool.submit(_repo_meta, repo_path)
            secrets_fut = pool.submit(scan_secrets, repo_path, file_cache, include_vendored)
            stealth_fut = pool.submit(scan_stealth, repo_path, file_cache, py_ast_cache)
            py_taint_fut = pool.submit(audit_python_taint, repo_path, py_ast_cache, include_vendored, True)
            js_taint_fut = pool.submit(audit_js_taint, repo_path, only_files, file_cache)
            static_fut = pool.submit(audit_python_static, repo_path, True, py_ast_cache, file_cache, include_vendored)
            web_fut = pool.submit(audit_web_security, repo_path, py_ast_cache, file_cache)
            ai_fut = pool.submit(audit_ai_security, repo_path, py_ast_cache, file_cache)
            iac_fut = pool.submit(audit_iac_security, repo_path, file_cache)
            deps_fut = pool.submit(_audit_deps, repo_path) if check_deps else None
            hist_fut = pool.submit(scan_git_history, repo_path, history_commits) if history_commits else None

            meta = meta_fut.result()
            secret_files, secrets = secrets_fut.result()
            stealth_files, stealth_findings = stealth_fut.result()
            py_taint_files, py_taint_findings, py_proven_safe = py_taint_fut.result()
            js_taint_files, js_taint_findings = js_taint_fut.result()
            static_files, raw_static = static_fut.result()
            _web_files, web_findings = web_fut.result()
            _ai_files, ai_static, ai_stealth = ai_fut.result()
            _iac_files, iac_findings = iac_fut.result()
            deps = deps_fut.result() if deps_fut else {"scanned": 0, "findings": [], "note": "skipped"}
            if deps and deps.get("findings"):
                annotate_dep_reachability(deps["findings"], file_cache=file_cache, py_ast_cache=py_ast_cache)

            if ai_stealth:
                seen_st = {(f.rule, f.file, f.line) for f in stealth_findings}
                for af in ai_stealth:
                    if (af.rule, af.file, af.line) not in seen_st:
                        stealth_findings.append(af)
                        seen_st.add((af.rule, af.file, af.line))
                stealth_findings.sort(key=lambda f: (-f.score, f.file, f.line))

            extra_static = list(web_findings) + list(ai_static) + list(iac_findings)
            if extra_static:
                seen_static = {(f.rule, f.file, f.line) for f in raw_static}
                token_leak_locs = {(f.file, f.line) for f in web_findings if f.rule == "ssrf-token-leak"}
                if token_leak_locs:
                    raw_static = [
                        f for f in raw_static
                        if not (f.rule == "ssrf-request" and (f.file, f.line) in token_leak_locs)
                    ]
                ai_rce_locs = {(f.file, f.line) for f in ai_static if f.rule in ("mcp-tool-rce", "llm-unsafe-output")}
                if ai_rce_locs:
                    raw_static = [
                        f for f in raw_static
                        if not (f.rule in ("os-shell-exec", "subprocess-shell", "code-exec", "xss-template") and (f.file, f.line) in ai_rce_locs)
                    ]
                for ef in extra_static:
                    if (ef.rule, ef.file, ef.line) not in seen_static:
                        raw_static.append(ef)
                        seen_static.add((ef.rule, ef.file, ef.line))
                raw_static.sort(key=lambda f: (-f.score, f.file, f.line))

            if hist_fut is not None:
                _commits, hist_secrets, hist_stealth, hist_note = hist_fut.result()
                if hist_note:
                    extra_notes.append(hist_note)
            else:
                hist_secrets, hist_stealth = [], []

        taint_files = py_taint_files + js_taint_files
        coverage_note = _coverage_note(file_cache, taint_files)
        if coverage_note:
            extra_notes.append(coverage_note)
        taint_findings = py_taint_findings + js_taint_findings
        taint_findings.sort(key=lambda f: (-f.score, f.file, f.line))

        if only_files is not None:
            secrets = [f for f in secrets if _norm_rel(f.file) in only_files]
            stealth_findings = [f for f in stealth_findings if _norm_rel(f.file) in only_files]
            taint_findings = [f for f in taint_findings if _norm_rel(f.file) in only_files]
            raw_static = [f for f in raw_static if _norm_rel(f.file) in only_files]

        if hist_secrets:
            live_keys = {(f.rule, _norm_rel(f.file), f.match) for f in secrets}
            for hs in hist_secrets:
                base_file = _norm_rel(hs.file).split("@", 1)[0]
                if (hs.rule, base_file, hs.match) not in live_keys:
                    secrets.append(hs)
            secrets.sort(key=lambda f: (-f.score, f.file, f.line))

        if hist_stealth:
            live_st = {(f.rule, _norm_rel(f.file), f.line) for f in stealth_findings}
            for hs in hist_stealth:
                base_file = _norm_rel(hs.file).split("@", 1)[0]
                if (hs.rule, base_file, hs.line) not in live_st:
                    stealth_findings.append(hs)
            stealth_findings.sort(key=lambda f: (-f.score, f.file, f.line))

        taint_locs = {(f.file, f.line) for f in taint_findings}
        # Static flags every eval/shell call blind. Where taint positively proved the arg is
        # constant or validated, knock it down to a low-risk note, same as static does for its own constants.
        static_findings = []
        for f in raw_static:
            if (f.file, f.line) in taint_locs:
                continue
            if (f.file, f.line, f.rule) in py_proven_safe and f.score > LOW_SHELL_SCORE:
                f = f._replace(
                    score=LOW_SHELL_SCORE,
                    vector=LOW_SHELL_VECTOR,
                    cause=f"{f.cause} on a value proven constant or validated (low risk)",
                    fix="Fine as is. Keep user input out of it, or drop the dynamic call for defense in depth",
                )
            static_findings.append(f)

        # Apply inline `cvengine: ignore` suppressions (transparently noted in output)
        suppressed = _collect_suppressions(file_cache)
        if suppressed:
            total_sup = 0
            secrets, d = _filter_suppressed(secrets, suppressed); total_sup += d
            stealth_findings, d = _filter_suppressed(stealth_findings, suppressed); total_sup += d
            taint_findings, d = _filter_suppressed(taint_findings, suppressed); total_sup += d
            static_findings, d = _filter_suppressed(static_findings, suppressed); total_sup += d
            if total_sup:
                extra_notes.append(f"{total_sup} finding(s) suppressed via cvengine: ignore")

        # Apply --baseline JSON diffing so CI only alerts on new findings
        if baseline_path:
            base_keys, base_err = _load_baseline_keys(baseline_path)
            if base_err:
                extra_notes.append(base_err)
            elif base_keys:
                total_base = 0
                secrets, d = _filter_baseline("secrets", secrets, base_keys); total_base += d
                stealth_findings, d = _filter_baseline("stealth", stealth_findings, base_keys); total_base += d
                taint_findings, d = _filter_baseline("taint", taint_findings, base_keys); total_base += d
                static_findings, d = _filter_baseline("static", static_findings, base_keys); total_base += d
                if deps and deps.get("findings"):
                    deps["findings"], d = _filter_baseline("deps", deps["findings"], base_keys); total_base += d
                if total_base:
                    extra_notes.append(f"{total_base} baseline finding(s) filtered")

        notify("CVEngine ][ running dynamic crash hunt ...")
        hunt_tested = 0
        hunt_findings = []
        hunt_skipped = []
        hunt_note = ""
        if max_examples <= 0:
            hunt_note = "skipped"
        elif only_files is not None and not any(p.endswith(".py") for p in only_files):
            hunt_note = "no changed Python files in diff"
        else:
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
            "notes": extra_notes,
            "secrets": {"scanned": secret_files, "findings": secrets},
            "stealth": {"scanned": stealth_files, "findings": stealth_findings},
            "taint": {"scanned": taint_files, "findings": taint_findings, "limited": bool(coverage_note)},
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

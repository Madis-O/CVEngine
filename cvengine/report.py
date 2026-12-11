#Report.py  Reporting for the CLI
# Everything that gets printed is here
import sys
from cvengine.display import fix_marker, message_for, paint, sanitize_path, severity_tag
from cvengine.epss import extract_cves, format_epss_badge
from cvengine.scoring import vuln_score


def status(text):
    if sys.stderr.isatty():
        sys.stderr.write(f"\r{text}\033[K")
        sys.stderr.flush()


def clear_status():
    if sys.stderr.isatty():
        sys.stderr.write("\r\033[K")
        sys.stderr.flush()


def finding():
    status("CVEngine ][ firing up ... finding packages")


def checking(done, total):
    status(f"CVEngine ][ burning through ... {done}/{total}")


def hunting(done, total, target=""):
    tail = f" ({target})" if target else ""
    status(f"CVEngine ][ hunting ... {done}/{total}{tail}")


def hunt_failed(error):
    print(f"Hunt failed for {error.target}: {error.reason}")


def audit_report(result, exported_path=None, advisory_path=None, sarif_path=None, sbom_path=None):
    secrets = result["secrets"]["findings"]
    stealth = (result.get("stealth") or {}).get("findings", [])
    taint = (result.get("taint") or {}).get("findings", [])
    static = result["static"]["findings"]
    crashes = result["hunt"]["findings"]
    deps = result["deps"]["findings"]
    total = len(secrets) + len(stealth) + len(taint) + len(static) + len(crashes) + len(deps)

    commit = f" @ {result['commit']}" if result.get("commit") else ""
    print(f"Audit complete for {result['target']}{commit}")
    print(
        f"  {len(secrets)} secrets | {len(stealth)} stealth/supply-chain | "
        f"{len(taint)} taint/dataflow | {len(static)} static | "
        f"{len(crashes)} dynamic crashes | {len(deps)} vulnerable deps"
    )

    if total == 0:
        print()
        if (result.get("taint") or {}).get("limited"):
            print("Nothing found, but most of this repo's code only got static rules. See Notes.")
        else:
            clean()
    else:
        if secrets:
            print()
            print(f"=== Secrets ({len(secrets)}) ===")
            for f in secrets:
                tag = paint(f"{severity_tag(f.score)} [{f.score:.1f}] {f.rule} ({f.cwe})", f.score)
                print(f"{tag}  {sanitize_path(f.file)}:{f.line} ({f.match})")
                print(f"  cause : {f.cause}")
                print(f"  fix   : {f.fix}")

        if stealth:
            print()
            print(f"=== Stealth / Supply-Chain ({len(stealth)}) ===")
            for f in stealth:
                tag = paint(f"{severity_tag(f.score)} [{f.score:.1f}] {f.rule} ({f.cwe})", f.score)
                print(f"{tag}  {sanitize_path(f.file)}:{f.line}")
                if f.code:
                    print(f"  code  : {f.code}")
                print(f"  cause : {f.cause}")
                print(f"  fix   : {f.fix}")

        if taint:
            print()
            print(f"=== Taint / Dataflow ({len(taint)}) ===")
            for f in taint:
                tag = paint(f"{severity_tag(f.score)} [{f.score:.1f}] {f.rule} ({f.cwe})", f.score)
                print(f"{tag}  {sanitize_path(f.file)}:{f.line}")
                print(f"  trace : {sanitize_path(f.trace)}")
                if f.code:
                    print(f"  code  : {f.code}")
                print(f"  cause : {f.cause}")
                print(f"  fix   : {f.fix}")

        if static:
            print()
            print(f"=== Static Security ({len(static)}) ===")
            for f in static:
                tag = paint(f"{severity_tag(f.score)} [{f.score:.1f}] {f.rule} ({f.cwe})", f.score)
                print(f"{tag}  {sanitize_path(f.file)}:{f.line}")
                if f.code:
                    print(f"  code  : {f.code}")
                print(f"  cause : {f.cause}")
                print(f"  fix   : {f.fix}")

        if crashes:
            print()
            print(f"=== Dynamic Crashes ({len(crashes)}) ===")
            for f in crashes:
                tag = paint(f"{severity_tag(f.score)} [{f.score:.1f}] {f.exc_type} ({f.cwe})", f.score)
                safe_f = sanitize_path(f.file)
                loc = f"{safe_f}:{f.line}" if f.line else safe_f
                print(f"{tag}  {f.func} ({loc})")
                print(f"  repro : {f.repro}")
                if f.code:
                    print(f"  code  : {f.code}")
                print(f"  cause : {f.cause}")
                print(f"  fix   : {f.fix}")

        if deps:
            print()
            print(f"=== Vulnerable Dependencies ({len(deps)}) ===")
            for d in deps:
                tag = paint(f"{severity_tag(d['score'])} [{d['score']:.1f}]", d["score"])
                upgrade = f" {fix_marker()} {d['fix']}" if d["fix"] else ""
                epss_txt = format_epss_badge(d.get("epss"), d.get("epss_percentile"), d.get("kev", False))
                epss_part = f" | {epss_txt}" if epss_txt else ""
                reach = ""
                if d.get("reachable") is True:
                    locs = d.get("imported_at") or []
                    reach = f"  [DIRECT: {sanitize_path(locs[0])}]" if locs else "  [DIRECT]"
                elif d.get("reachable") is False:
                    reach = "  [TRANSITIVE]"
                print(f"{tag}  {d['name']} {d['version']}{upgrade} ({d['count']} advisories{epss_part}){reach}")

    notes = list(result.get("notes") or [])
    if result["hunt"]["note"]:
        notes.append(f"hunt: {result['hunt']['note']}")
    if result["deps"]["note"]:
        notes.append(f"deps: {result['deps']['note']}")
    if notes:
        print()
        print("Notes: " + " | ".join(notes))

    if exported_path or advisory_path or sarif_path or sbom_path:
        print()
    if exported_path:
        print(f"Report written to {exported_path}")
    if advisory_path:
        print(f"GHSA/CVE advisory draft written to {advisory_path}")
    if sarif_path:
        print(f"SARIF 2.1.0 written to {sarif_path}")
    if sbom_path:
        print(f"CycloneDX 1.5 SBOM written to {sbom_path}")


def hunt_report(tested, findings, skipped=None, show_skipped=5):
    if not findings:
        print(f"Tested {tested} targets, no crashes found")
    else:
        noun = "crash" if len(findings) == 1 else "crashes"
        print(f"Tested {tested} targets, {len(findings)} unique {noun}")
        for item in findings:
            print()
            tag = paint(f"{severity_tag(item.score)} [{item.score:.1f}] {item.exc_type} ({item.cwe})", item.score)
            safe_f = sanitize_path(item.file)
            loc = f"{safe_f}:{item.line}" if item.line else safe_f
            print(f"{tag}  {item.func} ({loc})")
            print(f"  repro : {item.repro}")
            if item.code:
                print(f"  code  : {item.code}")
            print(f"  cause : {item.cause}")
            print(f"  fix   : {item.fix}")
    if skipped:
        print()
        print(f"Skipped {len(skipped)} targets:")
        for reason in skipped[:show_skipped]:
            print(f"  {reason}")
        if len(skipped) > show_skipped:
            print(f"  ... and {len(skipped) - show_skipped} more")


def clean():
    print("All clean, nothing to worry about ^^")


def unchecked(failures, after_report=False, show=10):
    noun = "package" if len(failures) == 1 else "packages"
    if after_report:
        print()
    print(f"Couldn't check {len(failures)} {noun}:")
    for error in failures[:show]:
        print(f"  {error.name} {error.version} - {error.reason}")
    if len(failures) > show:
        print(f"  ... and {len(failures) - show} more")


def discover_failed(error):
    print(f"Couldn't list {error.source} packages: {error.reason}")


def unreachable(error):
    print(f"Couldn't reach the database: {error.reason}")


def all_failed(failures):
    reasons = {error.reason for error in failures}
    if len(reasons) == 1:
        print(f"Every lookup failed: {reasons.pop()}")
    else:
        print("Every lookup failed, try again later")


def interrupted():
    print("Stopped, scan cancelled")


def coming_soon():
    print("not here yet sooorrryyyyyyyyyyyyyyy")


def no_packages():
    print("Couldn't find any packages to scan")


def scan_report(scanned, results):
    print(f"Scanned {scanned} packages, {len(results)} with problems")
    for row in results:
        score, name, version, fix = row[:4]
        epss_info = row[4] if len(row) > 4 else None
        badge = f" {fix_marker()} {fix}" if fix else ""
        epss_txt = ""
        if isinstance(epss_info, dict):
            txt = format_epss_badge(epss_info.get("epss"), epss_info.get("epss_percentile"), epss_info.get("kev", False))
            if txt:
                epss_txt = f"  |  {txt}"
        print()
        if score is None:
            print(f"CVSS n/a{badge}{epss_txt}")
        else:
            print(paint(message_for(score), score))
            print()
            print(f"{paint(f'CVSS {score}', score)}{badge}{epss_txt}")
        print(f"{name} {version} → fix: {fix}" if fix else f"{name} {version}")


def _dedupe_and_rank_vulns(vulns, by_cve):
    # Collapse duplicate GHSA/PYSEC records sharing the same CVE, keeping the richest score + summary
    grouped = {}
    order = []
    for vuln in vulns:
        score = vuln_score(vuln)
        cves = extract_cves([vuln])
        key = cves[0] if cves else vuln.get("id", "")
        display_id = cves[0] if cves else vuln.get("id", "unknown")
        summary = " ".join((vuln.get("summary") or "").split())

        epss_val = None
        kev = False
        if cves and by_cve:
            best = max(
                (by_cve[c] for c in cves if c in by_cve),
                key=lambda item: (1 if item.get("kev") else 0, item.get("epss") or -1.0),
                default=None,
            )
            if best:
                epss_val = best.get("epss")
                kev = bool(best.get("kev"))

        if key not in grouped:
            grouped[key] = {
                "id": display_id,
                "score": score,
                "epss": epss_val,
                "kev": kev,
                "summary": summary,
            }
            order.append(key)
        else:
            cur = grouped[key]
            if score is not None and (cur["score"] is None or score > cur["score"]):
                cur["score"] = score
            if epss_val is not None and (cur["epss"] is None or epss_val > cur["epss"]):
                cur["epss"] = epss_val
            if kev:
                cur["kev"] = True
            if summary and (not cur["summary"] or len(summary) > len(cur["summary"])):
                cur["summary"] = summary

    rows = [grouped[k] for k in order]
    rows.sort(
        key=lambda r: (
            0 if r["kev"] else 1,
            -(r["score"] if r["score"] is not None else -1.0),
            -(r["epss"] if r["epss"] is not None else -1.0),
            r["id"],
        )
    )
    return rows


def package_report(name, version, vulns, epss_info=None, fix=None):
    by_cve = (epss_info or {}).get("by_cve", {}) if isinstance(epss_info, dict) else {}
    rows = _dedupe_and_rank_vulns(vulns, by_cve)
    known = [r["score"] for r in rows if r["score"] is not None]
    top = max(known) if known else None

    fix_part = f"  {fix_marker()} {fix}" if fix else ""
    print(f"{name} {version}{fix_part}")
    if top is not None:
        header_parts = [paint(message_for(top), top), paint(f"CVSS {top:.1f}", top)]
        if isinstance(epss_info, dict):
            txt = format_epss_badge(epss_info.get("epss"), epss_info.get("epss_percentile"), epss_info.get("kev", False))
            if txt:
                header_parts.append(txt)
        print("  |  ".join(header_parts))

    counts = {"[CRIT]": 0, "[HIGH]": 0, "[MED]": 0, "[LOW]": 0, "[N/A]": 0}
    for r in rows:
        t = severity_tag(r["score"])
        counts[t] = counts.get(t, 0) + 1
    breakdown = " · ".join(f"{counts[k]} {k.strip('[]')}" for k in ("[CRIT]", "[HIGH]", "[MED]", "[LOW]", "[N/A]") if counts.get(k))
    noun = "advisory" if len(rows) == 1 else "unique advisories"
    print(f"{len(rows)} {noun}" + (f" ({breakdown})" if breakdown else ""))
    print()

    has_epss = any(r["epss"] is not None or r["kev"] for r in rows)
    id_w = max(14, max((len(r["id"]) for r in rows), default=14))
    if has_epss:
        print(f"{'SEV':<6} {'CVSS':>4}  {'EPSS':>6}  {'ID':<{id_w}}  SUMMARY")
    else:
        print(f"{'SEV':<6} {'CVSS':>4}  {'ID':<{id_w}}  SUMMARY")

    for r in rows:
        score = r["score"]
        sev = severity_tag(score)
        score_str = f"{score:>4.1f}" if score is not None else " n/a"
        label = paint(f"{sev:<6} {score_str}", score) if score is not None else f"{sev:<6} {score_str}"
        summary = r["summary"] or "no summary"
        if len(summary) > 84:
            summary = summary[:81].rstrip() + "..."
        kev_prefix = "[KEV] " if r["kev"] else ""
        if has_epss:
            epss_col = f"{r['epss'] * 100:>5.1f}%" if r["epss"] is not None else "   n/a"
            print(f"{label}  {epss_col}  {r['id']:<{id_w}}  {kev_prefix}{summary}")
        else:
            print(f"{label}  {r['id']:<{id_w}}  {kev_prefix}{summary}")


# got a headache rn fuck me, or blood pressure from the redbull. idk could be both/

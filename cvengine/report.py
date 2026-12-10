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


def package_report(name, version, vulns, epss_info=None):
    scored = [(vuln, vuln_score(vuln)) for vuln in vulns]
    known = [score for _, score in scored if score is not None]
    top = max(known) if known else None
    if top is not None:
        print(paint(message_for(top), top))
        top_epss = ""
        if isinstance(epss_info, dict):
            txt = format_epss_badge(epss_info.get("epss"), epss_info.get("epss_percentile"), epss_info.get("kev", False))
            if txt:
                top_epss = f"  |  {txt}"
        print(f"{paint(f'CVSS {top}', top)}{top_epss}")
    print(f"Found {len(vulns)} problems in {name} {version}")
    by_cve = (epss_info or {}).get("by_cve", {}) if isinstance(epss_info, dict) else {}
    for vuln, score in scored:
        label = paint(f"{severity_tag(score):<6} {score:>4}", score) if score is not None else "[N/A]   n/a"
        cves = extract_cves([vuln])
        epss_tag = ""
        if cves and by_cve:
            best = max(
                (by_cve[c] for c in cves if c in by_cve),
                key=lambda item: (1 if item.get("kev") else 0, item.get("epss") or -1.0),
                default=None,
            )
            if best:
                txt = format_epss_badge(best.get("epss"), best.get("percentile"), best.get("kev", False))
                if txt:
                    epss_tag = f" [{txt}]"
        print(f"{label} - {vuln['id']}{epss_tag} - {vuln.get('summary', 'no summary')}")


# got a headache rn fuck me, or blood pressure from the redbull. idk could be both/

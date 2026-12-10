#CVEngine.py  The central engine for the CLI, handles the flow of the program and calls other modules
# Basically the Central Engine. Menu -> find packages -> ask OSV -> print the verdicts. Will change up soon to be beyond packages.
import argparse
import os
import sys
import warnings

warnings.filterwarnings("ignore", message=".*urllib3 v2 only supports OpenSSL.*")

from cvengine import __version__ as VERSION

HELP_EXAMPLES = """examples:
  cvng                                      interactive menu
  cvng audit .                              full 6-stage audit on current repo
  cvng audit . --diff main                  fast PR audit (changed files vs main)
  cvng audit . --baseline base.json         only report new findings since baseline
  cvng audit . --history 50                 also scan last 50 git commits for deleted secrets
  cvng audit <url> --advisory draft.md      audit + GHSA/CVE disclosure draft
  cvng audit . --sarif out.sarif --fail-on high
  cvng hunt <path-or-url> --examples 100    sandboxed Python crash hunt
  cvng update                               self-update CVEngine to latest GitHub build
  cvng django 3.0.0                         check one PyPI package via OSV
"""


def _enable_vt100():
    # Enable ANSI colors on Windows via Win32 API directly — avoids spawning a slow cmd.exe via os.system("")
    if os.name != "nt":
        return
    try:
        import ctypes
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        mode = ctypes.c_uint32()
        if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            kernel32.SetConsoleMode(handle, mode.value | 0x0004)  # ENABLE_VIRTUAL_TERMINAL_PROCESSING
    except Exception:
        pass


_enable_vt100()
if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass


def run_update(check_only=False):
    from cvengine import report
    from cvengine.updater import UpdateError, run_self_update

    try:
        info = run_self_update(check_only=check_only, on_status=report.status)
    except UpdateError as error:
        report.clear_status()
        print(f"Update failed: {error.reason}")
        raise SystemExit(1)
    finally:
        report.clear_status()

    if check_only:
        local = info["local_sha"] or f"v{info['version']}"
        state = "up to date" if info["up_to_date"] else "update available"
        print(f"CVEngine {local} | latest main: {info['remote_sha']} ({state})")
        if info["remote_message"]:
            print(f"  latest commit: {info['remote_message']}")
        return

    if info.get("deferred"):
        print(f"Finishing Windows update to {info['after']} as CVEngine closes (ready in ~3 seconds)...")
        if info["detail"]:
            print(f"  {info['detail']}")
        return

    if info["changed"]:
        print(f"Updated CVEngine ({info['mode']}): {info['before']} -> {info['after']}")
        if info["detail"]:
            print(f"  {info['detail']}")
    else:
        print(f"CVEngine is already up to date ({info['after'] or info['before']}).")


def run_hunt(target, max_examples=50, allow_unsafe=False):
    from cvengine import report
    from cvengine.hunt import HuntError, hunt_repo

    try:
        tested, findings, skipped = hunt_repo(
            target,
            on_progress=report.hunting,
            max_examples=max_examples,
            allow_unsafe=allow_unsafe,
        )
    except HuntError as error:
        report.clear_status()
        report.hunt_failed(error)
        raise SystemExit(1)
    finally:
        report.clear_status()
    report.hunt_report(tested, findings, skipped)


def run_audit(target, max_examples=50, check_deps=True, out_path=None, advisory_path=None, sarif_path=None, sbom_path=None, fail_on=None, allow_unsafe=False, diff_ref=None, history_commits=0, baseline_path=None, include_vendored=False):
    from cvengine import report
    from cvengine.audit import audit_repo, exceeds_threshold
    from cvengine.export import export_advisory, export_report, export_sarif, export_sbom
    from cvengine.hunt import HuntError

    try:
        result = audit_repo(
            target,
            max_examples=max_examples,
            check_deps=check_deps,
            on_status=report.status,
            allow_unsafe=allow_unsafe,
            diff_ref=diff_ref,
            history_commits=history_commits,
            baseline_path=baseline_path,
            include_vendored=include_vendored,
        )
    except HuntError as error:
        report.clear_status()
        report.hunt_failed(error)
        raise SystemExit(1)
    finally:
        report.clear_status()
    exported = export_report(result, out_path) if out_path else None
    advisory = export_advisory(result, advisory_path) if advisory_path else None
    sarif = export_sarif(result, sarif_path) if sarif_path else None
    sbom = export_sbom(result, sbom_path, source_path=target if os.path.isdir(os.path.expanduser(target)) else None) if sbom_path else None
    report.audit_report(result, exported_path=exported, advisory_path=advisory, sarif_path=sarif, sbom_path=sbom)
    if exceeds_threshold(result, fail_on):
        raise SystemExit(2)


def run():
    parser = argparse.ArgumentParser(
        prog="cvng",
        description="CVEngine — dependency, taint, static, ReDoS, and crash security CLI",
        epilog=HELP_EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("package", nargs="?", metavar="command|package", help="audit, hunt, mcp, update, or a PyPI package name")
    parser.add_argument("version", nargs="?", metavar="target|version", help="repo path/URL or package version")
    parser.add_argument("--check", action="store_true", help="With 'update': check latest GitHub commit without installing")
    parser.add_argument("--print-config", action="store_true", help="With 'mcp': print ready-to-paste Claude Code / Cursor MCP config")
    parser.add_argument("--examples", type=int, default=None, help="Hypothesis examples per target (default: 50)")
    parser.add_argument("--out", help="Write audit report to a .md or .json file")
    parser.add_argument("--advisory", help="Write GHSA/CVE disclosure draft to a .md file")
    parser.add_argument("--sarif", help="Write SARIF 2.1.0 output for GitHub Code Scanning / SIEM")
    parser.add_argument("--sbom", help="Write CycloneDX 1.5 JSON SBOM (with purls & VEX reachability)")
    parser.add_argument("--fail-on", choices=["low", "medium", "high", "critical"], default=None, help="Exit 2 if any finding meets threshold")
    parser.add_argument("--no-deps", action="store_true", help="Skip OSV dependency check during audit")
    parser.add_argument("--include-vendored", "--no-skip", dest="include_vendored", action="store_true", help="Also scan vendor/, node_modules/, and test files")
    parser.add_argument("--diff", metavar="REF", default=None, help="Audit only files changed vs a git ref (e.g. main or HEAD~1)")
    parser.add_argument("--baseline", metavar="JSON", default=None, help="Filter out findings already present in a previous JSON report")
    parser.add_argument("--history", nargs="?", const=50, type=int, default=0, metavar="N", help="Scan last N git commits for deleted secrets/backdoors (default: 50)")
    parser.add_argument("--theme", choices=["dark", "light", "mono"], default=None, help="Color theme: dark, light, or mono (respects NO_COLOR)")
    parser.add_argument("-V", "--version", action="version", version=f"CVEngine {VERSION}")
    args = parser.parse_args()

    from cvengine.config import load_config
    from cvengine.display import set_theme

    cfg = load_config()
    set_theme(args.theme if args.theme is not None else cfg["theme"])
    examples = args.examples if args.examples is not None else cfg["examples"]
    check_deps = False if args.no_deps else cfg["check_deps"]
    fail_on = args.fail_on if args.fail_on is not None else cfg["fail_on"]
    allow_unsafe = cfg["sandbox"] == "unsafe"

    if args.package == "update":
        run_update(check_only=args.check)
        raise SystemExit

    if args.package == "mcp":
        from cvengine.mcp_server import print_mcp_config, serve_stdio
        if args.print_config:
            print_mcp_config()
        else:
            serve_stdio()
        raise SystemExit

    if args.package == "hunt":
        if args.version is None:
            parser.error("repo path or git URL is required with hunt")
        run_hunt(args.version, max_examples=examples, allow_unsafe=allow_unsafe)
        raise SystemExit

    if args.package == "audit":
        if args.version is None:
            parser.error("repo path or git URL is required with audit")
        run_audit(
            args.version,
            max_examples=examples,
            check_deps=check_deps,
            out_path=args.out,
            advisory_path=args.advisory,
            sarif_path=args.sarif,
            sbom_path=args.sbom,
            fail_on=fail_on,
            allow_unsafe=allow_unsafe,
            diff_ref=args.diff,
            history_commits=args.history,
            baseline_path=args.baseline,
            include_vendored=args.include_vendored,
        )
        raise SystemExit

    if args.package is None:
        from cvengine.menu import (
            choose_audit_export,
            choose_folder,
            choose_package,
            choose_repo,
            choose_scan,
            choose_settings,
            confirm_unsafe_hunt,
            show_banner,
        )

        show_banner(VERSION)
        while True:
            source = choose_scan()
            if source is None:
                raise SystemExit
            if source == "settings":
                cfg = choose_settings(cfg)
                examples = args.examples if args.examples is not None else cfg["examples"]
                check_deps = False if args.no_deps else cfg["check_deps"]
                fail_on = args.fail_on if args.fail_on is not None else cfg["fail_on"]
                allow_unsafe = cfg["sandbox"] == "unsafe"
                continue
            if source == "update":
                run_update(check_only=False)
                raise SystemExit
            if source == "package":
                pkg, ver = choose_package()
                if not pkg or not ver:
                    continue
                from cvengine import report
                from cvengine.osv import OSVError, query_package
                try:
                    vulns = query_package(pkg, ver, "PyPI")
                except OSVError as error:
                    report.unchecked([error])
                    raise SystemExit(1)
                if not vulns:
                    report.clean()
                else:
                    from cvengine.epss import enrich_package_vulns
                    from cvengine.versions import fix_version
                    fix = fix_version(vulns, ver, pkg, "PyPI")
                    report.package_report(pkg, ver, vulns, epss_info=enrich_package_vulns([vulns])[0], fix=fix)
                raise SystemExit
            if source == "hunt":
                target = choose_repo()
                if not target:
                    continue
                from cvengine.hunt import detect_sandbox
                unsafe_ok = allow_unsafe or os.environ.get("CVENGINE_UNSAFE_HUNT") == "1"
                if not unsafe_ok and detect_sandbox() is None:
                    if not confirm_unsafe_hunt():
                        continue
                    unsafe_ok = True
                run_hunt(target, max_examples=examples, allow_unsafe=unsafe_ok)
                raise SystemExit
            if source == "audit":
                target = choose_repo()
                if not target:
                    continue
                out_path, advisory_path, sarif_path = args.out, args.advisory, args.sarif
                if not any((out_path, advisory_path, sarif_path)):
                    out_path, advisory_path, sarif_path = choose_audit_export(cfg["default_export"])
                run_audit(
                    target,
                    max_examples=examples,
                    check_deps=check_deps,
                    out_path=out_path,
                    advisory_path=advisory_path,
                    sarif_path=sarif_path,
                    fail_on=fail_on,
                    allow_unsafe=allow_unsafe,
                )
                raise SystemExit
            folder = choose_folder() if source == "folder" else None
            if source == "folder" and not folder:
                continue
            break

        from cvengine import report
        from cvengine.discover import DISCOVERERS, DiscoverError
        from cvengine.osv import OSVError, check_reachable, query_many
        from cvengine.project import read_project
        from cvengine.scoring import top_score
        from cvengine.versions import fix_version

        if source in DISCOVERERS or folder:
            report.finding()
            skipped = []
            try:
                if folder:
                    packages, skipped = read_project(folder)
                else:
                    packages = DISCOVERERS[source]()
            except DiscoverError as error:
                report.clear_status()
                report.discover_failed(error)
                raise SystemExit(1)
            if not packages:
                report.clear_status()
                if skipped:
                    report.unchecked(skipped)
                else:
                    report.no_packages()
                raise SystemExit
            try:
                check_reachable()
            except OSVError as error:
                report.clear_status()
                report.unreachable(error)
                raise SystemExit(1)
            try:
                answers = query_many(packages, report.checking)
            finally:
                report.clear_status()
            from cvengine.epss import enrich_package_vulns
            raw_vulns = []
            results = []
            failures = []
            for (name, version, ecosystem), (vulns, error) in zip(packages, answers):
                if error:
                    failures.append(error)
                elif vulns:
                    raw_vulns.append(vulns)
                    results.append((top_score(vulns), name, version, fix_version(vulns, version, name, ecosystem)))
            if results:
                enriched = enrich_package_vulns(raw_vulns)
                results = [(*row, info) for row, info in zip(results, enriched)]
            results.sort(key=lambda row: (0 if row[4].get("kev") else 1, -(row[0] if row[0] is not None else -1), -(row[4].get("epss") or 0.0)))
            if len(failures) == len(packages):
                report.all_failed(failures)
                raise SystemExit(1)
            if results:
                report.scan_report(len(packages) - len(failures), results)
            elif not failures and not skipped:
                report.clean()
            if failures or skipped:
                report.unchecked(failures + skipped, after_report=bool(results))
        raise SystemExit

    if args.version is None:
        parser.error("version is required with a package")

    from cvengine import report
    from cvengine.osv import OSVError, query_package

    try:
        vulns = query_package(args.package, args.version, "PyPI")
    except OSVError as error:
        report.unchecked([error])
        raise SystemExit(1)

    if not vulns:
        report.clean()
    else:
        from cvengine.epss import enrich_package_vulns
        from cvengine.versions import fix_version
        epss_info = enrich_package_vulns([vulns])[0]
        fix = fix_version(vulns, args.version, args.package, "PyPI")
        report.package_report(args.package, args.version, vulns, epss_info=epss_info, fix=fix)


def main():
    try:
        run()
    except BrokenPipeError:
        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, sys.stdout.fileno())
        raise SystemExit(0)
    except KeyboardInterrupt:
        from cvengine import report
        report.clear_status()
        report.interrupted()
        raise SystemExit(130)


if __name__ == "__main__":
    main()

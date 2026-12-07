#CVEngine.py  The central engine for the CLI, handles the flow of the program and calls other modules
# Basically the Central Engine. Menu -> find packages -> ask OSV -> print the verdicts. Will change up soon to be beyond packages.
import argparse
import os
import sys
import report
from audit import audit_repo, exceeds_threshold
from discover import DISCOVERERS, DiscoverError
from export import export_advisory, export_report, export_sarif
from hunt import HuntError, hunt_repo
from menu import choose_folder, choose_repo, choose_scan
from osv import OSVError, check_reachable, query_many, query_package
from project import read_project
from scoring import top_score
from versions import fix_version

os.system("")
sys.stdout.reconfigure(encoding="utf-8")


def run_hunt(target, max_examples=50):
    try:
        tested, findings, skipped = hunt_repo(
            target,
            on_progress=report.hunting,
            max_examples=max_examples,
        )
    except HuntError as error:
        report.clear_status()
        report.hunt_failed(error)
        raise SystemExit(1)
    finally:
        report.clear_status()
    report.hunt_report(tested, findings, skipped)


def run_audit(target, max_examples=50, check_deps=True, out_path=None, advisory_path=None, sarif_path=None, fail_on=None):
    try:
        result = audit_repo(
            target,
            max_examples=max_examples,
            check_deps=check_deps,
            on_status=report.status,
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
    report.audit_report(result, exported_path=exported, advisory_path=advisory, sarif_path=sarif)
    if exceeds_threshold(result, fail_on):
        raise SystemExit(2)


def run():
    parser = argparse.ArgumentParser()
    parser.add_argument("package", nargs="?")
    parser.add_argument("version", nargs="?")
    parser.add_argument("--examples", type=int, default=50)
    parser.add_argument("--out", help="Write audit report to a .md or .json file")
    parser.add_argument("--advisory", help="Write GHSA/CVE disclosure draft to a .md file")
    parser.add_argument("--sarif", help="Write SARIF 2.1.0 output for GitHub Code Scanning / SIEM")
    parser.add_argument("--fail-on", choices=["low", "medium", "high", "critical"], help="Exit 2 if any finding meets threshold")
    parser.add_argument("--no-deps", action="store_true", help="Skip OSV dependency check during audit")
    args = parser.parse_args()

    if args.package == "hunt":
        if args.version is None:
            parser.error("repo path or git URL is required with hunt")
        run_hunt(args.version, max_examples=args.examples)
        raise SystemExit

    if args.package == "audit":
        if args.version is None:
            parser.error("repo path or git URL is required with audit")
        run_audit(
            args.version,
            max_examples=args.examples,
            check_deps=not args.no_deps,
            out_path=args.out,
            advisory_path=args.advisory,
            sarif_path=args.sarif,
            fail_on=args.fail_on,
        )
        raise SystemExit

    if args.package is None:
        source = choose_scan()
        if source == "hunt":
            target = choose_repo()
            if target:
                run_hunt(target, max_examples=args.examples)
            raise SystemExit
        if source == "audit":
            target = choose_repo()
            if target:
                run_audit(
                    target,
                    max_examples=args.examples,
                    check_deps=not args.no_deps,
                    out_path=args.out,
                    advisory_path=args.advisory,
                    sarif_path=args.sarif,
                    fail_on=args.fail_on,
                )
            raise SystemExit
        folder = choose_folder() if source == "folder" else None #new project folder scanning option here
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
            results = []
            failures = []
            for (name, version, ecosystem), (vulns, error) in zip(packages, answers):
                if error:
                    failures.append(error)
                elif vulns:
                    results.append((top_score(vulns), name, version, fix_version(vulns, version, name, ecosystem)))
            results.sort(key=lambda row: row[0] if row[0] is not None else -1, reverse=True)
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

    try:
        vulns = query_package(args.package, args.version, "PyPI")
    except OSVError as error:
        report.unchecked([error])
        raise SystemExit(1)

    if not vulns:
        report.clean()
    else:
        report.package_report(args.package, args.version, vulns)


def main():
    try:
        run()
    except KeyboardInterrupt:
        report.clear_status()
        report.interrupted()
        raise SystemExit(130)


if __name__ == "__main__":
    main()

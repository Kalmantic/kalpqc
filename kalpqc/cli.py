"""Command line for the KalPQC defensive verification harness."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from kalpqc import __version__
from kalpqc.cbom import write_cbom
from kalpqc.cbom_csv import write_cbom_csv
from kalpqc.checks_load import load_checks, load_profiles
from kalpqc.diff import diff_reports
from kalpqc.engine import run_scan
from kalpqc.export_json import write_json, write_jsonl, write_sarif, write_syslog
from kalpqc.history import load_run, save_run, trend
from kalpqc.packs import import_pack, verify_pack, write_checksums
from kalpqc.report_html import write_html
from kalpqc.safety import NOTICE
from kalpqc.targets import load_targets, parse_target_token


def main(argv: list[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    if args.command == "scan":
        return _scan(args)
    if args.command == "checks":
        for check in sorted(load_checks(), key=lambda c: c.id):
            print(f"{check.id}\t{check.severity}\t{check.category}\t{check.title}")
        return 0
    if args.command == "profiles":
        for profile in load_profiles().values():
            print(f"{profile['id']}\t{profile['title']}")
        return 0
    if args.command == "packs":
        return _packs(args)
    parser.print_help()
    return 1


def _scan(args) -> int:
    print(NOTICE, file=sys.stderr)
    targets = []
    for token in args.targets:
        targets.extend(parse_target_token(token, args.max_hosts))
    if args.targets_file:
        targets.extend(load_targets(args.targets_file, args.max_hosts))
    paths = list(args.path or [])
    if not targets and not paths:
        print("Provide targets, --targets-file, or --path.", file=sys.stderr)
        return 1

    history = Path(args.history)
    baseline = None
    if args.baseline:
        baseline = load_run(history, None if args.baseline == "latest" else args.baseline)
        if baseline is None and Path(args.baseline).exists():
            import json
            baseline = json.loads(Path(args.baseline).read_text(encoding="utf-8"))

    extra = [Path(args.packs_dir)] if args.packs_dir else []
    report = run_scan(
        targets,
        profile_id=args.profile,
        paths=paths,
        timeout=args.timeout,
        concurrency=args.concurrency,
        delay=args.delay,
        dns=not args.no_dns,
        extra_check_dirs=extra,
    )
    report["diff"] = diff_reports(report, baseline)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    run_id = save_run(history, report)
    report["trend"] = trend(history, args.profile)
    write_json(report, out / "report.json")
    write_jsonl(report, out / "findings.jsonl")
    write_syslog(report, out / "findings.syslog")
    write_sarif(report, out / "findings.sarif")
    write_cbom(report, out / "cbom.json")
    write_cbom_csv(report, out / "cbom-certin.csv")
    write_html(report, out / "report.html")

    scores = report["scores"]
    print(f"run {run_id}  readiness {scores['readiness']}  verified {scores['verified']}  failed {scores['failed']}")
    print(f"report: {out / 'report.html'}")
    new_criticals = report["diff"].get("new_criticals") or []
    if baseline and new_criticals:
        print(f"new critical findings versus baseline: {len(new_criticals)}", file=sys.stderr)
        return 2
    return 0


def _packs(args) -> int:
    pack = Path(args.pack)
    if args.pack_command == "checksum":
        print(write_checksums(pack))
        return 0
    if args.pack_command == "verify":
        problems = verify_pack(pack)
        if problems:
            print("\n".join(problems))
            return 1
        print("pack checksums match")
        return 0
    if args.pack_command == "import":
        print(import_pack(pack, Path(args.dest)))
        return 0
    return 1


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="kalpqc", description="KalPQC defensive cryptographic verification harness")
    parser.add_argument("--version", action="version", version=f"KalPQC {__version__}")
    sub = parser.add_subparsers(dest="command")

    scan = sub.add_parser("scan", help="Scan targets and write reports")
    scan.add_argument("targets", nargs="*", help="Hosts, host:port, or CIDR ranges")
    scan.add_argument("--targets-file", help="Plain list or CSV/CMDB export")
    scan.add_argument("--path", action="append", help="Filesystem path to inventory")
    scan.add_argument("--profile", default="bank-baseline")
    scan.add_argument("--out", default="kalpqc-out")
    scan.add_argument("--history", default="kalpqc-history.db")
    scan.add_argument("--baseline", help="Previous run id, 'latest', or a report.json path")
    scan.add_argument("--timeout", type=float, default=8.0)
    scan.add_argument("--concurrency", type=int, default=4)
    scan.add_argument("--delay", type=float, default=0.15)
    scan.add_argument("--max-hosts", type=int, default=256)
    scan.add_argument("--no-dns", action="store_true", help="Skip DNS lookups")
    scan.add_argument("--packs-dir", help="Directory of imported check packs")

    sub.add_parser("checks", help="List checks")
    sub.add_parser("profiles", help="List profiles")

    packs = sub.add_parser("packs", help="Checksum, verify, or import an offline check pack")
    packs.add_argument("pack_command", choices=["checksum", "verify", "import"])
    packs.add_argument("pack")
    packs.add_argument("--dest", default="kalpqc-packs")
    return parser


if __name__ == "__main__":
    sys.exit(main())

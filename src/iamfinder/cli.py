"""iamfinder command line.

  iamfinder collect  --profile lab --out snapshot.json
  iamfinder analyze  snapshot.json --out findings.json [--md report.md]
  iamfinder report   findings.json --format md
  iamfinder graph    snapshot.json --out viewer/graph.json
  iamfinder detect   cloudtrail.json
  iamfinder sanitize snapshot.json|cloudtrail.json --out clean.json [--redact NAME]
"""
from __future__ import annotations

import argparse
import json
import sys
from typing import List, Optional

from . import __version__, cloudtrail_scan, report as report_mod
from .engine import analyze
from .parser import load_snapshot


def _write(path: Optional[str], text: str) -> None:
    if path:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        print(f"wrote {path}", file=sys.stderr)
    else:
        sys.stdout.write(text if text.endswith("\n") else text + "\n")


def _summary_table(rep: dict) -> str:
    rows = [f"{f['id']}  {f['score']:>4}  {f['severity']:<8}  {' -> '.join(f['path'])}" for f in rep["findings"]]
    s = rep["summary"]
    head = (f"{s['principals_with_paths']} of {s['users'] + s['roles']} users/roles can reach admin "
            f"({', '.join(f'{n} {k}' for k, n in s['by_severity'].items()) or 'none'})")
    return "\n".join([head] + rows)


def cmd_collect(a) -> int:
    try:
        import boto3
    except ImportError:
        print("boto3 is required for 'collect': pip install 'iamfinder[aws]'", file=sys.stderr)
        return 2
    from .collector import collect
    session = boto3.Session(profile_name=a.profile, region_name=(a.region[0] if a.region else None))
    snap = collect(session, regions=a.region or None, local_only=a.local_only)
    _write(a.out, json.dumps(snap, indent=2, default=str))
    return 0


def cmd_analyze(a) -> int:
    snap = load_snapshot(a.snapshot)
    rep, _ = analyze(snap, cutoff=a.cutoff, max_alternatives=a.alternatives)
    if a.out:
        _write(a.out, report_mod.to_json(rep))
    if a.md:
        _write(a.md, report_mod.to_markdown(rep))
    print(_summary_table(rep))
    return 1 if (a.fail_on_findings and rep["findings"]) else 0


def cmd_report(a) -> int:
    with open(a.findings, "r", encoding="utf-8") as fh:
        rep = json.load(fh)
    _write(a.out, report_mod.to_markdown(rep) if a.format == "md" else report_mod.to_json(rep))
    return 0


def cmd_graph(a) -> int:
    snap = load_snapshot(a.snapshot)
    rep, ag = analyze(snap)
    data = report_mod.graph_json(ag, rep)
    _write(a.out, json.dumps(data, indent=2))
    # A .js twin lets the viewer work when opened straight from disk (file:// blocks fetch()).
    js_path = a.out[:-5] + "-data.js" if a.out.endswith(".json") else a.out + "-data.js"
    _write(js_path, "window.GRAPH_DATA = " + json.dumps(data) + ";\n")
    return 0


def cmd_detect(a) -> int:
    events = cloudtrail_scan.load_events(a.cloudtrail)
    alerts = cloudtrail_scan.scan(events, include_service=a.include_service_events)
    skipped = len(cloudtrail_scan.scan(events, include_service=True)) - len(alerts)
    if skipped:
        print(f"ignored {skipped} service-initiated AssumeRole events (use --include-service-events to keep them)", file=sys.stderr)
    if a.out:
        _write(a.out, json.dumps(alerts, indent=2))
    else:
        _write(None, cloudtrail_scan.to_markdown(alerts))
    return 0


def cmd_sanitize(a) -> int:
    from .sanitize import is_cloudtrail, sanitize, sanitize_cloudtrail
    with open(a.input, "r", encoding="utf-8") as fh:
        raw = json.load(fh)
    if is_cloudtrail(raw):
        out = sanitize_cloudtrail(raw, redact=a.redact)
        print("CloudTrail export detected. Read the result before committing it.", file=sys.stderr)
    else:
        out = sanitize(raw, trim_aws_managed=not a.keep_aws_managed)
    _write(a.out, json.dumps(out, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="iamfinder", description="Find IAM privilege-escalation paths.")
    p.add_argument("--version", action="version", version=f"iamfinder {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("collect", help="read IAM state from AWS into snapshot.json (needs boto3 and credentials)")
    c.add_argument("--profile", help="AWS CLI profile name")
    c.add_argument("--region", action="append", help="region(s) to inspect for EC2 exposure (repeatable)")
    c.add_argument("--local-only", action="store_true", help="skip AWS managed policies (smaller, less accurate)")
    c.add_argument("--out", default="snapshot.json")
    c.set_defaults(func=cmd_collect)

    c = sub.add_parser("analyze", help="find escalation paths in a snapshot")
    c.add_argument("snapshot")
    c.add_argument("--out", help="findings JSON path (default: print summary only)")
    c.add_argument("--md", help="also write a Markdown report here")
    c.add_argument("--cutoff", type=int, default=4, help="max edges in alternative paths")
    c.add_argument("--alternatives", type=int, default=3, help="max alternative paths per finding")
    c.add_argument("--fail-on-findings", action="store_true", help="exit 1 if anything is found (for CI)")
    c.set_defaults(func=cmd_analyze)

    c = sub.add_parser("report", help="render findings.json as Markdown or JSON")
    c.add_argument("findings")
    c.add_argument("--format", choices=["md", "json"], default="md")
    c.add_argument("--out")
    c.set_defaults(func=cmd_report)

    c = sub.add_parser("graph", help="write graph.json (and graph-data.js) for the viewer")
    c.add_argument("snapshot")
    c.add_argument("--out", default="viewer/graph.json")
    c.set_defaults(func=cmd_graph)

    c = sub.add_parser("detect", help="scan a CloudTrail JSON export for events mapped to the techniques")
    c.add_argument("cloudtrail")
    c.add_argument("--out")
    c.add_argument("--include-service-events", action="store_true",
                   help="also report AssumeRole calls made by AWS services (service-linked roles)")
    c.set_defaults(func=cmd_detect)

    c = sub.add_parser("sanitize", help="mask ids, keys, IPs and secrets in a snapshot or CloudTrail export")
    c.add_argument("input", help="snapshot.json or a CloudTrail export (auto-detected)")
    c.add_argument("--out", required=True)
    c.add_argument("--redact", action="append", default=[], help="extra text to replace with REDACTED (repeatable)")
    c.add_argument("--keep-aws-managed", action="store_true", help="snapshots: keep unattached AWS managed policies")
    c.set_defaults(func=cmd_sanitize)
    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())

"""CLI:  python -m soc_analyst samples/auth.log samples/access.log"""
from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path

from .detections import detect_all, iocs
from .parsers import parse_file
from .triage import write_report

ICON = {"critical": "🟥", "high": "🟧", "medium": "🟨", "low": "🟩"}


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description="AI-assisted SOC log analysis")
    ap.add_argument("logs", nargs="+", help="auth.log (sshd) and/or web access logs")
    ap.add_argument("--out", default="reports")
    ap.add_argument("--fail-on", choices=["critical", "high", "medium", "never"], default="never",
                    help="exit 1 if an alert at this severity or worse is found (for CI/cron)")
    args = ap.parse_args(argv)

    events = [e for p in args.logs for e in parse_file(Path(p))]
    alerts = detect_all(events)
    print(f"Parsed {len(events)} events -> {len(alerts)} alerts\n")
    for a in alerts:
        print(f"{ICON[a.severity]} {a.severity.upper():8} {a.mitre.split()[0]:10} {a.summary}")

    report = write_report(alerts)
    out = Path(args.out)
    out.mkdir(exist_ok=True)
    (out / "incident_report.md").write_text(report)
    (out / "alerts.json").write_text(json.dumps({"alerts": [asdict(a) for a in alerts], "iocs": iocs(alerts)}, indent=2))
    print(f"\n{report}\n\nSaved {out}/incident_report.md and {out}/alerts.json (SIEM-ready)")

    order = ["critical", "high", "medium"]
    if args.fail_on != "never" and any(order.index(a.severity) <= order.index(args.fail_on)
                                       for a in alerts if a.severity in order):
        sys.exit(1)

"""Structured reports on disk, plus the console summary a human actually reads.

A report is written for every cycle, including cycles where every AI stage failed.
Local observations are the one thing a network problem must never be allowed to destroy.

Authoritative definition: spec/backend_specs/contract/report_contract.md
"""

from __future__ import annotations

import json
import os
import platform
import sys
from datetime import datetime, timezone
from pathlib import Path

from boundary import NEEDS_HUMAN_REVIEW, FinalAssessment

REPORT_SCHEMA_VERSION = 1
AGENT_VERSION = "0.5.0"
REPORTS_DIRNAME = "reports"


def report_filename(when: datetime | None = None) -> str:
    when = when or datetime.now(timezone.utc)
    return f"{when.strftime('%Y-%m-%d_%H%M%S')}.json"


def build_report(
    *,
    scan_id: str,
    timestamp: str,
    observations: dict,
    indicators: list[dict],
    analyst: dict | None,
    checker: dict | None,
    final: FinalAssessment,
    failures: list[dict],
    status: str,
    event_source: str = "heartbeat",
    agent_version: str = AGENT_VERSION,
) -> dict:
    """Assemble one report. `analyst` and `checker` stay None when they did not run.

    They are never partially populated — a half-invented assessment is worse than an
    absent one, because it looks like it means something.
    """
    return {
        "schema_version": REPORT_SCHEMA_VERSION,
        "scan_id": scan_id,
        "timestamp": timestamp,
        "event_source": event_source,
        "host": {
            "platform": platform.system(),
            "python": platform.python_version(),
            "agent_version": agent_version,
        },
        "observations": observations,
        "indicators": indicators,
        "analyst": analyst,
        "checker": checker,
        "final": final.to_dict(),
        "failures": failures,
        "status": status,
    }


def write_report(workdir: Path, report: dict, when: datetime | None = None) -> Path:
    """Write one report atomically. Never rewrites or deletes an existing one."""
    reports = Path(workdir) / REPORTS_DIRNAME
    reports.mkdir(parents=True, exist_ok=True)

    path = reports / report_filename(when)
    # Two cycles inside one second must not collide and silently lose a report.
    suffix = 1
    while path.exists():
        path = reports / f"{report_filename(when).removesuffix('.json')}_{suffix}.json"
        suffix += 1

    tmp = reports / f".{path.name}.tmp"
    tmp.write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
    os.replace(tmp, path)
    return path


def latest_report(workdir: Path) -> Path | None:
    reports = Path(workdir) / REPORTS_DIRNAME
    if not reports.is_dir():
        return None
    files = sorted(p for p in reports.glob("*.json") if not p.name.startswith("."))
    return files[-1] if files else None


def print_summary(report: dict, stream=None) -> None:
    """The concise human read of one cycle."""
    out = stream or sys.stdout
    obs = report["observations"]
    final = report["final"]

    def w(line: str = "") -> None:
        print(line, file=out)

    w(f"\n─── scan {report['scan_id']}  ({report['event_source']})  {report['timestamp']} ───")
    w(f"observed {obs['total']}   new {obs['new']}   changed {obs['changed']}   "
      f"known {obs['known']}   suppressed {obs['suppressed']}")

    if report["indicators"]:
        w("\nindicators — worth a human look, not a verdict:")
        for ind in report["indicators"]:
            w(f"  [{ind['severity'].upper():<6}] [{ind['change_type']:<7}] "
              f"{ind['rule_id']}: {ind['evidence']}")

    if report["analyst"]:
        a = report["analyst"]
        w(f"\nanalyst  : {a['risk']} (confidence {a['confidence']:.2f})")
        w(f"           {a['reasoning'][:280]}")
    if report["checker"]:
        c = report["checker"]
        w(f"checker  : {c['final_risk']} — {'agrees' if c['agrees'] else 'disagrees'} "
          f"(false-positive risk {c['false_positive_risk']})")
        for label, items in (("unsupported claim", c["unsupported_claims"]),
                             ("missing evidence", c["missing_evidence"]),
                             ("contradiction", c["contradictions"])):
            for item in items:
                w(f"           ! {label}: {item}")

    for failure in report["failures"]:
        headline = "AI STAGES SKIPPED" if failure.get("kind") == "skipped" else "SCAN FAILED"
        w(f"\n{headline}")
        w(f"  Reason: {failure['reason']}")
        w(f"  Action: {failure['action']}")
        w(f"  Status: {report['status']}")

    w(f"\nFINAL    : {final['risk']}  confidence {final['confidence']:.2f}  "
      f"[source: {final['source']}]")
    for reason in final["reasons"]:
        w(f"           · {reason}")
    w(f"STATUS   : {report['status']}")

    if final["needs_human_review"]:
        w(f"\n>>> {NEEDS_HUMAN_REVIEW} <<<")
        w(f"    {final['recommended_action']}")
        w("    The system takes no action. You decide what happens next.")

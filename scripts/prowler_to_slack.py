#!/usr/bin/env python3
"""Send a Prowler (or any supported scanner) summary to Slack (kept for compatibility).

Prefer the CLI:  uv run aisec run -i prowler.json --notify
Webhooks:        SLACK_WEBHOOK_CRITICAL / _HIGH / _REPORTS / _DRIFT, fallback SLACK_WEBHOOK_URL
Usage:           uv run scripts/prowler_to_slack.py <prowler-output.json>
"""
import sys

from aisec import ingest
from aisec.core.drift import DriftReport
from aisec.core.notify import NotifyAgent
from aisec.core.triage import TriageAgent
from aisec.exports.report import ReportingAgent


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    ranked = TriageAgent().run(ingest.load_file(sys.argv[1]))
    drift = DriftReport(previous_run=None, new={f.fingerprint for f, _ in ranked})
    summary = ReportingAgent().summary(ranked, drift, [])
    for r in NotifyAgent().run(ranked, drift, summary):
        print(f"[{r['channel']}] {'sent' if r['sent'] else 'not sent (no webhook)'}\n{r['text']}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())

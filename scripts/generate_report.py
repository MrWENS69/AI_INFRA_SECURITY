#!/usr/bin/env python3
"""Generate a Markdown security report from scanner output (kept for compatibility).

Prefer the CLI:  uv run aisec run -i prowler.json -i semgrep.json
Usage:           uv run scripts/generate_report.py <scanner.json> [<output.md>]
"""
import shutil
import sys
import tempfile
from pathlib import Path

from aisec.orchestrator import Config, Orchestrator


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    output = Path(sys.argv[2]) if len(sys.argv) > 2 else Path("report.md")
    with tempfile.TemporaryDirectory() as tmp:
        cfg = Config(kb_path=f"{tmp}/kb.db", out_dir=f"{tmp}/out", intel_dir="data/intel")
        result = Orchestrator(cfg).run_cycle([sys.argv[1]])
        shutil.copy(result.report_path, output)
    print(f"Report written to {output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

"""``aisec intel draft``: an LLM-drafted version check for a KEV entry, kept only if it passes on lab targets."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import yaml

from aisec.core.llm import get_llm


def _kev_entry(path: Path, cve: str) -> dict | None:
    data = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, dict) and data.get("cveID") == cve:
        return data
    return next((v for v in (data.get("vulnerabilities") or []) if v.get("cveID") == cve), None) \
        if isinstance(data, dict) else None


def cmd(args) -> int:
    from aisec.core.llm import NoLLM
    from aisec.core.scope import ScopeError
    from aisec.redteam import draft_detection

    if not args.cve or not args.positive or not args.negative:
        print("intel draft needs --cve, --positive and --negative (two lab targets: vulnerable and fixed)",
              file=sys.stderr)
        return 2
    kev_file = Path(args.kev_file) if args.kev_file else Path(args.dir) / "kev.json"
    if args.kev_file:       # given on the command line: it has to be there (#388)
        from aisec.core.targets import present

        present([kev_file])
    entry = _kev_entry(kev_file, args.cve) if kev_file.is_file() else None
    if entry is None:
        print(f"{args.cve} not found in {kev_file} (run `aisec intel update`, or pass --kev-file)", file=sys.stderr)
        return 2
    llm = get_llm()
    if isinstance(llm, NoLLM):
        print("no model configured (AISEC_LLM): nothing drafted", file=sys.stderr)
        return 2
    spec = draft_detection.draft(entry, llm, references=args.reference or [])
    if spec is None:
        print("the model wrote no usable check (it must be one GET request, a version field and a range)",
              file=sys.stderr)
        return 1
    try:
        result = draft_detection.validate(spec, args.positive, args.negative)
    except ScopeError as exc:
        print(f"refused: {exc} (lab targets only)", file=sys.stderr)
        return 2
    print(f"{args.cve}: GET {spec['request']['path']}, vulnerable below {spec['vulnerable']['fixed']}")
    print(f"  vulnerable lab: {result['positive']}\n  fixed lab:      {result['negative']}")
    if not result["ok"]:
        for reason in result["reasons"]:
            print(f"  rejected: {reason}")
        return 1
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / f"{args.cve}.check.json").write_text(json.dumps(spec, indent=1), encoding="utf-8")
    (out / f"{args.cve}.nuclei.yaml").write_text(yaml.safe_dump(draft_detection.to_nuclei(spec), sort_keys=False),
                                                 encoding="utf-8")
    print(f"validated on both lab targets -> {out}/{args.cve}.check.json and .nuclei.yaml (review before use)")
    return 0

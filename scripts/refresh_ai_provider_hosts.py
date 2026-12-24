#!/usr/bin/env python3
"""Refresh the copy of the models.dev database shipped with aisec (aisec/data/ai_provider_hosts_models_dev.yaml).

    uv run python scripts/refresh_ai_provider_hosts.py [file.json]

Without an argument the database is downloaded. Users do not need this: `aisec intel update --ai-providers`
refreshes their own copy. This one is what a fresh install knows before its first intelligence run.
"""
from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import yaml

from aisec.core import ai_providers, feeds


def main(argv: list[str]) -> int:
    doc = json.loads(Path(argv[1]).read_text(encoding="utf-8")) if len(argv) > 1 else feeds.fetch(feeds.MODELS_DEV_URL, 120).json()
    hosts = feeds.parse_models_dev(doc)
    header = ("# A copy of the API hosts of the models.dev database (https://models.dev, MIT licence), made by\n"
              "# scripts/refresh_ai_provider_hosts.py. Do not edit by hand: the names aisec checks itself are in\n"
              "# ai_provider_hosts.yaml. `aisec intel update --ai-providers` gives a user a fresher list than this one.\n")
    body = yaml.safe_dump({"source": feeds.MODELS_DEV_URL, "fetched": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
                           "hosts": hosts}, sort_keys=True, allow_unicode=True, width=120)
    ai_providers.SNAPSHOT.write_text(header + body, encoding="utf-8")
    print(f"{len(hosts)} hosts written to {ai_providers.SNAPSHOT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

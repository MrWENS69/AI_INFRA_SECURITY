"""Write KubeHound's attack paths to a JSON file.

KubeHound (DataDog) keeps its results in a graph database and has no file export: this script asks its Gremlin
endpoint for the paths to critical assets and writes them as plain JSON, the input of `aisec ingest` (see
aisec/ingest/kubehound.py).

    kubehound backend up                                     # JanusGraph, MongoDB and the UI (Docker Compose)
    kubehound dump local /tmp/kh-dump -y                     # collect the current cluster (kubeconfig context)
    kubehound ingest local /tmp/kh-dump/<archive>.tar.gz     # build the graph
    uv run --no-project --with gremlinpython==3.7.3 python scripts/kubehound_export.py --out out/kubehound-paths.json
    uv run aisec run -i out/kubehound-paths.json

Read-only: three queries on the graph KubeHound built. Property values are kept as KubeHound stores them (names,
namespaces, images, flags); it stores no secret value.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

FORMAT = "kubehound-paths"
# KubeHound's DSL: every path from a starting point to a critical asset, each element as a property map
QUERIES = {
    "endpoints": "kh.endpoints().criticalPaths().by(elementMap()).limit({limit})",
    "containers": "kh.containers().criticalPaths().by(elementMap()).limit({limit})",
    "identities": "kh.identities().criticalPaths().by(elementMap()).limit({limit})",
}
COUNTS = {"vertices": "kh.V().groupCount().by(label)", "edges": "kh.E().groupCount().by(label)"}


def plain(value):
    """Gremlin results as JSON: enum keys (T.id, T.label, Direction.IN / OUT) become their names, a Path its list."""
    if hasattr(value, "objects"):   # gremlin_python.structure.graph.Path
        return [plain(v) for v in value.objects]
    if isinstance(value, dict):
        return {(getattr(k, "name", None) or str(k)): plain(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [plain(v) for v in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def export(url: str, source: str, limit: int, wait: int) -> dict:
    from gremlin_python.driver.client import Client

    client, last = None, None
    deadline = time.time() + wait
    while time.time() < deadline:   # the Gremlin server takes a while to accept connections
        try:
            client = Client(url, source)
            client.submit("kh.V().limit(1).count()").all().result()
            break
        except Exception as e:  # noqa: BLE001 - connection refused, handshake, server still loading
            last, client = e, None
            time.sleep(5)
    if client is None:
        raise SystemExit(f"no answer from {url}: {last}")
    try:
        out = {"format": FORMAT, "tool": "kubehound", "queries": {}, "paths": [], "counts": {}}
        for name, query in COUNTS.items():
            out["counts"][name] = plain(client.submit(query).all().result())
        for name, template in QUERIES.items():
            query = template.format(limit=limit)
            found = [plain(p) for p in client.submit(query).all().result()]
            out["queries"][name] = {"query": query, "paths": len(found)}
            out["paths"] += [{"from": name, "elements": p} for p in found]
        return out
    finally:
        client.close()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--url", default="ws://127.0.0.1:8182/gremlin", help="KubeHound's Gremlin endpoint")
    ap.add_argument("--source", default="kh", help="traversal source")
    ap.add_argument("--limit", type=int, default=200, help="paths per starting point kind")
    ap.add_argument("--wait", type=int, default=180, help="seconds to wait for the Gremlin server")
    ap.add_argument("--out", default="out/kubehound-paths.json")
    args = ap.parse_args()
    data = export(args.url, args.source, args.limit, args.wait)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(data, indent=1, sort_keys=True) + "\n")
    print(f"{len(data['paths'])} path(s) -> {out}; vertices {data['counts'].get('vertices')}, edges {data['counts'].get('edges')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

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
# Each element of a path as its label and properties. JanusGraph's element ids are a type of its own that the
# Python driver cannot read, so they are left out: a vertex is known by its properties (name, namespace...).
ELEMENT = "project('label', 'properties').by(label()).by(valueMap())"
# KubeHound's DSL: every path from a starting point to a critical asset
QUERIES = {
    "endpoints": "kh.endpoints().criticalPaths().by({element}).limit({limit})",
    "containers": "kh.containers().criticalPaths().by({element}).limit({limit})",
    "identities": "kh.identities().criticalPaths().by({element}).limit({limit})",
}
COUNTS = {"vertices": "kh.V().groupCount().by(label)", "edges": "kh.E().groupCount().by(label)"}


def plain(value):
    """Gremlin results as JSON: enum keys (T.id, T.label) become their names, a Path its list of elements."""
    if hasattr(value, "objects"):   # gremlin_python.structure.graph.Path
        return [plain(v) for v in value.objects]
    if isinstance(value, dict):
        return {(getattr(k, "name", None) or str(k)): plain(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [plain(v) for v in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def _serializers() -> list:
    """The driver's default wire format first, then GraphSON 3, which keeps an unknown type as a plain map."""
    from gremlin_python.driver import serializer

    return [None, serializer.GraphSONSerializersV3d0()]


def _ask(url: str, source: str, query: str, wait: int):
    """The result of one query, with the first wire format that can read it."""
    from gremlin_python.driver.client import Client

    last = None
    deadline = time.time() + wait
    while True:
        for wire in _serializers():
            client = None
            try:
                client = Client(url, source, **({"message_serializer": wire} if wire else {}))
                return plain(client.submit(query).all().result())
            except Exception as e:  # noqa: BLE001 - not ready yet, or a type this wire format cannot read
                last = e
            finally:
                if client is not None:
                    try:
                        client.close()
                    except Exception:  # noqa: BLE001 - a connection that failed half-way
                        pass
        if time.time() >= deadline:
            raise SystemExit(f"{query}: no usable answer from {url}: {type(last).__name__}: {last}")
        time.sleep(5)   # the Gremlin server takes a while to accept connections


INTERNAL = ("runID", "storeID")   # ids of KubeHound's own store: of no use outside it


def flat(element: dict) -> dict:
    """One path element with plain property values (the graph stores each vertex property as a list of one)."""
    props = {k: (v[0] if isinstance(v, list) and len(v) == 1 else v)
             for k, v in (element.get("properties") or {}).items() if k not in INTERNAL}
    return {"label": element.get("label", ""), "properties": props}


def _key(vertex: dict) -> tuple:
    p = vertex["properties"]
    return (vertex["label"], str(p.get("namespace", "")), str(p.get("pod", "")), str(p.get("name", "")))


def shortest(paths: list[list[dict]]) -> list[list[dict]]:
    """The shortest path for each (start, critical asset) pair: the DSL returns every path, and they multiply fast."""
    best: dict[tuple, list[dict]] = {}
    for path in paths:
        if len(path) < 3:
            continue
        key = (_key(path[0]), _key(path[-1]))
        if key not in best or len(path) < len(best[key]):
            best[key] = path
    return [best[k] for k in sorted(best)]


def export(url: str, source: str, limit: int, wait: int) -> dict:
    _ask(url, source, "kh.V().limit(1).count()", wait)   # wait until the server answers
    out = {"format": FORMAT, "tool": "kubehound", "queries": {}, "paths": [], "counts": {}}
    for name, query in COUNTS.items():
        out["counts"][name] = _ask(url, source, query, 30)
    for name, template in QUERIES.items():
        query = template.format(limit=limit, element=ELEMENT)
        found = [[flat(e) for e in path] for path in _ask(url, source, query, 60)]
        kept = shortest(found)
        out["queries"][name] = {"query": query, "paths": len(found), "kept": len(kept), "truncated": len(found) >= limit}
        out["paths"] += [{"from": name, "elements": p} for p in kept]
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--url", default="ws://127.0.0.1:8182/gremlin", help="KubeHound's Gremlin endpoint")
    ap.add_argument("--source", default="kh", help="traversal source")
    ap.add_argument("--limit", type=int, default=2000, help="paths asked per kind of starting point, before "
                    "keeping the shortest per (start, critical asset)")
    ap.add_argument("--wait", type=int, default=180, help="seconds to wait for the Gremlin server")
    ap.add_argument("--out", default="out/kubehound-paths.json")
    args = ap.parse_args()
    data = export(args.url, args.source, args.limit, args.wait)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(data, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print(f"{len(data['paths'])} path(s) -> {out}; vertices {data['counts'].get('vertices')}, edges {data['counts'].get('edges')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

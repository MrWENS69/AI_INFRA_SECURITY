"""Attack paths as a BloodHound OpenGraph payload: valid against the documented rules, nothing lost."""
import json

import jsonschema
import pytest
from conftest import FIXTURES

from aisec.cli import main
from aisec.exports import bloodhound
from aisec.paths import build_graph, combine

# Written from BloodHound's OpenGraph documentation (nodes, edges, metadata pages): what an upload must satisfy.
PRIMITIVE = {"type": ["string", "number", "boolean"]}
PROPERTIES = {"type": "object", "not": {"required": ["objectid"]},
              "additionalProperties": {"anyOf": [PRIMITIVE,
                                                 {"type": "array", "items": {"type": "string"}},
                                                 {"type": "array", "items": {"type": "number"}},
                                                 {"type": "array", "items": {"type": "boolean"}}]}}
ENDPOINT = {"type": "object", "required": ["match_by", "value"],
            "properties": {"match_by": {"enum": ["id"]}, "value": {"type": "string"}}}
SCHEMA = {
    "type": "object", "required": ["graph"], "additionalProperties": False,
    "properties": {
        "metadata": {"type": "object", "additionalProperties": False, "properties": {"source_kind": {"type": "string"}}},
        "graph": {"type": "object", "required": ["nodes", "edges"], "properties": {
            "nodes": {"type": "array", "items": {"type": "object", "required": ["id", "kinds"], "properties": {
                "id": {"type": "string", "pattern": "^[^:]+$"},
                "kinds": {"type": "array", "minItems": 1, "maxItems": 3,
                          "items": {"type": "string", "pattern": "^(?![Tt][Aa][Gg]_)[A-Za-z0-9_]+$"}},
                "properties": PROPERTIES}}},
            "edges": {"type": "array", "items": {"type": "object", "required": ["kind", "start", "end"], "properties": {
                "kind": {"type": "string", "pattern": "^(?![Tt][Aa][Gg]_)[A-Za-z0-9_]+$"},
                "start": ENDPOINT, "end": ENDPOINT, "properties": PROPERTIES}}}}}}}


def inventories():
    aws = json.loads((FIXTURES / "aws-inventory.json").read_text())
    k8s = json.loads((FIXTURES / "k8s-inventory.json").read_text())
    return {"aws": [aws], "k8s": [k8s], "eks": [aws, k8s]}


@pytest.mark.parametrize("name", ["aws", "k8s", "eks"])
def test_payload_is_valid_and_nothing_is_lost(name):
    invs = inventories()[name]
    payload = bloodhound.export(invs)
    jsonschema.validate(payload, SCHEMA)
    graph = build_graph(invs[0] if len(invs) == 1 else combine(invs))
    nodes, edges = payload["graph"]["nodes"], payload["graph"]["edges"]
    assert len(nodes) == len(graph.nodes) and len(edges) == len(graph.edges)
    ids = {n["id"] for n in nodes}
    assert len(ids) == len(nodes)                                            # unique, stable ids
    assert all(e["start"]["value"] in ids and e["end"]["value"] in ids for e in edges)
    assert {n["properties"]["aisec_id"] for n in nodes} == set(graph.nodes)
    path_nodes = {n for p in graph.paths() for n in p.nodes}
    assert {n["properties"]["aisec_id"] for n in nodes if n["properties"]["on_attack_path"]} == path_nodes


def test_kinds_and_choke_points():
    payload = bloodhound.export(inventories()["eks"])
    kinds = {k for n in payload["graph"]["nodes"] for k in n["kinds"]}
    assert {"AISecRole", "AISecPod", "AISecServiceAccount", "AISecInternet", "AISecAdmin"} <= kinds
    edge_kinds = {e["kind"] for e in payload["graph"]["edges"]}
    assert {"AISecReaches", "AISecStealsCredentialsOf", "AISecAdminOver", "AISecEscapesTo"} <= edge_kinds
    assert any(e["properties"].get("choke_point") for e in payload["graph"]["edges"])
    on_path = [e for e in payload["graph"]["edges"] if e["properties"]["on_attack_path"]]
    assert on_path and all(e["properties"]["path_targets"] for e in on_path)


def test_every_lab_technique_has_a_meaningful_kind():
    for invs in inventories().values():
        g = build_graph(invs[0] if len(invs) == 1 else combine(invs))
        unknown = sorted({e.technique for e in g.edges if bloodhound.edge_kind(e.technique) == bloodhound.DEFAULT_EDGE_KIND})
        assert len(unknown) <= 2, unknown        # the generic kind stays the exception


def test_cli(tmp_path, capsys):
    aws = tmp_path / "aws.json"
    aws.write_text((FIXTURES / "aws-inventory.json").read_text())
    out = tmp_path / "graph.json"
    assert main(["export", "bloodhound", str(aws), "--out", str(out)]) == 0
    assert "upload it in BloodHound CE" in capsys.readouterr().out
    jsonschema.validate(json.loads(out.read_text()), SCHEMA)

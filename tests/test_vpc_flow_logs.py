"""VPC Flow Logs (#528): an AI service inside the network that an address outside it talked to.

The fixtures are the example records of AWS's documentation (``tests/fixtures/vpc-flow-logs/README.md``). The cases
of an AI service are built from them here, by changing the port and the addresses.
"""
import gzip
import json

from conftest import FIXTURES

from aisec import ingest
from aisec.ingest import dns_query_logs, vpc_flow_logs

FIX = FIXTURES / "vpc-flow-logs"
DEFAULT = (FIX / "aws-default-format.log").read_text()
FLAGS = (FIX / "aws-tcp-flags.log").read_text()
DIRECTION = (FIX / "aws-flow-direction.log").read_text()
# AWS's example of a connection, as if its port 5001 were a model server's
OLLAMA = FLAGS.replace(" 5001 ", " 11434 ")
ENI, CLIENT, SERVER = "eni-1235b8ca123456789", "198.51.100.42", "10.0.0.62"
RULE = "flow-ai-service-reached-from-internet"


def found(tmp_path, text: str, name: str = "flows.log") -> dict[str, list]:
    path = tmp_path / name
    path.write_text(text)
    out: dict[str, list] = {}
    for finding in ingest.load_file(path):
        out.setdefault(finding.rule_id, []).append(finding)
    return out


def default(src: str, dst: str, sport: int, dport: int, action: str = "ACCEPT", size: int = 4249) -> str:
    """One record of the default format, in the shape of AWS's first example."""
    return f"2 123456789010 {ENI} {src} {dst} {sport} {dport} 6 20 {size} 1418530010 1418530070 {action} OK\n"


# ---------------------------------------------------------------- the forms the records come in
def test_flow_records_are_recognised_as_text_and_json_inputs_are_left_alone(tmp_path):
    for n, text in enumerate((DEFAULT, FLAGS, DIRECTION)):
        path = tmp_path / f"{n}.log"
        path.write_text(text)
        assert vpc_flow_logs.is_file(path)
    packed = tmp_path / "123456789010_vpcflowlogs_us-east-1_fl-1234abcd_20191130T0000Z_hash.log.gz"
    packed.write_bytes(gzip.compress(OLLAMA.encode()))
    assert vpc_flow_logs.is_file(packed) and ingest.load_file(packed)[0].rule_id == RULE
    # what is not a flow log is not taken for one, whatever its first line looks like
    for name, text in (("a.json", '{"Records": []}'), ("b.log", "version of the tool: 2\n"), ("c.log", ""),
                       ("d.log", "2 123456789010 not-an-interface 10.0.0.1 10.0.0.2 1 2 6 1 1 1 2 ACCEPT OK\n")):
        (tmp_path / name).write_text(text)
        assert not vpc_flow_logs.is_file(tmp_path / name), name
    assert not vpc_flow_logs.is_file(tmp_path / "missing.log") and not vpc_flow_logs.is_dir(FIXTURES / "dns-query-logs")
    assert vpc_flow_logs.is_dir(FIX) and not dns_query_logs.is_dir(FIX)
    # an export of CloudWatch Logs: each record is a message
    export = {"events": [{"logStreamName": f"{ENI}-all", "message": line} for line in DEFAULT.splitlines()]}
    assert vpc_flow_logs.detect(export) and ingest.detect_format(export) == "vpc-flow-log"
    assert not vpc_flow_logs.detect({"events": [{"message": json.dumps({"query_name": "x"})}]})


# ---------------------------------------------------------------- AWS's examples as they are
def test_the_published_examples_hold_no_ai_service_and_the_skipped_interval_is_said(tmp_path):
    result = found(tmp_path, DEFAULT)
    assert set(result) == {"not-tested:flow-skipped"}
    (skipped,) = result["not-tested:flow-skipped"]
    assert skipped.severity.label == "info" and skipped.evidence == "interfaces: eni-11111111aaaaaaaaa"
    assert "records were skipped in 1 interval(s) on 1 interface(s)" in skipped.title and skipped.location == "123456789010"
    assert found(tmp_path, FLAGS) == {} and found(tmp_path, DIRECTION) == {}       # port 5001, and a web client


# ---------------------------------------------------------------- an AI service reached from outside
def test_a_connection_opened_from_outside_and_answered_by_a_model_server_is_high(tmp_path):
    (finding,) = found(tmp_path, OLLAMA)[RULE]
    assert finding.severity.label == "high" and finding.resource == f"{ENI}/{SERVER}:11434"
    assert finding.title == f"Ollama API on {SERVER}:11434 talked with 1 address(es) outside the network ({ENI})"
    assert finding.location == "vpc-abcdefab012345678" and finding.cloud == "aws"
    assert "connections opened from outside (SYN) and accepted by the service (SYN-ACK)" in finding.description
    assert finding.evidence == (f"{ENI}, i-01234567890123456: 4 flow record(s) accepted from {CLIENT} (23397117 bytes in, "
                                f"65363 bytes back to {CLIENT})")
    assert finding.raw["tcp_flags_proof"] is True and finding.raw["answered"] == 1
    assert {"aws", "exposure", "owasp-llm10", "atlas-aml.t0049"} <= set(finding.tags)


def test_only_the_way_in_is_medium_and_refused_attempts_alone_are_not_reported(tmp_path):
    way_in = "\n".join(line for line in OLLAMA.splitlines() if f" {SERVER} {CLIENT} " not in line) + "\n"
    (finding,) = found(tmp_path, way_in)[RULE]
    assert finding.severity.label == "medium" and "No answer of the service to these addresses is in these records" in finding.description
    assert finding.title == f"The network let 1 address(es) outside it reach Ollama API on {SERVER}:11434 ({ENI})"
    # every public address is scanned all day: what the network refused is counted beside a finding, never one
    scans = "".join(default(f"203.0.113.{n}", "172.31.16.21", 40000 + n, 11434, "REJECT") for n in range(1, 6))
    assert found(tmp_path, scans) == {}
    both = scans + default("203.0.113.9", "172.31.16.21", 51000, 11434) + default("172.31.16.21", "203.0.113.9", 11434, 51000)
    (reached,) = found(tmp_path, both)[RULE]
    assert reached.severity.label == "high" and reached.evidence.endswith("; 5 refused from 5 address(es)")
    assert "no tcp-flags field: which side opened is told from the ports" in reached.description


def test_what_the_workload_opened_itself_is_not_taken_for_a_visit(tmp_path):
    # with flags: AWS's own example of a client, as if its source port were the port of a model server
    client = DIRECTION.replace(" 34210 ", " 11434 ")
    assert found(tmp_path, client) == {}
    # without flags: the answer of a web server to a connection opened from port 11434 comes from a port below 1024
    answer = default("203.0.113.7", "172.31.16.21", 443, 11434) + default("172.31.16.21", "203.0.113.7", 11434, 443)
    assert found(tmp_path, answer) == {}
    # traffic between two addresses of the network is not from outside, and neither is another protocol
    inside = default("172.31.9.69", "172.31.16.21", 49761, 11434)
    udp = default("203.0.113.7", "172.31.16.21", 49761, 11434).replace(" 11434 6 ", " 11434 17 ")
    assert found(tmp_path, inside + udp) == {}


def test_each_ai_service_port_is_named_and_several_addresses_are_counted(tmp_path):
    text = "".join(default(f"203.0.113.{n}", "172.31.16.21", 50000 + n, 6333) + default("172.31.16.21", f"203.0.113.{n}", 6333, 50000 + n)
                   for n in range(1, 8)) + default("203.0.113.50", "172.31.16.21", 50050, 8888)
    result = {f.resource: f for f in found(tmp_path, text)[RULE]}
    qdrant, jupyter = result[f"{ENI}/172.31.16.21:6333"], result[f"{ENI}/172.31.16.21:8888"]
    assert qdrant.severity.label == "high" and "Qdrant (vector database)" in qdrant.title and "7 address(es)" in qdrant.title
    assert "203.0.113.1, 203.0.113.2, 203.0.113.3, 203.0.113.4 and 3 more" in qdrant.evidence
    assert jupyter.severity.label == "medium" and "Jupyter" in jupyter.title
    assert set(vpc_flow_logs.AI_PORTS) == {11434, 1234, 7860, 8501, 6333, 6334, 19530, 8888}


def test_a_folder_is_read_together_and_a_format_without_the_needed_fields_is_said(tmp_path):
    folder = tmp_path / "AWSLogs" / "123456789010" / "vpcflowlogs" / "us-east-1" / "2019" / "08" / "26"
    folder.mkdir(parents=True)
    lines = OLLAMA.splitlines()
    header, records = lines[0], lines[1:]
    way_in = [r for r in records if f" {CLIENT} {SERVER} " in r]
    way_back = [r for r in records if f" {SERVER} {CLIENT} " in r]
    (folder / "a.log.gz").write_bytes(gzip.compress("\n".join([header, *way_in]).encode()))
    (folder / "b.log.gz").write_bytes(gzip.compress("\n".join([header, *way_back]).encode()))
    (folder / "c.log.gz").write_bytes(gzip.compress(DEFAULT.encode()))                # another format, same folder
    findings = {f.rule_id: f for f in ingest.load_file(tmp_path)}
    assert findings[RULE].severity.label == "high" and "not-tested:flow-skipped" in findings
    # a custom format that leaves the ports out cannot be judged, and says so
    bare = "version interface-id srcaddr dstaddr action log-status\n2 eni-1235b8ca123456789 203.0.113.7 172.31.16.21 ACCEPT OK\n"
    (said,) = found(tmp_path, bare, "bare.log")["not-tested:flow-fields"]
    assert said.severity.label == "info" and "has no dstport, srcport" in said.title

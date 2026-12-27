"""aisec scan model: pickles are decoded, never loaded. `tiny-bert-pickle-only.pt` is the real PyTorch checkpoint of
hf-internal-testing/tiny-random-BertModel with its tensor files removed (the pickle is unchanged)."""
# This file is the test suite of the pickle-malware scanner, so it builds pickles on purpose; the
# `# nosemgrep: ...avoid-pickle` markers below say so (every other Semgrep rule still runs on this file).
import json
import os
import pickle
import struct
import zipfile
from pathlib import Path

import pytest

from aisec import collect, ingest
from aisec.ai import scan_model
from aisec.core.kb import KnowledgeBase
from aisec.ingest import model_scan
from aisec.orchestrator import Config

FIX = Path(__file__).resolve().parent / "fixtures" / "models"


class _Payload:
    """Pickles to a call of `func(*args)`. Never unpickled in these tests."""

    def __init__(self, func, *args):
        self.func, self.args = func, args

    def __reduce__(self):
        return self.func, self.args


def _rules(path) -> dict[str, list]:
    return {f.rule_id: f.raw["evidence"] for f in model_scan.parse(scan_model.scan([path]))}


def test_real_checkpoint_and_safe_files_give_nothing(tmp_path):
    assert _rules(FIX / "tiny-bert-pickle-only.pt") == {}
    (tmp_path / "plain.pkl").write_bytes(pickle.dumps({"weights": [1.0, 2.0], "names": {"a", "b"}}, protocol=4))  # nosemgrep: python.lang.security.deserialization.pickle.avoid-pickle
    header = json.dumps({"w": {"dtype": "F32", "shape": [2], "data_offsets": [0, 8]}}).encode()
    (tmp_path / "w.safetensors").write_bytes(struct.pack("<Q", len(header)) + header + b"\x00" * 8)
    (tmp_path / "m.gguf").write_bytes(b"GGUF" + struct.pack("<I", 3) + struct.pack("<QQ", 0, 0))  # valid, no tensors/kv
    assert [f.rule_id for f in model_scan.parse(scan_model.scan([tmp_path]))] == []


@pytest.mark.parametrize("protocol", [0, 2, 4, 5])
def test_command_execution_is_found_and_never_run(tmp_path, protocol):
    marker = tmp_path / "PWNED"
    evil = tmp_path / "model.pkl"
    evil.write_bytes(pickle.dumps({"w": [1], "x": _Payload(os.system, f"touch {marker}")}, protocol=protocol))  # nosemgrep: python.lang.security.deserialization.pickle.avoid-pickle
    rules = _rules(evil)
    assert any(c.endswith(".system") for c in rules["model-dangerous-import"])  # posix.system / nt.system
    assert not marker.exists()


def test_payloads_inside_pytorch_archives_and_numpy(tmp_path):
    data = pickle.dumps(_Payload(eval, "__import__('os').getcwd()"), protocol=2)  # nosemgrep: python.lang.security.deserialization.pickle.avoid-pickle
    with zipfile.ZipFile(tmp_path / "pytorch_model.bin", "w") as z:
        z.writestr("archive/data.pkl", data)
        z.writestr("archive/version", "3\n")
    assert _rules(tmp_path / "pytorch_model.bin")["model-dangerous-import"] == ["builtins.eval"]
    legacy = pickle.dumps(0x1950A86A20F9469CFC6C, protocol=2) + pickle.dumps(1001, protocol=2) + data + b"\x00" * 16  # nosemgrep: python.lang.security.deserialization.pickle.avoid-pickle
    (tmp_path / "old.pt").write_bytes(legacy)                       # legacy PyTorch: several pickles in a row
    assert _rules(tmp_path / "old.pt")["model-dangerous-import"] == ["builtins.eval"]
    header = b"{'descr': '|O', 'fortran_order': False, 'shape': (1,), }"
    header += b" " * (63 - len(header)) + b"\n"
    npy = b"\x93NUMPY\x01\x00" + struct.pack("<H", len(header)) + header + data
    (tmp_path / "arr.npy").write_bytes(npy)
    assert _rules(tmp_path / "arr.npy")["model-dangerous-import"] == ["builtins.eval"]


def test_memo_indirection_and_unknown_imports(tmp_path):
    # protocol 4 memoizes the module / name strings; a crafted file can fetch them back with BINGET
    crafted = (b"\x80\x04\x95\x00\x00\x00\x00\x00\x00\x00\x00" b"\x8c\nsubprocess\x94" b"\x8c\x05Popen\x94"
               b"h\x00h\x01\x93" b"\x8c\x02id\x94\x85R.")
    (tmp_path / "crafted.pkl").write_bytes(crafted)
    assert _rules(tmp_path / "crafted.pkl")["model-dangerous-import"] == ["subprocess.Popen"]
    odd = pickle.dumps(_Payload(json.loads, "[]"), protocol=4)  # nosemgrep: python.lang.security.deserialization.pickle.avoid-pickle
    (tmp_path / "odd.pkl").write_bytes(odd)
    assert _rules(tmp_path / "odd.pkl") == {"model-unknown-import": ["json.loads"]}


def test_broken_and_malformed_files_are_reported(tmp_path):
    (tmp_path / "cut.pkl").write_bytes(pickle.dumps(list(range(50)), protocol=4)[:30])  # nosemgrep: python.lang.security.deserialization.pickle.avoid-pickle
    assert "model-decode-incomplete" in _rules(tmp_path / "cut.pkl")
    (tmp_path / "bad.safetensors").write_bytes(struct.pack("<Q", 10**6) + b"{}")
    assert "model-malformed" in _rules(tmp_path / "bad.safetensors")


def test_cli_collector_and_ingest(tmp_path):
    from aisec.cli import main

    evil = tmp_path / "models" / "evil.pkl"
    evil.parent.mkdir()
    evil.write_bytes(pickle.dumps(_Payload(os.system, "true")))  # nosemgrep: python.lang.security.deserialization.pickle.avoid-pickle
    assert main(["scan", "model", str(evil.parent), "--out", str(tmp_path / "scan.json")]) == 1
    assert {f.source for f in ingest.load_file(tmp_path / "scan.json")} == {"model-scan"}
    cfg = Config(kb_path=str(tmp_path / "kb.db"), out_dir=str(tmp_path / "out"), inbox=str(tmp_path / "in"),
                 intel_dir=str(tmp_path / "intel"),
                 collect=[{"kind": "scan-model", "name": "models", "paths": [str(evil.parent)]}])
    produced = collect.run_collectors(cfg, KnowledgeBase(cfg.kb_path))
    assert [f.rule_id for f in ingest.load_file(produced[0])] == ["model-dangerous-import"]
    from aisec.remediations.proposals import RemediationAgent

    finding = ingest.load_file(produced[0])[0]
    assert next(e for e in RemediationAgent().catalog if e.matches(finding)).id == "model-files"


def test_large_pytorch_archive_is_read_from_its_index(tmp_path, monkeypatch):
    """A checkpoint larger than the read cap keeps its zip index at the end: the archive must be opened from the
    file, not from its first bytes (a multi-GB model would otherwise be reported as a broken zip)."""
    monkeypatch.setattr(scan_model, "MAX_PICKLE", 4096)
    with zipfile.ZipFile(tmp_path / "big.pt", "w") as z:
        z.writestr("archive/data/0", os.urandom(64 * 1024))          # tensor bytes, larger than the cap
        z.writestr("archive/data.pkl", pickle.dumps(_Payload(os.system, "true"), protocol=2))  # nosemgrep: python.lang.security.deserialization.pickle.avoid-pickle
    assert (tmp_path / "big.pt").stat().st_size > 4096
    rules = _rules(tmp_path / "big.pt")
    assert any(c.endswith(".system") for c in rules["model-dangerous-import"]) and "model-malformed" not in rules


def _keras_file(path, lambda_name="unsafe_lambda"):
    """A minimal Keras 3 .keras archive (a zip of config.json + metadata.json) with one Lambda layer. The Lambda's
    serialized code is a harmless base64 marker: aisec flags the Lambda layer itself, never runs or decodes it."""
    import base64

    config = {"module": "keras", "class_name": "Sequential", "config": {"name": "seq", "layers": [
        {"module": "keras.layers", "class_name": "Dense", "config": {"name": "dense", "units": 1}},
        {"module": "keras.layers", "class_name": "Lambda", "config": {
            "name": lambda_name,
            "function": {"class_name": "__lambda__", "config": {
                "code": base64.b64encode(b"AISEC-LAB-MARKER-not-real-code").decode()}}}}]}}
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("metadata.json", json.dumps({"keras_version": "3.5.0"}))
        z.writestr("config.json", json.dumps(config))


def test_keras_lambda_layer_is_flagged(tmp_path):
    m = tmp_path / "model.keras"
    _keras_file(m)
    rules = _rules(m)
    assert "model-keras-lambda" in rules and rules["model-keras-lambda"] == ["unsafe_lambda"]
    entry = scan_model.scan_file(m)
    assert entry["format"] == "keras" and "AISEC-LAB-MARKER" not in json.dumps(entry)  # the code is never kept


def test_keras_without_lambda_is_clean(tmp_path):
    m = tmp_path / "safe.keras"
    with zipfile.ZipFile(m, "w") as z:
        z.writestr("metadata.json", json.dumps({"keras_version": "3.5.0"}))
        z.writestr("config.json", json.dumps({"class_name": "Sequential", "config": {"layers": [
            {"class_name": "Dense", "config": {"name": "d", "units": 2}}]}}))
    assert _rules(m) == {}


def test_legacy_h5_keras_lambda_heuristic(tmp_path):
    """A byte blob with the HDF5 magic and a model_config attribute carrying a Lambda layer: the header scan finds it
    without an HDF5 library (this is the heuristic the scanner uses for .h5)."""
    m = tmp_path / "old.h5"
    config = json.dumps({"class_name": "Sequential", "config": {"layers": [
        {"class_name": "Lambda", "config": {"name": "h5_lambda"}}]}})
    blob = b"\x89HDF\r\n\x1a\n" + b"\x00" * 64 + b"model_config" + b"\x00\x00" + config.encode() + b"\x00" * 16
    m.write_bytes(blob)
    rules = _rules(m)
    assert rules.get("model-keras-lambda") == ["h5_lambda"]


def test_zip_slip_member_is_flagged(tmp_path):
    """A model zip whose member escapes the extraction directory (zip-slip): the index is read, nothing extracted."""
    m = tmp_path / "evil.pt"
    with zipfile.ZipFile(m, "w") as z:
        z.writestr("archive/data.pkl", pickle.dumps({"ok": 1}))  # nosemgrep: python.lang.security.deserialization.pickle.avoid-pickle
        z.writestr("../../etc/evil.txt", "x")
    rules = _rules(m)
    assert rules.get("model-archive-path-traversal") == ["../../etc/evil.txt"]


def test_absolute_member_is_flagged(tmp_path):
    m = tmp_path / "abs.zip"
    with zipfile.ZipFile(m, "w") as z:
        z.writestr("normal.txt", "x")
        z.writestr("/tmp/planted", "x")
    assert _rules(m).get("model-archive-path-traversal") == ["/tmp/planted"]


def test_normal_archive_has_no_traversal(tmp_path):
    m = tmp_path / "ok.pt"
    with zipfile.ZipFile(m, "w") as z:
        z.writestr("archive/data.pkl", pickle.dumps({"ok": 1}))  # nosemgrep: python.lang.security.deserialization.pickle.avoid-pickle
        z.writestr("archive/weights/0", b"\x00\x01\x02")
    assert "model-archive-path-traversal" not in _rules(m)


def test_malformed_npy_does_not_crash(tmp_path):
    """A truncated .npy (and one inside a zip) must be reported, never raise (hostile input hardening)."""
    (tmp_path / "trunc.npy").write_bytes(b"\x93NUMPY\x01\x00\x20\x00")   # claims a header longer than the file
    assert scan_model.scan_file(tmp_path / "trunc.npy")["format"] in {"npy", "unknown"}
    z = tmp_path / "bad.npz"
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("arr.npy", b"\x93NUMPY\x01\x00\xff\xff")
    entry = scan_model.scan_file(z)                                      # must not raise
    assert entry["path"] == z.as_posix()


def _gguf(path, arch="llama", name="tiny-test", version=3, tensor_count=0, extra_kv=0):
    """A minimal hand-built GGUF (magic, version, counts, two general.* string keys). No tensors, no inference lib."""
    def s(x: bytes) -> bytes:
        return struct.pack("<Q", len(x)) + x

    def kv_string(key: str, val: str) -> bytes:
        return s(key.encode()) + struct.pack("<I", 8) + s(val.encode())    # value-type 8 = string

    kvs = kv_string("general.architecture", arch) + kv_string("general.name", name)
    kv_count = 2 + extra_kv
    out = b"GGUF" + struct.pack("<I", version) + struct.pack("<QQ", tensor_count, kv_count) + kvs
    path.write_bytes(out)


def test_gguf_metadata_is_read(tmp_path):
    m = tmp_path / "model.gguf"
    _gguf(m, arch="qwen2", name="Qwen-tiny")
    entry = scan_model.scan_file(m)
    assert entry["format"] == "gguf"
    assert entry["gguf"]["kv"] == {"general.architecture": "qwen2", "general.name": "Qwen-tiny"}
    assert entry["gguf"]["version"] == 3 and not entry["gguf"].get("error")
    assert _rules(m) == {}                                  # a valid GGUF is not a finding


def test_gguf_metadata_reaches_the_aibom(tmp_path):
    from aisec.exports import aibom

    _gguf(tmp_path / "m.gguf", arch="mistral", name="m-7b")
    bom = aibom.build(tmp_path, hash_models=False)
    model = next(c for c in bom["components"] if c["name"].endswith("m.gguf"))
    props = {p["name"]: p["value"] for p in model["properties"]}
    assert props["aisec:architecture"] == "mistral" and props["aisec:model-name"] == "m-7b"


def test_absurd_gguf_header_is_reported_not_raised(tmp_path):
    m = tmp_path / "bad.gguf"
    m.write_bytes(b"GGUF" + struct.pack("<I", 3) + struct.pack("<QQ", 99999999999, 99999999999))
    rules = _rules(m)
    assert "model-malformed" in rules
    truncated = tmp_path / "trunc.gguf"
    truncated.write_bytes(b"GGUF" + struct.pack("<I", 3) + b"\x01")        # counts cut off
    assert scan_model.scan_file(truncated)["gguf"].get("error")           # reported, no exception

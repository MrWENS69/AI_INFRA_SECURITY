"""``aisec recon mlflow``. The answers of the fake server are those of MLflow 3.19 and 2.22, and the two inventories of
``fixtures/mlflow`` were read on real servers set up for that (names, accounts and keys made up)."""
import json
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

from aisec.cli import main
from aisec.collectors.mlflow import posture
from aisec.core.inventory import holds_a_secret
from aisec.core.models import Severity
from aisec.ingest import load_file, mlflow_posture

FIXTURES = Path(__file__).parent / "fixtures" / "mlflow"
API, ME = "https://mlflow.example.com", {"MLFLOW_TRACKING_USERNAME": "audit", "MLFLOW_TRACKING_PASSWORD": "not-a-real-one"}
KEY = "hf_" + "A" * 34


def _mlmodel(sklearn_file="model.pkl", serialization="cloudpickle", extra=""):
    return (f"flavors:\n  python_function:\n    env:\n      conda: conda.yaml\n    loader_module: mlflow.sklearn\n"
            f"    model_path: {sklearn_file}\n  sklearn:\n    code: null\n    pickled_model: {sklearn_file}\n"
            f"    serialization_format: {serialization}\n{extra}mlflow_version: 3.19.0\n")


PYFUNC = ("flavors:\n  python_function:\n    cloudpickle_version: 3.1.3\n    code: null\n    loader_module: mlflow.pyfunc.model\n"
          "    python_model: python_model.pkl\n")
FROM_CODE = ("flavors:\n  python_function:\n    code: code\n    loader_module: mlflow.pyfunc.model\n    model_code_path: agent.py\n")
TORCH = "flavors:\n  pytorch:\n    code: null\n    model_data: data\n    pytorch_version: 2.9.0\n"


class Server:
    """What an MLflow with accounts answers; ``refused`` holds the paths it answers 403 to, ``absent`` those with 404."""

    def __init__(self, models, administrator=True, default="READ", users=(), refused=(), absent=(), open_to_all=False,
                 files=None, hooks=(), info=None):
        self.models = {m["name"]: m for m in models}
        self.administrator, self.default, self.users = administrator, default, list(users)
        self.refused, self.absent, self.open, self.files = refused, absent, open_to_all, files or {}
        self.hooks, self.info, self.asked = list(hooks), info or {}, []

    def nobody(self, url):
        return self(url) if self.open else (401, "You are not authenticated.", None)

    def __call__(self, url):
        parts = urlsplit(url)
        path, query = parts.path.split("/mlflow/", 1)[-1], {k: v[0] for k, v in parse_qs(parts.query).items()}
        self.asked.append(path)
        if any(path.startswith(a) for a in self.absent):
            return 404, "<!doctype html>", None
        if any(path.startswith(r) for r in self.refused):
            return 403, "Permission denied", None
        if path == "/version":
            return 200, "3.19.0", None
        if path == "/model-versions/get-artifact":
            assert query["path"] == "MLmodel"       # nothing else is ever downloaded
            text = self.files.get((query["name"], query["version"]))
            return (200, text, None) if text else (500, "<!doctype html>", None)
        if path == "registered-models/search":
            names, start = sorted(self.models), int(query.get("page_token") or 0)
            page = {"registered_models": [self.models[n] for n in names[start:start + 2]]}
            return 200, page | ({"next_page_token": str(start + 2)} if start + 2 < len(names) else {}), None
        if path == "runs/get":
            return 200, {"run": {"data": {"params": [{"key": "pad_token", "value": "<|endoftext|>"}]
                                          + ([{"key": "openai_api_key", "value": "sk-" + "a1B2" * 8}] if query["run_id"] == "leaky" else [])}}}, None
        if path == "users/permissions/get":
            return 200, {"allowed": False, "permission": self.default}, None
        return 200, {"users/current": {"user": {"username": "audit", "is_admin": self.administrator}},
                     "users/get": {"user": {"username": "audit", "is_admin": self.administrator}},
                     "users/list": {"users": self.users}, "users/current/permissions": {"permissions": []},
                     "webhooks": {"webhooks": self.hooks}, "server-info": self.info,
                     "gateway/secrets/list": {"secrets": [{"secret_name": "openai", "masked_values": {"api_key": "sk-...mnop"}}]},
                     }[path], None


def _version(name, number="1", run="run1", source="models:/m-1", stage="None", **kw):
    return {"name": name, "version": number, "run_id": run, "source": source, "current_stage": stage, **kw}


def _model(name, *versions, **kw):
    return {"name": name, "latest_versions": list(versions) or [_version(name)], **kw}


def _read(server, monkeypatch, env=ME, **kw):
    for name in ME:
        monkeypatch.delenv(name, raising=False)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    return posture.collect(api=API, fetch=server, as_nobody=server.nobody, **kw)


def _rules(inv):
    return {f.rule_id: f for f in mlflow_posture.parse(inv)}


ORDINARY = {"username": "wens", "is_admin": False, "roles": []}


# --- how a model is loaded ---------------------------------------------------------------------------------------------
@pytest.mark.parametrize("text, expected", [
    (_mlmodel(), ("pickle", "model.pkl")),
    (_mlmodel("model.skops", "skops"), ("data", "")),
    (_mlmodel("model.pkl", "pickle"), ("pickle", "model.pkl")),
    (PYFUNC, ("pickle", "python_model.pkl")),
    (FROM_CODE, ("code", "agent.py")),
    (TORCH, ("unknown", "pytorch")),            # the same words for torch.save and for torch.export
    ("flavors: [1, 2]", None), ("- a list", None), ("just a text", None), ("a: b: c", None), ("flavors: {}", ("data", "")),
])
def test_how_a_model_is_loaded_is_read_from_its_description(text, expected):
    assert posture.how_it_loads(text) == expected


def test_the_findings_on_what_runs_code_and_what_does_not():
    versions = [{"version": str(n), "loads": how, "traced": True} for n, how in enumerate(("pickle", "code", "data", "unknown", None), 1)]
    versions[0]["aliases"] = ["production"]
    found = _rules({"server": "s", "models": [{"name": "fraud", "versions": versions}]})
    assert set(found) == {"mlflow-model-pickle", "mlflow-model-code"}
    assert "fraud 1 (production)." in found["mlflow-model-pickle"].description and "fraud 2." in found["mlflow-model-code"].description


# --- who can change a model --------------------------------------------------------------------------------------------
def test_a_server_that_asks_nobody_for_an_account(monkeypatch):
    server = Server([_model("fraud")], open_to_all=True, files={("fraud", "1"): _mlmodel("model.skops", "skops")})
    with pytest.raises(ValueError, match="out of scope.*without an account"):      # somebody else's open server is not yours to read
        _read(server, monkeypatch, env={})
    assert server.asked == []
    inv = _read(server, monkeypatch, env={}, scope=("mlflow.example.com",), authorized=True)
    found = _rules(inv)
    assert inv["open"] and set(found) == {"mlflow-open"}
    assert found["mlflow-open"].severity is Severity.HIGH and "1 key(s) of AI providers" in found["mlflow-open"].description


def test_the_account_reads_and_nobody_is_answered_401(monkeypatch):
    inv = _read(Server([_model("fraud")], users=[ORDINARY], files={("fraud", "1"): _mlmodel("m.skops", "skops")}), monkeypatch)
    assert not inv["open"] and not inv["shipped_password"] and inv["account"] == {"name": "audit", "administrator": True}
    assert {r: f.severity for r, f in _rules(inv).items()} == {"mlflow-default-reads-all": Severity.LOW}


@pytest.mark.parametrize("default, rule", [("EDIT", "mlflow-default-changes-all"), ("MANAGE", "mlflow-default-changes-all"),
                                           ("READ", "mlflow-default-reads-all"), ("NO_PERMISSIONS", None)])
def test_what_an_account_may_do_by_default(monkeypatch, default, rule):
    inv = _read(Server([_model("fraud")], default=default, users=[ORDINARY], files={("fraud", "1"): _mlmodel("m.skops", "skops")}), monkeypatch)
    assert set(_rules(inv)) == ({rule} if rule else set())


def test_the_default_is_not_asked_for_an_account_with_a_right_on_every_model(monkeypatch):
    """The server would answer with that right, which is not the default."""
    wide = {"username": "ci", "is_admin": False, "roles": [{"permissions": [
        {"resource_type": "registered_model", "resource_pattern": "*", "permission": "MANAGE"}]}]}
    reader = {"username": "reader", "is_admin": False, "roles": [{"permissions": [
        {"resource_type": "registered_model", "resource_pattern": "*", "permission": "READ"},
        {"resource_type": "experiment", "resource_pattern": "*", "permission": "MANAGE"}]}]}
    server = Server([_model("fraud")], default="MANAGE", users=[wide], files={("fraud", "1"): PYFUNC})
    inv = _read(server, monkeypatch)
    assert inv["accounts"]["default_permission"] is None and "users/permissions/get" not in server.asked
    assert "there is no ordinary account" in " ".join(inv["unreadable"])
    assert inv["accounts"]["every_model"] == [{"name": "ci", "permission": "MANAGE"}]
    assert _rules(inv)["mlflow-account-every-model"].severity is Severity.MEDIUM
    assert _read(Server([_model("fraud")], users=[reader]), monkeypatch)["accounts"]["every_model"] == []


@pytest.mark.parametrize("password, administrator, open_to_all, said", [
    ("password1234", True, False, True), ("password", True, False, True), ("password1234", False, False, False),
    ("changed", True, False, False), ("password1234", True, True, False)])       # an open server never looked at it
def test_the_password_mlflow_came_with(monkeypatch, password, administrator, open_to_all, said):
    server = Server([_model("fraud")], administrator=administrator, open_to_all=open_to_all)
    inv = _read(server, monkeypatch, env=ME | {"MLFLOW_TRACKING_PASSWORD": password})
    assert inv["shipped_password"] is said and ("mlflow-shipped-password" in _rules(inv)) is said
    assert password not in json.dumps({k: v for k, v in inv.items() if k != "shipped_password"})


def test_an_older_mlflow_does_not_tell_the_default(monkeypatch):
    server = Server([_model("fraud")], absent=("users/current", "users/list", "users/permissions", "webhooks", "gateway", "server-info"))
    inv = _read(server, monkeypatch)
    assert inv["account"]["administrator"] and inv["webhooks"] is None and inv["provider_keys"] is None
    assert not [u for u in inv["unreadable"] if "webhooks" in u or "gateway" in u]       # not refused: not there


# --- where a model comes from, and the keys next to it -------------------------------------------------------------------
def test_a_model_nobody_can_trace_and_a_model_fetched_in_clear(monkeypatch):
    server = Server([
        _model("by-hand", _version("by-hand", run="", source="s3://models-example/x?token=" + KEY)),
        _model("from-http", _version("from-http", run="", source="http://models.example.com/m.tgz")),
        _model("logged", _version("logged", run="", source="models:/m-2")), _model("run", _version("run"))])
    inv = _read(server, monkeypatch)
    found = _rules(inv)
    assert found["mlflow-model-untraced"].severity is Severity.LOW and "by-hand 1 from s3://models-example/x." in found["mlflow-model-untraced"].description
    assert "from-http 1 from http://models.example.com/m.tgz" in found["mlflow-model-source-http"].description
    assert "logged" not in found["mlflow-model-untraced"].description and KEY not in json.dumps(inv)
    inv["models"][0]["versions"][0]["aliases"] = ["production"]
    assert _rules(inv)["mlflow-model-untraced"].severity is Severity.MEDIUM


def test_a_key_is_named_by_its_place_and_never_kept(monkeypatch):
    server = Server([_model("fraud", _version("fraud", run="leaky", description="use " + KEY),
                            tags=[{"key": "hf_token", "value": KEY}, {"key": "owner", "value": "data"}])])
    inv = _read(server, monkeypatch)
    finding = _rules(inv)["mlflow-key-in-registry"]
    assert finding.category == "secrets" and finding.severity is Severity.HIGH
    for place in ("tag hf_token", "description, version 1", "parameter openai_api_key of its run, version 1"):
        assert place in finding.description
    assert KEY not in json.dumps(inv) and "a1B2" not in json.dumps(inv) and "pad_token" not in json.dumps(inv)


@pytest.mark.parametrize("name, value, secret", [
    ("hf_token", KEY, True), ("note", "see " + KEY, True), ("repo", "https://ci:hunter22@git.example.com/x", True),
    ("api_key", "Zk3" * 8, True), ("pad_token", "<|endoftext|>", False), ("tokenizer", "Zk3" * 8, False),
    ("token_model", "tiktoken.cl100k_base.encoder", False), ("max_token", "4096", False), ("eos_token", "a" * 30, False),
    ("api_key", "see-the-vault", False), ("repo", "https://git.example.com/x", False)])
def test_what_looks_like_a_key_under_a_name(name, value, secret):
    assert holds_a_secret(name, value) is secret


def test_a_version_an_alias_stays_on_is_read_too(monkeypatch):
    model = _model("fraud", _version("fraud", "7"), aliases=[{"alias": "production", "version": "3"}])

    class Old(Server):
        def __call__(self, url):
            if "/model-versions/get?" in url:
                return 200, {"model_version": _version("fraud", "3")}, None
            return super().__call__(url)

    inv = _read(Old([model], files={("fraud", "3"): PYFUNC, ("fraud", "7"): _mlmodel("m.skops", "skops")}), monkeypatch)
    assert [(v["version"], v["aliases"], v["loads"]) for v in inv["models"][0]["versions"]] == [("3", ["production"], "pickle"), ("7", [], "data")]


def test_a_webhook_in_clear(monkeypatch):
    hooks = [{"name": "plain", "url": "http://hooks.example.com/x?token=lab", "status": "ACTIVE"},
             {"name": "off", "url": "http://hooks.example.com/y", "status": "DISABLED"}, {"name": "ok", "url": "https://hooks.example.com/z"}]
    inv = _read(Server([_model("fraud")], hooks=hooks), monkeypatch)
    assert [f.location for f in mlflow_posture.parse(inv) if f.rule_id == "mlflow-webhook-http"] == ["mlflow.example.com webhook plain"]
    assert "token=lab" not in json.dumps(inv)


# --- what could not be read ----------------------------------------------------------------------------------------------
def test_every_page_is_read_and_a_selection_too(monkeypatch):
    server = Server([_model(f"m{n}") for n in range(5)])
    assert [m["name"] for m in _read(server, monkeypatch)["models"]] == ["m0", "m1", "m2", "m3", "m4"]
    inv = _read(server, monkeypatch, models=["m3", "gone"])
    assert [m["name"] for m in inv["models"]] == ["m3"] and "model gone: not in the registry" in " ".join(inv["unreadable"])


def test_what_is_refused_or_cannot_be_described_is_said(monkeypatch):
    inv = _read(Server([_model("fraud")], administrator=False, refused=("webhooks",), info={"workspaces_enabled": True}), monkeypatch)
    said = _rules(inv)["mlflow-posture-unreadable"]
    assert said.severity is Severity.INFO and "coverage" in said.tags
    for part in ("webhooks: HTTP 403", "of fraud 1", "only the default one was read"):
        assert part in said.description


def test_nothing_read_is_not_a_server_with_nothing_to_report(monkeypatch, capsys):
    refusing = Server([], refused=("registered-models",))
    with pytest.raises(ValueError, match="no model could be read.*HTTP 403"):
        _read(refusing, monkeypatch)
    with pytest.raises(ValueError, match="no model could be read"):         # an account that is shown nothing
        _read(Server([], administrator=False), monkeypatch)
    assert _read(Server([]), monkeypatch)["models"] == []                   # an empty registry, says its administrator
    with pytest.raises(ValueError, match="set both"):
        _read(Server([]), monkeypatch, env={"MLFLOW_TRACKING_USERNAME": "audit"})
    for name, value in ME.items():
        monkeypatch.setenv(name, value)
    assert main(["recon", "mlflow", "--api", "http://mlflow.example.com"]) == 2      # an account is never sent in clear
    assert "must be https" in capsys.readouterr().err
    with pytest.raises(ValueError, match="starts with https"):
        posture.collect(api="ftp://mlflow.example.com")


# --- the inventories read on real servers ----------------------------------------------------------------------------------
def test_the_inventory_of_a_real_mlflow_3():
    found = {f.rule_id: f for f in load_file(FIXTURES / "posture-lab.json")}
    assert set(found) == {"mlflow-default-reads-all", "mlflow-account-every-model", "mlflow-model-pickle", "mlflow-model-untraced",
                          "mlflow-key-in-registry", "mlflow-posture-unreadable"}
    assert "echo-pyfunc 1 (Production), fraud-cloudpickle 1 (production)." in found["mlflow-model-pickle"].description


def test_the_inventory_of_a_real_mlflow_2():
    found = {f.rule_id: f for f in load_file(FIXTURES / "posture-lab-2.22.json")}
    assert found["mlflow-shipped-password"].severity is Severity.CRITICAL
    assert "from-http 1 from http://models.example.com/m.tgz" in found["mlflow-model-source-http"].description
    assert "MLflow tells it since 3.13" in found["mlflow-posture-unreadable"].description

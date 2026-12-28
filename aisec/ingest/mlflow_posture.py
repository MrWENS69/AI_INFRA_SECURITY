"""``aisec recon mlflow`` inventory -> findings: who can replace a model, which models run code when they are loaded, where
they come from, and the keys left in the registry."""
from __future__ import annotations

from typing import Any

from aisec.core.models import Finding, Severity

FORMAT = "aisec-mlflow-posture"
SOURCE = "mlflow-posture"
CHANGES = {"EDIT", "MANAGE"}        # the rights that register a version, and move the alias production loads
LISTED = 30


def detect(data: Any) -> bool:
    return isinstance(data, dict) and data.get("format") == FORMAT


def parse(inv: dict) -> list[Finding]:
    return _Server(inv).findings()


def _several(items: list[str]) -> str:
    return ", ".join(items[:LISTED]) + (f" and {len(items) - LISTED} more" if len(items) > LISTED else "")


def _named(model: dict, version: dict) -> str:
    """``fraud 3 (production)``: the version, and what it is loaded as."""
    used = [*(version.get("aliases") or []), *([version["stage"]] if version.get("stage") else [])]
    return f"{model.get('name')} {version.get('version')}" + (f" ({', '.join(used)})" if used else "")


class _Server:
    def __init__(self, inv: dict):
        self.inv, self.server = inv, str(inv.get("server") or "")
        self.versions = [(m, v) for m in inv.get("models") or [] for v in m.get("versions") or []]
        self.out: list[Finding] = []

    def add(self, rule: str, title: str, sev: Severity, description: str, remediation: str, at: str = "",
            category: str = "sca") -> None:
        self.out.append(Finding(
            source=SOURCE, rule_id=rule, title=title, severity=sev, description=description, remediation=remediation,
            resource=f"mlflow {self.server}", location=f"{self.server} {at}".strip(), category=category, cloud="mlflow",
            tags=["mlflow"]))

    def findings(self) -> list[Finding]:
        self.access()
        self.loading()
        self.origin()
        self.keys()
        for hook in self.inv.get("webhooks") or []:
            if hook.get("active") and str(hook.get("url") or "").startswith("http://"):
                self.add("mlflow-webhook-http", f"Webhook {hook.get('name')} sends over plain HTTP", Severity.MEDIUM,
                         f"What happens in the registry goes to {hook['url']} in clear: whoever is on the way reads it, and "
                         "can hold it back or answer in its place.",
                         "Use the https:// address of the receiver, and take http out of MLFLOW_WEBHOOK_ALLOWED_SCHEMES.",
                         f"webhook {hook.get('name')}", "network")
        missing = self.inv.get("unreadable") or []
        if missing:
            self.add("mlflow-posture-unreadable", f"{len(missing)} part(s) of {self.server} could not be read", Severity.INFO,
                     "Not checked: " + "; ".join(missing[:40]) + (f"; and {len(missing) - 40} more" if len(missing) > 40 else "") + ".",
                     "Read with an administrator of MLflow: the server refuses the webhooks and the rights of the others to "
                     "an ordinary account. The MLmodel file is read through the server, which needs access to the storage.",
                     category="coverage")
            self.out[-1].tags.append("coverage")
        return self.out

    def access(self) -> None:
        count = len(self.inv.get("models") or [])
        models = f"{count} registered model{'' if count == 1 else 's'}"
        if self.inv.get("open"):
            keys = self.inv.get("provider_keys")
            self.add("mlflow-open", "MLflow asks nobody for an account", Severity.HIGH,
                     f"Whoever reaches the server reads its {models} and its experiments, and can register a new version of a "
                     "model or move the alias that production loads. Loading a model can run the code it holds: this is a way "
                     "into every machine that loads one."
                     + (f" The server also keeps {keys} key(s) of AI providers, which anybody can replace." if keys else ""),
                     "Start the server with accounts (mlflow server --app-name basic-auth), or put a proxy that asks for one "
                     "in front, and let only the machines that need it reach the port.", category="exposure")
        if self.inv.get("shipped_password"):
            self.add("mlflow-shipped-password", "The administrator still has the password MLflow came with", Severity.CRITICAL,
                     "It is written in the program, for everybody to read, up to version 3.16. Whoever tries it is an "
                     "administrator: every model, every experiment and every account.",
                     "Change the password of the account now, then look at the versions and the aliases of the models for a "
                     "change nobody made.", "administrator", "iam")
        accounts = self.inv.get("accounts") or {}
        default = accounts.get("default_permission")
        if default in CHANGES:
            self.add("mlflow-default-changes-all", "Every account can change every model", Severity.HIGH,
                     f"The default permission is {default}: an account nobody gave a right to can register a version of any "
                     "model and move the alias that production loads.",
                     "Set default_permission = NO_PERMISSIONS (or READ) in the file MLFLOW_AUTH_CONFIG_PATH names, restart the "
                     "server, and give each team the right to change its own models.", "default permission", "iam")
        elif default in ("READ", "USE"):
            self.add("mlflow-default-reads-all", "Every account reads every model", Severity.LOW,
                     f"The default permission is {default}, as MLflow is shipped: an account nobody gave a right to lists all "
                     "the models and the experiments, and downloads them.",
                     "Set default_permission = NO_PERMISSIONS in the file MLFLOW_AUTH_CONFIG_PATH names, unless everybody is "
                     "meant to read everything.", "default permission", "iam")
        for account in accounts.get("every_model") or []:
            name = account.get("name")
            self.add("mlflow-account-every-model", f"Account {name} can change every model", Severity.MEDIUM,
                     f"It has {account.get('permission')} on all registered models, those created later included, and is not an "
                     "administrator. Whoever reads its password in one pipeline can replace the models of all the others.",
                     "Give each pipeline an account of its own, with the right to change the models it makes.",
                     f"account {name}", "iam")

    def loading(self) -> None:
        pickled = [_named(m, v) for m, v in self.versions if v.get("loads") == "pickle"]
        if pickled:
            self.add("mlflow-model-pickle", f"{len(pickled)} model version(s) run code when they are loaded", Severity.MEDIUM,
                     f"Saved with pickle, which runs what the file asks for as it is read: {_several(pickled)}. Whoever can "
                     "change one of them, in the registry or in its storage, runs commands on every machine that loads it.",
                     "Save them in a format that holds data only (skops for scikit-learn, pt2 for PyTorch, both in recent "
                     "versions of MLflow), then refuse the others where models are loaded: "
                     "MLFLOW_ALLOW_MODEL_CODE_EXECUTION=false since MLflow 3.18, MLFLOW_ALLOW_PICKLE_DESERIALIZATION=false "
                     "from 3.9 to 3.17.", "models")
        code = [_named(m, v) for m, v in self.versions if v.get("loads") == "code"]
        if code:
            self.add("mlflow-model-code", f"{len(code)} model version(s) bring their own Python code", Severity.LOW,
                     f"Loading them runs the program that was registered with them: {_several(code)}. That is how they were "
                     "made, and it deserves the review any program gets before production.",
                     "Read the code folder of the version before an alias is moved to it, and load the model in a process "
                     "with few rights.", "models")

    def origin(self) -> None:
        unknown = [(m, v) for m, v in self.versions if not v.get("traced")]
        clear = [(m, v) for m, v in unknown if str(v.get("source") or "").startswith("http://")]
        if clear:
            self.add("mlflow-model-source-http", f"{len(clear)} model version(s) are fetched over plain HTTP", Severity.HIGH,
                     "Whoever is on the way can replace the model as it is loaded, and a model can run code: "
                     + _several([f"{_named(m, v)} from {v['source']}" for m, v in clear]) + ".",
                     "Register the model again from a file you checked, in the storage of MLflow.", "models")
        rest = [(m, v) for m, v in unknown if (m, v) not in clear]
        if rest:
            used = any(v.get("aliases") or v.get("stage") for _, v in rest)
            self.add("mlflow-model-untraced", f"Nothing says what made {len(rest)} model version(s)",
                     Severity.MEDIUM if used else Severity.LOW,
                     "They were registered from an address, without the run that trained them: "
                     + _several([f"{_named(m, v)} from {v.get('source') or 'nowhere'}" for m, v in rest])
                     + ". Neither the data, the code nor the person can be found again, and the file there can change without "
                     "the registry knowing.",
                     "Register models from the run that made them. For a model made elsewhere, log it in a run of its own "
                     "with its origin and its digest.", "models")

    def keys(self) -> None:
        for model in self.inv.get("models") or []:
            places = list(model.get("keys_in") or [])
            for version in model.get("versions") or []:
                places += [f"{place}, version {version.get('version')}" for place in version.get("keys_in") or []]
            if places:
                name = model.get("name")
                self.add("mlflow-key-in-registry", f"A key is written next to model {name}", Severity.HIGH,
                         f"Whoever reads the model reads it: {_several(places)}.",
                         "Revoke the key first, then delete the tag. A parameter of a run cannot be changed: delete the run "
                         "for good (mlflow gc). Give keys to a training job through its environment.",
                         f"model {name}", "secrets")

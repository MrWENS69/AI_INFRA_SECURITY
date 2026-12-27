"""The audit log of Linux (auditd): who looked for the model files of a machine, and who took them.

MITRE ATLAS AML.T0007 (Discover AI Artifacts): "Adversaries may inspect filesystems, object stores, application
packages [...] to locate deployed models. Recognizable file extensions [...] may reveal model locations". AML.T0044
(Full AI Model Access): "Adversaries may obtain this access by locating deployed models through Discover AI Artifacts and
recovering them through AI Artifact Collection".

The kernel records each opening of a file in the folders it is told to watch. One rule is enough, with the key
``ai-models`` on the folders of the models alone::

    auditctl -a always,exit -F arch=b64 -F dir=/srv/models -F perm=r -F key=ai-models

Read in the records of a real machine, with a llama.cpp server on a real model:

- a server opens the weights when it loads the model, then no more; a program that looks for files (``find``, ``ls -R``)
  opens the folders and not the files; one that takes them opens the weights;
- the log says that a file was opened for reading, not how much of it was read (auditctl(8): "the open flags are looked
  at to see what permission was requested"), nor where it went;
- a refused opening is recorded (``success=no``), for a folder as for a file. A file under a folder that refuses its
  passage is not: the kernel never reached it;
- a program in a container is recorded too, under the name the file has in the container. The number of the account is
  that of the host: account 1000 of an image is shown under the name the host gives to 1000;
- a script is recorded under its own name (``comm="vllm"``) and the program that runs it (``exe=".../python3"``), a
  process that renamed itself under its new name (``comm="VLLM::EngineCor"``).

Three findings:

- ``model-weights-read-by-other-account``: an account opened weights that it does not own, that is not root and runs no
  model server in the log. High for the programs that copy, pack or send files, one finding for all those of an account;
  medium for any other, one finding per program: accepting a server aisec does not know hides nothing else;
- ``model-weights-copied``: root, or the account of the server, opened them with such a program. A backup does this: accept
  the finding once, it is one per account and program;
- ``model-folders-searched``: such another account listed the folders of the models, or was refused there.

The name of a program is what the program says it is: whoever may write one can call it ``llama-server``.
"""
from __future__ import annotations

import posixpath
import re
from collections import OrderedDict
from datetime import datetime, timezone
from pathlib import Path

from aisec.core.models import Finding, Severity

SOURCE = "linux-audit-log"
KEY = "ai-models"
RULE = f"auditctl -a always,exit -F arch=b64 -F dir=<folder of the models> -F perm=r -F key={KEY}"
UNSET = "4294967295"                # auid of a program that no login started: (uid_t) -1
OPEN_EVENTS = 4096                  # events whose records are still awaited

_RECORD = re.compile(r"(?:node=(?P<node>\S+) )?type=(?P<type>[A-Z_0-9]+) msg=audit\((?P<at>\d+\.\d+):(?P<serial>\d+)\): ?"
                     r"(?P<rest>.*)")
_FIELD = re.compile(r'([A-Za-z_][A-Za-z_0-9]*)=("[^"]*"|\S*)')
_HEX = re.compile(r"(?:[0-9A-F]{2})+$")
_WEIGHTS = re.compile(
    r"\.(?:safetensors|gguf|ggml|ggmf|pt|pth|ckpt|onnx|tflite|keras|h5|mlmodel)$"
    r"|(?:^|/)(?:pytorch_model|diffusion_pytorch_model|adapter_model|model|consolidated)[^/]*\.bin$"
    r"|(?:^|/)models/blobs/sha256-[0-9a-f]{64}$", re.I)       # the last: Ollama's store
# The start of the name of each server, of which the kernel keeps 15 characters. The processes of vLLM call themselves
# "VLLM::EngineCore" and those of SGLang "sglang::scheduler" (setproctitle)
_SERVERS = re.compile(r"llama-server|ollama|vllm|sglang|tritonserver|text-generation|tensorflow_mode|local-ai", re.I)
_COPIERS = {"cp", "mv", "install", "cat", "dd", "split", "base64", "xxd", "tar", "bsdtar", "cpio", "zip", "gzip", "pigz",
            "bzip2", "xz", "zstd", "7z", "7za", "7zz", "rsync", "scp", "sftp", "sftp-server", "ftp", "curl", "wget", "nc",
            "ncat", "socat", "openssl", "gpg", "aws", "gsutil", "gcloud", "azcopy", "rclone", "s3cmd", "s5cmd", "mc",
            "restic", "borg", "hf", "huggingface-cli", "git", "git-lfs"}


def _value(raw: str | None) -> str:
    """A field as auditd writes it: quoted, or in hexadecimal when it holds a blank, a quote or a byte outside ASCII."""
    if not raw or raw in ("(null)", "?"):
        return ""
    if raw.startswith('"'):
        return raw.strip('"')
    return bytes.fromhex(raw).decode("utf-8", errors="replace") if _HEX.match(raw) else raw


def _account(fields: dict, number: str, name: str) -> str:
    """The name the log resolved (``log_format = ENRICHED``), or the number of the account."""
    given = _value(fields.get(name))
    return given if given and given != "unknown" else f"uid {fields.get(number, '?')}"


def is_file(path: str | Path) -> bool:
    """A log of auditd, or what ``ausearch --raw`` took out of one."""
    path = Path(path)
    if not path.is_file():
        return False
    with path.open("rb") as handle:
        head = handle.read(65536)
    return any(_RECORD.match(line) for line in head.decode("utf-8", errors="replace").split("\n")[:50])


def _openings(lines):
    """Each file or folder opened, with who opened it: the SYSCALL record comes first, then the folder the program was
    in (CWD), then what it opened (PATH)."""
    waiting: OrderedDict = OrderedDict()                 # the records of two events may be mixed
    for line in lines:
        record = _RECORD.match(line)
        if not record or record["type"] not in ("SYSCALL", "CWD", "PATH"):
            continue
        fields = dict(_FIELD.findall(record["rest"].replace("\x1d", " ")))
        event = (record["node"], record["at"], record["serial"])
        if record["type"] == "SYSCALL":
            waiting[event] = {"call": fields, "cwd": ""}
            if len(waiting) > OPEN_EVENTS:
                waiting.popitem(last=False)
        elif event in waiting and record["type"] == "CWD":
            waiting[event]["cwd"] = _value(fields.get("cwd"))
        elif event in waiting and fields.get("nametype") == "NORMAL" and fields.get("mode", "").isdigit():
            call, name = waiting[event]["call"], _value(fields.get("name"))
            if not name.startswith("/") and call.get("a0", "").endswith("ffffff9c"):        # AT_FDCWD
                name = posixpath.normpath(posixpath.join(waiting[event]["cwd"], name))
            login = "" if call.get("auid") in (None, UNSET) else _account(call, "auid", "AUID")
            program = _value(call.get("comm")) or posixpath.basename(_value(call.get("exe")))
            yield {"at": float(record["at"]), "node": record["node"] or "", "name": name, "program": program,
                   "names": {program, posixpath.basename(_value(call.get("exe")))},
                   "file": (record["node"], fields.get("dev"), fields.get("inode")),
                   "folder": int(fields["mode"], 8) & 0o170000 == 0o040000, "opened": call.get("success") == "yes",
                   "uid": call.get("fsuid"), "account": _account(call, "fsuid", "FSUID"), "login": login,
                   "owned": fields.get("ouid") == call.get("fsuid"),
                   "keys": set(_value(call.get("key")).split("\x01")) - {""}}


def _utc(at: float) -> str:
    return datetime.fromtimestamp(at, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _full_names(events: list[dict]) -> None:
    """``tar`` and ``find`` open a file by its name in the folder they are in: the same file may have its full name
    elsewhere in the log. Of two, the longest: a container has a shorter one for the folder it was given."""
    full: dict = {}
    for e in events:
        if e["name"].startswith("/") and len(e["name"]) > len(full.get(e["file"], "")):
            full[e["file"]] = e["name"]
    for e in events:
        if not e["name"].startswith("/"):
            e["name"] = full.get(e["file"], e["name"])


def _some(names) -> str:
    names = sorted(set(names))
    return ", ".join(names[:5]) + (f" and {len(names) - 5} more" if len(names) > 5 else "")


def _finding(rule_id: str, severity: Severity, title: str, resource: str, events: list[dict], description: str,
             remediation: str) -> Finding:
    logins = sorted({e["login"] for e in events} - {""})
    started = f" Started from the login of {_some(logins)}." if logins else " No login started it: a service, or a task."
    node = events[0]["node"]
    return Finding(source=SOURCE, rule_id=rule_id, severity=severity, title=title, category="llm",
                   resource=f"model-files:{node + ':' if node else ''}{resource}",
                   description=description + started, remediation=remediation, tags=["llm", "model-files", "host"],
                   raw={"openings": len(events), "programs": sorted({e["program"] for e in events})[:20], "logins": logins[:20],
                        "names": sorted({e["name"] for e in events})[:20],
                        "first": _utc(events[0]["at"]), "last": _utc(events[-1]["at"])})


def _by(events: list[dict], *keys: str) -> dict:
    out: dict = {}
    for e in events:
        out.setdefault(tuple(e[k] for k in keys), []).append(e)
    return out


def parse_lines(lines) -> list[Finding]:
    weights, folders, servers = [], [], set()
    for e in _openings(lines):
        if e["folder"]:
            if KEY in e["keys"]:                         # another rule watches other folders
                folders.append(e)
            continue
        if _WEIGHTS.search(e["name"]):
            weights.append(e)
        if any(_SERVERS.match(name) for name in e["names"]):
            servers.add((e["node"], e["uid"]))
    _full_names(weights + folders)
    if not weights and not folders:
        return [Finding(
            source=SOURCE, rule_id="not-tested:model-files", severity=Severity.INFO, category="llm", resource="model-files",
            title="Linux audit log: no opening of a model file is recorded",
            description="The kernel records the openings of the folders it is told to watch. This log holds none on a model "
                        "file: it does not say that nobody took one.",
            remediation=f"Watch the folders of the models, as root: {RULE}. To keep the rule after a restart, put the same "
                        "line without `auditctl` in a file of /etc/audit/rules.d and run `augenrules --load`.",
            tags=["not-tested", "llm"])]

    def other(e: dict) -> bool:
        return e["uid"] != "0" and not e["owned"] and (e["node"], e["uid"]) not in servers

    def copies(e: dict) -> bool:
        return bool(e["names"] & _COPIERS)

    findings = []
    read = [e for e in weights if e["opened"]]
    strangers = [e for e in read if other(e)]
    groups = [(account, events, Severity.HIGH, ", which copies, packs or sends what it opens")
              for (_, account), events in _by([e for e in strangers if copies(e)], "node", "account").items()]
    groups += [(f"{account}:{program}", events, Severity.MEDIUM, "")
               for (_, account, program), events in _by([e for e in strangers if not copies(e)], "node", "account", "program").items()]
    for resource, events, severity, does in groups:
        account = events[0]["account"]
        findings.append(_finding(
            "model-weights-read-by-other-account", severity,
            f"The account {account} opened the weights of a model it does not serve", resource, events,
            f"{account} opened {_some(e['name'] for e in events)} for reading, with {_some(e['program'] for e in events)}{does}. "
            "It does not own these files and runs no model server in this log. Whoever has the weights has the model: it can be "
            "run, studied and attacked elsewhere.",
            "Ask what this program is. If it is a model server aisec does not know, accept the finding. If not, treat the model as "
            "taken: look at what the account sent out at that time, and let the account of the server alone read the files "
            "(chmod 750 on the folder, 640 on the files)."))
    for (_, account, program), events in _by([e for e in read if not other(e) and copies(e)], "node", "account", "program").items():
        findings.append(_finding(
            "model-weights-copied", Severity.MEDIUM, f"The weights of a model were opened with {program}, as {account}",
            f"{account}:{program}", events,
            f"{account} opened {_some(e['name'] for e in events)} for reading with {program}, which copies, packs or sends what "
            "it opens. A backup or a deployment does this, and so does somebody who took over the account.",
            "If it is your backup, accept the finding: another program, or another account, is another finding. If nobody knows "
            "it, look at what the machine sent out at that time."))
    readers = {(e["node"], e["account"], e["program"]) for e in read}           # tar opens the folders to take the files
    looked = [e for e in folders if (e["node"], e["account"], e["program"]) not in readers]
    looked += [e for e in weights if not e["opened"]]
    for (_, account), events in _by([e for e in looked if other(e)], "node", "account").items():
        refused = [e for e in events if not e["opened"]]
        findings.append(_finding(
            "model-folders-searched", Severity.MEDIUM if refused else Severity.LOW,
            f"The account {account} looked for the model files of this machine", account, events,
            f"{account} opened {_some(e['name'] for e in events if e['opened']) or 'none of the folders it asked for'} with "
            f"{_some(e['program'] for e in events)}." + (f" It was refused {_some(e['name'] for e in refused)}." if refused else "")
            + " It owns none of them and runs no model server in this log.",
            "Ask what the account was looking for. A search of the whole machine passes by there too: what counts is an "
            "account that has nothing to do with the models, and what it opened next."))
    return findings


def parse_file(path: str | Path) -> list[Finding]:
    return parse_lines(_lines([Path(path)]))


def parse_rotated(path: str | Path) -> list[Finding]:
    """The log and what its rotation left beside it (``audit.log.4`` is older than ``audit.log.1``)."""
    path = Path(path)
    older = [p for p in path.parent.glob(path.name + ".*") if p.suffix[1:].isdigit()]
    return parse_lines(_lines([*sorted(older, key=lambda p: -int(p.suffix[1:])), path]))


def _lines(paths: list[Path]):
    for path in paths:
        with path.open(encoding="utf-8", errors="replace", newline="\n") as handle:
            yield from handle

"""Hosts in the attack-path graph (#413): from the internet to root on a Linux host and to SYSTEM on a Windows one.

What root runs and who may replace it comes from real machines (GitHub's Ubuntu 24.04 set wrong on purpose, Microsoft's
Windows Server 2025 set wrong on purpose); who holds each port is written here, in the shape the inventory has."""
import copy
import json
from pathlib import Path

import pytest

from aisec import ingest
from aisec.cli import main
from aisec.collect import run_collectors
from aisec.collectors.host import linux, windows
from aisec.core.host_access import replaceable_by
from aisec.core.kb import KnowledgeBase
from aisec.core.models import Severity
from aisec.orchestrator import Config, Orchestrator
from aisec.paths import build_graph, choke_points, combine, inventory_findings

FIX = Path(__file__).parent / "fixtures"
ROOT = {"name": "root", "uid": 0, "gids": [0]}
WWW = {"name": "www-data", "uid": 33, "gids": [33]}


def _entry(mode="755", uid=0, gid=0, kind="directory", owner="root", group="root"):
    return {"mode": mode, "uid": uid, "owner": owner, "gid": gid, "group": group, "type": kind}


def _sock(port=443, process="nginx", accounts=(ROOT, WWW), address="0.0.0.0", proto="tcp"):
    return {"proto": proto, "address": address, "port": port, "process": process, "accounts": list(accounts)}


def _linux(**over):
    """A web server whose worker account owns the folder of a program that root runs as a service."""
    files = {"/": _entry(), "/srv": _entry(), "/srv/app": _entry(uid=33, gid=33, owner="www-data", group="www-data"),
             "/srv/app/report": _entry("755", kind="regular file")}
    inv = {"format": "aisec-host-inventory", "host": "web", "os": {"id": "debian"}, "uid": 0, "interfaces": None,
           "private_interfaces": [], "firewall": {"services": {}, "nft": {"readable": True, "chains": 0, "drop_policy": False,
                                                                        "input_drop": False}},
           "listening": [_sock()], "podman": {}, "docker": {},
           "hardening": {"files": files, "groups": {}, "cron": None, "sudo": {"installed": False}, "root_paths": None,
                         "services": {"units": [{"unit": "report.service", "programs": ["/srv/app/report"],
                                                 "unit_files": []}]}}}
    return {**inv, **over}


def _path(inv, target="host:web"):
    g = build_graph(inv)
    p = next((p for p in g.paths() if p.target == target), None)
    return [g.labels[n] for n in p.nodes] if p else None


def _notes(inv, host="web"):
    return build_graph(inv).overlays.get("not_drawn", {}).get(host, [])


def test_from_the_internet_to_root_step_by_step():
    inv = _linux()
    assert _path(inv) == ["internet", "nginx on host web", "account www-data of host web", "root on host web"]
    f, = inventory_findings(inv)
    assert (f.rule_id, f.severity, f.resource, f.cloud) == ("path-to-host", Severity.HIGH, "root on host web", "")
    assert "it can replace /srv/app/report, which root runs as report.service: /srv/app is owned by www-data" in f.description
    assert [c["fix"] for c in choke_points(build_graph(inv))][-1] == \
        "Give /srv/app of host web to root, writable by root alone"
    # the findings of the host that say the same weaknesses are the ones of the path
    assert ingest.parse(inv) and "path-to-host" in {f.rule_id for f in ingest.parse(inv)}


def test_a_real_machine_set_wrong_on_purpose():
    from test_recon_linux_hardening import _inventory

    inv = _linux(hardening=_inventory("github-ubuntu-24.04-set-wrong")["hardening"])
    steps = _path(inv)
    assert steps == ["internet", "nginx on host web", "account www-data of host web", "any account of host web",
                     "root on host web"]
    said = inventory_findings(inv)[0].description
    assert "/usr/share can be written by anyone (mode 777)" in said         # GitHub's image is shipped like that


@pytest.mark.parametrize("change", [
    {"listening": [_sock(22, "sshd", [ROOT])]},                      # runs as root, with nothing else wrong
    {"listening": [_sock(address="127.0.0.1")]}, {"listening": [_sock(address="10.0.0.4")]},
    {"listening": [_sock(proto="udp")]}, {"listening": None},
    {"listening": [_sock(accounts=[ROOT, {"name": "other", "uid": 34, "gids": [34]}])]},     # not the account that can
])
def test_no_path_and_nothing_to_say(change):
    assert _path(_linux(**change)) is None and _notes(_linux(**change)) == []


def test_what_was_not_read_is_said_and_makes_no_move():
    old = _sock()
    del old["accounts"]                                 # an inventory written before the account was read
    blind = _linux(listening=[old, {"proto": "tcp", "address": "::", "port": 8080}])
    assert _path(blind) is None
    assert _notes(blind)[0].startswith("the program behind port 443, 8080, or the account it runs as, was not read")
    f, = inventory_findings(blind)
    assert (f.rule_id, f.severity, f.resource) == ("not-tested:host-attack-paths", Severity.INFO, "host web")
    tunnel = _linux(listening=[_sock(8080, "socat", [WWW])])
    assert _path(tunnel) is None and _notes(tunnel) == ["port 8080 is held by socat for another program, which was not read"]


def test_the_steps_from_an_account_to_root_that_were_not_read_are_said():
    """Reported from the field on #413: read by an account without rights, a host whose web program could become root with
    sudo had "0 attack path(s)", and not a word on sudo."""
    safe = _linux()["hardening"] | {"files": {}}
    blind = _linux(hardening={**safe, "sudo": {"installed": True, "asked": False}})
    assert _path(blind) is None
    assert _notes(blind) == ["who becomes root with sudo (sudo answers that to root alone) was not read: a step from an "
                             "account of the host to root may be missing"]
    for unread in ({"sudo": None}, {"services": None}):         # an answer that was cut, a list systemctl did not give
        assert _path(_linux(hardening={**safe, **unread})) is None and len(_notes(_linux(hardening={**safe, **unread}))) == 1
    said, = _notes(_linux(hardening=None))
    assert said.startswith("who becomes root with sudo and what root runs as a service was not read")
    # nobody gets on the host: nothing is missing on the way
    assert _notes(_linux(hardening=None, listening=[_sock(22, "sshd", [ROOT])])) == []

    def refused(raw):
        raw["task_paths"] = {"ok": False, "error": "Access is denied"}
    assert _notes(_windows(raw_change=refused), "win")[-1] == (
        "who may write the programs of the scheduled tasks was not read: a step from an account of the host to SYSTEM may be missing")
    assert not any("may be missing" in note for note in _notes(_windows(), "win"))


def test_two_programs_of_one_name_run_as_two_accounts():
    """Reported from the field on #413: `node` as two accounts was one node, and a flaw in the one led to the other."""
    other = {"name": "batch", "uid": 40, "gids": [40]}
    inv = _linux(listening=[_sock(3000, "node", [WWW]), _sock(3001, "node", [WWW]), _sock(3002, "node", [other])])
    assert _path(inv) == ["internet", "node (www-data) on host web", "account www-data of host web", "root on host web"]
    g = build_graph(inv)
    assert {(g.labels[e.src], g.labels[e.dst]) for e in g.edges if g.labels[e.src].startswith("node")} == {
        ("node (www-data) on host web", "account www-data of host web"), ("node (batch) on host web", "account batch of host web")}
    ways_in = {g.labels[e.dst]: e.technique for e in g.edges if e.src == "internet"}
    assert "port 3000, 3001 open" in ways_in["node (www-data) on host web"] and "port 3002 open" in ways_in["node (batch) on host web"]


@pytest.mark.parametrize("firewall, words", [
    ({"services": {"ufw": "active"}, "nft": {"readable": False}}, "ufw active"),
    ({"services": {"firewalld": "active"}, "nft": {"readable": True, "input_drop": False}}, "firewalld active"),
    ({"services": {"nftables": "active"}, "nft": {"readable": False}}, "nftables active"),
    ({"services": {}, "nft": {"readable": True, "drop_policy": True, "input_drop": True}}, "drop what no rule lets in"),
    ({"services": {}, "nft": {"readable": True, "drop_policy": True}}, "drop what no rule lets in"),      # before #413
])
def test_a_host_that_filters_is_not_shown_as_reached(firewall, words):
    inv = _linux(firewall=firewall)
    assert _path(inv) is None and words in _notes(inv)[0]


def test_docker_sets_the_forward_chain_to_drop_which_is_not_the_host():
    docker = """table ip filter {
	chain INPUT {
		type filter hook input priority filter; policy accept;
	}
	chain FORWARD {
		type filter hook forward priority filter; policy drop;
	}
}"""
    read = linux.parse_nft(docker)
    assert read["drop_policy"] and not read["input_drop"]
    assert _path(_linux(firewall={"services": {}, "nft": read}))
    assert linux.parse_nft(docker.replace("policy accept", "policy drop"))["input_drop"]


def test_who_can_replace_a_file():
    files = {"/": _entry(), "/opt": _entry(), "/opt/a": _entry("775", gid=50, group="staff"),
             "/opt/a/run": _entry("755", kind="regular file"), "/opt/open": _entry("777"),
             "/opt/open/run": _entry("755", kind="regular file"), "/tmp": _entry("1777"),
             "/tmp/run": _entry("755", kind="regular file"), "/closed": _entry("700"),
             "/closed/run": _entry("777", kind="regular file"), "/tmp/mine": _entry("400", 33, 33, "regular file", "www-data")}
    www, staff = {"uid": 33, "gids": {33}}, {"uid": 34, "gids": {34, 50}}
    assert replaceable_by("/opt/a/run", files, **www) is None
    assert replaceable_by("/opt/a/run", files, **staff) == ("/opt/a", "/opt/a can be written by its group staff (mode 775)")
    assert replaceable_by("/opt/open/run", files) == ("/opt/open", "/opt/open can be written by anyone (mode 777)")
    assert replaceable_by("/tmp/run", files, **www) is None             # the sticky bit keeps the others' files
    assert replaceable_by("/tmp/mine", files, **www) == ("/tmp/mine", "/tmp/mine is owned by www-data")
    assert replaceable_by("/tmp/mine", files) is None
    assert replaceable_by("/closed/run", files, **www) is None          # writable, behind a folder it cannot enter
    assert replaceable_by("/not/read", files, **www) is None


def test_the_other_ways_to_root():
    safe = {"services": None, "cron": None, "root_paths": None, "sudo": None, "groups": {},
            "files": {"/": _entry(), "/usr": _entry(), "/usr/bin": _entry(), "/srv": _entry("777"),
                      "/etc": _entry(), "/etc/cron.daily": _entry(), "/etc/cron.d": _entry(),
                      "/etc/cron.daily/tidy": _entry("777", kind="regular file"),
                      "/etc/cron.d/jobs": _entry("777", kind="regular file"),
                      "/usr/bin/true": _entry(kind="regular file")}}
    def of(**part):
        return _linux(hardening={**safe, **part})

    def folders(*names):
        return {"sources": [{"source": "/etc/crontab", "folders": [{"folder": n, "real": n} for n in names]}]}

    assert _path(of()) is None
    assert _path(of(cron={"files": [], "programs": [{"program": "/srv/job", "file": "/etc/crontab"}]}))
    assert _path(of(cron={"files": [{"path": "/etc/cron.daily/tidy", "real": "/etc/cron.daily/tidy"}], "programs": []}))
    # a crontab anyone may write is refused by Debian's cron: it is a finding of the host, not a way to root
    assert _path(of(cron={"files": [{"path": "/etc/cron.d/jobs", "real": "/etc/cron.d/jobs"}], "programs": []})) is None
    assert _path(of(root_paths=folders("/srv", "/usr/bin")))
    assert _path(of(root_paths=folders("/usr/bin", "/srv"))) is None        # found in the first, never looked for after
    rule = {"account": "www-data", "file": "/etc/sudoers.d/web", "runas": ["root"], "password": False, "commands": "ALL"}
    assert _path(of(sudo={"installed": True, "asked": True, "rules": [rule]})) == [
        "internet", "nginx on host web", "account www-data of host web", "root on host web"]
    for other in ({"password": True}, {"commands": 3}, {"account": "deploy"}, {"runas": ["postgres"]}):
        assert _path(of(sudo={"installed": True, "asked": True, "rules": [{**rule, **other}]})) is None


def test_an_application_that_runs_as_root_and_the_docker_api():
    node = _linux(hardening=None, listening=[_sock(3000, "node", [ROOT])])
    assert _path(node) == ["internet", "node on host web", "root on host web"]
    api = _linux(hardening=None, listening=[_sock(2375, "dockerd", [ROOT])])
    assert _path(api) == ["internet", "dockerd on host web", "root on host web"]
    assert _path(_linux(hardening=None, listening=[_sock(2376, "dockerd", [ROOT])])) is None     # with certificates


BOX = {"name": "app", "state": "running", "user": "", "privileged": True, "mounts": [],
       "ports": [{"host_ip": "0.0.0.0", "host_port": 8080, "container_port": "80/tcp"}]}


@pytest.mark.parametrize("change, reached", [
    ({}, True), ({"user": "0:0"}, True), ({"user": "1000"}, False), ({"privileged": False}, False),
    ({"ports": [{"host_ip": "127.0.0.1", "host_port": 8080}]}, False), ({"state": "exited"}, False),
    ({"privileged": False, "mounts": [{"source": "/var/run/docker.sock", "rw": False}]}, True),
    ({"privileged": False, "mounts": [{"source": "/etc", "rw": True}]}, True),
    ({"privileged": False, "mounts": [{"source": "/etc", "rw": False}]}, False),
    ({"privileged": False, "mounts": [{"source": "/srv/data", "rw": True}]}, False),
])
def test_containers(change, reached):
    inv = _linux(hardening=None, listening=[], docker={"rootless": False, "containers": [{**BOX, **change}]})
    assert _path(inv) == (["internet", "container app on host web", "root on host web"] if reached else None)


def test_a_container_of_a_rootless_engine_is_not_root_and_docker_goes_before_the_firewall():
    def box(engine, **over):
        return _linux(**{"hardening": None, "listening": [], engine: {"rootless": False, "containers": [BOX]}, **over})

    assert _path(box("podman")) and not _path(box("podman", podman={"rootless": True, "containers": [BOX]}))
    ufw = {"services": {"ufw": "active"}, "nft": {"readable": False}}
    assert _path(box("docker", firewall=ufw)) and not _path(box("podman", firewall=ufw))


def _windows(service="TermService", raw_change=None):
    """The real Windows Server 2025 set wrong on purpose; the process of the service is the one that holds its port."""
    raw = json.loads((FIX / "host" / "windows-server-2025-misconfigured-windows-raw.json").read_text())
    raw = copy.deepcopy(raw)
    pid = next(row["OwningProcess"] for row in raw["listening"]["value"] if row["LocalPort"] == 3389)
    for row in raw["services"]["value"]:
        row["ProcessId"] = pid if row["Name"] == service else 0
    if raw_change:
        raw_change(raw)
    return windows.parse(raw, "win", 1)


def test_windows_from_the_internet_to_system():
    inv = _windows()
    steps = _path(inv, "host:win")
    assert steps == ["internet", "service TermService on host win", "account NetworkService of host win",
                     "any account of host win", "SYSTEM on host win"]
    said = next(f for f in inventory_findings(inv) if f.rule_id == "path-to-host").description
    assert "runs it as SYSTEM: Authenticated Users may write there" in said
    g = build_graph(inv)
    moves = [e.technique for e in g.edges if e.dst == "host:win"]
    assert any("scheduled task \\aisec-task" in m for m in moves) and any("service aisec-unquoted" in m for m in moves)
    assert not any("Apache" in m for m in moves)            # that service is disabled: nothing starts it


def test_windows_a_service_that_is_system_or_a_port_the_firewall_keeps():
    assert _path(_windows("Spooler"), "host:win") is None           # the port is held by a service that is SYSTEM
    def closed(raw):
        for row in raw["firewall_active"]["value"]:
            row["Enabled"], row["DefaultInboundAction"] = "True", "Block"
        raw["firewall_rules"]["value"] = []
    assert _path(_windows(raw_change=closed), "host:win") is None
    older = _windows()
    for service in older["windows"]["services"]:                    # an inventory written before #413
        service.pop("pid", None)
    assert _path(older, "host:win") is None and "3389" in _notes(older, "win")[-1]


@pytest.fixture
def aws():
    return json.loads((FIX / "aws-inventory.json").read_text())


def test_a_host_that_is_an_instance_of_the_account(aws):
    web = aws["instances"][0]           # 22 and 443 open to the internet
    host = _linux(cloud_instance=web["id"], listening=[_sock(address="10.0.0.4"), _sock(8080, "gunicorn", [WWW])])
    alone = _notes(host)
    assert _path(host) is None and "give both files to `aisec paths`" in alone[0]
    both = combine([aws, host])
    g = build_graph(both)
    assert g.labels["host:web/program nginx"] and "host:web/program gunicorn" not in g.nodes       # 8080 is closed there
    path = next(p for p in g.paths() if p.target == "host:web")
    assert path.nodes == ["internet", "host:web/program nginx", "host:web/account www-data", "host:web"]
    assert "open in the firewall of the cloud account" in path.edges[0].technique
    # who is on the host reads the credentials of the instance, and what sends traffic to the instance reaches it
    moves = {(e.src, e.dst) for e in g.edges}
    assert {("host:web/any account", f"instance:{web['id']}"), ("host:web", f"instance:{web['id']}")} <= moves
    assert not g.overlays.get("not_drawn")
    by_name = build_graph(combine([aws, {**host, "cloud_instance": "WEB"}]))
    assert ("host:web", f"instance:{web['id']}") in {(e.src, e.dst) for e in by_name.edges}
    # a security group is a key of every instance that is in it, not a name of one
    by_group = combine([aws, {**host, "cloud_instance": web["security_groups"][0]}])
    assert "has no instance of that name" in _notes(by_group)[0]


def test_a_way_in_that_is_not_the_internet_reaches_the_host_too(aws):
    aws["load_balancers"] = [{"name": "front", "scheme": "internet-facing", "security_groups": [], "listeners": [],
                              "target_groups": [{"arn": "tg", "targets": [aws["instances"][1]["id"]]}]}]
    host = _linux(cloud_instance=aws["instances"][1]["id"], hardening={**_linux()["hardening"], "files": {
        "/": _entry(), "/srv": _entry("777"), "/srv/app": _entry(), "/srv/app/report": _entry(kind="regular file")}})
    g = build_graph(combine([aws, host]))
    assert ("lb:front", "host:web/any account") in {(e.src, e.dst) for e in g.edges}
    assert next(p for p in g.paths() if p.target == "host:web").nodes == ["internet", "lb:front", "host:web/any account", "host:web"]


def test_an_instance_the_account_does_not_have(aws):
    inv = combine([aws, _linux(cloud_instance="i-0000")])
    assert _path(inv) is None and "has no instance of that name" in _notes(inv)[0]


def test_what_can_be_combined(aws):
    with pytest.raises(ValueError, match="same name"):
        combine([_linux(), _linux()])
    with pytest.raises(ValueError, match="at most one"):
        combine([aws, aws, _linux()])
    both = build_graph(combine([_linux(), _linux(host="db")]))
    assert {p.target for p in both.paths()} == {"host:web", "host:db"}


def test_a_run_reads_the_host_and_the_account_together(tmp_path, aws):
    host = _linux(cloud_instance=aws["instances"][0]["id"])
    a, b = tmp_path / "aws.json", tmp_path / "web.json"
    a.write_text(json.dumps(aws))
    b.write_text(json.dumps(host))
    o = Orchestrator(Config(kb_path=str(tmp_path / "kb.db"), out_dir=str(tmp_path / "out")))
    findings, errors = o.ingest([b])
    assert not errors and [f.rule_id for f in findings if f.source == "attack-path"] == ["not-tested:host-attack-paths"]
    findings, errors = o.ingest([a, b])
    host_ones = [f for f in findings if f.resource.endswith("host web") and f.source == "attack-path"]
    assert not errors and [f.rule_id for f in host_ones] == ["path-to-host"]
    assert o.origin_of[host_ones[0].fingerprint] == o.origin_of[next(f for f in findings if f.source == "recon-host").fingerprint]
    assert len({f.fingerprint for f in findings}) == len(findings)      # the account's own paths are not said twice


def test_the_commands(tmp_path, capsys, aws, monkeypatch):
    host = _linux()
    monkeypatch.setattr(linux.platform, "system", lambda: "Linux")
    monkeypatch.setattr(linux.HostRecon, "collect", lambda self: host)
    out = tmp_path / "web.json"
    assert main(["recon", "host", "--local", "--cloud-instance", "i-7ffbb39f038fa004a", "--out", str(out)]) == 0
    assert json.loads(out.read_text())["cloud_instance"] == "i-7ffbb39f038fa004a"
    (tmp_path / "aws.json").write_text(json.dumps(aws))
    capsys.readouterr()
    assert main(["paths", str(tmp_path / "aws.json"), str(out)]) == 0
    said = capsys.readouterr().out
    assert "[HIGH] internet -> root on host web (3 steps, cost 3)" in said and "not looked at" not in said
    assert main(["paths", str(out)]) == 0
    assert "not looked at on host web: it is the cloud instance i-7ffbb39f038fa004a" in capsys.readouterr().out


def test_the_scheduled_collector_keeps_the_instance(tmp_path, monkeypatch):
    monkeypatch.setattr(linux.HostRecon, "collect", lambda self: _linux())
    monkeypatch.setattr(linux.components, "in_container", lambda: False)
    spec = {"kind": "recon-host", "name": "web", "target": "local", "cloud_instance": "i-1"}
    config = Config(kb_path=str(tmp_path / "kb.db"), out_dir=str(tmp_path / "out"), collect=[spec])
    paths = run_collectors(config, KnowledgeBase(config.kb_path), force=True)
    assert json.loads(Path(paths[0]).read_text())["cloud_instance"] == "i-1"


def test_the_account_behind_a_port_is_read():
    ps = "    1     0     0 -                    root\n  810    33    33 4,33                 www-data\n  809     0     0 -          root\nbad line\n"
    ss = 'tcp LISTEN 0 511 0.0.0.0:80 0.0.0.0:* users:(("nginx",pid=810,fd=6),("nginx",pid=809,fd=6))\n' \
         'tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=999,fd=3))\n'
    nginx, sshd = linux.parse_listening(ss, ps)
    assert nginx["accounts"] == [ROOT, {"name": "www-data", "uid": 33, "gids": [4, 33]}]
    assert "accounts" not in sshd and sshd["process"] == "sshd"         # a process that ended between the two readings


def test_inventories_that_do_not_go_together_and_the_labs(tmp_path, capsys, aws):
    a, b = tmp_path / "a.json", tmp_path / "b.json"
    a.write_text(json.dumps(_linux()))
    b.write_text(json.dumps(aws))
    assert main(["paths", str(a), str(a)]) == 2 and "error: " in capsys.readouterr().err
    assert main(["paths", str(b), str(b)]) == 2
    # the labs hold no host: its paths are not said to be broken on them
    for files in ([str(a)], [str(b), str(a)]):
        assert main(["paths", *files, "--validate", "--endpoint", "http://127.0.0.1:1"]) == 2
        assert "the paths of a host are not replayed" in capsys.readouterr().err
    assert main(["paths", str(a), "--mermaid"]) == 0 and "root on host web" in capsys.readouterr().out
    assert main(["paths", str(a), "--fixes"]) == 0 and "Give /srv/app of host web to root" in capsys.readouterr().out
    out = tmp_path / "graph.json"
    assert main(["export", "bloodhound", str(a), "--out", str(out)]) == 0
    assert "AISecHost" in out.read_text()


def test_what_is_proposed_for_a_host_speaks_of_the_host():
    from aisec.remediations.proposals import RemediationAgent

    path, = inventory_findings(_linux())
    asked = RemediationAgent().propose(path)
    assert asked.policy_kind == "process" and not asked.destructive and not asked.policy
    assert "root on host web" in asked.title and "chmod o-w" in " ".join(asked.steps)
    note, = [f for f in inventory_findings(_linux(listening=[_sock(process="", accounts=())])) if f.severity is Severity.INFO]
    steps = " ".join(RemediationAgent().propose(note).steps)
    assert note.rule_id == "not-tested:host-attack-paths" and "as root" in steps and "aws" not in steps

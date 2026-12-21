"""Linux host collector (aisec recon host). Fixtures: `weak` = raw command outputs captured from the lab container
(lab/host/), `hardened` = a hand-written host with the tricky cases (drop-in precedence, header override, ...)."""
import json
import os
import re
from pathlib import Path

import pytest

from aisec import ingest
from aisec.collectors.host.linux import COMMANDS, HostRecon, SshRunner, parse_nginx, parse_sshd
from aisec.core.scope import ScopeError
from aisec.ingest import host

FIX = Path(__file__).resolve().parent / "fixtures" / "host"


class FixtureRunner:
    """Answers each allowlisted command with the captured output; records every command it is asked to run."""

    def __init__(self, folder: str):
        self.folder, self.commands = FIX / folder, []
        self.by_command = {cmd: name for name, cmd in COMMANDS.items()}

    def run(self, command: str) -> tuple[int, str]:
        self.commands.append(command)
        name = self.by_command.get(command)
        if name is None and command.startswith("openssl x509"):
            name = "openssl"
        if name is None and re.match(r"systemctl (--user )?show -p Result -p ExecMainStatus -p LoadState [\w@.-]+\.service ", command):
            name = "backup_show"
        assert name, f"command outside the allowlist: {command}"
        return 0, (self.folder / f"{name}.txt").read_text()


def _rules(folder: str) -> set[str]:
    return {f.rule_id for f in host.parse(HostRecon(FixtureRunner(folder), folder).collect())}


def test_weak_lab_host():
    assert _rules("weak") == {
        "host-ssh-password-auth", "host-ssh-root-login", "host-sensitive-port-public", "host-no-firewall",
        "host-security-updates", "host-nginx-weak-tls", "host-tls-cert-expiring", "host-nginx-missing-headers",
        "host-nginx-admin-unrestricted", "host-nginx-default-vhost-serves", "host-no-intrusion-prevention",
        "host-app-runtime-as-root", "host-ssh-weak-key", "host-backup-unmonitored"}
    findings = {f.rule_id: f for f in host.parse(HostRecon(FixtureRunner("weak"), "lab").collect())}
    assert findings["host-ssh-password-auth"].severity.label == "critical"  # port 22 is public
    assert "Redis" in findings["host-sensitive-port-public"].title
    assert "dpkg" in findings["host-security-updates"].description
    assert "RSA 1024" in findings["host-ssh-weak-key"].title and "restic" in findings["host-backup-unmonitored"].title


def test_hardened_host_reports_only_what_is_left():
    assert _rules("hardened") == {"host-reboot-required", "host-apt-lists-stale", "host-nginx-missing-headers",
                                  "host-crowdsec-hub-stale", "host-failed-units"}
    inv = HostRecon(FixtureRunner("hardened"), "web-1").collect()
    assert inv["sshd"]["passwordauthentication"] == "no"  # the drop-in is included before the main file's value
    assert inv["kernel"]["outdated"] and inv["firewall"]["nft"]["readable"] is False
    assert inv["backups"]["timers"][0]["last_run"] == 1797658204  # 06:30:04 CET = 05:30:04 UTC
    assert inv["backups"]["timers"][0]["Result"] == "success"
    headers = next(f for f in host.parse(inv) if f.rule_id == "host-nginx-missing-headers")
    assert "shop.example.com" in headers.title and "x-content-type-options" in headers.description


def test_sshd_parsing_rules():
    main = "PasswordAuthentication no\nMatch User ci\n  PasswordAuthentication yes\n"
    assert parse_sshd(main, "") == {"passwordauthentication": "no"}  # Match blocks are not global
    first_wins = "PermitRootLogin yes\nPermitRootLogin no\n"
    assert parse_sshd(first_wins, "")["permitrootlogin"] == "yes"


def test_certificate_paths_from_the_host_are_never_injected():
    runner = FixtureRunner("hardened")
    HostRecon(runner, "web-1").collect()
    openssl = [c for c in runner.commands if c.startswith("openssl")]
    assert openssl == ["openssl x509 -noout -enddate -in /etc/letsencrypt/live/shop.example.com/fullchain.pem "
                       "2>/dev/null"]  # the path with "; touch /tmp/pwned" is skipped


def test_nginx_inheritance():
    conf = ("# FILE /etc/nginx/nginx.conf\nhttp { ssl_protocols TLSv1 TLSv1.2; add_header X-Frame-Options DENY; }\n"
            "# FILE /etc/nginx/sites-enabled/a\nserver { listen 443 ssl; server_name a.example.com; root /srv; }\n")
    server = parse_nginx(conf)[0]
    assert server["ssl_protocols"] == ["TLSv1", "TLSv1.2"] and server["headers"] == ["x-frame-options"]


def test_targets_and_ssh_options(tmp_path, monkeypatch):
    with pytest.raises(ScopeError, match="not a lab host"):
        SshRunner("ssh://admin@203.0.113.10")
    with pytest.raises(ValueError):
        SshRunner("https://example.com", authorized=True)
    seen = {}

    class Proc:
        returncode, stdout, stderr = 0, "ok", ""

    monkeypatch.setattr("aisec.collectors.host.linux.subprocess.run", lambda cmd, **kw: seen.setdefault("cmd", cmd) and Proc())
    SshRunner("ssh://ops@203.0.113.10:2222", identity="k", known_hosts=str(tmp_path / "kh"), authorized=True).run("uname -r")
    cmd = seen["cmd"]
    assert cmd[:3] == ["ssh", "-o", "BatchMode=yes"] and "2222" in cmd and "ops@203.0.113.10" in cmd
    assert cmd[-2:] == ["--", "uname -r"] and "IdentitiesOnly=yes" in cmd


def test_inventory_is_an_ingest_format_and_gets_proposals(tmp_path):
    from aisec.remediations.proposals import RemediationAgent

    inv = HostRecon(FixtureRunner("weak"), "lab").collect()
    path = tmp_path / "host.json"
    path.write_text(json.dumps(inv))
    findings = ingest.load_file(path)
    assert {f.source for f in findings} == {"recon-host"}
    proposals = {f.rule_id: RemediationAgent().propose(f) for f in findings}
    assert proposals["host-ssh-password-auth"].destructive and "sshd -t" in " ".join(proposals["host-ssh-password-auth"].steps)
    assert "444" in " ".join(proposals["host-nginx-default-vhost-serves"].steps)
    assert all(p.policy_kind == "process" for p in proposals.values())


@pytest.mark.skipif(not os.getenv("AISEC_HOST_TARGET"), reason="set AISEC_HOST_TARGET (+ _IDENTITY, _KNOWN_HOSTS) to the lab")
def test_recon_against_the_lab_container():
    runner = SshRunner(os.environ["AISEC_HOST_TARGET"], identity=os.getenv("AISEC_HOST_IDENTITY"),
                       known_hosts=os.getenv("AISEC_HOST_KNOWN_HOSTS"))
    rules = {f.rule_id for f in host.parse(HostRecon(runner, "lab").collect())}
    assert {"host-ssh-password-auth", "host-ssh-root-login", "host-sensitive-port-public",
            "host-nginx-admin-unrestricted", "host-tls-cert-expiring", "host-app-runtime-as-root"} <= rules


def test_recon_host_collector(tmp_path, monkeypatch):
    from aisec import collect
    from aisec.core.kb import KnowledgeBase
    from aisec.orchestrator import Config

    fixture = FixtureRunner("weak")
    monkeypatch.setattr(SshRunner, "run", lambda self, command: fixture.run(command))
    cfg = Config(kb_path=str(tmp_path / "kb.db"), out_dir=str(tmp_path / "out"), inbox=str(tmp_path / "in"),
                 intel_dir=str(tmp_path / "intel"), collect=[
                     {"kind": "recon-host", "name": "lab", "target": "ssh://lab@127.0.0.1:12222"},
                     {"kind": "recon-host", "name": "prod", "target": "ssh://ops@203.0.113.10"}])  # not authorized
    kb = KnowledgeBase(cfg.kb_path)
    produced = collect.run_collectors(cfg, kb)
    assert [json.loads(p.read_text())["host"] for p in produced] == ["lab"]
    assert any(e["action"] == "prod:error" and "not a lab host" in e["detail"] for e in kb.events())


# ---------------------------------------------------------------- Podman (fixtures captured from real containers)
def test_podman_containers():
    from aisec.collectors.host.linux import running_images

    inv = HostRecon(FixtureRunner("podman"), "lab").collect()
    assert "lab-only-not-a-real-secret" not in json.dumps(inv)  # env values never leave the host
    by_container = {}
    for f in host.parse(inv):
        if f.location.startswith("container "):
            by_container.setdefault(f.location.split()[1], set()).add(f.rule_id)
    assert by_container["shop-web"] == {"container-port-public", "container-secret-in-env", "container-no-limits",
                                        "container-no-restart-policy", "container-floating-tag",
                                        "container-old-image"}
    assert by_container["shop-admin"] >= {"container-privileged", "container-host-namespaces",
                                          "container-sensitive-mount"}
    assert by_container["shop-db"] == {"container-old-image"}  # limits, restart, digest, 127.0.0.1: hardened
    secret = next(f for f in host.parse(inv) if f.rule_id == "container-secret-in-env")
    assert "DB_PASSWORD" in secret.description and "POSTGRES_USER" not in secret.description
    images = running_images(inv)
    assert {i["container"] for i in images} == {"shop-web", "shop-admin", "shop-db"}
    assert all(i["digest"].startswith("sha256:") for i in images)


def test_container_check_rules():
    from aisec.ingest.host import _container_checks

    found = []
    add = lambda rule, sev, title, *a, **k: found.append((rule, sev.label))  # noqa: E731
    _container_checks(add, {"name": "ci", "image": "registry.example.com/ci@sha256:ab", "privileged": True,
                            "cap_add": ["CAP_SYS_ADMIN", "CHOWN"], "pid_mode": "host", "memory": 1, "restart": "always",
                            "mounts": [{"source": "/run/user/1000/podman/podman.sock", "destination": "/var/run/docker.sock",
                                        "rw": True}, {"source": "/srv/app/data", "destination": "/data", "rw": True}],
                            "ports": [{"container_port": "6379/tcp", "host_ip": "", "host_port": 6379}]},
                     rootless=True, now=0)
    assert dict(found) == {"container-privileged": "high", "container-dangerous-capabilities": "high",
                           "container-host-namespaces": "high", "container-engine-socket": "critical",
                           "container-port-public": "high"}  # /srv/app/data is a normal data mount


def test_docker_containers():
    from aisec.collectors.host.linux import running_images

    inv = HostRecon(FixtureRunner("docker"), "lab").collect()
    assert "lab-only-not-a-real-secret" not in json.dumps(inv) and inv["docker"]["engine"] == "docker"
    rules = {}
    for f in host.parse(inv):
        if f.location.startswith("container "):
            rules.setdefault(f.location.split()[1], set()).add(f.rule_id)
    assert rules["dk-admin"] >= {"container-engine-socket", "container-dangerous-capabilities",
                                 "container-host-namespaces", "container-sensitive-mount"}
    assert {"container-port-public", "container-secret-in-env", "container-floating-tag"} <= rules["dk-web"]
    assert rules["dk-db"] == {"container-old-image"}  # limits, restart, digest, 127.0.0.1
    socket = next(f for f in host.parse(inv) if f.rule_id == "container-engine-socket")
    assert socket.severity.label == "critical" and "/var/run/docker.sock" in socket.description
    images = {i["container"]: i for i in running_images(inv)}
    assert images["dk-db"]["digest"].startswith("sha256:") and "dk-web" in images


# ---------------------------------------------------------------- backups and SSH keys
def test_backup_timer_lines():
    from aisec.collectors.host.linux import parse_backup_timers

    lines = ("Sun 2026-12-20 03:00:00 UTC 5h left Sat 2026-12-19 03:00:04 UTC 19h ago restic.timer restic.service\n"
             "n/a n/a Mon 2026-12-07 01:00:00 UTC 1 week 5 days ago borg-backup.timer borg-backup.service\n"
             "Sun 2026-12-20 04:00:00 UTC 6h left - - kopia.timer kopia.service\n"
             "garbage line without units\n")
    timers = {t["timer"]: t for t in parse_backup_timers(lines, "+0000", "user")}
    assert timers["restic.timer"]["last_run"] == 1797649204 and timers["restic.timer"]["scope"] == "user"
    assert timers["borg-backup.timer"]["last_run"] == 1796605200  # NEXT is n/a: the only date is the last run
    assert timers["kopia.timer"]["last_run"] is None and len(timers) == 3  # scheduled, never ran


def _backup_rules(backups: dict, now: int = 1797726865) -> dict[str, str]:
    inv = {"format": "aisec-host-inventory/1", "host": "web-1", "collected_at": now, "backups": backups}
    return {f.rule_id: f.title for f in host.parse(inv) if "backup" in f.rule_id}


def test_backup_checks():
    now = 1797726865
    assert _backup_rules({"tools": ["restic"], "timers": [], "cron": []}) == {
        "host-no-backup": "No scheduled backup found"}
    timer = {"timer": "restic.timer", "service": "restic.service", "scope": "system"}
    ok = dict(timer, last_run=now - 3600, Result="success", LoadState="loaded")
    assert _backup_rules({"timers": [ok], "cron": []}) == {}
    assert "failed" in _backup_rules({"timers": [dict(ok, Result="exit-code", ExecMainStatus="1")]})["host-backup-failed"]
    assert "5 days ago" in _backup_rules({"timers": [dict(ok, last_run=now - 5 * 86400)]})["host-backup-stale"]
    assert "never ran" in _backup_rules({"timers": [dict(ok, last_run=None, Result="")]})["host-backup-stale"]
    assert _backup_rules({"timers": [dict(ok, Result="success", LoadState="not-found")]}) == {}
    assert set(_backup_rules({"timers": [], "cron": ["borg"]})) == {"host-backup-unmonitored"}


def test_ssh_key_checks():
    from aisec.collectors.host.linux import parse_ssh_keys

    keys = parse_ssh_keys("1024 (DSA) plain\n4096 (RSA) restricted\n2048 (RSA) plain\n0 (UNKNOWN) plain\nnoise\n")
    assert [k["type"] for k in keys] == ["DSA", "RSA", "RSA", "UNKNOWN"]

    def rules(inv):
        return {f.rule_id: f for f in host.parse(dict({"format": "aisec-host-inventory/1", "host": "h"}, **inv))
                if f.rule_id.startswith("host-ssh-")}

    found = rules({"uid": 0, "ssh_keys": keys})
    assert set(found) == {"host-ssh-weak-key", "host-ssh-root-keys-unrestricted"}
    assert "DSA 1024" in found["host-ssh-weak-key"].title and "RSA 2048" not in found["host-ssh-weak-key"].title
    assert rules({"uid": 0, "ssh_keys": [{"bits": 256, "type": "ED25519", "restricted": True}]}) == {}
    many = [{"bits": 256, "type": "ED25519", "restricted": False}] * 12
    assert set(rules({"uid": 1000, "ssh_keys": many})) == {"host-ssh-many-keys"}



def test_ai_containers_published_on_all_interfaces():
    from aisec.remediations.proposals import RemediationAgent

    inv = HostRecon(FixtureRunner("docker"), "lab").collect()  # real docker inspect: Qdrant on 0.0.0.0, --gpus all
    containers = {c["name"]: c for c in inv["docker"]["containers"]}
    assert containers["dk-trainer"]["gpu"] is True and containers["dk-vectors"]["gpu"] is False
    by_rule = {}
    for f in host.parse(inv):
        if f.location in ("container dk-vectors", "container dk-trainer"):
            by_rule.setdefault(f.location.split()[1], {})[f.rule_id] = f
    vectors = by_rule["dk-vectors"]["container-ai-exposed"]
    assert vectors.severity.label == "high" and "Qdrant" in vectors.title and "6333" in vectors.title
    assert "container-port-public" not in by_rule["dk-vectors"]  # one finding for the port, not two
    assert "container-ai-exposed" not in by_rule.get("dk-trainer", {})  # created, never started: nothing published
    proposal = RemediationAgent().propose(vectors)
    assert "127.0.0.1" in " ".join(proposal.steps)


def test_ai_container_rules():
    from aisec.collectors.host.linux import _gpu
    from aisec.ingest.host import _container_checks

    def check(image, gpu=False, host_ip=""):
        found = []
        add = lambda rule, sev, title, *a, **k: found.append((rule, sev.label))  # noqa: E731
        _container_checks(add, {"name": "c", "image": image, "gpu": gpu, "memory": 1, "restart": "always",
                                "ports": [{"container_port": "80/tcp", "host_ip": host_ip, "host_port": 8080}]},
                          rootless=True, now=0)
        return [f for f in found if f[0] in ("container-ai-exposed", "container-port-public")]

    assert check("rayproject/ray:2.40.0") == [("container-ai-exposed", "critical")]
    assert check("ollama/ollama:0.5.4") == [("container-ai-exposed", "high")]
    assert check("example/trainer:1", gpu=True) == [("container-ai-exposed", "medium")]
    assert check("nginx:1.27") == [("container-port-public", "medium")]
    assert check("ollama/ollama:0.5.4", host_ip="127.0.0.1") == []
    # real device entries (Docker and Podman inspect, --device): GPU nodes count, others do not
    assert _gpu({"Devices": [{"PathOnHost": "/dev/nvidia0", "PathInContainer": "/dev/nvidia0", "CgroupPermissions": "rwm"}]})
    assert _gpu({"Devices": [{"PathOnHost": "/dev/dri/renderD128", "PathInContainer": "/dev/dri/renderD128"}]})
    assert not _gpu({"Devices": [{"PathOnHost": "/dev/fuse", "PathInContainer": "/dev/fuse"}], "DeviceRequests": None})

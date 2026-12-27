"""Linux host collector (aisec recon host). Fixtures: `weak` = raw command outputs captured from the lab container
(lab/host/), `hardened` = a hand-written host with the tricky cases (drop-in precedence, header override, ...)."""
import json
import os
import re
import shutil
from pathlib import Path

import pytest
from conftest import closed_port

from aisec import ingest
from aisec.collectors.host import linux_hardening
from aisec.collectors.host.linux import (
    COMMANDS,
    RHEL_REPO_STREAMS,
    HostRecon,
    SshRunner,
    parse_enabled_repos,
    parse_listening,
    parse_nginx,
    parse_rpm_modules,
    parse_sshd,
    rhel_stream,
)
from aisec.collectors.host.windows import ASK_WINDOWS
from aisec.collectors.intel import packages
from aisec.core import host_access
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
        if command == ASK_WINDOWS:      # the one question a remote host is asked first (#410), as `sh` answers it
            return 0, "%OS% :OS\n"
        if command in linux_hardening.COMMANDS.values():   # these hosts were captured before the hardening parts
            return 0, ""                                    # (#481 to #485): they answer none of their commands
        if command == COMMANDS["interfaces"] and not (self.folder / "interfaces.txt").is_file():
            return 0, ""        # captured before the interfaces were asked for (#592): no answer, not an empty host
        if command in (COMMANDS["process_accounts"], COMMANDS["ufw_enabled"]):
            return 0, ""        # captured before the account behind a port and the state of ufw were asked for (#413)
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
    assert {f.source for f in findings} == {"recon-host", "attack-path"}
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


def test_the_always_on_mode_reads_the_machine_it_runs_on(tmp_path, monkeypatch):
    from aisec import collect
    from aisec.collectors.host.linux import LocalRunner
    from aisec.core import components
    from aisec.core.kb import KnowledgeBase
    from aisec.doctor import collector_needs
    from aisec.orchestrator import Config

    fixture = FixtureRunner("weak")
    monkeypatch.setattr(LocalRunner, "run", lambda self, command: fixture.run(command))
    monkeypatch.setattr(components, "in_container", lambda: False)
    spec = {"kind": "recon-host", "name": "here", "target": "local", "every_hours": 0}
    cfg = Config(kb_path=str(tmp_path / "kb.db"), out_dir=str(tmp_path / "out"), inbox=str(tmp_path / "in"),
                 intel_dir=str(tmp_path / "intel"), collect=[spec])
    kb = KnowledgeBase(cfg.kb_path)
    (produced,) = collect.run_collectors(cfg, kb)
    assert json.loads(produced.read_text())["host"] == "here" and host.parse(json.loads(produced.read_text()))
    # in a container it would read the container, and the host would look tested: the collector fails instead
    monkeypatch.setattr(components, "in_container", lambda: True)
    assert collect.run_collectors(cfg, kb) == []
    assert any(e["action"] == "here:error" and "reads the container, not its host" in e["detail"] for e in kb.events())
    # and it needs no ssh
    (tmp_path / "aisec.yaml").write_text("collect:\n  - {kind: recon-host, name: here, target: local}\n"
                                         "  - {kind: recon-host, name: web-1, target: 'ssh://ops@127.0.0.1'}\n")
    assert collector_needs(tmp_path / "aisec.yaml") == [("web-1", "recon-host", "ssh")]


# ---------------------------------------------------------------- Podman (fixtures captured from real containers)
def test_podman_containers():
    from aisec.ingest.host import running_images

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
    from aisec.ingest.host import running_images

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


# ---------------------------------------------------------------- a Red Hat host held on a minor release (#280)
class Answers(FixtureRunner):
    """A fixture host where some commands answer something else."""

    def __init__(self, folder: str, **answers: str):
        super().__init__(folder)
        self.answers = answers

    def run(self, command: str) -> tuple[int, str]:
        name = self.by_command.get(command)
        if name in self.answers:
            self.commands.append(command)
            return 0, self.answers[name]
        return super().run(command)


RHEL94 = (FIX / "rhel-9.4-os-release.txt").read_text()       # /usr/lib/os-release of Red Hat's UBI 9.4 image
# what the command gives for a host on Extended Update Support: the section names and the "enabled" lines of its
# .repo files. The repository ids are the ones of Red Hat's own table of repositories.
EUS_REPOS = """[rhel-9-for-x86_64-baseos-eus-rpms]
enabled = 1
[rhel-9-for-x86_64-appstream-eus-rpms]
enabled = 1
[rhel-9-for-x86_64-baseos-rpms]
enabled = 0
[rhel-9-for-x86_64-appstream-rpms]
enabled = 0
[rhel-9-for-x86_64-baseos-eus-source-rpms]
enabled = 0
[codeready-builder-for-rhel-9-x86_64-eus-rpms]
enabled = 1
"""


def test_only_the_names_of_the_repositories_and_whether_they_are_enabled_are_read():
    command = COMMANDS["dnf_repos"]
    assert command.startswith("grep -hsE ") and command.endswith(" /etc/yum.repos.d/*.repo 2>/dev/null")
    pattern = re.compile(r"^[ \t]*(\[[^]]+\]|enabled[ \t]*=.*)$")           # what the command keeps of a .repo file
    assert "'^[[:space:]]*(\\[[^]]+\\]|enabled[[:space:]]*=.*)$'" in command
    file = ["# Managed by (rhsm) subscription-manager", "[rhel-9-for-x86_64-baseos-eus-rpms]",
            "name = Red Hat Enterprise Linux 9 for x86_64 - BaseOS - Extended Update Support (RPMs)",
            "baseurl = https://cdn.example.com/content/eus/rhel9/$releasever/x86_64/baseos/os", "enabled = 1",
            "sslclientcert = /etc/pki/entitlement/1234567890123456789.pem", "enabled_metadata = 1", "gpgcheck = 1"]
    assert [line for line in file if pattern.match(line)] == ["[rhel-9-for-x86_64-baseos-eus-rpms]", "enabled = 1"]

    # DNF: the section name is the repository id, and "enabled" defaults to True
    assert parse_enabled_repos(EUS_REPOS) == ["codeready-builder-for-rhel-9-x86_64-eus-rpms",
                                              "rhel-9-for-x86_64-appstream-eus-rpms", "rhel-9-for-x86_64-baseos-eus-rpms"]
    assert parse_enabled_repos("[main]\nenabled=1\n[a]\n  [b]\nenabled = False\n[c]\nenabled=no\n[d]\nenabled = 1\n") == ["a", "d"]
    assert parse_enabled_repos("") == [] and parse_enabled_repos("enabled = 1\n") == []


def test_the_stream_of_a_red_hat_host_is_what_its_enabled_base_repositories_say():
    base = "rhel-{}-for-{}-{}-{}rpms"
    # one extended support stream, the standard repositories off: the host is on that stream
    for marker, stream in RHEL_REPO_STREAMS.items():
        assert rhel_stream([base.format(9, "x86_64", "baseos", marker + "-"), base.format(9, "x86_64", "appstream", marker + "-")]) == {"stream": stream}
    assert RHEL_REPO_STREAMS["extended-eus"] == "eus-long-life" and rhel_stream(parse_enabled_repos(EUS_REPOS)) == {"stream": "eus"}
    # every stream the package lookup knows by name can be read from a host
    assert set(packages.RHEL_STREAMS) <= set(RHEL_REPO_STREAMS.values())
    # the names of a cloud image, another architecture, release 8 and 10
    assert rhel_stream(["rhui-rhel-9-for-x86_64-baseos-e4s-rhui-rpms"]) == {"stream": "e4s"}
    assert rhel_stream(["rhel-9-for-x86_64-baseos-eus-rhui-rpms"]) == {"stream": "eus"}
    assert rhel_stream(["rhel-8-for-aarch64-appstream-aus-rpms"]) == {"stream": "aus"}
    assert rhel_stream(["rhel-10-for-s390x-baseos-eus-rpms"]) == {"stream": "eus"}
    # the standard repositories alone, or nothing that is a base repository: nothing is said
    assert rhel_stream(["rhel-9-for-x86_64-baseos-rpms", "rhel-9-for-x86_64-appstream-rpms"]) == {}
    assert rhel_stream(["rhel-9-for-x86_64-baseos-rhui-rpms", "epel", "codeready-builder-for-rhel-9-x86_64-eus-rpms",
                        "rhel-9-for-x86_64-baseos-eus-source-rpms", "rhel-9-for-x86_64-baseos-eus-debug-rpms"]) == {}
    assert rhel_stream([]) == {}
    # Red Hat: the standard base repository "is mutually exclusive with any EUS repositories". Both enabled, or two
    # streams: not decided, and what is enabled is kept so that it can be said
    assert rhel_stream(["rhel-9-for-x86_64-baseos-eus-rpms", "rhel-9-for-x86_64-baseos-rpms"]) == {"streams_enabled": ["eus", "standard"]}
    assert rhel_stream(["rhel-9-for-x86_64-baseos-eus-rpms", "rhel-9-for-x86_64-appstream-e4s-rpms"]) == {"streams_enabled": ["e4s", "eus"]}


def test_a_red_hat_host_says_its_stream_and_its_packages_are_looked_up_on_it():
    from test_research_packages import RHEL94_RPM, Recorded

    from aisec.core.osv import OsvClient

    runner = Answers("hardened", os=RHEL94, dnf_repos=EUS_REPOS, rpm_packages=RHEL94_RPM, dpkg_packages="", apk_packages="")
    inv = HostRecon(runner, "db-1").collect()
    assert inv["os"] == {"id": "rhel", "version": "9.4", "name": "Red Hat Enterprise Linux 9.4 (Plow)", "stream": "eus"}
    assert COMMANDS["dnf_repos"] in runner.commands
    # the stream is kept, the names of the repositories are not (a Satellite names them after the organization)
    assert "rhel-9-for" not in json.dumps(inv) and "codeready" not in json.dumps(inv)
    # no option: the extended stream of the host's own minor release is read
    session = Recorded()
    findings, summary = packages.host_findings(inv, OsvClient(session=session))
    assert summary["ecosystem"] == "Red Hat:rhel_eus:9.4" and summary["to_update"] > 0
    assert {q["package"]["ecosystem"].split("::")[0] for q in session.queries} == {"Red Hat:rhel_eus:9.4"}
    assert all("extended support stream declared for this host (eus, release 9.4)" in f.description
               for f in findings if f.rule_id == "host-package-vulnerable")

    # the standard repositories: nothing is added, and the findings say the standard stream was read
    standard = "[rhel-9-for-x86_64-baseos-rpms]\nenabled = 1\n[rhel-9-for-x86_64-appstream-rpms]\nenabled = 1\n"
    inv = HostRecon(Answers("hardened", os=RHEL94, dnf_repos=standard, rpm_packages=RHEL94_RPM, dpkg_packages="",
                            apk_packages=""), "db-1").collect()
    assert "stream" not in inv["os"] and "streams_enabled" not in inv["os"]
    findings, summary = packages.host_findings(inv, OsvClient(session=Recorded()))
    assert summary["ecosystem"] == "Red Hat:enterprise_linux:9" and "streams_enabled" not in summary
    assert any("read for the standard stream of the release" in f.description for f in findings)

    # both kinds enabled together: not decided. The standard stream is read, and the summary says what is enabled
    both = EUS_REPOS.replace("[rhel-9-for-x86_64-baseos-rpms]\nenabled = 0", "[rhel-9-for-x86_64-baseos-rpms]\nenabled = 1")
    inv = HostRecon(Answers("hardened", os=RHEL94, dnf_repos=both, rpm_packages=RHEL94_RPM, dpkg_packages="",
                            apk_packages=""), "db-1").collect()
    assert inv["os"]["streams_enabled"] == ["eus", "standard"] and "stream" not in inv["os"]
    _, summary = packages.host_findings(inv, OsvClient(session=Recorded()))
    assert summary["ecosystem"] == "Red Hat:enterprise_linux:9" and summary["streams_enabled"] == ["eus", "standard"]

    # a stream the advisories are not filed under by name (e6s): said, not read as another one
    e6s = "[rhel-9-for-x86_64-baseos-e6s-rpms]\nenabled = 1\n"
    inv = HostRecon(Answers("hardened", os=RHEL94, dnf_repos=e6s, rpm_packages=RHEL94_RPM, dpkg_packages="",
                            apk_packages=""), "db-1").collect()
    found, summary = packages.host_findings(inv, OsvClient(session=Recorded()))
    assert inv["os"]["stream"] == "e6s" and found == [] and summary["ecosystem"] is None
    assert summary["reason"].startswith("the stream declared for this host (e6s) is not one Red Hat's advisories are filed under")

    # another distribution: its repositories are not read into the inventory at all
    inv = HostRecon(Answers("hardened", dnf_repos=EUS_REPOS), "web-1").collect()
    assert "stream" not in inv["os"] and inv["os"]["id"] != "rhel"



def test_ubuntu_pro_is_read_from_canonicals_client_and_nothing_of_the_subscription_is_kept():
    """#297: the two calls of the Pro client that need neither root nor the network."""
    from aisec.collectors.host.linux import parse_ubuntu_pro

    assert COMMANDS["ubuntu_pro"] == ("pro api u.pro.status.is_attached.v1 2>/dev/null; echo; "
                                      "pro api u.pro.status.enabled_services.v1 2>/dev/null")
    # what the client really prints on a host with no subscription (Ubuntu 24.04, client 38)
    unattached = (FIX / "ubuntu-pro-unattached.txt").read_text()
    assert '"is_attached": false' in unattached and '"type": "EnabledServices"' in unattached
    assert parse_ubuntu_pro(unattached) == {"attached": False, "contract_valid": False, "services": []}
    # attached: the result fields of Canonical's API reference. Only the two security services are kept, and
    # nothing of the contract (its status, the days left)
    attached = parse_ubuntu_pro((FIX / "ubuntu-pro-attached.txt").read_text())
    assert attached == {"attached": True, "contract_valid": True, "services": ["esm-infra", "esm-apps"]}
    # the client is not installed, answers an error, or only the first call answered
    assert parse_ubuntu_pro("") is None and parse_ubuntu_pro("\n\n") is None and parse_ubuntu_pro("pro: command not found") is None
    assert parse_ubuntu_pro('{"result": "failure", "data": {"type": "IsAttached", "attributes": {"is_attached": true}}}') is None
    assert parse_ubuntu_pro(unattached.splitlines()[0]) == {"attached": False, "contract_valid": False, "services": None}
    # in the inventory: only for an Ubuntu host whose client answered
    runner = FixtureRunner("weak")
    inv = HostRecon(runner, "web-1").collect()
    assert COMMANDS["ubuntu_pro"] in runner.commands and "ubuntu_pro" not in inv["os"]


def test_the_module_stream_of_each_package_is_read_from_rpm():
    """rpm records, for a package built for a module, the module and stream it was built for: the fixtures are
    rpm's own answers on Oracle's Node.js 20 image for Oracle Linux 8 (its rpm 4.14.3 knows the tag)."""
    assert parse_rpm_modules("nodejs\tnodejs:20:8100020240826075257:e155f54d\nbash\t(none)\n\nbroken\nx\t:20:1:a\ny\tphp\n") == {
        "nodejs": "nodejs:20"}
    packages_, labels = (FIX / "ol-8.10-nodejs20-rpm_packages.txt").read_text(), (FIX / "ol-8.10-nodejs20-rpm_modules.txt").read_text()
    oracle = (FIX / "ol-8.10-os-release.txt").read_text()
    # a label for a package that is not installed is not kept
    runner = Answers("hardened", os=oracle, rpm_packages=packages_, rpm_modules=labels + "ghost\tphp:8.2:1:a\n",
                     dpkg_packages="", apk_packages="")
    inv = HostRecon(runner, "web-1").collect()
    assert (inv["os"]["id"], inv["os"]["version"]) == ("ol", "8.10")
    assert inv["packages"]["modules"] == {"nodejs": "nodejs:20", "nodejs-docs": "nodejs:20",
                                          "nodejs-full-i18n": "nodejs:20", "npm": "nodejs:20"}
    # one more query of rpm, which only reads: the names and that label, no other field
    assert COMMANDS["rpm_modules"] in runner.commands
    assert COMMANDS["rpm_modules"] == "rpm -qa --qf '%{NAME}\\t%{MODULARITYLABEL}\\n' 2>/dev/null | grep -v '(none)$'"
    # an rpm that does not know the tag answers nothing there: the package list is unchanged, without streams
    quiet = HostRecon(Answers("hardened", os=oracle, rpm_packages=packages_, rpm_modules="", dpkg_packages="",
                              apk_packages=""), "web-1").collect()
    assert "modules" not in quiet["packages"] and quiet["packages"]["sources"] == inv["packages"]["sources"]


# ---------------------------------------------------------------- a host that does not answer over ssh (#359)
def test_a_host_that_does_not_answer_is_said_in_a_line(tmp_path, monkeypatch, capsys):
    from aisec.cli import main

    def refused(self, command):
        raise ConnectionError(f"ssh to {self.host}:{self.port} failed: ssh: connect to host {self.host} port {self.port}: "
                              "Connection refused")

    monkeypatch.setattr(SshRunner, "run", refused)
    out = tmp_path / "host.json"
    assert main(["recon", "host", "--target", "ssh://lab@127.0.0.1:2222", "--name", "gone", "--out", str(out)]) == 2
    printed = capsys.readouterr()
    assert printed.err.strip() == ("nothing was read: ssh to 127.0.0.1:2222 failed: ssh: connect to host 127.0.0.1 port "
                                   "2222: Connection refused")
    assert not out.exists() and "finding(s)" not in printed.out


@pytest.mark.skipif(not shutil.which("ssh"), reason="needs an ssh client")
def test_the_real_ssh_client_on_a_port_where_nothing_listens(tmp_path, capsys):
    """Measured with OpenSSH 9.6: ssh exits 255, which the runner turns into an error. As a scheduled collector
    that is a failed run; the command said it with a traceback and exit code 1."""

    from aisec.cli import main

    with closed_port() as port:
        with pytest.raises(ConnectionError, match=f"ssh to 127.0.0.1:{port} failed"):
            SshRunner(f"ssh://lab@127.0.0.1:{port}").run("uname -r")
        assert main(["recon", "host", "--target", f"ssh://lab@127.0.0.1:{port}", "--out", str(tmp_path / "h.json")]) == 2
        assert f"nothing was read: ssh to 127.0.0.1:{port} failed" in capsys.readouterr().err


# ---------------------------------------------------------------- a host that answers no command (#442)
def test_a_host_that_answers_no_command_was_not_read(tmp_path, capsys, monkeypatch):
    """Reproduced first: against a host that answers every command with an error, `aisec recon host` printed
    "1 finding(s)" ("No scheduled backup found") and exited 0, with an inventory of nothing. It was not read."""
    from aisec.cli import main

    sent = []

    def refuses(self, command):
        sent.append(command)
        return 1, ""

    monkeypatch.setattr(SshRunner, "run", refuses)
    out = tmp_path / "inv.json"
    assert main(["recon", "host", "--target", "ssh://wens@127.0.0.1:2222", "--name", "appliance", "--out", str(out)]) == 2
    printed = capsys.readouterr()
    assert printed.out == "" and not out.exists()
    assert printed.err.startswith("nothing was read: appliance answered neither `cat /etc/os-release` nor `uname -r`")
    # asked what it is, then the two commands any Linux host answers, and nothing more
    assert sent == [ASK_WINDOWS, COMMANDS["os"], COMMANDS["kernel"]]


def test_a_host_that_answers_one_of_the_two_is_read_to_the_end():
    """A minimal system without /etc/os-release still answers `uname -r`: it is read, as before."""
    fixture = FixtureRunner("weak")

    class NoOsRelease:
        def run(self, command):
            return (1, "") if command == COMMANDS["os"] else fixture.run(command)

    inv = HostRecon(NoOsRelease(), "minimal").collect()
    assert inv["kernel"] and set(COMMANDS.values()) <= set(fixture.commands) | {COMMANDS["os"]}

# What `ip -o addr show` and `ss -H -tuln` print on a host with a VPN interface (the format of iproute2; the lines of
# a real machine are read by the CI job "Private interfaces declared on a Linux host", #592).
IP_ADDR = """\
1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever preferred_lft forever
1: lo    inet6 ::1/128 scope host noprefixroute \\       valid_lft forever preferred_lft forever
2: eth0    inet 10.0.0.2/24 metric 100 brd 10.0.0.255 scope global dynamic eth0\\       valid_lft 85789sec preferred_lft 85789sec
2: eth0    inet6 fe80::1/64 scope link \\       valid_lft forever preferred_lft forever
3: wg0    inet 100.64.0.7/32 scope global wg0\\       valid_lft forever preferred_lft forever
4: veth1@if5    inet 172.16.0.1/30 scope global veth1\\       valid_lft forever preferred_lft forever
"""
SS = """\
udp   UNCONN 0      0      127.0.0.53%lo:53         0.0.0.0:*
tcp   LISTEN 0      4096   127.0.0.53%lo:53         0.0.0.0:*
tcp   LISTEN 0      128          0.0.0.0:22         0.0.0.0:*
tcp   LISTEN 0      511       100.64.0.7:5432       0.0.0.0:*
tcp   LISTEN 0      511         10.0.0.2:6379       0.0.0.0:*
tcp   LISTEN 0      511          0.0.0.0:9200       0.0.0.0:*
tcp   LISTEN 0      128    [fe80::1]%eth0:8080         [::]:*
tcp   LISTEN 0      128             [::]:22            [::]:*
"""


def _exposed(private=(), interfaces=IP_ADDR, listening=SS):
    from aisec.collectors.host.linux import parse_interfaces, parse_listening

    inv = {"format": host.FORMAT, "host": "vpn-host", "listening": parse_listening(listening),
           "interfaces": parse_interfaces(interfaces), "private_interfaces": list(private)}
    # by rule and place, for the rules of this part: {("host-sensitive-port-public", "port 9200"): finding, ...}
    return {(f.rule_id, f.location): f for f in host.parse(inv)
            if f.rule_id.startswith(("host-sensitive-port", "host-private-interface", "not-tested:linux-interfaces"))}, inv


def test_the_interfaces_of_a_host_and_the_device_of_a_socket_are_read():
    """#592."""
    from aisec.collectors.host.linux import parse_interfaces, parse_listening

    assert parse_interfaces(IP_ADDR) == [
        {"name": "lo", "addresses": ["127.0.0.1", "::1"]}, {"name": "eth0", "addresses": ["10.0.0.2", "fe80::1"]},
        {"name": "wg0", "addresses": ["100.64.0.7"]}, {"name": "veth1", "addresses": ["172.16.0.1"]}]
    assert parse_interfaces("") is None and parse_interfaces("sh: ip: not found\n") is None   # not a host without any
    socks = parse_listening(SS)
    assert socks[0] == {"proto": "udp", "address": "127.0.0.53", "port": 53, "interface": "lo"}
    assert {"proto": "tcp", "address": "fe80::1", "port": 8080, "interface": "eth0"} in socks    # no bracket left
    assert {"proto": "tcp", "address": "100.64.0.7", "port": 5432} in socks


def test_an_address_of_the_shared_space_is_not_a_public_address():
    """#592. 100.64.0.0/10 (RFC 6598) is what carrier NAT and mesh VPNs use: before, PostgreSQL bound to such an
    address was reported as listening on a public address."""
    assert host_access.public_address("100.64.0.7") is False and host_access.public_address(str(host_access.SHARED.broadcast_address)) is False
    assert host_access.public_address(str(host_access.SHARED.broadcast_address + 1)) is True     # the first address after the range
    assert host_access.public_address("0.0.0.0") is True
    found, _ = _exposed()
    assert set(found) == {("host-sensitive-port-public", "port 9200")}


def test_a_sensitive_service_outside_the_declared_private_interfaces_is_reported():
    """#592. Declared: wg0. PostgreSQL on it says nothing; Redis on the address of eth0 is reported one level lower
    than a public one; Elasticsearch on every interface stays public."""
    found, inv = _exposed(private=["wg0"])
    undeclared = "host-sensitive-port-undeclared-interface"
    assert set(found) == {("host-sensitive-port-public", "port 9200"), (undeclared, "port 6379 on eth0"),
                          (undeclared, "port 8080 on eth0")}
    redis = found[undeclared, "port 6379 on eth0"]
    assert redis.severity.label == "medium" and redis.title == "Redis listens on eth0, which was not declared private (port 6379)"
    assert "bound to 10.0.0.2 on eth0" in redis.description and "are: lo, wg0" in redis.description and not redis.public
    assert found[undeclared, "port 8080 on eth0"].severity.label == "low"          # medium when public
    assert found["host-sensitive-port-public", "port 9200"].severity.label == "high"
    verdicts = {s["port"]: host_access.socket_reach(inv)(s) for s in inv["listening"] if s["proto"] == "tcp" and s["address"] != "::"}
    assert verdicts[5432] == ("private", "wg0") and verdicts[6379] == ("undeclared", "eth0")
    assert verdicts[9200] == ("public", "") and verdicts[53] == ("private", "lo")
    assert verdicts[8080] == ("undeclared", "eth0")       # a link-local address, on the device ss names
    # a pattern does the same, and the interface of a container (veth1@if5) is known by its own name
    assert set(_exposed(private=["wg*"])[0]) == set(found)


def test_every_interface_declared_private_leaves_nothing_public_and_a_name_on_no_host_is_said():
    """#592."""
    found, _ = _exposed(private=["eth0", "wg0", "veth*"])
    assert found == {}                                    # even what listens on every interface
    found, _ = _exposed(private=["wg0", "tailscale0"])
    missing = found["host-private-interface-not-found", ""]
    assert missing.severity.label == "low" and "tailscale0" in missing.title and "wg0" not in missing.title
    assert "lo, eth0, wg0, veth1" in missing.description


def test_interfaces_that_could_not_be_listed_are_said_and_the_declaration_is_not_applied():
    """#592. No `ip` program on the host: the addresses are judged by their range alone, and the report says so."""
    found, _ = _exposed(private=["wg0"], interfaces="")
    # PostgreSQL on 100.64.0.7 and Redis on 10.0.0.2 are private by their range, as without a declaration; the one
    # socket ss names the device of (eth0) is still known to be outside the declared interfaces
    assert set(found) == {("host-sensitive-port-public", "port 9200"), ("not-tested:linux-interfaces", ""),
                          ("host-sensitive-port-undeclared-interface", "port 8080 on eth0")}
    said = found["not-tested:linux-interfaces", ""]
    assert said.severity.label == "info" and "were not applied" in said.description and "not-tested" in said.tags
    assert ("not-tested:linux-interfaces", "") not in _exposed(interfaces="")[0]    # nothing declared: nothing to say


def test_the_declaration_goes_from_the_configuration_and_the_command_line_to_the_inventory():
    """#592."""
    import argparse

    from aisec.collectors import base
    from aisec.commands import recon

    base.check({"kind": "recon-host", "target": "ssh://ops@127.0.0.1", "private_interfaces": ["wg0", "tailscale*"]})
    inv = HostRecon(FixtureRunner("weak"), "weak", private_interfaces=["wg0", " tailscale* ", "wg0", ""]).collect()
    assert inv["private_interfaces"] == ["tailscale*", "wg0"] and inv["interfaces"] is None
    assert HostRecon(FixtureRunner("weak"), "weak").collect()["private_interfaces"] == []
    parser = argparse.ArgumentParser()
    recon.register(parser.add_subparsers(dest="cmd"))
    args = parser.parse_args(["recon", "host", "--local", "--private-interface", "wg0", "--private-interface", "tailscale*"])
    assert args.private_interface == ["wg0", "tailscale*"]


# --- a finding says what was seen of a port, and of sshd (#663, #664) ------------------------------------------
def _host_findings(listening, sshd=None) -> dict:
    inv = {"format": host.FORMAT, "host": "field-1", "os": {"id": "debian", "version_id": "13"}, "listening": listening}
    if sshd is not None:
        inv["sshd"] = sshd
    return {f.rule_id: f for f in host.parse(inv)}


def _socket(port: int, address: str = "0.0.0.0", **more) -> dict:
    return {"proto": "tcp", "address": address, "port": port, **more}


def test_the_program_that_holds_a_socket_is_read_when_the_account_may_see_it():
    text = ('tcp LISTEN 0 4096 0.0.0.0:2375 0.0.0.0:* users:(("python3",pid=4242,fd=3))\n'
            "tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n"
            'tcp LISTEN 0 244 [::]:5432 [::]:* users:(("postgres",pid=9,fd=7),("postgres",pid=8,fd=7))\n'
            'udp UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:* users:(("systemd-resolve",pid=1,fd=13))')
    assert parse_listening(text) == [
        {"proto": "tcp", "address": "0.0.0.0", "port": 2375, "process": "python3"},
        {"proto": "tcp", "address": "0.0.0.0", "port": 22},          # another user's program: not shown without root
        {"proto": "tcp", "address": "::", "port": 5432, "process": "postgres"},
        {"proto": "udp", "address": "127.0.0.53", "port": 53, "interface": "lo", "process": "systemd-resolve"}]
    assert COMMANDS["listening"] == "ss -H -tulnp"


@pytest.mark.parametrize("program,title,severity,said", [
    # found in a field test: something else on 2375, on a host with no Docker daemon, read as a critical Docker API
    (None, "Port 2375 listens on a public address (usually: Docker API (no TLS))", "critical",
     "Which program holds it was not read"),
    ("python3", "Port 2375 listens on a public address, held by `python3` (usually: Docker API (no TLS))", "medium",
     "not the one this port is known for"),
    ("dockerd", "Docker API (no TLS) listens on a public address (port 2375)", "critical",
     "The program that holds it is `dockerd`."),
    # systemd holds a socket and starts the service on the first connection: the service behind is not its name
    ("systemd", "Port 2375 listens on a public address (usually: Docker API (no TLS))", "critical",
     "holds ports for other programs"),
])
def test_a_port_is_named_as_a_service_only_when_its_program_was_seen(program, title, severity, said):
    found = _host_findings([_socket(2375, **({"process": program} if program else {}))])["host-sensitive-port-public"]
    assert (found.title, found.severity.label) == (title, severity) and said in found.description


def test_a_published_container_port_and_a_port_with_no_known_program_keep_their_severity():
    found = _host_findings([_socket(5432, process="docker-proxy")])["host-sensitive-port-public"]
    assert (found.title, found.severity.label) == ("Port 5432 listens on a public address (usually: PostgreSQL)", "high")
    found = _host_findings([_socket(9200, process="java")])["host-sensitive-port-public"]      # no program is its own
    assert (found.title, found.severity.label) == ("Port 9200 listens on a public address (usually: Elasticsearch)", "high")
    assert "The program that holds it is `java`." in found.description


@pytest.mark.parametrize("listening,sshd,title,severity", [
    ([_socket(22)], {}, "SSH accepts passwords", "critical"),
    ([_socket(22, "127.0.0.1")], {}, "SSH accepts passwords", "high"),
    # found in a field test: the setting read in sshd_config, nothing on port 22
    ([_socket(631, "127.0.0.1")], {}, "SSH accepts passwords (sshd is not listening)", "low"),
    ([_socket(22)], {"port": "2222"}, "SSH accepts passwords (sshd is not listening)", "low"),
    ([_socket(2222)], {"port": "2222"}, "SSH accepts passwords", "critical"),
    (None, {}, "SSH accepts passwords", "high"),              # the sockets were not read: nothing says it sleeps
])
def test_a_setting_of_sshd_is_weighed_by_whether_sshd_listens(listening, sshd, title, severity):
    found = _host_findings(listening, sshd)["host-ssh-password-auth"]
    assert (found.title, found.severity.label) == (title, severity)
    assert ("Nothing listens on port" in found.description) is title.endswith("(sshd is not listening)")


def test_every_finding_read_from_the_configuration_of_sshd_follows():
    sshd = {"permitrootlogin": "yes", "permitemptypasswords": "yes"}
    asleep = _host_findings([_socket(631, "127.0.0.1")], sshd)
    assert {r: f.severity.label for r, f in asleep.items() if r.startswith("host-ssh-")} == {
        "host-ssh-password-auth": "low", "host-ssh-root-login": "low", "host-ssh-empty-passwords": "low"}
    awake = _host_findings([_socket(22)], sshd)
    assert {r: f.severity.label for r, f in awake.items() if r.startswith("host-ssh-")} == {
        "host-ssh-password-auth": "critical", "host-ssh-root-login": "high", "host-ssh-empty-passwords": "critical"}


# --- a port no program is named for, although the inventory ran as root (#663) --------------------------------------
def test_a_port_no_program_is_named_for_as_root_is_not_told_to_run_ss_as_root():
    """Found in a field test on a real machine: port 2375 in LISTEN, and `sudo ss -tlnp` named no program for it
    either, while the finding advised to run `ss` as root. Reproduced: a listener, and `ss -tulnp` run as root from
    another PID namespace, gives the line of this test."""
    assert parse_listening("tcp LISTEN 0 1 0.0.0.0:2375 0.0.0.0:*") == [{"proto": "tcp", "address": "0.0.0.0", "port": 2375}]

    def said(uid):
        inv = {"format": host.FORMAT, "host": "field-1", "os": {"id": "debian", "version_id": "13"},
               "listening": [_socket(2375)], **({} if uid is None else {"uid": uid})}
        return {f.rule_id: f for f in host.parse(inv)}["host-sensitive-port-public"]

    root = said(0)
    assert root.title == "Port 2375 listens on a public address (usually: Docker API (no TLS))"
    assert root.severity.label == "critical"        # in a container on the network of its host, the daemon is what is not seen
    assert "No program is named for it, although `ss` ran as root" in root.description
    assert "another PID namespace" in root.description and "sudo ss" not in root.description
    for uid in (1000, None):                        # an account that does not see the programs of others, or not known
        other = said(uid)
        assert other.severity.label == "critical" and "although `ss` ran as root" not in other.description
        assert "`sudo ss -tlnp` names it, unless no process this host sees holds it" in other.description
    # as root with the program seen, nothing changes
    seen = {f.rule_id: f for f in host.parse({"format": host.FORMAT, "host": "h", "os": {"id": "debian"}, "uid": 0,
                                               "listening": [_socket(2375, process="dockerd")]})}
    assert seen["host-sensitive-port-public"].title == "Docker API (no TLS) listens on a public address (port 2375)"


# ---------------------------------------------------------------- the host's own firewall (#413)
# Each ruleset as `nft list ruleset` prints it once loaded (nftables 1.0.9 and iptables-nft, in a network namespace).
DOCKER_RULES = """table ip filter {
	chain FORWARD {
		type filter hook forward priority filter; policy drop;
		counter packets 0 bytes 0 jump DOCKER
	}

	chain DOCKER {
		ip daddr 172.17.0.2 tcp dport 80 counter packets 0 bytes 0 accept
	}
}
"""
RULESETS = {
    "docker": (DOCKER_RULES, False, 0),
    "debian-default": ("""table inet filter {
	chain input {
		type filter hook input priority filter; policy accept;
	}

	chain forward {
		type filter hook forward priority filter; policy accept;
	}
}
""", False, 0),
    "policy-drop": ("""table ip filter {
	chain INPUT {
		type filter hook input priority filter; policy drop;
		tcp dport 22 counter packets 0 bytes 0 accept
	}
}
""", True, 1),
    "last-rule-drops": ("""table inet filter {
	chain input {
		type filter hook input priority filter; policy accept;
		ct state established,related accept
		iif "lo" accept
		tcp dport { 22, 443 } accept
		counter packets 0 bytes 0 drop comment "the rest"
	}
}
""", True, 4),
    "in-a-chain-it-goes-through": ("""table ip filter {
	chain FW {
		tcp dport 443 counter packets 0 bytes 0 accept
		counter packets 0 bytes 0 drop
	}

	chain INPUT {
		type filter hook input priority filter; policy accept;
		counter packets 0 bytes 0 jump FW
	}
}
""", True, 1),
    "firewalld": ("""table inet firewalld {
	chain filter_IN_public {
		tcp dport 22 accept
	}

	chain filter_INPUT_ZONES {
		goto filter_IN_public
	}

	chain filter_INPUT {
		type filter hook input priority filter + 10; policy accept;
		ct state { established, related } accept
		iifname "lo" accept
		ct state invalid drop
		jump filter_INPUT_ZONES
		reject with icmpx admin-prohibited
	}
}
""", True, 5),
    "fail2ban": ("""table ip filter {
	chain f2b-sshd {
		ip saddr 198.51.100.7 counter packets 0 bytes 0 reject
		counter packets 0 bytes 0 return
	}

	chain INPUT {
		type filter hook input priority filter; policy accept;
		tcp dport 22 counter packets 0 bytes 0 jump f2b-sshd
	}
}
""", False, 1),
}


@pytest.mark.parametrize("name", RULESETS)
def test_what_a_ruleset_does_with_what_comes_to_the_host(name):
    from aisec.collectors.host.linux import parse_nft

    text, drops, rules = RULESETS[name]
    read = parse_nft(text)
    assert (read["readable"], read["input_drop"], read["input_rules"]) == (True, drops, rules)


def test_a_chain_that_jumps_to_itself_ends():
    from aisec.collectors.host.linux import parse_nft

    loop = RULESETS["in-a-chain-it-goes-through"][0].replace("counter packets 0 bytes 0 drop", "jump FW")
    assert parse_nft(loop)["input_drop"] is False
    assert parse_nft("")["readable"] and not parse_nft("Operation not permitted (you must be root)")["readable"]


@pytest.mark.parametrize("services, ufw, rules, words", [
    # Ubuntu as shipped: ufw's service is active, and the firewall is not enabled
    ("ufw active", "no", "", "ufw is installed and not enabled (ENABLED=no in /etc/ufw/ufw.conf)"),
    ("ufw active", "no", "Operation not permitted", "not readable without root"),
    # the same with Docker, whose chains are about its containers
    ("ufw active", "no", DOCKER_RULES, "about what the host forwards"),
    # Debian's nftables service loads chains with no rule
    ("nftables active", "", RULESETS["debian-default"][0], "No nftables / ufw / firewalld service is active"),
    ("ufw active", "yes", "", None), ("ufw active", "yes", "Operation not permitted", None),
    ("ufw active", "", "", None),                       # its file was not read: the service is all there is
    ("firewalld active", "", RULESETS["firewalld"][0], None),
    ("nftables active", "", "Operation not permitted", None),
    ("nftables inactive", "", RULESETS["policy-drop"][0], None),
    ("nftables inactive", "", RULESETS["fail2ban"][0], None),
])
def test_when_a_host_has_no_firewall(services, ufw, rules, words):
    from aisec.collectors.host.linux import firewall_states, parse_nft

    inv = {"format": "aisec-host-inventory", "host": "web", "os": {"id": "ubuntu"}, "uid": 0,
           "listening": [{"proto": "tcp", "address": "0.0.0.0", "port": 443, "process": "nginx"}],
           "firewall": {"services": firewall_states(services + "\n", ufw + "\n"), "nft": parse_nft(rules)}}
    found = [f.description for f in host.parse(inv) if f.rule_id == "host-no-firewall"]
    assert (words in found[0]) if words else not found


def test_an_inventory_written_before_the_rules_were_read_is_judged_as_before():
    old = {"format": "aisec-host-inventory", "host": "web", "os": {"id": "ubuntu"}, "uid": 0,
           "listening": [{"proto": "tcp", "address": "0.0.0.0", "port": 443, "process": "nginx"}],
           "firewall": {"services": {"ufw": "active"}, "nft": {"readable": True, "chains": 0, "drop_policy": False}}}
    assert "host-no-firewall" not in {f.rule_id for f in host.parse(old)}

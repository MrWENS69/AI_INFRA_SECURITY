"""Findings from a Linux host inventory (``aisec recon host``, format ``aisec-host-inventory``).

Each check reads facts collected by aisec.collectors.host.linux; an unknown fact (command not available, file not
readable without root) produces no finding rather than a guess.
"""
from __future__ import annotations

import fnmatch
import ipaddress
import re

from aisec.ai import workloads as ai_workloads
from aisec.core.models import Finding, Severity
from aisec.ingest import host_linux, host_windows

FORMAT = "aisec-host-inventory"
SENSITIVE_PORTS = {  # port -> (service, severity) when reachable from outside
    2375: ("Docker API (no TLS)", Severity.CRITICAL), 2376: ("Docker API", Severity.HIGH),
    3306: ("MySQL / MariaDB", Severity.HIGH), 5432: ("PostgreSQL", Severity.HIGH), 6379: ("Redis", Severity.HIGH),
    27017: ("MongoDB", Severity.HIGH), 9200: ("Elasticsearch", Severity.HIGH), 11211: ("Memcached", Severity.HIGH),
    5984: ("CouchDB", Severity.HIGH), 2379: ("etcd", Severity.CRITICAL), 10250: ("kubelet", Severity.HIGH),
    8200: ("Vault / OpenBao API (secret store)", Severity.HIGH),
    8080: ("HTTP admin / app port", Severity.MEDIUM), 9000: ("admin UI (Portainer, PHP-FPM...)", Severity.HIGH),
    9090: ("Prometheus / Cockpit", Severity.MEDIUM), 3000: ("Grafana / Node app", Severity.MEDIUM),
    10000: ("Webmin", Severity.HIGH), 8000: ("app server / vLLM / Chroma", Severity.MEDIUM), 5000: ("app server", Severity.MEDIUM),
    9100: ("node exporter", Severity.MEDIUM), 8081: ("HTTP admin / app port", Severity.MEDIUM),
    # AI: model servers run, pull and delete models for anyone; vector databases hold the RAG corpus
    11434: ("Ollama API", Severity.HIGH), 1234: ("LM Studio API", Severity.HIGH),
    7860: ("Gradio app", Severity.MEDIUM), 8501: ("Streamlit app", Severity.MEDIUM),
    6333: ("Qdrant (vector database)", Severity.HIGH), 6334: ("Qdrant gRPC (vector database)", Severity.HIGH),
    19530: ("Milvus (vector database)", Severity.HIGH),
}
EXPECTED_PUBLIC = {22, 80, 443}
# The program a port of the table above is named after, where its name is not in doubt. A socket says a port and an
# address; the service is only known when the program that holds it is. A field test on a real machine reported a
# critical "Docker API" on a host with no Docker daemon: something else listened on 2375 (#663).
USUAL_PROGRAMS = {
    2375: {"dockerd"}, 2376: {"dockerd"}, 3306: {"mysqld", "mariadbd"}, 5432: {"postgres"},
    6379: {"redis-server", "valkey-server", "keydb-server"}, 27017: {"mongod"}, 11211: {"memcached"},
    2379: {"etcd"}, 10250: {"kubelet"}, 8200: {"vault", "bao"}, 11434: {"ollama"}, 6333: {"qdrant"}, 6334: {"qdrant"},
    19530: {"milvus"},
}
# Programs that hold a port for another one (a container's published port, a socket systemd starts a service on, a
# forwarded or proxied port): the service behind them is not known from their name.
HOLDS_FOR_ANOTHER = {"docker-proxy", "rootlessport", "pasta", "slirp4netns", "systemd", "socat", "sshd", "ssh",
                     "haproxy", "nginx", "envoy", "xinetd", "inetd", "kube-proxy",
                     # on Windows (#670): `System` is the kernel, which listens for every web service registered
                     # with HTTP.sys and for the SMB server; `svchost` hosts the services of Windows, the port
                     # proxy of `netsh interface portproxy` among them. Both were read on real machines.
                     "system", "svchost"}


# `ss -p` finds the program of a socket by reading /proc. Run as root it still names none for a socket the kernel
# itself holds, and for one held by a process it cannot see: another PID namespace, as when aisec runs in a
# container that shares the network of its host. A field test met a port in LISTEN that `sudo ss -tlnp` named no
# program for, while the finding advised to run `ss` as root (#663). The severity is not lowered for it: in
# that container the daemon of the host is exactly what is not seen.
ROOT_SEES_NONE = ("No program is named for it, although `ss` ran as root: it is a socket the kernel itself holds, or "
                  "one held by a process this run cannot see (another PID namespace, as when aisec runs in a "
                  "container that shares the network of its host).")


def port_claim(port: int, name: str, severity: Severity, programs: set[str],
               unread: str = "the account the inventory ran as does not see the programs of other users; "
                             "`sudo ss -tlnp` names it, unless no process this host sees holds it",
               nobody: str = "") -> tuple[str, Severity, str]:
    """(title, severity, what is known of the program) for a sensitive port that is open to the outside: what was
    seen, and no more. The service is named as a fact when its own program holds the socket; a port held by another
    program is not that service, and no longer carries its severity; a port whose program was not read is the port,
    with the service it usually is."""
    usual, seen = USUAL_PROGRAMS.get(port, set()), ", ".join(f"`{p}`" for p in sorted(programs))
    if usual & programs:
        return f"{name} listens on a public address (port {port})", severity, f"The program that holds it is {seen}."
    if usual and programs and not programs & HOLDS_FOR_ANOTHER:
        lower = severity if severity.value <= Severity.MEDIUM.value else Severity.MEDIUM
        return (f"Port {port} listens on a public address, held by {seen} (usually: {name})", lower,
                f"The program that holds it is {seen}, not the one this port is known for ({name}): what it serves "
                "there is for you to say.")
    if programs:
        said = (f"The program that holds it is {seen}, which holds ports for other programs: what answers behind it "
                "was not read.") if programs & HOLDS_FOR_ANOTHER else f"The program that holds it is {seen}."
    else:
        said = nobody or f"Which program holds it was not read ({unread})."
    return f"Port {port} listens on a public address (usually: {name})", severity, said
ADMIN_WORDS = re.compile(r"(?:^|[/._-])(admin|phpmyadmin|pma|adminer|grafana|portainer|kibana|prometheus|netdata|"
                         r"cockpit|webmin|dashboard|manager|traefik|pgadmin|rabbitmq|minio)(?:$|[/._-])", re.I)
WEAK_CIPHERS = re.compile(r"(?<![!-])\b(RC4|DES|3DES|MD5|NULL|EXPORT|aNULL|eNULL)\b")
ROOT_RUNTIMES = re.compile(r"^(node|nodejs|python\d*(\.\d+)?|java|ruby|php|gunicorn|uvicorn|dotnet|deno|bun|perl)$")


def detect(data) -> bool:
    return isinstance(data, dict) and data.get("format") == FORMAT


WILDCARD = ("0.0.0.0", "::", "*")
# RFC 6598, the shared address space of carrier NAT, which mesh VPNs use too: not routed on the internet. Python's
# is_private leaves it out on purpose, so it is named here
SHARED = ipaddress.ip_network("100.64.0.0/10")
LOWER = {Severity.CRITICAL: Severity.HIGH, Severity.HIGH: Severity.MEDIUM, Severity.MEDIUM: Severity.LOW}


def _public(address: str) -> bool:
    if address in WILDCARD:
        return True
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    return not (ip.is_loopback or ip.is_private or ip.is_link_local or (ip.version == 4 and ip in SHARED))


def reach(inv: dict):
    """How each listening socket of a Linux host is reached, given the interfaces its owner declared private (#592).
    Returns ``judge(socket) -> (verdict, interface)`` with verdict ``private``, ``public`` or ``undeclared`` (an
    address of a private range, on an interface that was not declared private). Without a declaration a socket is
    judged by its address alone, as before."""
    declared = [str(p) for p in inv.get("private_interfaces") or []]
    interfaces = inv.get("interfaces") or []
    owner = {address: i["name"] for i in interfaces for address in i.get("addresses") or []}

    def private(name: str) -> bool:
        return name == "lo" or any(fnmatch.fnmatchcase(name, pattern) for pattern in declared)

    def judge(sock: dict) -> tuple[str, str]:
        address = sock["address"]
        name = sock.get("interface") or owner.get(address, "")
        if not declared:
            return ("public" if _public(address) else "private"), name
        if address in WILDCARD:    # every interface of the host: private only when each of them was declared so
            return ("private" if interfaces and all(private(i["name"]) for i in interfaces) else "public"), ""
        if name and private(name):
            return "private", name
        if _public(address):
            return "public", name
        return ("undeclared" if name else "private"), name

    return judge


def _nginx_version_key(v: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", v)[:3])


def parse(inv: dict) -> list[Finding]:
    host = inv.get("host", "host")
    res = f"host {host}"
    out: list[Finding] = []

    def add(rule: str, sev: Severity, title: str, description: str, location: str = "", category: str = "network",
            public: bool = False, evidence: str = "") -> None:
        out.append(Finding(source="recon-host", rule_id=rule, title=title, severity=sev, resource=res,
                           location=location, category=category, description=description, cloud="",
                           public=public, evidence=evidence, tags=["host"]))

    if (inv.get("os") or {}).get("id") == "windows":
        # The rules below read what a Linux host shows (its firewall services, sshd, apt, timers...): on a Windows
        # inventory they find "no host firewall" on a host whose firewall is on. A Windows inventory has its own (#408).
        def not_tested(what: str, why: str) -> None:
            out.append(Finding(source="recon-host", rule_id=f"not-tested:windows-{what.replace('_', '-')}",
                               title=f"Windows host: {host_windows.WORDS.get(what, what)} not looked at",
                               severity=Severity.INFO,    # not a vulnerability: a check that did not run
                               resource=res, location="", category="host", description=why, cloud="",
                               tags=["host", "not-tested"]))

        host_windows.rules(inv, add, not_tested, _public, SENSITIVE_PORTS, port_claim)
        return out

    # network exposure
    listening = inv.get("listening") or []
    judge = reach(inv)
    verdicts = [(s, *judge(s)) for s in listening]
    public_ports = sorted({s["port"] for s, verdict, _ in verdicts if verdict == "public"})
    for port in public_ports:
        if port in SENSITIVE_PORTS:
            programs = {s["process"] for s, verdict, _ in verdicts
                        if verdict == "public" and s["port"] == port and s.get("process")}
            title, sev, held = port_claim(port, *SENSITIVE_PORTS[port], programs,
                                          nobody=ROOT_SEES_NONE if inv.get("uid") == 0 else "")
            add("host-sensitive-port-public", sev, title,
                f"Port {port} is bound to all interfaces or a public address. {held} Bind it to 127.0.0.1 or a "
                "private network, or filter it with the host firewall.", f"port {port}", public=True)
    declared = [str(p) for p in inv.get("private_interfaces") or []]
    if declared:
        said = ", ".join(["lo", *[p for p in declared if p != "lo"]])
        elsewhere = sorted({(s["port"], iface, s["address"]) for s, verdict, iface in verdicts
                            if verdict == "undeclared" and s["port"] in SENSITIVE_PORTS
                            and s["port"] not in public_ports})
        for port, iface, address in elsewhere:
            name, sev = SENSITIVE_PORTS[port]
            add("host-sensitive-port-undeclared-interface", LOWER.get(sev, sev),
                f"{name} listens on {iface}, which was not declared private (port {port})",
                f"Port {port} is bound to {address} on {iface}. The interfaces declared private for this host are: "
                f"{said}. The address is in a private range, so the internet does not reach it by itself, but "
                f"whoever is on that network does. Bind it to a declared interface or to 127.0.0.1, or declare "
                f"{iface} private if it is.", f"port {port} on {iface}")
        if inv.get("interfaces") is None:
            out.append(Finding(source="recon-host", rule_id="not-tested:linux-interfaces",
                               title="The interfaces of the host could not be listed",
                               severity=Severity.INFO,    # not a vulnerability: a check that did not run
                               resource=res, location="", category="host", cloud="", tags=["host", "not-tested"],
                               description="`ip -o addr show` gave no answer, so which interface each listening "
                               f"address belongs to is not known. The private interfaces declared ({said}) were "
                               "not applied, except to the sockets `ss` names the device of: the other listening "
                               "addresses were judged by their range alone."))
        else:
            names = [i["name"] for i in inv["interfaces"]]
            missing = [p for p in declared if not any(fnmatch.fnmatchcase(n, p) for n in names)]
            if missing:
                add("host-private-interface-not-found", Severity.LOW,
                    f"{len(missing)} declared private interface(s) not on the host: {', '.join(missing)}",
                    f"The host has {', '.join(names)}. A name that matches none of them is a typo in the "
                    "declaration, or a VPN that is down: what was meant to listen there is unreachable, or "
                    "listens somewhere else.", category="network")
    unexpected = [p for p in public_ports if p not in EXPECTED_PUBLIC and p not in SENSITIVE_PORTS]
    if unexpected:
        add("host-unexpected-public-ports", Severity.LOW, f"{len(unexpected)} other port(s) listen publicly",
            "Ports bound to all interfaces besides SSH and HTTP(S): " + ", ".join(map(str, unexpected[:20])),
            category="network", public=True)
    fw = inv.get("firewall") or {}
    active = [s for s, state in (fw.get("services") or {}).items() if state == "active"]
    nft = fw.get("nft") or {}
    if not active and not (nft.get("readable") and nft.get("chains")) and public_ports:
        add("host-no-firewall", Severity.MEDIUM, "No host firewall detected",
            "No nftables / ufw / firewalld service is active" + ("" if nft.get("readable") else
            " (the ruleset is not readable without root: check it manually)") +
            ", and services listen on public addresses. A provider firewall may exist; the host has no own filter.")

    # SSH daemon (OpenSSH defaults when a setting is absent)
    sshd = inv.get("sshd")
    if sshd is not None:
        ssh_public = 22 in public_ports or any(str(p) == sshd.get("port") for p in public_ports)
        ssh_port = int(sshd["port"]) if str(sshd.get("port") or "").isdigit() else 22
        # These rules read the configuration of sshd, not sshd. When the sockets of the host were read and none
        # is on its port, the daemon is not listening: its settings say what would be true the day it starts. A
        # field test on a real machine got a high "SSH accepts passwords" with nothing on port 22 (#664).
        asleep = inv.get("listening") is not None and not any(
            s["port"] == ssh_port and str(s.get("proto", "tcp")).startswith("tcp") for s in listening)

        def ssh(rule: str, sev: Severity, title: str, description: str) -> None:
            if asleep:
                sev, title = Severity.LOW, f"{title} (sshd is not listening)"
                description = (f"Nothing listens on port {ssh_port}: sshd is not running, or not on this port. This "
                               f"is what its configuration would allow the day it starts. {description}")
            add(rule, sev, title, description, "/etc/ssh/sshd_config", category="iam", public=ssh_public)

        if sshd.get("passwordauthentication", "yes") == "yes":
            ssh("host-ssh-password-auth", Severity.CRITICAL if ssh_public else Severity.HIGH,
                "SSH accepts passwords", "PasswordAuthentication is on (OpenSSH default when unset): password "
                "spraying and credential stuffing work against this host. Use keys only.")
        if sshd.get("permitrootlogin") == "yes":
            ssh("host-ssh-root-login", Severity.HIGH, "SSH allows root login with a password",
                "PermitRootLogin yes. Set it to no (or prohibit-password) and use a normal user with sudo.")
        if sshd.get("permitemptypasswords") == "yes":
            ssh("host-ssh-empty-passwords", Severity.CRITICAL, "SSH allows empty passwords",
                "PermitEmptyPasswords yes.")
        kbd = sshd.get("kbdinteractiveauthentication", sshd.get("challengeresponseauthentication", "yes"))
        if kbd == "yes" and sshd.get("usepam", "no") == "yes" and sshd.get("passwordauthentication", "yes") == "no":
            ssh("host-ssh-kbd-interactive", Severity.MEDIUM, "SSH still accepts passwords through PAM",
                "PasswordAuthentication is off but KbdInteractiveAuthentication is on with UsePAM: PAM can still "
                "ask for a password.")

    # patching
    apt = inv.get("apt")
    if apt:
        if apt.get("security"):
            add("host-security-updates", Severity.HIGH, f"{len(apt['security'])} security update(s) pending",
                "Packages with a pending update from the security repository: " + ", ".join(apt["security"][:30]),
                category="vuln")
        if (apt.get("lists_age_days") or 0) > 7:
            add("host-apt-lists-stale", Severity.LOW, "Package lists are more than a week old",
                f"The package lists were refreshed {apt['lists_age_days']} days ago: pending updates may be "
                "missing from this report. Enable unattended-upgrades or a daily apt update.", category="vuln")
    reboot = inv.get("reboot") or {}
    kernel = inv.get("kernel") or {}
    if reboot.get("required") or kernel.get("outdated"):
        why = (f"running kernel {kernel.get('running')} while {kernel['installed'][-1]} is installed"
               if kernel.get("outdated") else "the system asks for a reboot")
        add("host-reboot-required", Severity.MEDIUM, "Reboot required to apply updates",
            f"Updates are installed but not active: {why}." +
            (f" Packages: {', '.join(reboot['packages'][:10])}." if reboot.get("packages") else ""), category="vuln")

    # nginx
    nginx = inv.get("nginx")
    if nginx:
        version = nginx.get("version", "")
        old_defaults = bool(version) and _nginx_version_key(version) < (1, 23, 4)  # TLSv1/1.1 on by default
        now = inv.get("collected_at", 0)
        for s in nginx.get("servers", []):
            name = (s.get("server_name") or ["_"])[0]
            where = f"{s.get('file', '')} (server {name})"
            if s.get("ssl"):
                protocols = s.get("ssl_protocols")
                weak = [p for p in (protocols or []) if p in ("SSLv3", "TLSv1", "TLSv1.1")]
                if weak or (protocols is None and old_defaults):
                    add("host-nginx-weak-tls", Severity.MEDIUM, f"Old TLS versions enabled on {name}",
                        ("ssl_protocols allows " + " ".join(weak)) if weak else
                        f"No ssl_protocols set and nginx {version} enables TLSv1 and TLSv1.1 by default.",
                        where, public=True)
                if s.get("ssl_ciphers") and WEAK_CIPHERS.search(s["ssl_ciphers"]):
                    add("host-nginx-weak-ciphers", Severity.MEDIUM, f"Weak ciphers allowed on {name}",
                        f"ssl_ciphers: {s['ssl_ciphers'][:200]}", where, public=True)
                missing = [h for h in ("strict-transport-security", "x-content-type-options")
                           if h not in s.get("headers", [])]
                if "x-frame-options" not in s.get("headers", []) and "content-security-policy" not in s.get("headers", []):
                    missing.append("x-frame-options or content-security-policy")
                if missing and s.get("serves"):
                    add("host-nginx-missing-headers", Severity.LOW, f"Security headers missing on {name}",
                        "Missing: " + ", ".join(missing) + ". (add_header in a server block replaces the "
                        "http-level ones.)", where, category="web", public=True)
            protected = s.get("restricted") or s.get("local_only")
            if not protected:
                admin_names = [n for n in s.get("server_name", []) if ADMIN_WORDS.search(n)]
                admin_locs = [loc["path"] for loc in s.get("locations", [])
                              if ADMIN_WORDS.search(loc["path"]) and not loc["restricted"] and loc["serves"]]
                if (admin_names and s.get("serves")) or admin_locs:
                    add("host-nginx-admin-unrestricted", Severity.HIGH, f"Admin interface without access control on {name}",
                        "Reachable without an allow/deny list, basic auth or auth_request: "
                        + ", ".join(admin_names + admin_locs) + ". Restrict it to a VPN / IP list or put "
                        "authentication in front of it.", where, category="web", public=True)
            if s.get("default") and s.get("serves") and not s.get("returns"):
                add("host-nginx-default-vhost-serves", Severity.LOW, "The default vhost serves an application",
                    "Requests with an unknown Host header (scanners hitting the IP) get an application. Make the "
                    "default server return 444.", where, category="web", public=True)
        for path, end in (nginx.get("certificates") or {}).items():
            if end is None or not now:
                continue
            days = (end - now) // 86400
            if days < 0:
                add("host-tls-cert-expired", Severity.HIGH, "TLS certificate expired",
                    f"{path} expired {-days} day(s) ago.", path, category="web", public=True)
            elif days < 14:
                add("host-tls-cert-expiring", Severity.MEDIUM, f"TLS certificate expires in {days} day(s)",
                    f"{path}: renew it (check the ACME / certbot timer).", path, category="web", public=True)

    # intrusion prevention
    ips = inv.get("ips") or {}
    states = ips.get("services") or {}
    if states and public_ports:
        crowdsec, bouncer, fail2ban = (states.get(k) == "active" for k in
                                       ("crowdsec", "crowdsec-firewall-bouncer", "fail2ban"))
        if not crowdsec and not fail2ban:
            add("host-no-intrusion-prevention", Severity.MEDIUM, "No CrowdSec or Fail2ban running",
                "Brute force and scans against public services are not blocked automatically.", category="network")
        elif crowdsec and not bouncer and not fail2ban:
            add("host-crowdsec-no-bouncer", Severity.MEDIUM, "CrowdSec detects but nothing blocks",
                "crowdsec is active but no firewall bouncer is: decisions are not enforced.", category="network")
        if crowdsec and (ips.get("crowdsec_hub_age_days") or 0) > 30:
            add("host-crowdsec-hub-stale", Severity.LOW, "CrowdSec hub not updated for a month",
                f"Hub index {ips['crowdsec_hub_age_days']} days old: parsers and scenarios may be outdated.",
                category="network")

    # SSH keys of the inspected user
    keys = inv.get("ssh_keys") or []
    weak = [f"{k['type']} {k['bits']}" for k in keys if k["type"] in ("DSA", "DSS") or (k["type"] == "RSA" and k["bits"] < 2048)]
    if weak:
        add("host-ssh-weak-key", Severity.HIGH, f"Weak SSH key(s) accepted ({', '.join(weak)})",
            "authorized_keys holds DSA or RSA keys under 2048 bits: replace them with ed25519 keys.",
            "~/.ssh/authorized_keys", category="iam")
    if inv.get("uid") == 0 and any(k.get("restricted") is False for k in keys):
        add("host-ssh-root-keys-unrestricted", Severity.MEDIUM, "Root login by key without restrictions",
            "Keys in root's authorized_keys have no from= / command= / restrict option: log in as a normal user and "
            "use sudo, or restrict the keys.", "/root/.ssh/authorized_keys", category="iam")
    if len(keys) > 10:
        add("host-ssh-many-keys", Severity.LOW, f"{len(keys)} SSH keys accepted for one account",
            "Review authorized_keys: old laptops, former colleagues and CI keys pile up.", "~/.ssh/authorized_keys",
            category="iam")

    # backups (only what the SSH user can read: other users' crontabs need root)
    backups = inv.get("backups")
    if backups is not None:
        timers, cron = backups.get("timers") or [], backups.get("cron") or []
        if not timers and not cron:
            add("host-no-backup", Severity.MEDIUM, "No scheduled backup found",
                "No restic / borg / rsnapshot / duplicity / kopia timer or cron job is visible"
                + (f" (installed: {', '.join(backups['tools'])})" if backups.get("tools") else "")
                + ". Without a tested, off-host backup, ransomware or a disk failure is final. Run the check as root "
                  "to see every crontab.", category="data")
        elif cron and not timers:
            add("host-backup-unmonitored", Severity.LOW, f"Backups run from cron ({', '.join(cron)}): no run status",
                "A cron job fails silently. A systemd timer with OnFailure= (or a healthcheck ping) tells you when a "
                "backup stops working.", category="data")
        now = inv.get("collected_at", 0)
        for t in timers:
            if t.get("LoadState") == "not-found":
                continue
            if t.get("Result") and t["Result"] != "success":
                add("host-backup-failed", Severity.HIGH, f"Last backup run failed ({t['service']})",
                    f"systemd reports Result={t['Result']} (exit status {t.get('ExecMainStatus', '?')}). Check "
                    f"journalctl -u {t['service']}.", t["service"], category="data")
            elif t.get("last_run") is None:
                add("host-backup-stale", Severity.HIGH, f"Backup never ran ({t['timer']})",
                    "The timer exists but has no last run.", t["timer"], category="data")
            elif now and now - t["last_run"] > 2 * 86400:
                add("host-backup-stale", Severity.HIGH,
                    f"Last backup run {(now - t['last_run']) // 86400} days ago ({t['timer']})",
                    "A daily backup that stopped running: check the timer and the repository.", t["timer"],
                    category="data")

    # Podman / Docker containers (metadata only; environment variable names, never values)
    now = inv.get("collected_at", 0)
    for engine in ("podman", "docker"):
        info = inv.get(engine) or {}
        for c in info.get("containers") or []:
            _container_checks(add, c, info.get("rootless", False), now)

    # services
    failed = inv.get("failed_units") or []
    if failed:
        add("host-failed-units", Severity.LOW, f"{len(failed)} failed systemd unit(s)",
            "Failed: " + ", ".join(failed[:20]) + ". A failed timer can mean no backups / renewals / updates.",
            category="logging")
    as_root = sorted({p["command"] for p in inv.get("processes") or []
                      if p["user"] == "root" and ROOT_RUNTIMES.match(p["command"])})
    if as_root:
        add("host-app-runtime-as-root", Severity.MEDIUM, "Application runtimes running as root",
            "Running as root: " + ", ".join(as_root) + ". Run applications as a dedicated user (or rootless "
            "containers): a compromised app then does not own the host.", category="iam")

    def not_looked_at(what: str, title: str, why: str) -> None:
        out.append(Finding(source="recon-host", rule_id=f"not-tested:linux-{what}", title=title,
                           severity=Severity.INFO,    # not a vulnerability: a check that did not run
                           resource=res, location="", category="host", description=why, cloud="",
                           tags=["host", "not-tested"]))

    # accounts, kernel settings, what root runs (#481 to #485)
    host_linux.rules(inv, add, not_looked_at)
    return out


SENSITIVE_MOUNTS = re.compile(r"^(/|/etc(/.*)?|/root(/.*)?|/home(/[^/]+)?|/boot|/proc|/sys|/dev|/var/lib|/var/log|"
                              r"/run|/var/run|/usr|/bin|/sbin|/lib)$|/\.ssh(/|$)|\.sock$")
SOCKETS = re.compile(r"(docker|podman|containerd|crio)\.sock$")
DANGEROUS_CAPS = {"ALL", "SYS_ADMIN", "SYS_MODULE", "SYS_PTRACE", "SYS_RAWIO", "DAC_READ_SEARCH", "NET_ADMIN",
                  "SYS_BOOT", "BPF", "PERFMON"}
SECRET_NAME = re.compile(r"(PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|PRIVATE_KEY|ACCESS_KEY|CREDENTIAL|_PASS$|DSN$)",
                         re.I)
FLOATING_TAG = re.compile(r":(latest|\d+)$")


def _container_checks(add, c: dict, rootless: bool, now: int) -> None:
    name = c.get("name", "?")
    where = f"container {name}"
    public = [p for p in c.get("ports") or [] if p.get("host_ip", "") in ("", "0.0.0.0", "::") and p.get("host_port")]
    ai = ai_workloads.classify({"images": [c.get("image", "")], "gpu": c.get("gpu")})
    if ai and public:  # one finding that says what the port gives, instead of a generic port finding
        ports = ", ".join(str(p["host_port"]) for p in public)
        gpu = " It has GPU access." if c.get("gpu") and ai.risk != "gpu" else ""
        add("container-ai-exposed", Severity[ai_workloads.EXPOSED_SEVERITY[ai.risk].upper()],
            f"{name} publishes {ai.name} on all interfaces (port {ports})",
            f"{ai.why[0].upper()}{ai.why[1:]}. Container {name} ({c.get('image', '')}) publishes port {ports} on every "
            f"interface.{gpu} Publish it as 127.0.0.1:<port> behind an authenticating reverse proxy, or on a private "
            "address.", where, category="container", public=True)
        public = []
    for p in public:
        service, sev = SENSITIVE_PORTS.get(p["host_port"], ("", Severity.MEDIUM))
        add("container-port-public", sev, f"{name} publishes port {p['host_port']} on all interfaces",
            f"{p['container_port']} is published on every interface{f' ({service})' if service else ''}. Publish it "
            f"as 127.0.0.1:{p['host_port']} behind the reverse proxy, or on a private address.", where,
            category="container", public=True)
    if c.get("privileged"):
        add("container-privileged", Severity.HIGH if rootless else Severity.CRITICAL, f"{name} runs privileged",
            "--privileged gives the container every capability and the host devices" +
            (" (rootless: limited to what the user can do)." if rootless else ": root on the host."), where,
            category="container")
    caps = sorted({cap.upper().removeprefix("CAP_") for cap in c.get("cap_add") or []} & DANGEROUS_CAPS)
    if caps:
        add("container-dangerous-capabilities", Severity.HIGH, f"{name} adds dangerous capabilities",
            "Added: " + ", ".join(caps) + ".", where, category="container")
    shared = [ns for ns, mode in (("network", c.get("network_mode")), ("PID", c.get("pid_mode")),
                                  ("IPC", c.get("ipc_mode"))) if mode == "host"]
    if shared:
        add("container-host-namespaces", Severity.HIGH if "PID" in shared else Severity.MEDIUM,
            f"{name} shares the host {' / '.join(shared)} namespace", "The container sees the host's "
            + ", ".join(shared) + " (host network: every port it opens is a host port).", where, category="container")
    for m in c.get("mounts") or []:
        src = m.get("source", "")
        if SOCKETS.search(src):
            add("container-engine-socket", Severity.CRITICAL, f"{name} mounts the container engine socket",
                f"{src} -> {m.get('destination')}: whoever controls the container controls the engine (and every "
                "container, and with a rootful engine the host).", where, category="container")
        elif SENSITIVE_MOUNTS.search(src):
            add("container-sensitive-mount", Severity.HIGH if m.get("rw") else Severity.MEDIUM,
                f"{name} mounts {src} from the host{' read-write' if m.get('rw') else ''}",
                f"{src} -> {m.get('destination')} ({'rw' if m.get('rw') else 'ro'}). Mount only the data folder "
                "the service needs.", where, category="container")
    if not c.get("memory") and not c.get("cpus"):
        add("container-no-limits", Severity.LOW, f"{name} has no memory or CPU limit",
            "One runaway container can starve the host. Set --memory / --cpus (or MemoryMax= in the unit).",
            where, category="container")
    if c.get("restart") in ("", "no") and not c.get("systemd_unit") and c.get("state") == "running":
        add("container-no-restart-policy", Severity.LOW, f"{name} does not restart on failure",
            "No restart policy and not managed by a systemd unit (quadlet / podman generate systemd).", where,
            category="container")
    image = c.get("image", "")
    if "@sha256:" not in image and (FLOATING_TAG.search(image) or ":" not in image.rsplit("/", 1)[-1]):
        add("container-floating-tag", Severity.LOW, f"{name} uses a floating image tag ({image.rsplit('/', 1)[-1]})",
            "latest or a major-only tag changes under you: pin a version (or a digest) and update it on purpose.",
            where, category="container")
    created = c.get("image_created")
    if created and now and (now - int(created)) // 86400 > 90:
        add("container-old-image", Severity.MEDIUM, f"{name} runs an image built {(now - int(created)) // 86400} days ago",
            "Base image fixes only arrive when the image is rebuilt or pulled again.", where, category="container")
    secrets = [n for n in c.get("env_names") or [] if SECRET_NAME.search(n)]
    if secrets:
        add("container-secret-in-env", Severity.MEDIUM, f"{name} gets secrets as plain environment variables",
            "Variable names (values were not read): " + ", ".join(secrets) + ". Plain env vars show up in inspect, "
            "/proc and crash dumps: use podman secrets (mounted files).", where, category="secrets")


def running_images(inv: dict) -> list[dict]:
    """(name, image, digest) of every container (Podman and Docker): the input of the image scan collector."""
    return [{"container": c["name"], "image": c["image"], "digest": c["digest"]}
            for engine in ("podman", "docker") for c in ((inv.get(engine) or {}).get("containers") or [])]

"""The repository is public: nothing about a maintainer or their environment in any tracked file, fixtures included.

Generic rules only (a list of private names would itself leak them): private links (chat sessions, wikis, Slack
webhooks), e-mail addresses outside documentation domains, placeholder person names other than `wens`, public IP
addresses, AWS account ids other than documentation placeholders, local paths of a workstation or of the agent's
sandbox. The GitHub account `MrWENS69` is public on purpose."""
import ipaddress
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKIP = {"uv.lock"}
PRIVATE = {
    "chat session link": re.compile(r"claude\.ai/code/session_|session_01[A-Za-z0-9]{10,}", re.I),
    "Slack webhook": re.compile(r"hooks\.slack\.com/services/T[A-Z0-9]+/", re.I),
    "wiki / project log": re.compile(r"\bnotion\b|notion\.(so|site|com)", re.I),
    "workstation path": re.compile(r"[A-Za-z]:\\+Users\\+|/Users/[A-Za-z]"),
    "agent sandbox path": re.compile(r"/tmp/claude-|/home/user/|scratchpad/|friendly-rubin"),
    "old private repository": re.compile(r"AI_CLOUD_SECURITY"),
}
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+\.)+[A-Za-z]{2,}")
ALLOWED_EMAIL_DOMAINS = ("example.com", "example.org", "example.net", "users.noreply.github.com", "noreply.github.com",
                         ".test", ".example", ".invalid", ".localhost", ".lab")  # RFC 2606 + lab
# GCP documentation placeholders: service accounts of the project `example-project`, and the default / Google-managed
# accounts of project number 123456789012 (or with no number at all, as in a suffix or a pattern).
GCP_PLACEHOLDER = re.compile(r"^(?:[a-z][a-z0-9-]*@example-project\.iam\.gserviceaccount\.com"
                             r"|(?:123456789012|PROJECT_NUMBER)?(?:-compute)?@(?:developer|cloudservices)"
                             r"\.gserviceaccount\.com)$")
# Third-party notices that a license requires us to keep, by file: not about a maintainer.
ALLOWED_THIRD_PARTY = {"tests/fixtures/cyclonedx/jsf-0.82.schema.json": {"anders.rundgren.net@gmail.com"}}
# systemd names an instance of a template unit `template@instance.service`: not an address. The names below are
# those in what GitHub's Ubuntu machines answered (#494), by file and letter for letter, nothing wider.
SYSTEMD_INSTANCES = {"user@1001.service", "user-runtime-dir@1001.service", "getty@tty1.service",
                     "serial-getty@ttyS0.service"}
for _machine in ("github-ubuntu-24.04", "github-ubuntu-22.04", "github-ubuntu-24.04-set-wrong"):
    for _file in ("services.txt", "hardening.json"):
        ALLOWED_THIRD_PARTY[f"tests/fixtures/host/linux-hardening/{_machine}/{_file}"] = SYSTEMD_INSTANCES
# Placeholder first names often used in examples: only `wens` may appear (generic list, no real private name).
NAMES = re.compile(r"\b(alice|bob|carol|dave|mallory|trent|peggy|christophe|anna)\b", re.I)
IPV4 = re.compile(r"(?<![\w./-])((?:\d{1,3}\.){3}\d{1,3})(?![\w.])")
ALLOWED_PUBLIC_IPS = {"100.100.100.200"}  # Alibaba Cloud metadata service: a constant the detectors look for
ACCOUNT = re.compile(r"arn:aws[a-z-]*:[a-z0-9-]*:[a-z0-9-]*:(\d{12})|\b(\d{12})\.dkr\.ecr\.|\"account\": ?\"(\d{12})\"")
ALLOWED_ACCOUNTS = {"123456789012", "111122223333", "444455556666", "999988887777"}  # AWS documentation examples


def _tracked() -> list[tuple[str, str]]:
    out = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=True).stdout
    files = []
    for rel in out.splitlines():
        if rel in SKIP or rel == "tests/test_public_hygiene.py":
            continue
        try:
            files.append((rel, (ROOT / rel).read_text(encoding="utf-8")))
        except (UnicodeDecodeError, FileNotFoundError, IsADirectoryError):
            continue
    return files


def _problems() -> list[str]:
    problems = []
    for rel, text in _tracked():
        for what, rx in PRIVATE.items():
            problems += [f"{rel}: {what} ({m.group(0)})" for m in rx.finditer(text)]
        for m in EMAIL.finditer(text):
            address, domain = m.group(0), m.group(0).split("@", 1)[1].lower()
            allowed = any(domain.endswith(d) if d.startswith(".") else domain == d or domain.endswith("." + d)
                          for d in ALLOWED_EMAIL_DOMAINS) or address in ALLOWED_THIRD_PARTY.get(rel, ()) \
                or bool(GCP_PLACEHOLDER.match(address))
            if not allowed and not re.search(r"\.(?:png|jpg|svg)$", address):
                problems.append(f"{rel}: e-mail address {address}")
        problems += [f"{rel}: placeholder name {m.group(0)!r} (use wens)" for m in NAMES.finditer(text)]
        for m in IPV4.finditer(text):
            try:
                ip = ipaddress.ip_address(m.group(1))
            except ValueError:
                continue
            if ip.is_global and m.group(1) not in ALLOWED_PUBLIC_IPS:
                problems.append(f"{rel}: public IP address {m.group(1)} (use 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24)")
        for m in ACCOUNT.finditer(text):
            account = next(g for g in m.groups() if g)
            if account not in ALLOWED_ACCOUNTS:
                problems.append(f"{rel}: AWS account id {account} (use 123456789012)")
    return problems


def test_nothing_about_a_maintainer_or_their_environment():
    problems = _problems()
    assert problems == [], "\n".join(problems)


def test_the_rules_catch_what_they_should(monkeypatch):
    # the checks must actually fire: a fake tracked file with one of each problem (built at runtime, never committed)
    session = "claude.ai/code/" + "session_" + "01AbCdEfGhIjKlMnOp"
    real_sa = f"build@{'acme'}-prod.iam.gserviceaccount.com"        # a service account of a real-looking project
    real_default = f"{'9' * 12}-compute@developer.gserviceaccount.com"   # and a default one with its project number
    fake = [("docs/x.md", f"see https://{session} and https://www.{'not'}ion.so/page\n"
                          f"mail {'jane'}@{'corp'}.com from C:{chr(92)}Users{chr(92)}someone, host 8.8.4.4\n"
                          f"arn:aws:iam::{'4' * 12}:role/x, ask {'Al'}ice; Chrome/128.0.0.0 and 10.0.0.1 are fine\n"
                          f"gcp: {real_sa}, {real_default}, app@example-project.iam.gserviceaccount.com and"
                          " 123456789012-compute@developer.gserviceaccount.com are placeholders\n")]
    monkeypatch.setattr(__import__(__name__), "_tracked", lambda: fake)
    problems = _problems()
    found = "\n".join(problems)
    for expected in ("chat session link", "wiki / project log", "e-mail address", "workstation path",
                     "public IP address 8.8.4.4", "AWS account id", "placeholder name"):
        assert expected in found, expected
    assert "128.0.0.0" not in found and "10.0.0.1" not in found
    # GCP: only the documentation placeholders pass (example-project, project number 123456789012)
    assert [p for p in problems if "gserviceaccount" in p] == [f"docs/x.md: e-mail address {real_sa}",
                                                               f"docs/x.md: e-mail address {real_default}"]
    # a systemd unit name is set aside in the recorded answers that hold it, by file: anywhere else it is reported,
    # and in those files an address that is not one of those names still is
    recorded = "tests/fixtures/host/linux-hardening/github-ubuntu-24.04/services.txt"
    unit, address = "getty@" + "tty1.service", f"{'jane'}@{'corp'}.com"
    monkeypatch.setattr(__import__(__name__), "_tracked", lambda: [("docs/y.md", unit), (recorded, f"{unit} {address}")])
    assert _problems() == [f"docs/y.md: e-mail address {unit}", f"{recorded}: e-mail address {address}"]


def test_agents_md_is_the_single_source_of_rules():
    agents = (ROOT / "AGENTS.md").read_text()
    claude = (ROOT / "CLAUDE.md").read_text()
    assert claude.splitlines()[0] == "@AGENTS.md"  # Claude Code imports the rules
    assert "**" not in claude and len(claude.splitlines()) <= 4  # a pointer, no rule duplicated
    for rule in ("Python = uv, always", "Everything in the repository is in English", "Tickets = GitHub Issues",
                 "This repository is public", "## Project conventions"):
        assert rule in agents
    ignored = (ROOT / ".gitignore").read_text()
    assert "CLAUDE.local.md" in ignored and ".claude/settings.local.json" in ignored  # personal files stay local


def test_vulnerable_fixtures_are_ignored_by_osv_scanner():
    """Deliberately vulnerable lockfiles and SBOMs must not count against the repository (OpenSSF Scorecard runs
    osv-scanner, which reads osv-scanner.toml only in the folder of the files it scans)."""
    root = Path(__file__).resolve().parent / "fixtures"
    names = ("package-lock.json", "yarn.lock", "composer.lock", "go.sum", "poetry.lock", "requirements.txt",
             "Pipfile.lock", "Gemfile.lock", "Cargo.lock")
    folders = {p.parent for p in root.rglob("*") if p.name in names or p.name.endswith((".cdx.json", ".spdx.json"))}
    assert folders
    for folder in folders:
        cfg = folder / "osv-scanner.toml"
        assert cfg.is_file(), f"{folder.relative_to(root)}: add an osv-scanner.toml (copy tests/fixtures/sbom's)"
        assert "ignore = true" in cfg.read_text()

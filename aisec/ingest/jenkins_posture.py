"""``aisec recon jenkins`` inventory -> findings: what somebody without an account can do, who is an administrator, and the
jobs that run a stranger's code or hold a key."""
from __future__ import annotations

from typing import Any

from aisec.core.models import Finding, Severity
from aisec.core.package_indexes import listed

FORMAT = "aisec-jenkins-posture"
SOURCE = "jenkins-posture"
DOCS = "https://www.jenkins.io/doc/book"
# as the list of the security page names them, in English
STRATEGIES = {"Anyone can do anything": "everyone", "Logged-in users can do anything": "logged-in", "Legacy mode": "legacy",
              "Matrix-based security": "matrix", "Project-based Matrix Authorization Strategy": "matrix",
              "Role-Based Strategy": "roles"}
SECURITY = "Manage Jenkins > Security"


def detect(data: Any) -> bool:
    return isinstance(data, dict) and data.get("format") == FORMAT


def parse(inv: dict) -> list[Finding]:
    return _Server(inv).findings()


class _Server:
    def __init__(self, inv: dict):
        self.inv, self.server = inv, str(inv.get("server") or "")
        self.stranger = inv.get("stranger") or {}
        self.out: list[Finding] = []

    def add(self, rule: str, title: str, sev: Severity, description: str, remediation: str, job: str = "",
            category: str = "iam") -> None:
        where = f"{self.server}/{job}" if job else self.server
        self.out.append(Finding(
            source=SOURCE, rule_id=rule, title=title, severity=sev, description=description, remediation=remediation,
            resource=f"jenkins job {where}" if job else f"jenkins {where}", location=where, category=category, cloud="jenkins",
            tags=["jenkins"]))

    def findings(self) -> list[Finding]:
        if self.stranger.get("script_console"):
            self.add("jenkins-anonymous-admin", "Anybody is the administrator, without an account", Severity.CRITICAL,
                     "The script console opens to whoever reaches the server. It runs any program on it, and gives the keys of "
                     "all the jobs.",
                     f"{SECURITY}: choose a security realm, then an authorization strategy that gives no right to anonymous. Until "
                     "it is done, let nobody reach the server. If others could reach it, take its keys for stolen and change them.")
        else:
            self.accounts()
            self.open_to_read()
        self.server_settings()
        for job in self.inv.get("jobs") or []:
            self.job(job)
        missing = self.inv.get("unreadable") or []
        if missing:
            self.add("jenkins-posture-unreadable", f"{len(missing)} part(s) of {self.server} could not be read", Severity.INFO,
                     "Not checked" + (" with this account" if self.inv.get("account") else ", no account was given") + ": "
                     + listed(missing, 40) + ".",
                     "Give the account Overall/Read, Overall/System Read, Job/Read and Job/Extended Read. The plugin "
                     "extended-read-permission adds the two that only read settings.", category="coverage")
            self.out[-1].tags.append("coverage")
        return self.out

    def accounts(self) -> None:
        strategy, sign_up = self.inv.get("strategy"), self.stranger.get("sign_up")
        everybody = strategy == "logged-in"
        if sign_up:
            known = "Every account is an administrator here: a stranger is one after filling in the form." if everybody else (
                "What a new account may do could not be read." if strategy is None else
                "A new account gets the rights given to every signed-in user.")
            self.add("jenkins-open-sign-up", "Anybody can create an account", Severity.CRITICAL if everybody else
                     Severity.HIGH if strategy is None else Severity.MEDIUM,
                     f"The sign-up page is open to whoever reaches the server. {known}",
                     f"{SECURITY} > Security Realm: untick Allow users to sign up. Then delete the accounts nobody knows.")
        elif everybody:
            self.add("jenkins-every-account-admin", "Every account is an administrator", Severity.HIGH,
                     "The authorization is \"Logged-in users can do anything\": whoever holds the password of one person runs any "
                     "program on the server, and reads the keys of all the jobs.",
                     f"{SECURITY} > Authorization: choose Matrix-based security, and give Overall/Administer to a few accounts "
                     f"({DOCS}/security/access-control/).")

    def open_to_read(self) -> None:
        jobs = self.stranger.get("jobs") or []
        if not jobs:
            return
        self.add("jenkins-anonymous-read", "Anybody can read jobs without an account", Severity.MEDIUM,
                 f"Whoever reaches the server sees {listed(jobs)}, with what their builds print and the files they keep.",
                 f"{SECURITY} > Authorization: take Overall/Read and Job/Read from Anonymous. If these builds are public on purpose, "
                 "accept this finding.", category="exposure")
        started = [str(j.get("name")) for j in self.inv.get("jobs") or [] if j.get("start_token") and j.get("name") in jobs]
        if started:
            self.add("jenkins-start-token", "A build can be started without an account", Severity.MEDIUM,
                     f"{listed(started)} can be started by a request with a token, and can be seen without an account: the token is "
                     "then all it takes. It is written in an address, which proxies and logs keep.",
                     "Remove the option Trigger builds remotely of the job, and start it with the API token of an account that has "
                     "Job/Build on it. Or take Job/Read from Anonymous.", category="exposure")

    def server_settings(self) -> None:
        if self.inv.get("crumbs") is False:
            self.add("jenkins-csrf-off", "Another site can act with the rights of who is signed in", Severity.MEDIUM,
                     "The protection against cross-site requests is off: a page that an administrator opens elsewhere can change the "
                     "settings or start a build with their session.",
                     "Remove the system property hudson.security.csrf.GlobalCrumbIssuerConfiguration.DISABLE_CSRF_PROTECTION, and "
                     f"choose the default crumb issuer in {SECURITY}. Scripts that sign in with an API token need no crumb.",
                     category="exposure")
        if self.inv.get("agents_checked") is False:
            agents = self.inv.get("agents")
            self.add("jenkins-agents-not-checked", "What runs on an agent can take over the server",
                     Severity.HIGH if agents else Severity.MEDIUM,
                     "Agent -> Controller Access Control is off: a build that gets hold of its agent has the server run what it wants, "
                     f"and reads the keys of all the jobs. {agents or 'No'} agent(s) are set up now.",
                     f"{SECURITY}: tick Enable Agent -> Controller Access Control, then update Jenkins: the newer versions always check "
                     f"what an agent asks, and have no such box ({DOCS}/security/controller-isolation/).", category="supply-chain")
        number = self.inv.get("controller_executors")
        if number:
            self.add("jenkins-builds-on-controller", "Builds run on the server itself", Severity.MEDIUM,
                     f"The built-in node takes {number} build(s) at a time. A build there reads the files of Jenkins, with the keys of "
                     "all the jobs and what decrypts them: whoever can change one job, or a Jenkinsfile, gets them all.",
                     "Manage Jenkins > Nodes > Built-In Node: set the number of executors to 0, and run the builds on agents "
                     f"({DOCS}/security/controller-isolation/).", category="supply-chain")

    def job(self, job: dict) -> None:
        name = str(job.get("name"))
        if job.get("trusts_every_fork"):
            self.add("jenkins-fork-trusted", f"{name} runs what a stranger writes in a pull request", Severity.HIGH,
                     "Pull requests from forks are trusted, whoever opens them: the Jenkinsfile of the fork is the one that runs, with "
                     "the keys the job can use.",
                     f"{name} > Configure > Branch Sources > Discover pull requests from forks > Trust: choose From users with Admin "
                     "or Write permission, or Nobody.", name, category="supply-chain")
        keys = job.get("keys_in") or []
        if keys:
            self.add("jenkins-job-key", f"A key is written in the configuration of {name}", Severity.HIGH,
                     f"In {listed(keys)}. Whoever may read or configure the job reads it, and it stays in the copies of the "
                     "configuration.",
                     "Change the key where it is used. Store the new one with Manage Jenkins > Credentials, and give it to the "
                     "build with withCredentials.", name, category="secrets")

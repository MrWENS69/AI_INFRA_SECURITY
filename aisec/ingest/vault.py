"""Findings from the inventory of a Vault-compatible secret store (aisec.collectors.secretstore.vault, #592).

Each rule reads a field a real server answered (Vault 2.2.3, in each state): ``initialized`` false with HTTP 501,
``sealed`` true with HTTP 503, ``storage_type`` ``inmem`` on a development server, the audit devices under ``data``,
and HTTP 403 for a token that may not read them. What was not looked at is said, and is never a pass.
"""
from __future__ import annotations

from aisec.core.models import Finding, Severity

FORMAT = "aisec-secret-store/1"
SOON, VERY_SOON = 30, 7      # days before the certificate ends
POLICY = 'path "sys/audit" { capabilities = ["read", "sudo"] }'


def detect(data) -> bool:
    return isinstance(data, dict) and data.get("format") == FORMAT


def parse(inv: dict) -> list[Finding]:
    resource = f"secret store {inv.get('name') or inv.get('host')}"
    where = f"{inv.get('host')}:{inv.get('port')}"
    out: list[Finding] = []

    def add(rule: str, severity: Severity, title: str, description: str, remediation: str = "",
            tags: tuple[str, ...] = (), public: bool = False) -> None:
        out.append(Finding(source="recon-vault", rule_id=rule, title=title, severity=severity, resource=resource,
                           location=where, category="secrets", description=description, remediation=remediation,
                           cloud="", public=public, tags=["secret-store", *tags]))

    kind = (inv.get("address") or {}).get("kind") or "unknown"
    local = kind == "loopback"
    tls, seal, health = inv.get("tls") or {}, inv.get("seal") or {}, inv.get("health") or {}
    state = seal or health
    if (inv.get("state") or {}).get("read") is False:
        out.append(Finding(source="recon-vault", rule_id="not-tested:vault-state",
                           title="The state of the secret store was not read",
                           severity=Severity.INFO,    # not a vulnerability: a check that did not run
                           resource=resource, location=where, category="secrets", cloud="",
                           tags=["secret-store", "not-tested"],
                           description=f"{inv['state'].get('reason') or 'no answer'}: what such a listener answers "
                           "proves nothing, so whether the store is initialized, sealed or a development server is "
                           "not known. Give the certificate of its authority (ca_cert) to read it."))
    if kind == "public":
        add("vault-api-on-public-address", Severity.HIGH, "The API of the secret store is reached at a public address",
            f"{inv.get('url')} leads to {(inv.get('address') or {}).get('ip')}, which is routed on the internet. "
            "Its health, seal status and login endpoints answer anyone, before any token.",
            "Bind the listener to a private interface (a VPN, the loopback behind a proxy), or filter the port.",
            public=True)
    if not tls.get("enabled"):
        add("vault-no-tls", Severity.LOW if local else Severity.HIGH, "The API of the secret store is served without TLS",
            "Tokens and the secrets they read cross the connection in clear. "
            + ("The address is this machine itself: what can listen on its loopback reads them. Fine for a "
               "development server; behind a local TLS proxy, keep the port bound to 127.0.0.1."
               if local else "Whoever is on the path between a client and the store reads them."),
            "Give the listener a certificate (tls_cert_file, tls_key_file) and remove tls_disable.")
    elif not tls.get("verified"):
        add("vault-tls-certificate-not-verified", Severity.HIGH, "The certificate of the secret store could not be verified",
            f"The TLS check failed: {tls.get('error') or 'no detail'}. A client that goes on anyway cannot tell the "
            "store from something that answers in its place, and gives it its token. aisec did not go on.",
            "Use a certificate the clients can verify: one from an authority they trust, in date, for the name they "
            "use. For a private authority, give its certificate to aisec with ca_cert.")
    elif isinstance(tls.get("days_left"), int) and tls["days_left"] <= SOON:
        add("vault-tls-certificate-expires-soon", Severity.HIGH if tls["days_left"] <= VERY_SOON else Severity.MEDIUM,
            f"The certificate of the secret store ends in {tls['days_left']} day(s)",
            "When it ends, every client that verifies it stops reading its secrets.", "Renew it before that date.")
    if state.get("initialized") is False:
        add("vault-not-initialized", Severity.MEDIUM if local else Severity.HIGH, "The secret store is not initialized",
            "A store that is not initialized can be initialized by whoever reaches its API first: that request "
            "needs no token, and its answer holds the unseal keys and the root token.",
            "Initialize it now, from a machine you trust, or stop it until you do.")
    elif state.get("sealed") is True:
        add("vault-sealed", Severity.MEDIUM, "The secret store is sealed",
            "A sealed store answers no request for a secret: what depends on it fails until it is unsealed. A store "
            "seals itself when it restarts.", "Find out why it restarted, then unseal it.")
    if seal.get("storage_type") == "inmem":
        add("vault-storage-in-memory", Severity.HIGH, "The secret store keeps its data in memory (a development server)",
            "Its storage is `inmem`, the storage of a server started in development mode: every secret is lost when "
            "it stops, it starts unsealed, and its root token is printed where it started.",
            "Run a server with a configuration file and a storage that lasts (raft, file); keep -dev for tests.")
    if seal.get("type") == "shamir" and seal.get("n") == 1 and seal.get("storage_type") != "inmem":
        add("vault-single-unseal-key", Severity.LOW, "One key alone unseals the secret store",
            "The store was initialized with a single key share: whoever holds that one key opens it, and losing it "
            "loses the store.", "Rekey it with several shares and a threshold, held by different people.")
    audit = inv.get("audit") or {}
    if audit.get("asked") and audit.get("status") == 200:
        if not audit.get("devices"):
            add("vault-audit-disabled", Severity.MEDIUM, "The secret store has no audit device",
                "No audit device is enabled: nothing records who read or changed which secret, or which token did.",
                "Enable one (`audit enable file file_path=...`), on a disk the store's own account cannot erase.")
    else:
        out.append(Finding(source="recon-vault", rule_id="not-tested:vault-audit",
                           title="The audit devices of the secret store were not looked at",
                           severity=Severity.INFO,    # not a vulnerability: a check that did not run
                           resource=resource, location=where, category="secrets", cloud="",
                           tags=["secret-store", "not-tested"],
                           description=f"{audit.get('reason') or 'no answer'}. Whether the store records who reads "
                           "its secrets is not known. The token aisec needs has one policy, and nothing else: "
                           + POLICY))
    return out

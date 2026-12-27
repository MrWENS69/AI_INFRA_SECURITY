"""The posture of a Vault-compatible secret store (HashiCorp Vault, OpenBao), from three GET requests (#592).

What is read, and with which rights:

* ``/v1/sys/health`` and ``/v1/sys/seal-status``: no token. Whether the store is initialized and sealed, how it is
  unsealed, where it keeps its data, its version.
* ``/v1/sys/audit``: a token whose only policy is ``path "sys/audit" { capabilities = ["read", "sudo"] }``. Measured
  on a real server: without ``sudo`` the answer is 403, as it is for a token with no policy and for one that is not
  a token. So a 403 is never read as "no audit device": the audit devices were not looked at, and the inventory
  says why.
* the address the URL leads to, and the certificate the listener presents.

Nothing is written, no secret is read, and the token is the NAME of an environment variable in the configuration,
never a value. A listener whose certificate was not verified is asked nothing: what it answers proves nothing, and
it is not given a token. Over plain HTTP the token is only sent to the machine itself.
"""
from __future__ import annotations

import ipaddress
import os
import re
import socket
import ssl
import time
from pathlib import Path
from urllib.parse import urlsplit

import requests

from aisec.collectors.base import SCOPE_KEYS, Context, as_list, register
from aisec.core import net
from aisec.core.inventory import write_inventory
from aisec.core.scope import check_target, confirmed

FORMAT = "aisec-secret-store/1"
VARIABLE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
SHARED = ipaddress.ip_network("100.64.0.0/10")       # RFC 6598: carrier NAT and mesh VPNs, not routed on the internet
SEAL_KEYS = ("type", "initialized", "sealed", "t", "n", "storage_type", "recovery_seal", "version")
HEALTH_KEYS = ("initialized", "sealed", "standby", "version")


def address_kind(host: str) -> tuple[str, str]:
    """(address, kind) of what a host name leads to: loopback, private (RFC 1918, link-local, the shared space),
    public, or unknown when the name does not resolve."""
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except OSError:
        return "", "unknown"
    addresses = sorted({info[4][0].split("%")[0] for info in infos})
    kinds = []
    for address in addresses:
        ip = ipaddress.ip_address(address)
        if ip.is_loopback:
            kinds.append("loopback")
        elif ip.is_private or ip.is_link_local or (ip.version == 4 and ip in SHARED):
            kinds.append("private")
        else:
            kinds.append("public")
    for kind in ("public", "private", "loopback"):       # the widest reach among the addresses of the name
        if kind in kinds:
            return addresses[kinds.index(kind)], kind
    return "", "unknown"


def certificate(host: str, port: int, ca_cert: str | None, timeout: float = 10) -> dict:
    """What the TLS listener presents: verified against the system's authorities (or ``ca_cert``), and until when."""
    try:
        context = ssl.create_default_context(cafile=ca_cert)
        context.minimum_version = ssl.TLSVersion.TLSv1_2      # a listener that only speaks TLS 1.0 or 1.1 fails the check
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=host) as tls:
                not_after = int(ssl.cert_time_to_seconds(tls.getpeercert()["notAfter"]))
        return {"enabled": True, "verified": True, "not_after": not_after,
                "days_left": (not_after - int(time.time())) // 86400}
    except ssl.SSLError as exc:
        reason = getattr(exc, "verify_message", "") or getattr(exc, "reason", "") or type(exc).__name__
        return {"enabled": True, "verified": False, "error": str(reason)[:200]}
    except OSError as exc:      # nothing listens there: not a store whose certificate is wrong
        raise ConnectionError(f"{host}:{port} did not answer: {type(exc).__name__}") from exc


def _get(session, url: str, verify, timeout: float, token: str | None = None) -> tuple[int, object]:
    headers = {"X-Vault-Token": token} if token else {}
    r = session.get(url, headers=headers, verify=verify, timeout=timeout, allow_redirects=False)
    try:
        return r.status_code, r.json()
    except ValueError:
        return r.status_code, None


def inspect(url: str, name: str | None = None, token_env: str | None = None, ca_cert: str | None = None,
            timeout: float = 10, env: dict | None = None, session=None) -> dict:
    """The inventory of one store. Raises ConnectionError when the URL does not answer as a Vault-compatible API:
    a store that was not read is not a store with nothing to report."""
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError(f"{url}: give the address of the API, such as https://127.0.0.1:8200")
    if token_env is not None and not VARIABLE.match(str(token_env)):
        # said without the value: a token pasted here by mistake must not end in a log
        raise ValueError("token_env takes the NAME of an environment variable (such as VAULT_TOKEN), not a token")
    if ca_cert and not Path(ca_cert).is_file():
        raise ValueError(f"ca_cert: {ca_cert} is not a file")
    env = dict(os.environ) if env is None else env
    host, port = parts.hostname, parts.port or (443 if parts.scheme == "https" else 80)
    base = f"{parts.scheme}://{parts.netloc}"
    address, kind = address_kind(host)
    tls = certificate(host, port, ca_cert, timeout) if parts.scheme == "https" else {"enabled": False}
    found = {"format": FORMAT, "collected_at": int(time.time()), "name": name or host, "url": base,
             "scheme": parts.scheme, "host": host, "port": port, "address": {"ip": address, "kind": kind}, "tls": tls}
    if tls["enabled"] and not tls["verified"]:
        # What answers behind a certificate that was not verified may not be the store: its state is not read from
        # it, and it is given no token. The certificate is the finding; the rest is said as not looked at.
        why = "the certificate of the listener was not verified"
        return {**found, "health": None, "seal": None, "state": {"read": False, "reason": why},
                "audit": {"asked": False, "reason": f"{why}: the token was not sent"}}
    trusted = tls["enabled"] or kind == "loopback"       # over plain HTTP, a token only goes to the machine itself
    verify = ca_cert or True
    session = session or net.Session()
    try:
        h_status, health = _get(session, f"{base}/v1/sys/health", verify, timeout)
        s_status, seal = _get(session, f"{base}/v1/sys/seal-status", verify, timeout)
    except requests.RequestException as exc:
        raise ConnectionError(f"{base} did not answer: {type(exc).__name__}") from exc
    if not isinstance(seal, dict) or "sealed" not in seal:
        if not isinstance(health, dict) or "sealed" not in health:
            raise ConnectionError(f"{base} does not answer as a Vault-compatible API (/v1/sys/seal-status: HTTP "
                                  f"{s_status}, /v1/sys/health: HTTP {h_status})")
        seal = None
    audit: dict = {"asked": False, "reason": "no token was named (token_env)"}
    if token_env:
        token = env.get(token_env) or ""
        sealed = bool((seal or health or {}).get("sealed"))
        if not token:
            audit["reason"] = f"the variable {token_env} is not set"
        elif not trusted:
            audit["reason"] = "plain HTTP to an address that is not this machine: the token was not sent"
        elif sealed:
            audit["reason"] = "the store is sealed: it answers no request that needs a token"
        else:
            try:
                status, body = _get(session, f"{base}/v1/sys/audit", verify, timeout, token)
            except requests.RequestException as exc:
                status, body = 0, None
                audit["reason"] = f"the request failed: {type(exc).__name__}"
            data = body.get("data") if isinstance(body, dict) else None
            if status == 200 and isinstance(data, dict):
                audit = {"asked": True, "status": 200,
                         "devices": sorted(({"path": str(path), "type": str((device or {}).get("type") or "")}
                                            for path, device in data.items()), key=lambda d: d["path"])}
            elif status:
                audit = {"asked": True, "status": status,
                         "reason": ("the token may not read sys/audit (it needs the read and sudo capabilities on "
                                    "that path), or is not valid" if status == 403 else f"HTTP {status}")}
    return {
        **found,
        "health": ({"status": h_status, **{k: health[k] for k in HEALTH_KEYS if k in health}}
                   if isinstance(health, dict) else {"status": h_status}),
        "seal": {k: seal[k] for k in SEAL_KEYS if k in seal} if seal else None,
        "audit": audit,
    }


@register("recon-vault", keys=SCOPE_KEYS | {"token_env", "ca_cert"})
def scheduled(spec: dict, ctx: Context) -> Path:
    """``recon-vault``: the posture of a Vault-compatible secret store (``url``): the address it is reached at, its
    certificate, whether it is initialized and sealed, and, with ``token_env`` (the NAME of a variable that holds a
    token with read and sudo on ``sys/audit``), its audit devices. ``ca_cert``: the authority of a private
    certificate. A store that is not a lab host must be in ``scope`` with ``authorized: true``."""
    urls = as_list(spec.get("url") or spec.get("urls"))
    if len(urls) != 1:
        raise ValueError("recon-vault: `url` is the address of one store (one collector per store)")
    check_target(urls[0], tuple(ctx.scope) + tuple(as_list(spec.get("scope"))), confirmed(spec.get("authorized")))
    inv = inspect(urls[0], name=spec.get("name"), token_env=spec.get("token_env"), ca_cert=spec.get("ca_cert"))
    write_inventory(ctx.out, inv)
    return ctx.out

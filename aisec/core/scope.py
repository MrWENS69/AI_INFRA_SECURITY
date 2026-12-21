"""Scope guard: active testing only hits targets that are explicitly in scope.

By default only loopback and lab names are allowed (localhost, *.lab, *.local,
*.test, docker service names listed in the config). Anything else must be
listed in the config ``scope`` AND confirmed with ``--authorized`` on the CLI.
This protects against fuzzing a production or third-party system by mistake.
"""
from __future__ import annotations

import ipaddress
from urllib.parse import urlparse

DEFAULT_HOSTS = {"localhost", "127.0.0.1", "::1", "host.docker.internal"}
DEFAULT_SUFFIXES = (".lab", ".local", ".test", ".localhost")


class ScopeError(PermissionError):
    pass


def host_of(url: str) -> str:
    host = urlparse(url).hostname
    if not host:
        raise ScopeError(f"cannot read a host from {url!r}")
    return host.lower()


def is_lab_host(host: str) -> bool:
    if host in DEFAULT_HOSTS or host.endswith(DEFAULT_SUFFIXES):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def check_target(url: str, extra_hosts: list[str] | tuple[str, ...] = (), authorized: bool = False) -> str:
    """Return the host if the URL may be tested, raise ScopeError otherwise."""
    host = host_of(url)
    if is_lab_host(host):
        return host
    if host in {h.lower() for h in extra_hosts}:
        if authorized:
            return host
        raise ScopeError(f"{host} is in the configured scope but --authorized was not given "
                         "(confirm you have written permission to test it)")
    raise ScopeError(f"{host} is out of scope. Only lab hosts are allowed by default; add it to the config "
                     "'scope' list and pass --authorized if you have written permission to test it.")

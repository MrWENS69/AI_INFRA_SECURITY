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


def confirmed(value) -> bool:
    """The written authorization of a configuration entry (``authorized``): only the value ``true`` is a yes.

    It was read with ``bool()``, so any text counted: ``authorized: "false"`` in quotes, ``"no"``, a typo such as
    ``flase``, all let a host of the scope be tested (#601). A configuration with such a value is refused when it
    is loaded; read past that check (a collector of another package, a direct call) it is a no."""
    return value is True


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


def check_network(target: str, extra: list[str] | tuple[str, ...] = (), authorized: bool = False,
                  max_hosts: int = 1024) -> list[str]:
    """The IP addresses of a scan target (an address, a CIDR range or a host name) if every one may be scanned.

    Loopback addresses and lab names are allowed by default. Anything else must be inside a ``scope`` entry (a
    host, an address or a CIDR range) and confirmed with ``authorized``. Ranges bigger than ``max_hosts`` are
    refused: a typo in a prefix length must not become an internet scan."""
    import socket

    target = target.strip()
    try:
        net = ipaddress.ip_network(target, strict=False)
    except ValueError:
        net = None
    if net is None:
        host = target.lower()
        try:
            ips = sorted({ai[4][0] for ai in socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)})
        except OSError as exc:
            raise ScopeError(f"cannot resolve {host}: {exc}") from exc
        if is_lab_host(host) or all(is_lab_host(ip) for ip in ips):
            return ips
        if host in {h.lower() for h in extra}:
            if authorized:
                return ips
            raise ScopeError(f"{host} is in the configured scope but --authorized was not given")
        net_ips = ips
    else:
        if net.num_addresses > max_hosts:
            raise ScopeError(f"{target} has {net.num_addresses} addresses (limit {max_hosts}): split it or raise "
                             "max_hosts on purpose")
        net_ips = [str(ip) for ip in (net.hosts() if net.num_addresses > 2 else net)]
    allowed = []
    for entry in extra:
        try:
            allowed.append(ipaddress.ip_network(entry.strip(), strict=False))
        except ValueError:
            continue  # host names were checked above
    out_of_scope = [ip for ip in net_ips if not is_lab_host(ip)
                    and not any(ipaddress.ip_address(ip) in n for n in allowed)]
    if out_of_scope:
        raise ScopeError(f"{out_of_scope[0]} ({target}) is out of scope: only loopback / lab hosts by default; add the "
                         "range to 'scope' and pass --authorized if you have written permission to scan it")
    if any(not is_lab_host(ip) for ip in net_ips) and not authorized:
        raise ScopeError(f"{target} is in the configured scope but --authorized was not given (confirm you have "
                         "written permission to scan it)")
    return net_ips


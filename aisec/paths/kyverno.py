"""Who Kyverno does not check: the identities its configuration excludes.

Before any policy is evaluated, Kyverno's admission handler lets through the requests of the identities its ConfigMap
excludes (``excludeGroups``, ``excludeUsernames``, ``excludeRoles``, ``excludeClusterRoles``; by default the group
``system:nodes``). A namespace its policies protect is not protected from them. The rules below follow Kyverno
1.20.0: pkg/config (parseExclusions, IsExcluded, match.matches), pkg/userinfo (GetRoleRef), ext/wildcard (Match).

The inventory holds these four keys as ``kyverno_config`` (aisec.collectors.kubernetes.recon).
"""
from __future__ import annotations

import re

KEYS = (("exclude_usernames", "excludeUsernames"), ("exclude_groups", "excludeGroups"),
        ("exclude_roles", "excludeRoles"), ("exclude_cluster_roles", "excludeClusterRoles"))


def glob(pattern: str, text: str) -> bool:
    """Kyverno's wildcard match: ``*`` is any run of characters, ``?`` exactly one, an empty pattern matches only
    an empty text. Nothing else is special."""
    rx = "".join(".*" if ch == "*" else "." if ch == "?" else re.escape(ch) for ch in pattern)
    return re.fullmatch(rx, text, flags=re.S) is not None


def parse_exclusions(text: str) -> tuple[list[str], list[str]]:
    """(exclusions, inclusions) of one key: comma-separated patterns, ``!pattern`` is an inclusion (an identity
    it matches is checked, whatever the exclusions say)."""
    exclusions, inclusions = [], []
    for item in (text or "").split(","):
        item = item.strip()
        if item.startswith("!"):
            if item[1:].strip():
                inclusions.append(item[1:].strip())
        elif item:
            exclusions.append(item)
    return exclusions, inclusions


def _subject_is(subject: dict, username: str, groups: list[str], binding_namespace: str) -> bool:
    kind = subject.get("kind")
    if kind == "ServiceAccount":
        ns = subject.get("namespace") or binding_namespace
        return bool(ns) and username == f"system:serviceaccount:{ns}:{subject.get('name', '')}"
    if kind == "Group":
        return subject.get("name") in groups
    return kind == "User" and subject.get("name") == username


def role_refs(inv: dict, username: str, groups: list[str], request_namespace: str) -> tuple[list[str], list[str]]:
    """(roles, cluster roles) Kyverno attaches to a request, from the bindings of the cluster. A Role counts in
    whatever namespace it is bound, as ``<namespace>:<name>``. A ClusterRole counts when bound cluster-wide, or by
    a RoleBinding of the namespace of the request."""
    roles, cluster_roles = set(), set()
    for b in inv.get("role_bindings", []):
        ref = b.get("role_ref") or {}
        if not any(_subject_is(s, username, groups, b.get("namespace", "")) for s in b.get("subjects") or []):
            continue
        if ref.get("kind") == "Role":
            roles.add(f"{b.get('namespace', '')}:{ref.get('name', '')}")
        elif ref.get("kind") == "ClusterRole" and b.get("namespace", "") == request_namespace:
            cluster_roles.add(ref.get("name", ""))
    for b in inv.get("cluster_role_bindings", []):
        ref = b.get("role_ref") or {}
        if ref.get("kind") == "ClusterRole" and any(_subject_is(s, username, groups, "") for s in b.get("subjects") or []):
            cluster_roles.add(ref.get("name", ""))
    return sorted(roles), sorted(cluster_roles)


def exempt(inv: dict, namespace: str, name: str, request_namespace: str) -> str:
    """Why Kyverno does not check what the service account ``namespace/name`` creates in ``request_namespace``
    (the key and the pattern of its configuration), or "" when it checks it, or when its configuration was not
    read."""
    config = inv.get("kyverno_config") or {}
    username = f"system:serviceaccount:{namespace}:{name}"
    groups = ["system:serviceaccounts", f"system:serviceaccounts:{namespace}", "system:authenticated"]
    roles, cluster_roles = role_refs(inv, username, groups, request_namespace)
    candidates = {"exclude_usernames": [username], "exclude_groups": groups, "exclude_roles": roles,
                  "exclude_cluster_roles": cluster_roles}
    parsed = {key: parse_exclusions(str(config.get(key) or "")) for key, _ in KEYS}
    # inclusions first: an identity one of them matches is never excluded
    if any(glob(pattern, c) for key, _ in KEYS for pattern in parsed[key][1] for c in candidates[key]):
        return ""
    for key, label in KEYS:
        for pattern in parsed[key][0]:
            if any(glob(pattern, c) for c in candidates[key]):
                return f"{label}: {pattern}"
    return ""

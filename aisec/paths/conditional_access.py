"""Does Conditional Access leave a password alone enough to sign in? (Microsoft Entra ID)

Asked for one kind of account only: a user the graph names whose registered methods give it no second factor.
``sign_in`` answers from the inventory (``entra.conditional_access``, read by the collector) and never guesses:
a policy it cannot decide is named in ``undecided`` and does not close anything.

What Microsoft documents, and the rule built on it:

- every enabled policy that applies must be satisfied; a policy in report-only mode is evaluated but not enforced;
  the assignments of one policy are combined with AND; an exclusion wins over an inclusion; a group covers the
  members of its nested groups; a directory role scoped to an administrative unit or to an object is not counted;
- a user who must do multifactor authentication and has no method is asked to register one ("Users are asked to
  register when they use a resource that requires multifactor authentication"). So a policy that asks for a
  second factor does not stop whoever knows the password, unless another enforced policy protects the user action
  "Register security information": the sign-in is closed when BOTH apply to the account. That last step is our
  reading of the two statements, not a sentence of Microsoft's;
- a policy that blocks, or that asks for a compliant or hybrid-joined device, closes the sign-in by itself.

A policy only counts when the attacker cannot step around its conditions: it must apply to every client app and
every device platform (the platform is what the client says it is), from every location or from every location
but the trusted ones, and must not depend on a risk level. Policies on selected applications, with a device
filter, or whose grant is an approved app, a custom control or a strength that gives no multifactor claim are not
decided. Checked against Microsoft's published contract and documentation, not on a live tenant.

One selection of applications is decided: Azure management alone ("Windows Azure Service Management API"). A
sign-in is then asked per audience (``sign_in(..., audience)``). Microsoft: that policy "is enforced for tokens
issued to a set of services closely bound to the portal" (Azure Resource Manager, the Azure portal, Azure Data
Lake, Application Insights API, Log Analytics API), and "It doesn't apply to Microsoft Graph PowerShell, which
calls the Microsoft Graph API"; Microsoft Graph cannot be targeted on its own. So it counts for a sign-in to Azure
Resource Manager (``ARM``) and not for one to Microsoft Graph (``GRAPH``). The data of a storage account or of a
key vault is read with a token for another resource, which is in neither of Microsoft's lists: that policy is not
said to cover it, and the attack paths keep those moves.

Named locations (``place``). Microsoft: "A user's location is determined using their public IP address or the GPS
coordinates provided by the Microsoft Authenticator app", and behind a proxy "the IP address Microsoft Entra ID
uses while evaluating a policy is the IP address of the proxy". From there, and this is our reading:

- a location made of address ranges: whoever signs in from the internet is outside it, as with the trusted
  locations. A policy that leaves it out applies to them; a policy that applies there only does not;
- a location made of countries, looked up by IP address: they choose it (a proxy in that country is enough). A
  policy that leaves a country out, or applies to some countries only, is stepped around;
- a country looked up by GPS, a location as wide as the internet, a location that was not read: not decided.
"""
from __future__ import annotations

from dataclasses import dataclass, field

REGISTER = "urn:user:registersecurityinfo"   # the user action "Register security information"
ARM, GRAPH = "Azure Resource Manager", "Microsoft Graph"      # the audiences a sign-in is decided for
BLOCK, DEVICE, FACTOR = "block", "device", "factor"
RISK = ("signInRiskLevels", "userRiskLevels", "insiderRiskLevels")
MODERN = {"browser", "mobileAppsAndDesktopClients"}


@dataclass
class SignIn:
    closed: bool                       # a password alone does not sign this account in from the internet
    by: list[str] = field(default_factory=list)     # the policies that close it
    outside_trusted_only: bool = False              # ... which leave trusted locations or named address ranges out
    why: str = ""                                   # when it is open: why the password is enough
    undecided: list[tuple[str, str]] = field(default_factory=list)   # (policy, what is not read or not decided)

    def note(self) -> str:
        """The policies that were not decided, for a sentence."""
        return "; ".join(f"{name}: {reason}" for name, reason in self.undecided[:5]) + (
            f"; and {len(self.undecided) - 5} more" if len(self.undecided) > 5 else "")


def _in_group(uid: str, group_ids: list[str], access: dict) -> tuple[bool | None, str]:
    missing = ""
    for gid in group_ids:
        info = (access.get("groups") or {}).get(gid)
        if not info or info.get("not_read"):
            missing = missing or "the members of a group it names were not read"
        elif uid in info.get("members", []):
            return True, ""
        elif info.get("truncated"):
            missing = missing or "the members of a group it names were read in part"
    return (None, missing) if missing else (False, "")


def _has_role(uid: str, role_ids: list[str], access: dict) -> tuple[bool | None, str]:
    missing = ""
    for rid in role_ids:
        info = (access.get("roles") or {}).get(rid)
        if not info or info.get("not_read"):
            missing = missing or "who holds a directory role it names was not read"
        elif uid in info.get("direct", []):
            return True, ""
        elif uid in info.get("through_groups", []):
            missing = missing or ("the account holds a directory role it names through a group, and Microsoft does not "
                                  "say whether that counts")
        elif info.get("partial"):
            missing = missing or "who holds a directory role it names was read in part"
        # held at a narrower scope only (administrative unit, one object): Conditional Access does not count it
    return (None, missing) if missing else (False, "")


def covers(policy: dict, uid: str, user: dict, access: dict) -> tuple[bool | None, str]:
    """(does the policy apply to this user?, what is missing to say so). An exclusion wins over an inclusion."""
    who = policy["users"]
    regular = "guest_or_external" not in user

    def side(prefix: str) -> tuple[bool | None, str]:
        if uid in who[prefix] or (prefix == "include" and "All" in who["include"]):
            return True, ""
        in_group, no_group = _in_group(uid, who[f"{prefix}_groups"], access)
        has_role, no_role = _has_role(uid, who[f"{prefix}_roles"], access)
        if in_group or has_role:
            return True, ""
        missing = no_group or no_role
        guests = who[f"{prefix}_guests"] or (prefix == "include" and "GuestsOrExternalUsers" in who["include"])
        if guests and not regular:
            missing = missing or "whether the account is one of the guests or external users it names is not known"
        return (None, missing) if missing else (False, "")

    excluded, why_out = side("exclude")
    if excluded:
        return False, ""
    included, why_in = side("include")
    if included is False:
        return False, ""
    if excluded is None:
        return None, why_out
    return (True, "") if included else (None, why_in)


RANGES, WORLD, COUNTRY, GPS, UNREAD = "ranges", "world", "country", "gps", "unread"
_NOT_DECIDED = {GPS: "a country decided by GPS, which is not evaluated", WORLD: "address ranges as wide as the internet",
                UNREAD: "named locations, which are not read"}


def place(location: dict | None) -> str:
    """What a named location is for whoever signs in from the internet: address ranges they are outside of
    (RANGES), a country they choose (COUNTRY), or something that is not decided (GPS, WORLD, UNREAD)."""
    if not location:
        return UNREAD
    if location.get("kind") == "ip":
        return WORLD if location.get("everything") else RANGES
    if location.get("kind") == "country":
        return {"clientIpAddress": COUNTRY, "authenticatorAppGps": GPS}.get(location.get("lookup"), UNREAD)
    return UNREAD


def reaches(policy: dict, locations: dict | None = None) -> tuple[bool | None, str, bool]:
    """(does the policy apply to a sign-in from the internet whatever the attacker chooses?, what is not decided,
    does it leave trusted locations or named address ranges out?). False as soon as one condition can be stepped
    around. ``locations``: the named locations of the inventory, by id."""
    undecided = ""
    clients = set(policy.get("client_apps") or [])
    if clients and "all" not in clients:
        if not MODERN <= clients:
            return False, "", False                      # another client app is not covered
        undecided = "it leaves legacy authentication clients out"
    platforms = policy.get("platforms")
    if platforms and ("all" not in platforms["include"] or platforms["exclude"]):
        return False, "", False                          # the platform is what the client says it is
    other = policy.get("other_conditions") or []
    if any(c in RISK for c in other):
        return False, "", False                          # only when Microsoft rates the sign-in or the user as risky
    if other:
        undecided = undecided or f"it sets a condition that is not evaluated ({', '.join(other)})"
    where, trusted = policy.get("locations"), False
    if where and "All" not in where["include"]:          # from some places only
        kinds = {place((locations or {}).get(i)) for i in where["include"] if i != "AllTrusted"}
        if kinds <= {RANGES, COUNTRY}:
            return False, "", False                      # trusted or named ranges, a chosen country: they are elsewhere
        undecided = undecided or f"it applies to {_NOT_DECIDED[sorted(kinds - {RANGES, COUNTRY})[0]]}"
    elif where:
        for i in where["exclude"]:
            kind = RANGES if i == "AllTrusted" else place((locations or {}).get(i))
            if kind == COUNTRY:
                return False, "", False                  # they sign in from that country
            if kind == RANGES:
                trusted = True
            else:
                undecided = undecided or f"it leaves out {_NOT_DECIDED[kind]}"
    return (None, undecided, trusted) if undecided else (True, "", trusted)


def asks(policy: dict) -> str | None:
    """What a password alone cannot give: BLOCK, DEVICE or FACTOR. "" when the policy asks for nothing of the kind,
    None when its grant is not one of the controls evaluated."""
    grant = policy.get("grant")
    if not grant:
        return ""
    controls = set(grant["controls"])
    if "block" in controls:
        return BLOCK
    kinds: list[str | None] = [FACTOR if c == "mfa" else DEVICE if c in ("compliantDevice", "domainJoinedDevice") else None
                               for c in sorted(controls)]
    if grant.get("strength"):
        kinds.append(FACTOR if grant["strength"].get("satisfies") == "mfa" else None)
    if grant.get("custom"):
        kinds.append(None)
    if grant["operator"] == "OR":            # one control is enough: the easiest one for whoever signs in
        if grant.get("terms_of_use"):
            return ""                        # anyone accepts terms of use
        if None in kinds:
            return None
        return FACTOR if FACTOR in kinds else DEVICE if kinds else ""
    if DEVICE in kinds:                      # all the controls are required
        return DEVICE
    if FACTOR in kinds:
        return FACTOR
    return None if None in kinds else ""


def sign_in(entra: dict, uid: str, audience: str = "") -> SignIn | None:
    """What Conditional Access does to a sign-in of this account with its password alone, from the internet. None
    when Conditional Access was not read. ``audience``: ``ARM`` or ``GRAPH``, what the token is asked for; a policy
    on Azure management alone counts for the first and does not apply to the second. Without an audience, such a
    policy is not decided, as any policy on selected applications."""
    access = (entra or {}).get("conditional_access")
    if access is None:
        return None
    user = (entra.get("users") or {}).get(uid) or {}
    blocks, factors, guards, waiting = [], [], [], []
    undecided: list[tuple[str, str]] = []
    for policy in access.get("policies") or []:
        apps = policy["applications"]
        kind = "register" if REGISTER in apps["user_actions"] else "access" if apps["all"] or apps["selected"] else ""
        wanted = asks(policy)
        if not kind or policy["state"] == "disabled" or wanted == "":
            continue
        management = kind == "access" and not apps["all"] and bool(apps.get("azure_management"))
        if management and audience == GRAPH:
            continue      # Azure management alone: not enforced for a token for Microsoft Graph
        applies, missing = covers(policy, uid, user, access)
        if applies is False:
            continue
        everywhere, unread, trusted = reaches(policy, access.get("locations"))
        if everywhere is False:
            continue
        notes = [n for n in (missing, unread) if n]
        if wanted is None:
            notes.append("what it asks for is not one of the controls evaluated")
        if kind == "access" and not apps["all"] and not (management and audience == ARM):
            notes.append("it targets selected applications")
        elif kind == "access" and (apps["excluded"] or apps["filtered"]):
            notes.append("it leaves some applications out")
        if policy["state"] != "enabled":     # report-only: evaluated by Microsoft, not enforced
            if not notes:
                waiting.append(policy["name"])
            continue
        if notes:
            undecided.append((policy["name"], notes[0]))
            continue
        (guards if kind == "register" else blocks if wanted in (BLOCK, DEVICE) else factors).append((policy["name"], trusted))

    def names(found: list[tuple[str, bool]]) -> str:
        return ", ".join(sorted(name for name, _ in found))

    if blocks:
        return SignIn(True, sorted(name for name, _ in blocks), all(t for _, t in blocks), undecided=undecided)
    if factors and guards:
        # from a trusted location it is closed only when one policy of each kind applies there too
        everywhere = any(not t for _, t in factors) and any(not t for _, t in guards)
        return SignIn(True, sorted(name for name, _ in factors + guards), not everywhere, undecided=undecided)
    if factors:
        why = (f"Conditional Access asks for multifactor authentication ({names(factors)}), but the account has no "
               "method: whoever signs in with the password is asked to register one, and no enforced policy protects "
               "that registration")
    elif access.get("security_defaults"):
        why = ("security defaults are on: every user is asked to register a multifactor method, and whoever signs in "
               "first with the password registers it")
    elif guards:
        why = (f"registering a method is protected ({names(guards)}), but no enforced policy asks this account for a "
               "second factor: the password signs in")
    else:
        why = "no enforced Conditional Access policy asks this account for more than its password"
    if waiting:
        why += f"; in report-only mode, so not enforced: {', '.join(sorted(waiting))}"
    return SignIn(False, why=why, undecided=undecided)

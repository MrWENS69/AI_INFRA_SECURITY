"""Is the inventory of a Windows host read over SSH the one read on the host itself? (#410)

Inventories of the same machine, taken seconds apart: one by `aisec recon host --target ssh://...`, one by
`aisec recon host --local`. What a machine holds must be the same in both. What moves between two readings of a
live machine (its listening sockets, the last logon of an account, whether a service runs right now) is printed, not
judged.

    python scripts/windows_remote_compare.py out/remote.json out/local.json [out/local-after.json]

With a third file, a second reading of the host itself taken after the one over SSH (#455): a live machine also
changes what it holds (an update replaces the program of a service). When the two readings of the host itself are
not the same, the machine moved between them: nothing is concluded and the exit code is 3, for the caller to read
the three again. Exit code 1: SSH and the host do not hold the same, and every entry that differs is printed.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path


def _names(rows, *keys) -> list:
    return sorted(json.dumps([row.get(k) for k in keys], sort_keys=True) for row in rows or [])


def held(inv: dict) -> dict:
    """What the machine holds: the same from one reading to the next."""
    w = inv.get("windows") or {}
    return {
        "format": inv.get("format"),
        "os": inv.get("os"),
        "administrator": inv.get("administrator"),
        "powershell": inv.get("powershell"),
        "not_read": sorted(json.dumps(x, sort_keys=True) for x in inv.get("not_read") or []),
        "updates": sorted(u.get("id") for u in (w.get("updates") or {}).get("installed") or []),
        "software": _names(w.get("software"), "name", "version"),
        "services": _names(w.get("services"), "name", "start_mode", "account", "command"),
        "administrators": _names(w.get("administrators"), "name", "sid", "class"),
        "users": _names(w.get("users"), "name", "sid", "enabled", "password_required"),
        "firewall": _names(w.get("firewall"), "profile", "enabled", "default_inbound", "default_outbound"),
        "shares": _names(w.get("shares"), "name", "path"),
        "firewall_active": w.get("firewall_active"),
        "networks": w.get("networks"),
        "firewall_rules": _names(w.get("firewall_rules"), "name", "action", "profiles", "protocol", "ports", "remote", "program",
                                 "package", "package_family", "app_id", "service", "authentication"),
        "settings": w.get("settings"),
        # the age of the signatures and their date move by themselves: what is set does not
        "defender": {key: (w.get("defender") or {}).get(key) for key in ("running_mode", "real_time", "tamper_protected")},
        "defender_preferences": w.get("defender_preferences"),
        "tasks": _names(w.get("tasks"), "path", "name", "sid", "run_level", "program"),
        "share_access": _names(w.get("share_access"), "share", "sid", "type", "right"),
        "share_paths": _names(w.get("share_paths"), "path", "kind", "exists", "rules"),
        "smb_server": w.get("smb_server"),
        "remote_desktop": w.get("remote_desktop"),
        "remote_desktop_settings": w.get("remote_desktop_settings"),
        "winrm": w.get("winrm"),
        "service_paths": _names(w.get("service_paths"), "path", "kind", "exists", "rules"),
    }


def moving(inv: dict) -> dict:
    """What a live machine changes by itself between two readings."""
    w = inv.get("windows") or {}
    return {
        "listening": sorted({f"{s.get('proto')}/{s.get('address')}:{s.get('port')}" for s in inv.get("listening") or []}),
        "services running": sorted(s.get("name") for s in w.get("services") or [] if s.get("state") == "Running"),
        "last logons": _names(w.get("users"), "name", "last_logon"),
    }


def missing_from(mine, other, limit: int = 12) -> str:
    """What one reading holds of a part and the other does not: the entries of a list, or the whole value."""
    if isinstance(mine, list) and isinstance(other, list):
        rest = [entry for entry in mine if entry not in other]
        shown = json.dumps(rest[:limit])
        return f"{len(rest)} entr{'y' if len(rest) == 1 else 'ies'} the other does not have: {shown[:3000]}" \
               + (" ..." if len(rest) > limit or len(shown) > 3000 else "")
    return json.dumps(mine)[:3000]


def main() -> int:
    if len(sys.argv) not in (3, 4):
        print(__doc__)
        return 2
    remote, local, *after = (json.loads(Path(p).read_text(encoding="utf-8")) for p in sys.argv[1:])
    a, b = held(remote), held(local)
    if after:
        c = held(after[0])
        moved = [key for key in b if b[key] != c[key]]
        if moved:
            print(f"the host changed between two readings of itself: {', '.join(moved)}")
            for key in moved:
                print(f"      {key}, before : {missing_from(b[key], c[key])}")
                print(f"      {key}, after  : {missing_from(c[key], b[key])}")
            print("nothing is concluded from these three readings")
            return 3
    different = [key for key in a if a[key] != b[key]]
    for key in a:
        size = len(a[key]) if isinstance(a[key], (list, dict)) else a[key]
        print(f"{'DIFFERENT' if key in different else 'same     '}  {key}: {size}")
        if key in different:
            print(f"      over SSH    : {missing_from(a[key], b[key])}")
            print(f"      on the host : {missing_from(b[key], a[key])}")
    for key, value in moving(remote).items():
        other = moving(local)[key]
        only = sorted(set(value) ^ set(other))
        print(f"moves      {key}: {len(value)} over SSH, {len(other)} on the host"
              + (f", not in both: {only[:8]}" if only else ", the same"))
    if remote.get("os", {}).get("id") != "windows":
        print("the remote inventory is not one of a Windows host")
        return 1
    print("the two inventories hold the same" if not different else f"not the same: {', '.join(different)}")
    return 1 if different else 0


if __name__ == "__main__":
    sys.exit(main())

"""Is the inventory of a Windows host read over SSH the one read on the host itself? (#410)

Two inventories of the same machine, taken seconds apart: one by `aisec recon host --target ssh://...`, one by
`aisec recon host --local`. What a machine holds must be the same in both. What moves between two readings of a
live machine (its listening sockets, the last logon of an account, whether a service runs right now) is printed, not
judged.

    python scripts/windows_remote_compare.py out/remote.json out/local.json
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


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__)
        return 2
    remote, local = (json.loads(Path(p).read_text(encoding="utf-8")) for p in sys.argv[1:])
    a, b = held(remote), held(local)
    different = [key for key in a if a[key] != b[key]]
    for key in a:
        size = len(a[key]) if isinstance(a[key], (list, dict)) else a[key]
        print(f"{'DIFFERENT' if key in different else 'same     '}  {key}: {size}")
        if key in different:
            print(f"      over SSH    : {json.dumps(a[key])[:600]}")
            print(f"      on the host : {json.dumps(b[key])[:600]}")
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

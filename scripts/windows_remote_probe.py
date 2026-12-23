"""What a Windows host answers over SSH, and which way of sending it a PowerShell script works (#410).

Read first, in Microsoft's pages: OpenSSH Server is a Windows capability (installed by default from Windows Server
2025); the key of an account that is an administrator goes in ``%ProgramData%\\ssh\\administrators_authorized_keys``;
the shell that answers is ``cmd.exe`` unless the registry says otherwise; and ``powershell.exe -Command -`` reads
"the command text ... from standard input", as ``-File -`` does. What those pages do not say is how PowerShell 5.1
runs a whole script that arrives that way. This probe asks a real host: it sends the script three ways and says, for
each, what came back. Nothing is written on the host.

    python scripts/windows_remote_probe.py --target user@127.0.0.1 --identity KEY --known-hosts FILE \\
        --script aisec/data/windows_inventory.ps1 --out out
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import time
from pathlib import Path

POWERSHELL = "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass"
WAYS = {
    # the two ways the page of powershell.exe names
    "command-dash": f"{POWERSHELL} -Command -",
    "file-dash": f"{POWERSHELL} -File -",
    # the whole of standard input read first, then run as one script
    "read-then-run": f'{POWERSHELL} -Command "& ([scriptblock]::Create([Console]::In.ReadToEnd()))"',
}
QUESTIONS = ("whoami", "echo %OS%", "ver", "cmd /c ver", "uname -s", "echo $PSVersionTable.PSVersion.Major")


def ssh(args, command: str, stdin: bytes | None = None, timeout: int = 300,
        inherit: bool = False) -> tuple[int, bytes, bytes, float]:
    """`inherit`: the standard input of this process is left to ssh as it is, instead of an empty one."""
    cmd = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "-o", f"UserKnownHostsFile={args.known_hosts}",
           "-o", "StrictHostKeyChecking=yes", "-i", args.identity, "-o", "IdentitiesOnly=yes", "-p", str(args.port),
           args.target, "--", command]
    start = time.time()
    if stdin is not None:
        proc = subprocess.run(cmd, input=stdin, capture_output=True, timeout=timeout)
    else:
        proc = subprocess.run(cmd, capture_output=True, timeout=timeout, stdin=None if inherit else subprocess.DEVNULL)
    return proc.returncode, proc.stdout, proc.stderr, time.time() - start


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--target", required=True, help="user@host")
    ap.add_argument("--port", type=int, default=22)
    ap.add_argument("--identity", required=True)
    ap.add_argument("--known-hosts", required=True)
    ap.add_argument("--script", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--expect", action="append", default=[], choices=sorted(WAYS),
                    help="a way that must return the inventory (the one aisec uses)")
    args = ap.parse_args()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    script = Path(args.script).read_bytes()
    report: dict = {"script_bytes": len(script), "questions": {}, "ways": {}}
    client = subprocess.run(["ssh", "-V"], capture_output=True, stdin=subprocess.DEVNULL, timeout=30)
    report["client"] = (client.stderr or client.stdout).decode("utf-8", "replace").strip()[:120]
    print(f"the ssh that answers on this machine: {shutil.which('ssh')} ({report['client']})")

    for question in QUESTIONS:
        code, stdout, stderr, _ = ssh(args, question, timeout=60)
        answer = stdout.decode("utf-8", "replace").strip()
        report["questions"][question] = {"exit": code, "answer": answer[:200],
                                         "error": stderr.decode("utf-8", "replace").strip()[-200:]}
        print(f"{question!r}: exit {code}: {answer[:120]!r}")
        if stderr.strip():
            print(f"   standard error: {stderr.decode('utf-8', 'replace').strip()[-300:]!r}")
    # the same question with the standard input of this process left to ssh as it is: a command that reads nothing
    # must not depend on it
    code, stdout, stderr, _ = ssh(args, "cmd /c ver", timeout=60, inherit=True)
    report["standard_input_left_as_it_is"] = {"exit": code, "answer": stdout.decode("utf-8", "replace").strip()[:200],
                                              "error": stderr.decode("utf-8", "replace").strip()[-300:]}
    print(f"'cmd /c ver', standard input left as it is: exit {code}: "
          f"{stdout.decode('utf-8', 'replace').strip()[:120]!r} {stderr.decode('utf-8', 'replace').strip()[-300:]!r}")

    worked = []
    for name, command in WAYS.items():
        code, stdout, stderr, seconds = ssh(args, command, stdin=script)
        (out / f"remote-{name}.txt").write_bytes(stdout)
        text = stdout.decode("utf-8-sig", "replace")
        result = {"exit": code, "seconds": round(seconds, 1), "stdout_bytes": len(stdout),
                  "starts": text[:60], "error": stderr.decode("utf-8", "replace").strip()[-400:]}
        try:
            raw = json.loads(text)
            raw = raw if isinstance(raw, dict) else {}
            result["format"] = raw.get("format")
            # a part of the inventory is an object that says whether it was read: {"ok": true, "value": ...}
            parts = {k: v for k, v in raw.items() if isinstance(v, dict) and ("ok" in v or "error" in v)}
            result["parts"] = sorted(parts)
            result["parts_not_read"] = sorted(k for k, v in parts.items() if not v.get("ok"))
        except ValueError as exc:
            result["not_json"] = str(exc)[:120]
        report["ways"][name] = result
        ok = code == 0 and str(result.get("format", "")).startswith("aisec-windows-raw")
        if ok:
            worked.append(name)
        print(f"{name}: exit {code}, {len(stdout)} bytes in {seconds:.1f} s, format {result.get('format')}, "
              f"parts {len(result.get('parts') or [])}{'' if ok else ' -> NOT the inventory: ' + repr(text[:160])}")
        if stderr.strip():
            print(f"   standard error: {stderr.decode('utf-8', 'replace').strip()[-300:]!r}")
    report["worked"] = worked
    (out / "remote-probe.json").write_text(json.dumps(report, indent=1), encoding="utf-8")
    print("ways that returned the inventory:", worked or "none")
    missing = [name for name in args.expect if name not in worked]
    if missing:
        print("expected to return the inventory, and did not:", missing)
    return 0 if worked and not missing else 1


if __name__ == "__main__":
    sys.exit(main())

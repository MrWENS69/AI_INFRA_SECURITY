"""ShellCheck (``shellcheck -f json1``) -> findings: shell scripts that break in dangerous ways.

ShellCheck is a correctness linter; most of its codes are style. The ones below decide what a script does when an
input or a variable is not what the author expected (empty, with spaces, with globs, attacker-controlled), so they
are raised; the rest stay informational. Recorded fixture: ShellCheck 0.12.0.

    shellcheck -f json1 $(git ls-files '*.sh') > out/shellcheck.json; aisec run -i out/shellcheck.json
"""
from __future__ import annotations

from typing import Any

from aisec.core.models import Finding, Severity

# code -> (severity, why it matters for security)
SECURITY = {
    2115: (Severity.HIGH, "rm -rf on a path built from a variable that may be empty: it deletes from /"),
    2091: (Severity.MEDIUM, "the output of a command is run as a command"),
    2029: (Severity.LOW, "the remote command is expanded locally: local values reach the remote shell unescaped"),
    2087: (Severity.LOW, "an unquoted here-document sent to a remote shell is expanded locally first"),
    2086: (Severity.LOW, "unquoted expansion: word splitting and globbing turn one value into several arguments"),
    2046: (Severity.LOW, "unquoted command substitution: its output is split into arguments and globbed"),
    2164: (Severity.LOW, "cd without a fallback: when it fails the script goes on in the wrong directory"),
    2045: (Severity.LOW, "iterating over ls output breaks on names with spaces or newlines"),
    2035: (Severity.INFO, "a glob that can expand to a name starting with a dash becomes an option"),
}
LEVEL = {"error": Severity.LOW, "warning": Severity.LOW, "info": Severity.INFO, "style": Severity.INFO}


def detect(data: Any) -> bool:
    if not isinstance(data, dict) or not isinstance(data.get("comments"), list) or len(data) != 1:
        return False
    first = data["comments"][0] if data["comments"] else {"code": 0, "level": "info", "file": ""}
    return isinstance(first, dict) and isinstance(first.get("code"), int) and "level" in first and "file" in first


def parse(data: dict) -> list[Finding]:
    out = []
    for c in data.get("comments", []):
        code = int(c.get("code", 0))
        sev, why = SECURITY.get(code, (LEVEL.get(str(c.get("level")), Severity.INFO), ""))
        where = f"{c.get('file', '')}:{c.get('line', 0)}"
        out.append(Finding(
            source="shellcheck", rule_id=f"shellcheck-SC{code}", title=f"SC{code}: {str(c.get('message', ''))[:150]}",
            severity=sev, resource=str(c.get("file", "")), location=where, category="sast",
            description=(f"{why}. " if why else "") + f"ShellCheck {c.get('level')} SC{code} at {where}: "
                        f"{c.get('message', '')} (https://www.shellcheck.net/wiki/SC{code})",
            references=[f"https://www.shellcheck.net/wiki/SC{code}"], tags=["shell"],
        ))
    return out

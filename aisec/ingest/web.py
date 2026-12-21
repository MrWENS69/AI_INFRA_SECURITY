"""Findings from an external web check (``aisec recon web``, format ``aisec-web-inventory``)."""
from __future__ import annotations

import re

from aisec.core.models import Finding, Severity

FORMAT = "aisec-web-inventory"
VERSION = re.compile(r"\d+\.\d+")


def detect(data) -> bool:
    return isinstance(data, dict) and data.get("format") == FORMAT


def parse(inv: dict) -> list[Finding]:
    site = inv.get("url", "")
    out: list[Finding] = []

    def add(rule: str, sev: Severity, title: str, description: str, location: str = "", category: str = "web") -> None:
        out.append(Finding(source="recon-web", rule_id=rule, title=title, severity=sev, resource=f"site {site}",
                           location=location or site, category=category, description=description, public=True,
                           tags=["web", "external"]))

    tls = inv.get("tls")
    if tls and tls.get("reachable"):
        now = inv.get("collected_at", 0)
        end = tls.get("not_after")
        if end and now:
            days = (end - now) // 86400
            if days < 0:
                add("web-tls-cert-expired", Severity.HIGH, "TLS certificate expired",
                    f"The certificate served expired {-days} day(s) ago: browsers refuse the site.")
            elif days < 14:
                add("web-tls-cert-expiring", Severity.MEDIUM, f"TLS certificate expires in {days} day(s)",
                    "Renew it, and check the automatic renewal (ACME / certbot timer).")
        if not tls.get("verified") and not (end and now and end < now):
            why = "self-signed" if tls.get("self_signed") else tls.get("error", "verification failed")
            add("web-tls-cert-untrusted", Severity.MEDIUM, "TLS certificate not trusted for this name",
                f"Browsers will warn: {why}. Use a certificate from a public CA for the site's name (e.g. ACME).")
        old = [v for v, on in (tls.get("protocols") or {}).items() if on]
        if old:
            add("web-tls-old-protocols", Severity.MEDIUM, f"Old TLS versions accepted ({', '.join(old)})",
                "TLS 1.0 / 1.1 are deprecated (RFC 8996). Serve TLS 1.2 and 1.3 only.")
    redirect = inv.get("http_redirect")
    if redirect and not (redirect["status"] in (301, 302, 307, 308) and redirect["location"].startswith("https://")):
        add("web-no-https-redirect", Severity.MEDIUM, "Plain HTTP is served without a redirect to HTTPS",
            f"http:// answered {redirect['status']} instead of a redirect to https://: credentials and cookies can "
            "travel unencrypted. Redirect everything (301) and add HSTS.")
    home = inv.get("home")
    if home:
        headers = home.get("headers") or {}
        if inv.get("tls"):
            hsts = headers.get("strict-transport-security", "")
            m = re.search(r"max-age=(\d+)", hsts)
            if not m or int(m.group(1)) < 15552000:
                add("web-missing-hsts", Severity.MEDIUM, "No HSTS (or max-age under 6 months)",
                    "Strict-Transport-Security: max-age=31536000; includeSubDomains keeps browsers on HTTPS.")
        missing = [h for h in ("content-security-policy", "x-content-type-options", "referrer-policy")
                   if h not in headers]
        if "x-frame-options" not in headers and "frame-ancestors" not in headers.get("content-security-policy", ""):
            missing.append("x-frame-options (or CSP frame-ancestors)")
        if missing:
            add("web-missing-headers", Severity.LOW, f"{len(missing)} security header(s) missing",
                "Missing: " + ", ".join(missing) + ".")
        weak = [c["name"] for c in home.get("cookies") or []
                if not (c["secure"] or not inv.get("tls")) or not c["httponly"] or not c["samesite"]]
        if weak:
            add("web-cookie-flags", Severity.MEDIUM, f"Cookies without Secure / HttpOnly / SameSite ({', '.join(weak)})",
                "Session cookies need Secure, HttpOnly and SameSite=Lax (or Strict).", category="web")
        banners = [f"{h}: {headers[h]}" for h in ("server", "x-powered-by") if VERSION.search(headers.get(h, ""))]
        if banners:
            add("web-version-banner", Severity.LOW, "Software versions in response headers",
                "; ".join(banners) + ". Hide them (server_tokens off; expose_php = Off).")
    for e in inv.get("exposed") or []:
        add("web-exposed-file", Severity.parse(e["severity"]), f"Exposed: /{e['path']} ({e['what']})",
            f"/{e['path']} is downloadable and its content matches a {e['what']}. Remove it from the web root or "
            "deny it in the server config (e.g. location ~ /\\. { deny all; }).", f"{site}{e['path']}",
            category="secrets" if e["severity"] == "critical" else "web")
    for k in inv.get("client_keys") or []:
        sev = {"critical": Severity.CRITICAL, "high": Severity.CRITICAL, "medium": Severity.MEDIUM}.get(k["severity"],
                                                                                                    Severity.MEDIUM)
        note = (" Google keys are often public by design: check that it is restricted to your site (HTTP referrer) "
                "and to the APIs it needs." if k["type"] == "Google API key" else
                " Anyone who opens the site can read it: revoke it now, then move the call to a backend.")
        add("web-client-api-key", sev, f"{k['type']} in the site's JavaScript ({k['file']})",
            f"A {k['type']} is shipped to every visitor in {k['file']} (key fingerprint {k['sha256']}; the key itself is "
            f"not stored).{note}", location=f"{site.rstrip('/')}{k['file'] if k['file'].startswith('/') else ''}",
            category="secrets")
    writes = re.compile(r"(write|delete|remove|send|exec|run|create|update|push|deploy|shell|command|transfer|pay|"
                        r"upload|edit)", re.I)
    for e in inv.get("ai_endpoints") or []:
        where = f"{site.rstrip('/')}{e['path']}"
        if e["kind"] == "ollama":
            add("web-ollama-exposed", Severity.HIGH, f"Ollama API open to anyone ({e['path']})",
                f"Models {', '.join(e['models'][:8]) or '(none yet)'} can be run by anyone, and the API also lets "
                "anyone pull models (disk, bandwidth) and delete them. Bind Ollama to 127.0.0.1 (OLLAMA_HOST) and put "
                "an authenticating proxy in front if it must be reached.", location=where, category="llm")
        elif e["kind"] == "openai-compatible":
            add("web-model-api-exposed", Severity.HIGH, f"Model API answers without a key ({e['path']})",
                f"An OpenAI-compatible server lists {', '.join(e['models'][:8])} without authentication: free "
                "inference for anyone, and whatever the model can reach. Require an API key (vLLM --api-key, "
                "LM Studio / LocalAI auth) or keep it on a private network.", location=where, category="llm")
        elif e["kind"] == "mcp":
            risky = [t for t in e["tools"] if writes.search(t)]
            add("web-mcp-exposed", Severity.HIGH if risky else Severity.MEDIUM,
                f"MCP server open without authentication ({e['path']}, {len(e['tools'])} tool(s))",
                f"Anyone can list and call its tools ({', '.join(e['tools'][:10])}"
                f"{'; tools that change things: ' + ', '.join(risky[:5]) if risky else ''}). Require OAuth / a token "
                "on the MCP endpoint, or keep it local.", location=where, category="llm")
        elif e["kind"] == "a2a-agent-card" and not e.get("authentication"):
            add("web-agent-card-no-auth", Severity.LOW, f"A2A agent card without authentication ({e['path']})",
                f"Agent '{e['name']}' advertises skills ({', '.join(e['skills'][:8])}) and declares no security "
                "scheme: check that its endpoint really requires authentication.", location=where, category="llm")
    for d in inv.get("listings") or []:
        add("web-directory-listing", Severity.MEDIUM, f"Directory listing enabled ({d})",
            "Anyone can browse the files of this folder. Disable autoindex / Options -Indexes.", f"{site}{d.lstrip('/')}")
    return out

"""Findings from an external web check (``aisec recon web``, format ``aisec-web-inventory``)."""
from __future__ import annotations

import re

from aisec.core.models import Finding, Severity

FORMAT = "aisec-web-inventory"
VERSION = re.compile(r"\d+\.\d+")


def detect(data) -> bool:
    return isinstance(data, dict) and data.get("format") == FORMAT


# what an anonymous caller can do when the service's API answers without credentials
AI_SERVICES = {
    "jupyter": ("Jupyter server", Severity.CRITICAL, "anyone can start a kernel and run code on the server, with its "
                "files and credentials", "Set a token or password (ServerApp.token / identity provider) and do not "
                "expose the port; use JupyterHub with authentication for shared access."),
    "ray": ("Ray dashboard", Severity.CRITICAL, "the jobs API runs any command on the cluster (the ShadowRay attacks "
            "used exactly this)", "Turn Ray's token authentication on (the default in recent versions), bind the "
            "dashboard to localhost, and reach it through a tunnel."),
    "mlflow": ("MLflow tracking server", Severity.HIGH, "anyone can read and change experiments, registered models and "
               "their artifacts, and plant a model that runs code when loaded", "Enable MLflow authentication "
               "(mlflow server --app-name basic-auth) or put an authenticating proxy in front."),
    "litellm": ("LiteLLM proxy", Severity.HIGH, "anyone can call the models with the provider keys the proxy holds "
                "(your bill) and read what it lists", "Set a master key (LITELLM_MASTER_KEY) and issue virtual keys "
                "per caller."),
    "qdrant": ("Qdrant vector database", Severity.HIGH, "anyone can read, change and delete the collections behind "
               "the RAG application (data theft, RAG poisoning)", "Set an API key (QDRANT__SERVICE__API_KEY) and keep "
               "the port private."),
    "chroma": ("Chroma vector database", Severity.HIGH, "anyone can read, change and delete the collections behind "
               "the RAG application (data theft, RAG poisoning)", "Enable Chroma's authentication (token or basic "
               "auth provider) and keep the port private."),
    "weaviate": ("Weaviate vector database", Severity.HIGH, "anyone can read, change and delete the collections "
                 "behind the RAG application (data theft, RAG poisoning)", "Turn anonymous access off "
                 "(AUTHENTICATION_ANONYMOUS_ACCESS_ENABLED=false) with API keys or OIDC, enable RBAC, and keep the "
                 "port private."),
    "langflow": ("Langflow", Severity.MEDIUM, "the flow editor's API is reachable, and Langflow before 1.3.0 runs "
                 "Python for anyone through /api/v1/validate/code (CVE-2025-3248, in CISA KEV, used by ransomware "
                 "crews)", "Update Langflow (1.3.0 or later), turn authentication on (LANGFLOW_AUTO_LOGIN=false) and "
                 "keep it off the internet."),
    "open-webui": ("Open WebUI", Severity.CRITICAL, "whoever opens it uses the models and the connected tools as "
                   "the admin, who runs Python on the server through functions and tools", "Keep authentication on "
                   "(WEBUI_AUTH=True), create the admin account before publishing it, and keep sign-up off unless the "
                   "instance is meant to be public."),
    "n8n": ("n8n", Severity.HIGH, "its workflows run code and hold the credentials of every connected service",
            "Keep n8n behind a VPN or an authenticating proxy, update it (several advisories are known exploited), and "
            "set up the owner account before publishing it."),
    "comfyui": ("ComfyUI", Severity.HIGH, "it has no authentication: anyone queues workflows on its GPU, reads the "
                "generated images and its logs, and uses every installed custom node, some of which run code",
                "Put authentication in front (a reverse proxy), keep ComfyUI on localhost or a private network, and "
                "install only the custom nodes you need."),
    "vllm": ("vLLM model server", Severity.HIGH, "anyone runs the served models on its GPUs (cost, capacity) and can "
             "query them at will", "Start vLLM with --api-key (VLLM_API_KEY from a secret), keep the port private, and "
             "put an authenticating gateway in front of shared servers."),
    "tgi": ("Text Generation Inference", Severity.MEDIUM, "its model information answers anyone; whether the generation "
            "routes ask for a key is not visible from a GET (they do only with --api-key)", "Start it with --api-key "
            "and keep the port private; Text Generation Inference is in maintenance, so plan a move to a maintained "
            "server."),
    "triton": ("Triton Inference Server", Severity.HIGH, "anyone runs the deployed models and reads their names, "
               "configuration and statistics (and, with explicit model control, loads and unloads models)",
               "Restrict the APIs (--http-restricted-api) or put an authenticating proxy in front, and keep the HTTP "
               "and gRPC ports private."),
    "localai": ("LocalAI", Severity.HIGH, "anyone runs inference on it (free compute) and, through its model gallery, "
                "can make it download and load models", "Set an API key (LOCALAI_API_KEY) and keep the port private; "
                "put an authenticating proxy in front of a shared instance."),
    "flowise": ("Flowise", Severity.MEDIUM, "its flows run code and hold the credentials of every connected service, "
                "and several versions have known authentication-bypass and remote-code-execution advisories",
                "Keep Flowise behind an authenticating proxy or VPN, update it, and never expose it to the internet."),
    "gradio": ("Gradio app", Severity.LOW, "the app's functions can be called through its API by anyone, not only "
               "through the page", "Check the app is meant to be public; add auth=(...) to launch() otherwise, and "
               "keep Gradio updated (file-access advisories are frequent)."),
}


# services whose protection is not visible from a GET: reported as reachable, not as asking for credentials
REACHABLE_ONLY = {"tgi", "flowise"}
# named OpenAI-compatible model servers; when one is found, the generic web-model-api-exposed is redundant
MODEL_API_SERVICES = {"vllm", "litellm", "localai", "tgi"}
# what a fingerprint saw beyond open / asks for credentials: (rule, severity, title end, what it means, fix)
STATES = {
    ("open-webui", "auth-off"): (
        "web-ai-service-open:open-webui", Severity.CRITICAL, "with authentication off",
        "whoever opens it is signed in as the admin (WEBUI_AUTH=False), and the admin runs Python on the server "
        "through functions and tools", "Turn authentication back on (WEBUI_AUTH=True, the default), create the admin "
        "account, and keep the instance off the internet."),
    ("open-webui", "no-admin"): (
        "web-ai-service-unclaimed:open-webui", Severity.CRITICAL, "without an admin account",
        "the first person to sign up becomes the admin, who runs Python on the server through functions and tools",
        "Create the admin account now, or take the instance offline until it is set up."),
    ("open-webui", "signup-open"): (
        "web-ai-service-signup-open:open-webui", Severity.MEDIUM, "with sign-up open",
        "anyone can create an account; new accounts wait for an admin's approval by default (DEFAULT_USER_ROLE "
        "pending), unless that default was changed", "Turn sign-up off (ENABLE_SIGNUP=False, or in the admin "
        "settings) unless the instance is meant to be public, and keep DEFAULT_USER_ROLE=pending."),
    ("n8n", "no-owner"): (
        "web-ai-service-unclaimed:n8n", Severity.CRITICAL, "without an owner account",
        "the owner account is not set up, so the first visitor creates it and then runs workflows, with code nodes "
        "and every credential added later, on the server", "Set up the owner account now, or take the instance "
        "offline until it is set up."),
    ("comfyui", "manager"): (
        "web-ai-service-manager-open:comfyui", Severity.CRITICAL, "with ComfyUI-Manager",
        "anyone can queue workflows and, through ComfyUI-Manager at its default security level, install custom nodes "
        "from the registry: third-party Python that then runs in the server", "Put authentication in front, keep "
        "ComfyUI off the internet, and set ComfyUI-Manager's security_level to strong (it then refuses installs)."),
}


def _version(v: str) -> tuple:
    parts = [int(x) for x in re.findall(r"\d+", v)[:3]]
    return tuple(parts + [0] * (3 - len(parts)))


def _ai_service(add, e: dict, site: str) -> None:
    name, severity, what, fix = AI_SERVICES.get(e["service"], (e["service"], Severity.MEDIUM, "", ""))
    version = f" {e['version']}" if e.get("version") else ""
    where = f"{site.rstrip('/')}{e.get('path') or ''}"
    if e["service"] == "langflow":
        exploited = bool(e.get("version")) and _version(e["version"]) < (1, 3, 0)
        add("web-ai-service-known-exploited:langflow" if exploited else "web-ai-service-reachable:langflow",
            Severity.CRITICAL if exploited else severity,
            f"{name}{version} reachable" + (" (before 1.3.0: CVE-2025-3248, known exploited)" if exploited else ""),
            f"The {name} API answered ({e.get('evidence')}): {what}.", location=where, category="llm",
            remediation=fix, tags=["ai", "ai-service", "langflow"] + (["kev"] if exploited else []))
        return
    if (e["service"], e.get("state") or "") in STATES:
        rule, sev, how, meaning, state_fix = STATES[(e["service"], e["state"])]
        add(rule, sev, f"{name}{version} reachable {how}",
            f"The {name} answered a read-only request ({e.get('evidence')}): {meaning}.", location=where,
            category="llm", remediation=state_fix, tags=["ai", "ai-service", e["service"], e["state"]])
        return
    models = f" Models served: {', '.join(e['models'][:10])}." if e.get("models") else ""
    if e.get("open") is None and e["service"] in REACHABLE_ONLY:
        add(f"web-ai-service-reachable:{e['service']}", severity, f"{name}{version} reachable",
            f"The {name} answered a read-only request ({e.get('evidence')}): {what}.{models}", location=where,
            category="llm", remediation=fix, tags=["ai", "ai-service", e["service"]])
        return
    if e.get("open"):
        add(f"web-ai-service-open:{e['service']}", severity, f"{name}{version} answers without credentials",
            f"The {name} API answered a read-only request ({e.get('evidence')}) without credentials: {what}.{models}",
            location=where, category="llm", remediation=fix, tags=["ai", "ai-service", e["service"]])
    else:
        add(f"web-ai-service-exposed:{e['service']}", Severity.LOW if e["service"] in ("jupyter", "ray") else
            Severity.INFO, f"{name}{version} reachable (it asks for credentials)",
            f"The {name} login or API is reachable from here and asks for credentials. Keep it off the internet if "
            "it does not need to be there: a weak token or the next authentication bypass is all that separates it "
            f"from: {what}.", location=where, category="llm", tags=["ai", "ai-service", e["service"]])


def parse(inv: dict) -> list[Finding]:
    site = inv.get("url", "")
    out: list[Finding] = []

    def add(rule: str, sev: Severity, title: str, description: str, location: str = "", category: str = "web",
            remediation: str = "", tags: list[str] | None = None) -> None:
        out.append(Finding(source="recon-web", rule_id=rule, title=title, severity=sev, resource=f"site {site}",
                           location=location or site, category=category, description=description, public=True,
                           remediation=remediation, tags=["web", "external", *(tags or [])]))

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
        place = "the home page" if k["file"] == "/ (page)" else f"the site's JavaScript ({k['file']})"
        add("web-client-api-key", sev, f"{k['type']} in {place}",
            f"A {k['type']} is shipped to every visitor in {k['file']} (key fingerprint {k['sha256']}; the key itself is "
            f"not stored).{note}", location=f"{site.rstrip('/')}{k['file'] if k['file'].startswith('/') else ''}",
            category="secrets")
    writes = re.compile(r"(write|delete|remove|send|exec|run|create|update|push|deploy|shell|command|transfer|pay|"
                        r"upload|edit)", re.I)
    # a named model server already identifies the OpenAI-compatible API; the generic finding is only a last resort
    named_model_api = any(e.get("kind") == "ai-service" and e.get("service") in MODEL_API_SERVICES
                          for e in inv.get("ai_endpoints") or [])
    for e in inv.get("ai_endpoints") or []:
        where = f"{site.rstrip('/')}{e.get('path') or ''}"
        if e["kind"] == "ai-service":
            _ai_service(add, e, site)
            continue
        if e["kind"] == "ollama":
            ver = f" {e['version']}" if e.get("version") else ""
            add("web-ollama-exposed", Severity.HIGH, f"Ollama{ver} API open to anyone ({e['path']})",
                f"Models {', '.join(e['models'][:8]) or '(none yet)'} can be run by anyone, and the API also lets "
                "anyone pull models (disk, bandwidth) and delete them. Bind Ollama to 127.0.0.1 (OLLAMA_HOST) and put "
                "an authenticating proxy in front if it must be reached.", location=where, category="llm")
        elif e["kind"] == "openai-compatible" and not named_model_api:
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
    cms = inv.get("cms") or {}
    if cms:
        name, version = cms["name"], cms.get("version") or "unknown version"
        comps = cms.get("components") or []
        shown = ", ".join(f"{c['kind']} {c['slug']} {c['version'] or '(version hidden)'}" for c in comps[:10])
        add("web-cms-detected", Severity.INFO, f"{name} {version}",
            f"The site runs {name} {version} (from {cms.get('source', 'the page')})"
            + (f"; it loads {shown}" if shown else "") + ". Check each version against the advisories: "
            "`aisec scan nuclei` runs the public templates for them on in-scope sites.")
        if cms.get("version") and cms.get("source") in ("generator", "readme.html", "joomla.xml"):
            add("web-cms-version-exposed", Severity.LOW, f"{name} version published ({version})",
                f"The exact {name} version is readable ({cms['source']}): attackers pick exploits by version. Remove "
                "the generator tag, readme.html / CHANGELOG.txt / manifests from the web root, and keep the core "
                "updated.")
        for item in cms.get("advisories") or []:   # aisec recon web --advisories
            out.append(Finding.from_dict(item))
        if cms.get("xmlrpc"):
            add("web-wordpress-xmlrpc", Severity.MEDIUM, "WordPress xmlrpc.php is enabled",
                "xmlrpc.php accepts password guesses in bulk (system.multicall) and pingbacks that make the site "
                "request other URLs. Disable it (a plugin, or deny /xmlrpc.php in the server) unless a client needs it.",
                location=f"{site.rstrip('/')}/xmlrpc.php")
        if cms.get("users_listed"):
            add("web-wordpress-user-enumeration", Severity.LOW,
                f"WordPress lists {cms['users_listed']} user(s) to anyone",
                "/wp-json/wp/v2/users gives login names (slugs) to anyone: half of a password-guessing attack. "
                "Restrict the users endpoint to authenticated requests.",
                location=f"{site.rstrip('/')}/wp-json/wp/v2/users")
    for item in inv.get("ai_service_advisories") or []:   # aisec recon web --advisories
        out.append(Finding.from_dict(item))
    for d in inv.get("debug_tools") or []:
        where = f"{site.rstrip('/')}{d['path']}"
        if d["tool"] == "Laravel Ignition":
            run = d.get("can_execute_commands")
            add("web-debug-tool-exposed", Severity.CRITICAL if run else Severity.HIGH,
                f"Laravel Ignition reachable ({d['path']})" + (", can run solutions" if run else ""),
                "Laravel's debug error page is on in production (APP_DEBUG). With runnable solutions on, old Ignition "
                "versions give remote code execution (CVE-2021-3129, in CISA KEV): set APP_DEBUG=false, update "
                "facade/ignition / spatie/laravel-ignition, and check the logs for calls to "
                "/_ignition/execute-solution.", location=where)
        else:
            add("web-debug-tool-exposed", Severity.HIGH, f"{d['tool']} reachable ({d['path']})",
                "A framework debug tool is on in production: it shows requests, configuration, environment "
                "variables and often credentials. Turn debug mode off (APP_ENV=prod) and remove the profiler package "
                "from production builds.", location=where)
    for d in inv.get("listings") or []:
        add("web-directory-listing", Severity.MEDIUM, f"Directory listing enabled ({d})",
            "Anyone can browse the files of this folder. Disable autoindex / Options -Indexes.", f"{site}{d.lstrip('/')}")
    cloaking = inv.get("ai_cloaking") or {}
    served = [a for a in cloaking.get("agents") or [] if a.get("passages")]
    if served:
        names = ", ".join(a["agent"] for a in served)
        first = served[0]["passages"][0]
        shown = "; ".join(f"{p['how']}: \"{p['text'][:160]}\"" for a in served[:1] for p in a["passages"][:3])
        add("web-ai-cloaking", Severity.HIGH, f"The site serves AI agents instructions a browser does not get ({names})",
            f"Asked as {names}, the home page holds text aimed at an AI model that the same page asked as a browser "
            f"does not hold ({shown}). An assistant that reads this site for its user is told something the "
            "people who visit it, and the tools that check it, never see. A site does not do this by itself: "
            "look for what was added to it (a plugin, a rule of the web server or of the CDN, a compromised "
            "template), and compare what it serves under each name.",
            remediation="Find what answers by the user agent (server or CDN rules, plugins, templates changed "
                        "recently) and remove it; then treat the site as compromised until you know how it came.",
            tags=["ai", "prompt-injection"] + ([first["kind"]] if first.get("kind") else []))
    return out

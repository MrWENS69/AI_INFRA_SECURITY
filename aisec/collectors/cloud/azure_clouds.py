"""The Azure clouds: where Azure Resource Manager and Microsoft Graph of each are served.

Every address is read in a Microsoft source, not written from memory:

- the cloud definitions of Microsoft's own command line (Azure/azure-cli,
  ``src/azure-cli-core/azure/cli/core/cloud.py``): ``resource_manager`` and ``microsoft_graph_resource_id`` of
  ``AzureCloud``, ``AzureUSGovernment`` and ``AzureChinaCloud``;
- Microsoft Graph's page on national cloud deployments (service root endpoints), for the two US Government
  levels: "If you're working in a Microsoft 365 GCC High environment, use https://portal.azure.us and
  https://graph.microsoft.us", "in a Microsoft 365 DoD environment, use https://portal.azure.us and
  https://dod-graph.microsoft.us". The same Azure portal for both: the same Azure cloud, another Microsoft Graph.

A token is asked for the address it is used on: the Azure CLI gives one for a ``--resource`` of the cloud it is
logged in to.
"""
from __future__ import annotations

PUBLIC = "public"
CLOUDS: dict[str, dict[str, str]] = {
    PUBLIC: {"name": "Azure", "arm": "https://management.azure.com", "graph": "https://graph.microsoft.com"},
    "usgov": {"name": "Azure Government", "arm": "https://management.usgovcloudapi.net",
              "graph": "https://graph.microsoft.us"},
    "usgov-dod": {"name": "Azure Government (DoD)", "arm": "https://management.usgovcloudapi.net",
                  "graph": "https://dod-graph.microsoft.us"},
    "china": {"name": "Azure operated by 21Vianet", "arm": "https://management.chinacloudapi.cn",
              "graph": "https://microsoftgraph.chinacloudapi.cn"},
}


def cloud(name: str | None) -> dict[str, str]:
    """The addresses of a cloud, by the name aisec gives it. ``None`` or empty: the public cloud."""
    key = (name or PUBLIC).strip().lower()
    if key not in CLOUDS:
        raise ValueError(f"unknown Azure cloud {name!r} (known: {', '.join(CLOUDS)})")
    return CLOUDS[key]

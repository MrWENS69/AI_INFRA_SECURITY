#!/usr/bin/env python3
"""
Skeleton for fetching CVE feeds (NVD).
To be extended with filtering, normalization and agent integration.
"""
import json
from datetime import datetime
from pathlib import Path

import requests

NVD_RECENT = "https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=20"

def fetch_recent_cves(output_path: str = "data/cve_recent.json"):
    print(f"Fetching recent CVEs from NVD...")
    try:
        resp = requests.get(NVD_RECENT, timeout=30)
        resp.raise_for_status()
        data = resp.json()

        Path(output_path).parent.mkdir(parents=True, exist_ok=True)
        Path(output_path).write_text(json.dumps(data, indent=2))
        print(f"Saved {len(data.get('vulnerabilities', []))} CVEs to {output_path}")
        return data
    except Exception as e:
        print(f"Error: {e}")
        return None

if __name__ == "__main__":
    fetch_recent_cves()

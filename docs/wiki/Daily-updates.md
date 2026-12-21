# Daily updates

aisec is meant to be current every day, not every week.

| When (UTC) | What runs | Result |
|---|---|---|
| 04:23 | threat intelligence: CISA KEV, EPSS, public exploits (Metasploit, Exploit-DB, nuclei), NVD, GitHub advisories | one `daily-intel` issue when the risk of an open finding changes; the cache every other run triages with |
| 04:23 | detection gaps: CVEs added to KEV in the last 30 days that aisec cannot detect | one `detection-gap` issue each, closed automatically once a detection exists |
| 04:23 | MITRE ATLAS: the latest release against the attack corpus and the scanner rules | the coverage in the summary; one `atlas-coverage` issue per new technique nothing covers |
| 05:17 | the whole pipeline: today's Semgrep registry rules, Trivy database and nuclei templates, the live labs, the LLM red team against the hardened lab agent | a regression or a new risk shows up the same day |
| every change | tests on Python 3.11 to 3.14, live labs, Kyverno policies, the Helm chart on a kind cluster, the image build and scan | nothing merges red |

On your own systems, `aisec watch` does the same with the `intel` and `kev-match` collectors.

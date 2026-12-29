# Daily updates

aisec is meant to be current every day, not every week.

| When (UTC) | What runs | Result |
|---|---|---|
| 04:23 | threat intelligence: CISA KEV, EPSS, public exploits (Metasploit, Exploit-DB, nuclei), NVD, GitHub advisories | one `daily-intel` issue when the CVE of an open finding enters KEV, gets a weaponized exploit or becomes likely to be exploited; the cache every other run triages with |
| 04:23 | detection gaps: CVEs added to KEV in the last 30 days that aisec cannot detect | one `detection-gap` issue each, closed automatically once a detection exists |
| 04:23 | MITRE ATLAS: the latest release against the attack corpus and the scanner rules | the coverage in the summary; one `atlas-coverage` issue per new technique nothing covers |
| 04:41 | the published packages: the install lines of the README, run as a user would | a package that no longer installs shows up the same day |
| 05:17 | the whole pipeline: today's Semgrep registry rules, Trivy database and nuclei templates, the live labs, the LLM red team against the hardened lab agent | a regression or a new risk shows up the same day |
| 05:37, 05:47 | the server image and the Helm chart on a kind cluster | the pinned base image and tools still resolve; the chart still installs |
| weekly | the pinned tools against their latest releases; the Nix flake; the Windows checks on real Windows machines; CodeQL; OpenSSF Scorecard | what moved shows up within the week |
| every change | tests on Python 3.11 to 3.14, live labs, Kyverno policies, the image build and scan; Windows jobs when Windows files change | nothing merges red |
| every release | the wheel, the source archive, their signature, the Homebrew formula and the Arch `PKGBUILD`; the container images | the packaging files of the release come back to the repository in a pull request its own workflow checks and merges |

On your own systems, `aisec watch` does the same with the `intel`, `kev-match` and `version-match` collectors.

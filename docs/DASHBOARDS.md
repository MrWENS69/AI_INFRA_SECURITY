# Dashboards

## What exists: `aisec dashboard`

A local web page to read what aisec knows, served by aisec itself:

```bash
uv run aisec dashboard --kb data/aisec.db          # http://127.0.0.1:8765/  (--port, --lang fr)
```

It shows the last run (the findings per severity level, the priorities, what changed since the run before, the
fixes that wait for an approval), the open findings with the most urgent first, each finding with why it has its
priority and the fixes proposed for it, each proposed fix with its steps and its policy, and the audit trail
(who approved what, what was applied). It is the knowledge base that `aisec run` and `aisec watch` write, read
as it is at the time of the request.

**It is read only.** The page answers `GET` and nothing else, and opens the knowledge base so that it cannot be
written. To approve, refuse or apply a fix, the command line is still the way: `aisec approvals`. Doing it from
the page is the next step (see below).

**It answers to this machine only.** The page has no sign-in: whoever reaches it reads the findings. So it
listens on `127.0.0.1` (or `localhost`, `::1`) and refuses any other address. To read it from another machine,
forward the port over SSH (`ssh -L 8765:127.0.0.1:8765 host`), which keeps the sign-in of SSH.

How it is built, and why:

- **the standard library only** (`http.server`), no framework: a handful of pages written on the server from
  the knowledge base do not need one, and each dependency is one more thing to pin and to watch in a security
  tool. Python's documentation says of `http.server` that it "is not recommended for production. It only
  implements basic security checks": the page is one person's local tool, and what the standard server does
  not do is done by the page. It serves no file and knows a fixed list of routes; it refuses a request whose
  `Host` is not this machine (a web page elsewhere cannot reach it through a name that points here); every
  answer forbids embedding the page and loading anything from outside;
- **what a scanner wrote is text**: every value is escaped as in the HTML report, and the links of the page are
  built from its own routes and from an identifier that is checked, never from such text;
- **the words of the report**: the page uses the style and the language file of the HTML report, so it is in
  French with `--lang fr`. The text of the findings stays in English, as in the report.

## What it does not do yet

Tracked in the ticket "a local web interface to read the findings and approve the remediations", in steps:

1. read only: done;
2. approve and refuse a fix from the page: a secret made when the page starts, asked for by every request that
   changes something, and a request from another site refused;
3. apply and roll back, through the same code as `aisec approvals apply`, with its dry run shown first. A
   destructive fix is never applied by the page on its own.

## The other ways to look at the results

- **the HTML report** (`out/latest-report.html`): one file that opens offline and in a mail client, with the
  trends over the runs. `aisec run --notify` can attach it to a mail;
- **GitHub code scanning, GitLab**: `aisec export sarif`, `aisec export gitlab-sast` put the findings where the code
  is reviewed;
- **a SIEM**: `aisec export ocsf` for the findings, `aisec export sigma` for detection rules.

## Why not Grafana by default

A Prometheus, Grafana and exporters stack is heavy to run and to keep up for what is, here, a list of findings
and of fixes with their text. It remains a good choice for metrics over time; it is not what aisec ships.

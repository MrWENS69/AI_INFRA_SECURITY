# Dashboards

## What exists: `aisec dashboard`

A local web page to read what aisec knows, served by aisec itself:

```bash
uv run aisec dashboard --kb data/aisec.db          # http://127.0.0.1:8765/  (--port to change it)
```

It shows the last run (the findings per severity level, the priorities, what changed since the run before, the
fixes that wait for an approval), the open findings with the most urgent first, each finding with why it has its
priority and the fixes proposed for it, each proposed fix with its steps and its policy, and the audit trail
(who approved what, what was applied). It is the knowledge base that `aisec run` and `aisec watch` write, read
as it is at the time of the request.

**It is read only, unless you turn decisions on.** As started above, the page answers `GET` and nothing else, and
opens the knowledge base so that it cannot be written. To approve or refuse a fix from the page, see "Deciding
from the page" below. Applying a fix is still the command line: `aisec approvals apply`.

**It answers to this machine only.** The page has no sign-in: whoever reaches it reads the findings. So it
listens on `127.0.0.1` (or `localhost`, `::1`) and refuses any other address. To read it from another machine,
forward the port over SSH (`ssh -L 8765:127.0.0.1:8765 host`), which keeps the sign-in of SSH.

How it is built, and why:

- **the standard library only** (`http.server`, one thread per request), no framework: a handful of pages written on the server from
  the knowledge base do not need one, and each dependency is one more thing to pin and to watch in a security
  tool. Python's documentation says of `http.server` that it "is not recommended for production. It only
  implements basic security checks": the page is one person's local tool, and what the standard server does
  not do is done by the page. It serves no file and knows a fixed list of routes; it refuses a request whose
  `Host` is not this machine (a web page elsewhere cannot reach it through a name that points here); every
  answer forbids embedding the page and loading anything from outside;
- **what a scanner wrote is text**: every value is escaped as in the HTML report, and the links of the page are
  built from its own routes and from an identifier that is checked, never from such text;
- **the look of the report**: the page uses the style and the building blocks of the HTML report.

## Deciding from the page

```bash
uv run aisec dashboard --kb data/aisec.db --decide
# aisec dashboard: http://127.0.0.1:8765/ (this machine only; Ctrl+C to stop)
# decisions are on: approving or refusing a fix from its page asks for this key: <a key made for this start>
```

The page of a fix that waits for an approval then holds a form: your name, the key, and two buttons, Approve and
Refuse. The decision is the one `aisec approvals approve|reject` takes: the same function, the same state, the
same event in the audit trail, which also says that it was taken from the dashboard. **Nothing is applied from
the page**: an approved fix is applied with `aisec approvals apply`, with its dry run first, as before.

Why a key, and why typed each time. The page has no sign-in and listens on the machine: every account of the
machine can connect to it. And a web page open in your browser can make the browser send a request to it (a
forged request). One thing answers both: a key that only the person who started the page has.

- it is made when the page starts and shown once, in the terminal. A new start makes a new one;
- it is never written in a page, in an address or in a cookie. The browser has nothing to attach by itself, so
  a forged request has nothing to ride on, and another account that reads the pages does not find it there.
  OWASP's guidance on forged requests says of such a secret that it "must not be leaked in the server logs or
  in the URL";
- a request that says it comes from elsewhere is refused before anything is read: `Sec-Fetch-Site` must be
  `same-origin` and `Origin` must be the page's own address, when the browser sends them;
- the request that decides is `POST /proposal/<n>/decide` and nothing else; the knowledge base is opened for
  writing for that request only;
- only a fix that waits gets the form. A change of mind on a decision already taken stays on the command line.

What to know before turning it on:

- **the key is in your terminal.** Do not use `--decide` where that output is collected in a log other people
  read (a service manager, a CI job);
- the name you type is recorded as given, like `--by` on the command line: the key says that the request comes
  from whoever started the page, not who that is;
- over SSH port forwarding, the page is reached by whoever can reach the forwarded port on your side.

## What it does not do yet

Tracked in the ticket "a local web interface to read the findings and approve the remediations":

- apply and roll back from the page, through the same code as `aisec approvals apply`, with its dry run shown
  first. A destructive fix is never applied by the page on its own.

## The other ways to look at the results

- **the HTML report** (`out/latest-report.html`): one file that opens offline and in a mail client, with the
  trends over the runs. `aisec run --notify` can attach it to a mail;
- **GitHub code scanning, GitLab**: `aisec export sarif`, `aisec export gitlab-sast` put the findings where the code
  is reviewed;
- **a SIEM**: `aisec export ocsf` for the findings, `aisec export sigma` for detection rules.

## Why not Grafana by default

A Prometheus, Grafana and exporters stack is heavy to run and to keep up for what is, here, a list of findings
and of fixes with their text. It remains a good choice for metrics over time; it is not what aisec ships.

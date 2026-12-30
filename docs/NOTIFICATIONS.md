# Notifications: Slack, e-mail, generic webhook

aisec sends four kinds of messages, each on a **channel**:

| Channel    | What                                                                          |
|------------|-------------------------------------------------------------------------------|
| `critical` | new P0 findings, new attack paths to admin, CVEs of open findings entering KEV |
| `high`     | new P1 findings, other new attack paths, EPSS jumps                            |
| `drift`    | new / resolved findings since the previous run                                 |
| `reports`  | the summary of every run                                                       |

`aisec watch` does not repeat itself: a summary that says the same as the last one is sent again only after 24 hours, as a
sign that the loop is still running. What is new or resolved is sent at once, with the summary.

Each channel goes to every transport configured for it. Nothing configured: dry run (the messages are only
returned and logged). Configuration comes from **environment variables only** (CI secrets, a systemd
`EnvironmentFile`, a secrets manager): no address, host, token or password in the repository or the config.

## Slack

`SLACK_WEBHOOK_CRITICAL`, `SLACK_WEBHOOK_HIGH`, `SLACK_WEBHOOK_DRIFT`, `SLACK_WEBHOOK_REPORTS`; fallback
`SLACK_WEBHOOK_URL`. Channel layout: [SLACK-CHANNELS.md](SLACK-CHANNELS.md).

## E-mail (SMTP over TLS)

| Variable                                  | Meaning                                                              |
|-------------------------------------------|----------------------------------------------------------------------|
| `AISEC_SMTP_HOST`, `AISEC_SMTP_FROM`      | required                                                             |
| `AISEC_SMTP_PORT`                         | default 465 (TLS from the start), or 587 with STARTTLS               |
| `AISEC_SMTP_STARTTLS=1`                   | use STARTTLS; if the server does not offer it, nothing is sent       |
| `AISEC_SMTP_USER`, `AISEC_SMTP_PASSWORD`  | optional login                                                       |
| `AISEC_EMAIL_TO_<CHANNEL>`                | comma-separated recipients per channel (e.g. `AISEC_EMAIL_TO_CRITICAL`) |
| `AISEC_EMAIL_TO`                          | fallback recipients                                                  |
| `AISEC_EMAIL_ATTACH_REPORT=1`             | attach the HTML report (`latest-report.html`) to the `reports` mail  |

Mail is plain text (no HTML), never sent without TLS, and the subject is a single line built by aisec (no scanner
text can add a header).

## Generic JSON webhook

`AISEC_WEBHOOK_<CHANNEL>`, fallback `AISEC_WEBHOOK_URL`; optional `AISEC_WEBHOOK_TOKEN` sent as
`Authorization: Bearer <token>`. Body:

```json
{"source": "aisec", "channel": "critical", "text": "plain text", "slack_text": "Slack mrkdwn version"}
```

Works with ntfy, Gotify, Mattermost / Rocket.Chat incoming webhooks (they read `text`), n8n, or your own endpoint.

## Escaping

Finding titles and resources come from scanners and may be attacker-controlled. They are escaped when the message
is built (no Slack `<!channel>` / `<@user>` / `<url|label>`); e-mail and webhooks get the plain-text version, which
shows such strings as text.

Enable notifications with `--notify` (`aisec run`, `aisec watch`) or `notify: true` in the config.

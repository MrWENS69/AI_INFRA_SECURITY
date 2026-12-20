"""Neutralize untrusted text before it reaches a human-facing channel.

Scanner output is attacker-controllable (resource names, tags, code comments,
Semgrep messages, LLM replies quoted as evidence), and so is any LLM-written
explanation. Rendered as-is, it could inject links/images (phishing, tracking),
HTML, fake report sections, Slack @channel mentions, or YAML into generated policies.
"""
from __future__ import annotations

import re

_MD_SPECIAL = re.compile(r"([\\`*_{}\[\]()#+!|~>])")
# characters allowed in a value substituted into a generated policy (AWS ids, ARNs, names)
SAFE_IDENTIFIER = re.compile(r"[A-Za-z0-9._:/@+=,-]{1,512}")


def _html(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def md_inline(text: str | None, max_len: int | None = None) -> str:
    """One line of plain text, safe inside Markdown (no links, images, HTML, headings, tables)."""
    t = " ".join(str(text or "").split())
    if max_len:
        t = t[:max_len]
    return _MD_SPECIAL.sub(r"\\\1", _html(t))


_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def terminal(text: str | None) -> str:
    """md_inline() output back to plain text for a terminal: Markdown escapes and HTML entities undone, control
    characters (ANSI escape sequences from scanner text) removed."""
    t = re.sub(r"\\([\\`*_{}\[\]()#+!|~>])", r"\1", str(text or ""))
    return _CONTROL.sub("", t.replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&"))


def md_code(text: str | None, max_len: int | None = None) -> str:
    """Inline code span that cannot be broken out of (fence longer than any backtick run)."""
    t = " ".join(str(text or "").split())
    if max_len:
        t = t[:max_len]
    longest = max((len(m) for m in re.findall(r"`+", t)), default=0)
    fence = "`" * (longest + 1)
    pad = " " if t.startswith("`") or t.endswith("`") or not t else ""
    return f"{fence}{pad}{t}{pad}{fence}"


def md_block_quote(text: str | None) -> str:
    """Multi-line untrusted text (e.g. an LLM explanation) as a block quote, line breaks kept."""
    return "\n".join("> " + md_inline(line) for line in str(text or "").strip().splitlines())


def md_fence(text: str, lang: str = "") -> str:
    """Fenced code block whose fence is longer than any backtick run inside."""
    longest = max((len(m) for m in re.findall(r"`+", text)), default=0)
    fence = "`" * max(3, longest + 1)
    return f"{fence}{lang}\n{text}\n{fence}"


def slack(text: str | None, max_len: int | None = None) -> str:
    """Slack mrkdwn escaping: no <!channel>, <@user> or <url|label> can be injected."""
    t = " ".join(str(text or "").split())
    if max_len:
        t = t[:max_len]
    return _html(t).replace("`", "'")


def is_safe_identifier(value: str | None) -> bool:
    return bool(value) and bool(SAFE_IDENTIFIER.fullmatch(value))


_MERMAID_UNSAFE = re.compile(r"[^A-Za-z0-9 .,:/()_+-]")


def mermaid_label(text: str | None, max_len: int = 60) -> str:
    """Text for a Mermaid node or edge label: a strict allowlist, so scanner / inventory values (resource names,
    tags) cannot close the label, add nodes, inject links or HTML."""
    out = _MERMAID_UNSAFE.sub("_", str(text or ""))
    return out[: max_len - 1] + "~" if len(out) > max_len else out

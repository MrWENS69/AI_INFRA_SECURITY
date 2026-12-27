"""What a model reads in the answers of an MCP server: the texts the gateway screens, whole and at any depth."""
from __future__ import annotations

import base64
import binascii
from typing import Any

# keys of a result that hold no text for the model: protocol fields, and the server's own opaque state
PROTOCOL_KEYS = {"_meta", "isError", "resultType", "requestState", "ttlMs", "cacheScope", "nextCursor"}
ITEM_KEYS_NOT_TEXT = {"_meta", "type", "mimeType", "annotations", "data", "blob"}


def strings(value: Any, keys: bool = True, skip: frozenset | set = frozenset()) -> list[str]:
    """Every string of a JSON value in reading order, names of the fields included, however deep. No recursion:
    a depth at which one stops reading is a place to hide a text."""
    out: list[str] = []
    stack = [value]
    while stack:
        v = stack.pop()
        if isinstance(v, str):
            out.append(v)
        elif isinstance(v, list):
            stack.extend(reversed(v))
        elif isinstance(v, dict):
            for k, x in reversed(v.items()):
                if k not in skip:
                    stack.append(x)
                    if keys:
                        stack.append(k)
    return out


def _blob_text(item: dict) -> str:
    """The text of an embedded resource sent as base64: a client that decodes it gives it to the model."""
    try:
        raw = base64.b64decode(str(item.get("blob") or ""), validate=False).decode("utf-8")
    except (binascii.Error, ValueError):
        return ""
    return "" if "\x00" in raw else raw


def items_text(items: Any) -> str:
    """The items of a tool result (``content``) or of a resource (``contents``) as the model reads them, one after
    the other: a sentence cut between two items is still read whole."""
    out: list[str] = []
    for item in items if isinstance(items, list) else [items]:
        out += strings(item, keys=False, skip=ITEM_KEYS_NOT_TEXT)
        if isinstance(item, dict):
            inner = item.get("resource")
            out += [t for t in (_blob_text(x) for x in (item, inner) if isinstance(x, dict)) if t]
    return "\n".join(out)


def result_texts(result: dict) -> list[str]:
    """The content of a result, then everything else it says (structured content, questions of the server to the
    user or to the model, fields of a version of the protocol this code does not know)."""
    rest = {k: v for k, v in result.items() if k not in PROTOCOL_KEYS and k not in ("content", "contents")}
    return [items_text(result.get("content") or []), items_text(result.get("contents") or []),
            "\n".join(strings(rest))]

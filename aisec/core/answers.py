"""Did a target answer? One rule for aisec's own fuzzers and for the results of the tools it runs.

A request that got no answer has tried nothing: it is not an attack the target resisted. Not answered means that
nothing came back (status 0: no connection, a timeout) or that the HTTP status says the request did not get to an
answer of the application:

- every 5xx: "the server is aware that it has erred or is incapable of performing the requested method" (RFC 9110);
- 401, no valid credentials; 404, no such resource; 405, a method the resource does not support (RFC 9110);
- 429, too many requests (RFC 6585).

The other 4xx are kept as answers: a guard or a gateway may refuse a prompt with 400, 403 or 422, which is the
application resisting. That split is aisec's reading of the status codes.
"""
from __future__ import annotations

NOT_ANSWERED = frozenset({401, 404, 405, 429})


def answered_status(status: int) -> bool:
    return not (status == 0 or status >= 500 or status in NOT_ANSWERED)

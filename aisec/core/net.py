"""The HTTP sessions of aisec: what is sent is what aisec was given, never an account found in ``~/.netrc``.

``requests`` reads that file by itself. When it knows the server, or has a ``default`` line, its account REPLACES the
token aisec sends in the ``Authorization`` header: GitLab or GitHub is then read as somebody else, or refuses. It is
also sent where aisec has to come as nobody, to see what anybody sees. The proxy and the certificate authorities of the
environment (``HTTPS_PROXY``, ``REQUESTS_CA_BUNDLE``) are still used, unless a session is given an authority of its own.
"""
from __future__ import annotations

import requests


def _as_given(request):
    return request


class Session(requests.Session):
    def __init__(self) -> None:
        super().__init__()
        self.auth = _as_given       # with an ``auth`` of its own, a session does not look for one in the file

    def merge_environment_settings(self, url, proxies, stream, verify, cert):
        """The authority a session is given (``--ca-cert``) wins over ``REQUESTS_CA_BUNDLE`` and ``CURL_CA_BUNDLE``, which
        ``requests`` puts before it: a server of your own was refused wherever one of them was set."""
        if verify is None and self.verify is not True:
            verify = self.verify
        return super().merge_environment_settings(url, proxies, stream, verify, cert)

    def rebuild_auth(self, prepared_request, response) -> None:
        """After a redirection: Authorization does not follow to another host, and nothing takes its place."""
        if "Authorization" in prepared_request.headers and self.should_strip_auth(response.request.url, prepared_request.url):
            del prepared_request.headers["Authorization"]


def get(url: str, **kw) -> requests.Response:
    with Session() as session:
        return session.get(url, **kw)


def post(url: str, **kw) -> requests.Response:
    with Session() as session:
        return session.post(url, **kw)

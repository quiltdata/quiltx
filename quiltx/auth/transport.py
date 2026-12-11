"""The HTTP executor ``quilt-auth`` requests run on.

``quiltx._core`` builds each registry request and parses the answer; this
module only sends it. Redirects are never followed: a 3xx comes back as the
answer, with the URL it came from and its ``Location``, and the parser
refuses it, so a bearer is never carried to a second URL. ``SSL_CERT_FILE``
/ ``REQUESTS_CA_BUNDLE`` choose the trusted CAs.
"""

from __future__ import annotations

import http.client
import os
import ssl
import urllib.error
import urllib.request
from typing import Union

# A registry that accepts the connection and never answers must not hang a
# command, or botocore's refresh.
TIMEOUT_SECONDS = 60

# (status, final URL, Location header, body), or the reason no answer came.
Outcome = Union[tuple[int, str, str | None, bytes], str]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _opener() -> urllib.request.OpenerDirector:
    handlers: list[urllib.request.BaseHandler] = [_NoRedirect()]
    ca_bundle = os.environ.get("SSL_CERT_FILE") or os.environ.get("REQUESTS_CA_BUNDLE")
    if ca_bundle and os.path.isfile(ca_bundle):
        context = ssl.create_default_context(cafile=ca_bundle)
        handlers.append(urllib.request.HTTPSHandler(context=context))
    return urllib.request.build_opener(*handlers)


def execute(
    method: str, url: str, headers: list[tuple[str, str]], body: bytes | None
) -> Outcome:
    """Send one request without following redirects."""
    request = urllib.request.Request(
        url, data=body, headers=dict(headers), method=method
    )
    try:
        try:
            with _opener().open(request, timeout=TIMEOUT_SECONDS) as response:
                location = response.headers.get("Location")
                return response.status, response.geturl(), location, response.read()
        except urllib.error.HTTPError as exc:
            # Reading the error body can fail too; the outer handlers catch it.
            with exc:
                location = exc.headers.get("Location") if exc.headers else None
                return exc.code, exc.geturl() or url, location, exc.read()
    except urllib.error.URLError as exc:
        return f"could not reach {url}: {exc.reason}"
    except (OSError, http.client.HTTPException) as exc:
        return f"could not reach {url}: {exc}"

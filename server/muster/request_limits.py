"""One ceiling on every request body, enforced before the body is read (muster#268).

THE ROUTES BOUNDED WHAT THEY KEPT, NOT WHAT THEY READ. A JSON body is read to
the end and parsed before a route's own field limits run, and the OCSP
responder measured its request only after `request.body()` had buffered it. So
anyone who could reach an open route could make this process, the one holding
the CA key, hold as large a body as anything in front of it would pass, once
per concurrent request. An out-of-memory kill here takes enrollment, renewal,
configuration and revocation answers down together.

PURE ASGI, NOT `BaseHTTPMiddleware`, because the point is to act on the raw
`receive` channel: refuse on a declared `Content-Length` before reading a
byte, and count what actually arrives so a body that declares nothing, or
declares less than it sends, is cut off as soon as it passes the bound.

THE CUT-OFF LOOKS LIKE A DISCONNECT TO THE APP, AND THE ANSWER IS REPLACED.
Raising from inside `receive` does not survive the trip: the console's
`BaseHTTPMiddleware` layers read the body through a task group, which wraps
the exception, and FastAPI then answers its generic 400. So once the bound is
passed, `receive` says the client went away, the app stops reading, and
whatever it tries to answer to a body it never got is dropped in favour of
this module's own 413.
"""
from __future__ import annotations

from collections.abc import Callable, Sequence

from starlette.types import ASGIApp, Message, Receive, Scope, Send

from muster import assets as asset_store
from muster import errors

# An order of magnitude over the largest body a legitimate caller sends. That
# is a device check-in report at its per-field bounds, a few tens of kilobytes;
# a presentation, a renewal or a console action is a few hundred bytes to a few
# kilobytes. Small enough that a burst of oversized requests costs nothing.
MAX_REQUEST_BYTES = 256 * 1024

# The one body that is meant to be large. The route already streams and stops
# at `assets.MAX_BYTES`; this keeps that bound as its ceiling here too, so the
# general one does not turn a wallpaper away and the route is not exempt.
_LARGER_BOUNDS = (("PUT", "/v1/assets/", asset_store.MAX_BYTES),)

_DETAIL = "request body is too large"
_MALFORMED_DETAIL = "invalid content length"
_HEADERS = {"Cache-Control": "no-store"}


def ceiling_for(method: str, path: str) -> int:
    """The most body bytes a request to this method and path may carry."""
    for bound_method, prefix, limit in _LARGER_BOUNDS:
        if method == bound_method and path.startswith(prefix):
            return limit
    return MAX_REQUEST_BYTES


def parse_content_length(values: Sequence[bytes | str]) -> int | None:
    """Return the declared Content-Length in bytes, or None if absent.

    Raises ValueError on duplicate headers, negative numbers, or values that
    are not strictly ASCII digits.
    """
    if not values:
        return None
    if len(values) > 1:
        raise ValueError("duplicate Content-Length headers")
    raw = values[0]
    if isinstance(raw, bytes):
        try:
            text = raw.decode("ascii")
        except UnicodeDecodeError as exc:
            raise ValueError("non-ASCII Content-Length") from exc
    else:
        text = raw
    text = text.strip(" \t")
    if not text or not (text.isascii() and text.isdigit()):
        raise ValueError("invalid Content-Length")
    return int(text)


def _declared_length(scope: Scope) -> int | None:
    values = [
        value
        for name, value in scope.get("headers", ())
        if name.lower() == b"content-length"
    ]
    return parse_content_length(values)


class RequestBodyLimit:
    """Refuse a request whose body is, or turns out to be, over its ceiling.

    `refused` is called once per refusal, so the caller can count them: a
    burst of these is somebody probing, and it should show on a graph.
    """

    def __init__(self, app: ASGIApp, refused: Callable[[], None] | None = None) -> None:
        self.downstream = app
        self.refused = refused or (lambda: None)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.downstream(scope, receive, send)
            return

        ceiling = ceiling_for(scope["method"], scope["path"])
        try:
            declared = _declared_length(scope)
        except ValueError:
            await _refuse_malformed(scope, receive, send)
            return
        if declared is not None and declared > ceiling:
            self.refused()
            await _refuse(scope, receive, send)
            return

        received = 0
        overflowed = False
        started = False

        async def bounded_receive() -> Message:
            nonlocal received, overflowed
            if overflowed:
                return {"type": "http.disconnect"}
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > ceiling:
                    overflowed = True
                    return {"type": "http.disconnect"}
            return message

        async def guarded_send(message: Message) -> None:
            nonlocal started
            if overflowed and not started:
                return
            if message["type"] == "http.response.start":
                started = True
            await send(message)

        try:
            await self.downstream(scope, bounded_receive, guarded_send)
        except Exception:
            # What the app raised about a body cut off under it is not news.
            if not overflowed or started:
                raise
        if overflowed and not started:
            self.refused()
            await _refuse(scope, receive, send)


async def _refuse(scope: Scope, receive: Receive, send: Send) -> None:
    response = errors.error_response(
        413,
        _DETAIL,
        code="payload-too-large",
        retryable=False,
        headers=_HEADERS,
    )
    await response(scope, receive, send)


async def _refuse_malformed(scope: Scope, receive: Receive, send: Send) -> None:
    response = errors.error_response(
        400,
        _MALFORMED_DETAIL,
        code="malformed-request",
        retryable=False,
        headers=_HEADERS,
    )
    await response(scope, receive, send)

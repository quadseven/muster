"""The 422 for a request muster could not validate, made safe to send (muster#296).

FastAPI's own handler puts each error's `input` in the body. Echoing rejected
inputs back leaks submitted pairing codes, Wi-Fi passwords, CSRs, signatures,
and certificates into responses and proxy logs, and Starlette renders strict
UTF-8 JSON (`allow_nan=False`) that crashed on non-finite floats or lone
surrogates in Python's looser JSON input parser.

Every error item's `input` (and any `ctx` entry mirroring raw input) is stripped
before encoding, while `loc`, `type`, `msg`, and non-input `ctx` metadata stay
intact. `sendable` remains active so any remaining non-finite float or lone
surrogate still produces valid UTF-8 JSON 422 responses.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
import json
import math
from typing import Any
import unicodedata

from fastapi.dependencies.utils import request_body_to_args
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.routing import APIRoute
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Match
from starlette.types import ASGIApp, Message, Receive, Scope, Send

_NO_STORE = {"Cache-Control": "no-store"}
_SURROGATE_DETAIL = (
    "request body contains a lone surrogate, which is not valid UTF-8; "
    "fix the JSON encoding and retry"
)


def contains_lone_surrogate(value: Any) -> bool:
    """Return True if any string (key or value) in `value` contains a UTF-16 surrogate."""
    stack: list[Any] = [value]
    while stack:
        current = stack.pop()
        if isinstance(current, str):
            if any(unicodedata.category(ch) == "Cs" for ch in current):
                return True
        elif isinstance(current, list):
            stack.extend(current)
        elif isinstance(current, dict):
            stack.extend(current.keys())
            stack.extend(current.values())
    return False


def reject_control_and_surrogate_chars(value: str, label: str) -> None:
    """Raise ValueError if `value` contains control characters (Cc) or lone surrogates (Cs)."""
    for ch in value:
        kind = unicodedata.category(ch)
        if kind == "Cc":
            raise ValueError(f"{label} may not contain control characters")
        if kind == "Cs":
            raise ValueError(
                f"{label} may not contain a lone surrogate, which is not a character"
            )


def _is_json_content_type(scope: Scope) -> bool:
    for name, value in scope.get("headers", ()):
        if name.lower() == b"content-type":
            media_type = value.decode("latin-1").split(";", 1)[0].strip().lower()
            return media_type == "application/json" or media_type.endswith("+json")
    return False


def _is_raw_binary_upload(scope: Scope) -> bool:
    """An asset is stored byte for byte, whatever content type it names."""
    return scope.get("method") == "PUT" and scope.get("path", "").startswith(
        "/v1/assets/"
    )


async def _read_body(receive: Receive) -> tuple[bytes, bool]:
    chunks: list[bytes] = []
    while True:
        message = await receive()
        if message["type"] == "http.disconnect":
            return b"".join(chunks), True
        if message["type"] == "http.request":
            body = message.get("body", b"")
            if body:
                chunks.append(body)
            if not message.get("more_body", False):
                return b"".join(chunks), False


async def _rejected_surrogate_fields(scope: Scope, body: Any) -> list[dict[str, Any]]:
    """Check the matched route's fields without running dependencies or endpoints."""
    # An unencodable certificate always wins, even with other invalid fields.
    certificate = body.get("certificate_pem") if isinstance(body, dict) else None
    if isinstance(certificate, str) and contains_lone_surrogate(certificate):
        return []

    for route in scope["app"].routes:
        if route.matches(scope)[0] != Match.FULL:
            continue
        if not isinstance(route, APIRoute) or not route.dependant.body_params:
            return []
        _, errors = await request_body_to_args(
            body_fields=route.dependant.body_params,
            received_body=body,
            embed_body_fields=route._embed_body_fields,
        )
        # Keep the entire error list, but only change the ingress refusal if
        # the surrogate was actually part of an input the schema rejected.
        if any(contains_lone_surrogate(error.get("input")) for error in errors):
            return errors
        break
    return []


async def _surrogate_refusal(scope: Scope, body: Any) -> JSONResponse:
    from muster.errors import error_response

    errors = await _rejected_surrogate_fields(scope, body)
    if errors:
        response = await validation_refusal(Request(scope), RequestValidationError(errors))
        response.headers.update(_NO_STORE)
        return response

    return error_response(
        400,
        _SURROGATE_DETAIL,
        code="malformed-request",
        retryable=False,
        headers=_NO_STORE,
    )


class JsonUtf8Middleware:
    """Pure ASGI middleware that rejects lone UTF-16 surrogates in JSON request bodies.

    Non-JSON requests, empty bodies, and syntactically malformed JSON bodies pass
    through unchanged so binary endpoints and existing route/validation handlers keep
    their exact behavior.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.downstream = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if (
            scope["type"] != "http"
            or _is_raw_binary_upload(scope)
            or not _is_json_content_type(scope)
        ):
            await self.downstream(scope, receive, send)
            return

        body, disconnected = await _read_body(receive)
        if disconnected:
            return

        if body:
            try:
                parsed = json.loads(body)
            except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
                parsed = None
            if parsed is not None and contains_lone_surrogate(parsed):
                response = await _surrogate_refusal(scope, parsed)
                await response(scope, receive, send)
                return

        sent_body = False

        async def replay_receive() -> Message:
            nonlocal sent_body
            if not sent_body:
                sent_body = True
                return {"type": "http.request", "body": body, "more_body": False}
            return await receive()

        await self.downstream(scope, replay_receive, send)


def sendable(value: Any) -> Any:
    """`value`, with anything strict JSON in UTF-8 cannot carry made into text."""
    if isinstance(value, float) and not math.isfinite(value):
        return repr(value)
    if isinstance(value, str):
        return value.encode("utf-8", "backslashreplace").decode("utf-8")
    if isinstance(value, list):
        return [sendable(item) for item in value]
    if isinstance(value, dict):
        return {sendable(key): sendable(item) for key, item in value.items()}
    return value


def _mirrors_input(value: Any, raw_input: Any) -> bool:
    if raw_input is None or isinstance(raw_input, bool) or isinstance(value, bool):
        return False
    if value == raw_input:
        return True
    if isinstance(raw_input, str) and raw_input:
        return raw_input in str(value)
    return False


def strip_inputs(errors: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Return validation error items without rejected `input` payloads."""
    cleaned: list[dict[str, Any]] = []
    for error in errors:
        has_input = "input" in error
        raw_input = error.get("input")
        entry = {key: item for key, item in error.items() if key != "input"}
        ctx = entry.get("ctx")
        if isinstance(ctx, Mapping):
            safe_ctx = {
                key: item
                for key, item in ctx.items()
                if key != "input" and not (has_input and _mirrors_input(item, raw_input))
            }
            if safe_ctx:
                entry["ctx"] = safe_ctx
            else:
                entry.pop("ctx", None)
        cleaned.append(entry)
    return cleaned


async def validation_refusal(
    _request: Request, exc: RequestValidationError
) -> JSONResponse:
    """FastAPI's 422, with rejected inputs stripped and central scrubbing applied."""
    from muster.errors import error_response

    return error_response(
        422,
        sendable(jsonable_encoder(strip_inputs(exc.errors()))),
        code="validation-error",
        retryable=False,
    )

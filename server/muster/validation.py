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
import math
from typing import Any

from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from starlette.requests import Request
from starlette.responses import JSONResponse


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

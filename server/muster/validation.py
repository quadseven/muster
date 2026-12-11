"""The 422 for a request muster could not validate, made safe to send (muster#296).

FastAPI's own handler puts each error's `input` in the body, and Starlette
renders a JSON response strictly: `allow_nan=False`, then UTF-8. Python's JSON
parser is less strict on the way in. It accepts `NaN`, `Infinity` and a number
too large for a float (which becomes infinity), and it turns a `\\ud800` escape
into a lone surrogate. Echoing any of those raised while the refusal was being
written, so the request that should have been told what was wrong got a 500
and the process holding the CA key logged a traceback, on open routes too.

Only the values that cannot be sent are changed: a non-finite number becomes
its name as a string, and an unencodable character its backslash escape. Every
other 422 body is exactly what FastAPI would have sent.
"""
from __future__ import annotations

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


async def validation_refusal(
    _request: Request, exc: RequestValidationError
) -> JSONResponse:
    """FastAPI's 422, with every error made sendable first."""
    return JSONResponse(
        status_code=422,
        content={"detail": sendable(jsonable_encoder(exc.errors()))},
    )

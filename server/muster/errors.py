"""Shared JSON error envelope and central HTTP secret scrubbing.

Every 4xx and 5xx JSON error response from muster passes through this module so
clients receive a stable machine `code`, a scrubbed `detail` message, and a
`retryable` hint while keeping `application/json` and backward-compatible
`detail` shapes for deployed Android agents.

Central scrubbing enforces the same secret-redaction discipline as
`telemetry.event` (ARCHITECTURE.md Section 10): credential patterns from
`telemetry.sanitize_diagnostic`, PEM blocks, and `_NEVER_LOG` fields are
removed in one place rather than trusted to every route handler.
"""
from __future__ import annotations

from collections.abc import Mapping
import re
from typing import Any

from fastapi import HTTPException
from fastapi.utils import is_body_allowed_for_status_code
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from muster import telemetry
from muster.validation import sendable

# Closed-set machine error slugs. Every JSON 4xx/5xx error response carries one
# of these in `code`, keeping client branching and metrics cardinality bounded.
ERROR_CODES: frozenset[str] = frozenset(
    {
        # Generic HTTP status fallbacks
        "bad-request",
        "unauthorized",
        "forbidden",
        "not-found",
        "method-not-allowed",
        "request-timeout",
        "conflict",
        "gone",
        "payload-too-large",
        "unprocessable-entity",
        "rate-limited",
        "internal-error",
        "service-unavailable",
        "client-error",
        "server-error",
        # Validation & middleware
        "validation-error",
        "malformed-request",
        "cross-origin-refused",
        "admin-sign-in-required",
        # Enrollment refusals (routes_enroll.py / enroll.Outcome)
        "no-such-code",
        "code-expired",
        "code-used",
        "too-many-attempts",
        "not-pending",
        "fingerprint-mismatch",
        "untrusted-csr",
        # Proof & device channel refusals (device_channel.py / proof.Verdict)
        "no-such-nonce",
        "nonce-expired",
        "bad-signature",
        "cert-expired",
        "cert-unreadable",
        "cert-not-ours",
        "device-revoked",
        "not-enrolled",
        "key-mismatch",
        "renewal-too-early",
        "renewal-recently-issued",
    }
)

_STATUS_DEFAULT_CODE: dict[int, str] = {
    400: "bad-request",
    401: "unauthorized",
    403: "forbidden",
    404: "not-found",
    405: "method-not-allowed",
    408: "request-timeout",
    409: "conflict",
    410: "gone",
    413: "payload-too-large",
    422: "unprocessable-entity",
    429: "rate-limited",
    500: "internal-error",
    503: "service-unavailable",
}

_RETRYABLE_STATUSES: frozenset[int] = frozenset({408, 429, 503})

# Explicit credential field names from telemetry._NEVER_LOG that are redacted in
# both `key=value` and `key: value` text forms.
_CREDENTIAL_NEVER_LOG = (
    "pairing_code",
    "admin_token",
    "announce_token",
    "announceToken",
    "dd_client_token",
    "ddClientToken",
    "token",
    "secret",
)
# Generic field names in telemetry._NEVER_LOG (like `file`, `config`, `code`,
# `body`) also appear in normal English prose ("shared wifi file: it holds..."),
# so in free text they are redacted when formatted as `key=value` or JSON
# `"key": ...`, while always dropped as dictionary keys.
_STRUCTURED_NEVER_LOG = tuple(
    sorted(telemetry._NEVER_LOG - frozenset(_CREDENTIAL_NEVER_LOG))
)

_CREDENTIAL_TEXT_RE = re.compile(
    r"(?i)\b(?:"
    + "|".join(re.escape(name) for name in _CREDENTIAL_NEVER_LOG)
    + r")\b['\"]?\s*[:=]\s*.*"
)
_STRUCTURED_ASSIGN_RE = re.compile(
    r"(?i)(?:['\"](?:"
    + "|".join(re.escape(name) for name in _STRUCTURED_NEVER_LOG)
    + r")['\"]\s*[:=]\s*.*|\b(?:"
    + "|".join(re.escape(name) for name in _STRUCTURED_NEVER_LOG)
    + r")\b\s*=\s*.*)"
)
_PEM_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*(?:CERTIFICATE|CERTIFICATE REQUEST|PUBLIC KEY)-----.*"
)
_NEVER_LOG_LOWER: frozenset[str] = frozenset(name.lower() for name in telemetry._NEVER_LOG)


class ErrorRefusal(HTTPException):
    """An HTTPException carrying a closed-set machine `code` slug."""

    def __init__(
        self,
        status_code: int,
        detail: Any,
        *,
        code: str,
        retryable: bool | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        if code not in ERROR_CODES:
            raise ValueError(f"unknown error code: {code!r}")
        super().__init__(status_code=status_code, detail=detail, headers=headers)
        self.code = code
        self.retryable = retryable


def refusal(
    status_code: int,
    detail: Any,
    *,
    code: str,
    retryable: bool | None = None,
    headers: dict[str, str] | None = None,
) -> ErrorRefusal:
    """Build a structured HTTP refusal with a closed-set machine code."""
    return ErrorRefusal(
        status_code=status_code,
        detail=detail,
        code=code,
        retryable=retryable,
        headers=headers,
    )


def default_code_for_status(status_code: int) -> str:
    """Map an HTTP status code to its closed-set fallback machine slug."""
    if status_code in _STATUS_DEFAULT_CODE:
        return _STATUS_DEFAULT_CODE[status_code]
    return "server-error" if status_code >= 500 else "client-error"


def scrub_error_text(text: str) -> str:
    """Scrub credential patterns, PEM material, and `_NEVER_LOG` assignments."""
    safe = telemetry.sanitize_diagnostic(sendable(text))
    safe = _PEM_BLOCK_RE.sub("[REDACTED PEM]", safe)
    safe = _CREDENTIAL_TEXT_RE.sub("[REDACTED]", safe)
    safe = _STRUCTURED_ASSIGN_RE.sub("[REDACTED]", safe)
    return safe


def scrub_error_value(value: Any) -> Any:
    """Recursively scrub strings and drop `_NEVER_LOG` keys from error details."""
    if isinstance(value, str):
        return scrub_error_text(value)
    if isinstance(value, Mapping):
        cleaned: dict[str, Any] = {}
        for key, item in value.items():
            key_text = sendable(str(key))
            if key_text in telemetry._NEVER_LOG or key_text.lower() in _NEVER_LOG_LOWER:
                continue
            cleaned[key_text] = scrub_error_value(item)
        return cleaned
    if isinstance(value, list):
        return [scrub_error_value(item) for item in value]
    if isinstance(value, tuple):
        return [scrub_error_value(item) for item in value]
    return sendable(value)


def error_payload(
    status_code: int,
    detail: Any,
    *,
    code: str | None = None,
    retryable: bool | None = None,
) -> dict[str, Any]:
    """Build the shared backward-compatible JSON error envelope."""
    resolved_code = code if code in ERROR_CODES else default_code_for_status(status_code)
    resolved_retryable = (
        status_code in _RETRYABLE_STATUSES if retryable is None else retryable
    )
    return {
        "code": resolved_code,
        "detail": scrub_error_value(detail),
        "retryable": resolved_retryable,
    }


def error_response(
    status_code: int,
    detail: Any,
    *,
    code: str | None = None,
    retryable: bool | None = None,
    headers: Mapping[str, str] | None = None,
) -> JSONResponse:
    """Build a JSONResponse carrying the scrubbed error envelope."""
    return JSONResponse(
        status_code=status_code,
        content=error_payload(status_code, detail, code=code, retryable=retryable),
        headers=dict(headers) if headers else None,
    )


async def http_exception_handler(
    _request: Request, exc: StarletteHTTPException
) -> Response:
    """Central HTTPException handler applying the shared envelope and scrubber."""
    if not is_body_allowed_for_status_code(exc.status_code):
        return Response(status_code=exc.status_code, headers=exc.headers)
    code = getattr(exc, "code", None)
    retryable = getattr(exc, "retryable", None)
    return error_response(
        exc.status_code,
        exc.detail,
        code=code,
        retryable=retryable,
        headers=exc.headers,
    )


async def unhandled_exception_handler(
    _request: Request, _exc: Exception
) -> JSONResponse:
    """Catch-all 500 handler returning the shared JSON envelope without leaking details."""
    return error_response(
        500,
        "internal server error",
        code="internal-error",
        retryable=False,
        headers={"Cache-Control": "no-store"},
    )

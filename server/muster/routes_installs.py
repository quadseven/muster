"""One read for a job that publishes builds: which build a device last reported.

A job that offers a new build to one device at a time has to know what a device
runs. The kith answers that, and it answers everything else about every device,
to an administrator. This answers one package, for the devices an operator
listed, to one token - and it changes nothing.

THE CALLER NAMES NO DEVICE. There is no key id in the path or the query, so a
holder of the token has nothing to guess with: a device outside the list, one
muster has never heard of, and one that has not reported yet are all just not in
the answer.

IT DOES NOT EXIST UNTIL IT IS SET UP. All three settings, or no route. A half
that is set, or a token short enough to guess, is said in the log and leaves the
route away, because the rest of muster should not stop for this.
"""
from __future__ import annotations

import hmac
import os
import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Mapping

from fastapi import FastAPI, HTTPException, Request, Response

from muster import kith as kith_store
from muster import telemetry

if TYPE_CHECKING:
    from muster.api import State

PATH = "/v1/installs/reported"
MIN_TOKEN_CHARS = 32

_KEY_ID = re.compile(r"[0-9a-f]{64}")
_PACKAGE = re.compile(r"[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+")


@dataclass(frozen=True)
class Reader:
    """Who may ask, about which package, on which devices."""

    # Not in the repr: a State that reaches a log must not carry the token.
    token: str = field(repr=False)
    package: str
    devices: tuple[str, ...]

    def admits(self, authorization: str) -> bool:
        """Compared as bytes: `compare_digest` raises on non-ASCII text."""
        given = authorization.encode("utf-8", "surrogateescape")
        return hmac.compare_digest(given, f"Bearer {self.token}".encode())


def from_env(env: Mapping[str, str] | None = None) -> Reader | None:
    source = os.environ if env is None else env
    token = source.get("MUSTER_REPORTED_TOKEN", "").strip()
    package = source.get("MUSTER_REPORTED_PACKAGE", "").strip()
    devices = tuple(source.get("MUSTER_REPORTED_DEVICES", "").split())
    if not (token or package or devices):
        return None
    wrong = [
        name
        for name, fine in (
            ("MUSTER_REPORTED_TOKEN", token.isascii() and len(token) >= MIN_TOKEN_CHARS),
            ("MUSTER_REPORTED_PACKAGE", _PACKAGE.fullmatch(package)),
            ("MUSTER_REPORTED_DEVICES", devices and all(map(_KEY_ID.fullmatch, devices))),
        )
        if not fine
    ]
    if wrong:
        telemetry.event("reported builds are not served", unset_or_malformed=wrong)
        return None
    return Reader(token=token, package=package, devices=devices)


def register(app: FastAPI, state: State) -> None:
    reader = state.reported_builds
    if reader is None:
        return

    @app.get(PATH)
    def reported_builds(request: Request, response: Response) -> dict:
        if not reader.admits(request.headers.get("authorization", "")):
            raise HTTPException(
                status_code=401,
                detail="this route answers to its own token only",
                headers={"WWW-Authenticate": "Bearer"},
            )
        response.headers["Cache-Control"] = "no-store"
        try:
            held = {key_id: state.kith.report(key_id) for key_id in reader.devices}
        except kith_store.Unreachable as exc:
            state.telemetry.count("kith.read.refused")
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        return {
            "devices": {
                key_id: {
                    "version_code": _version(report, reader.package),
                    "reported_at": report.received_at.isoformat(),
                }
                for key_id, report in held.items()
                if report is not None
            }
        }


def _version(report: kith_store.Report, package: str) -> int | None:
    """None when it is not installed, or the device did not mention it."""
    return next((p.version_code for p in report.packages if p.package == package), None)

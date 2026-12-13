#!/usr/bin/env python3
"""Do the agent and the server agree what each HTTP status and code means?

THE SEAM. `muster.routes_enroll.DEVICE_STATUS_MEANINGS`,
`muster.device_channel.PROOF_STATUS_CODES`, and
`muster.device_channel.RENEWAL_STATUS_CODES` define the server's device-facing
refusal contracts; the Android agent maps those statuses and machine codes back
to client behaviour. They are two halves of one contract written in different
languages, and neither test suite can see the other - so a code that quietly
changes meaning on one side produces a device that retries something which can
never succeed, or gives up while an operator is still walking to their laptop.

Both sides export their maps as data. This compares them symmetrically across
enrollment, proof verification, and renewal.

    uv run --group dev python tools/check_status_map.py agent-status-map.json
"""
from __future__ import annotations

import json
import pathlib
import sys

from muster.device_channel import PROOF_STATUS_CODES, RENEWAL_STATUS_CODES
from muster.routes_enroll import DEVICE_STATUS_MEANINGS


def _compare_single(
    surface: str,
    server: dict[int, str],
    agent: dict[int, str],
) -> list[str]:
    problems: list[str] = []
    for status, meaning in sorted(server.items()):
        if status not in agent:
            problems.append(
                f"{surface}: server returns {status} ({meaning}); agent does not know it"
            )
        elif agent[status] != meaning:
            problems.append(
                f"{surface} {status}: server says {meaning!r}, agent says {agent[status]!r}"
            )
    for status, meaning in sorted(agent.items()):
        if status not in server:
            problems.append(
                f"{surface}: agent handles {status} ({meaning}); server never returns it"
            )
    return problems


def _compare_grouped(
    surface: str,
    server: dict[int, list[str]],
    agent: dict[int, list[str]],
) -> list[str]:
    problems: list[str] = []
    for status, codes in sorted(server.items()):
        if status not in agent:
            problems.append(
                f"{surface}: server returns {status} ({codes}); agent does not know it"
            )
        elif sorted(agent[status]) != sorted(codes):
            problems.append(
                f"{surface} {status}: server says {sorted(codes)!r}, "
                f"agent says {sorted(agent[status])!r}"
            )
    for status, codes in sorted(agent.items()):
        if status not in server:
            problems.append(
                f"{surface}: agent handles {status} ({sorted(codes)}); "
                "server never returns it"
            )
    return problems


def _parse_single_map(raw: object) -> dict[int, str] | None:
    if not isinstance(raw, dict):
        return None
    return {int(k): str(v) for k, v in raw.items()}


def _parse_grouped_map(raw: object) -> dict[int, list[str]] | None:
    if not isinstance(raw, dict):
        return None
    parsed: dict[int, list[str]] = {}
    for k, v in raw.items():
        if not isinstance(v, list):
            return None
        parsed[int(k)] = [str(item) for item in v]
    return parsed


def _compare_payload(raw: object) -> tuple[list[str], dict[str, list[int]]]:
    if not isinstance(raw, dict):
        return ["agent status map must be a JSON object"], {}

    problems: list[str] = []
    agreed: dict[str, list[int]] = {}

    enrollment = _parse_single_map(raw.get("enrollment"))
    if enrollment is None:
        problems.append("agent status map is missing 'enrollment' object")
    else:
        problems.extend(_compare_single("enrollment", dict(DEVICE_STATUS_MEANINGS), enrollment))
        agreed["enrollment"] = sorted(set(enrollment) & set(DEVICE_STATUS_MEANINGS))

    proof = _parse_grouped_map(raw.get("proof"))
    if proof is None:
        problems.append("agent status map is missing 'proof' object")
    else:
        problems.extend(_compare_grouped("proof", dict(PROOF_STATUS_CODES), proof))
        agreed["proof"] = sorted(set(proof) & set(PROOF_STATUS_CODES))

    renewal = _parse_grouped_map(raw.get("renewal"))
    if renewal is None:
        problems.append("agent status map is missing 'renewal' object")
    else:
        problems.extend(_compare_grouped("renewal", dict(RENEWAL_STATUS_CODES), renewal))
        agreed["renewal"] = sorted(set(renewal) & set(RENEWAL_STATUS_CODES))

    return problems, agreed


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(f"usage: {argv[0]} <agent-status-map.json>", file=sys.stderr)
        return 2

    path = pathlib.Path(argv[1])
    if not path.is_file():
        print(f"::error::the JVM test did not write {path}", file=sys.stderr)
        return 1

    problems, agreed = _compare_payload(json.loads(path.read_text()))
    if problems:
        for problem in problems:
            print(f"::error::{problem}", file=sys.stderr)
        return 1

    print(
        f"agent and server agree on enrollment ({len(agreed['enrollment'])}): "
        f"{agreed['enrollment']}, proof ({len(agreed['proof'])}): {agreed['proof']}, "
        f"renewal ({len(agreed['renewal'])}): {agreed['renewal']}"
    )
    print("::notice::the agent and the server agree on what each refusal means")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

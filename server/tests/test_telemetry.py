"""What muster reports, and the two things it must never report.

The tests that carry weight here are `a_pairing_code_never_reaches_a_log_line`
and `a_failing_socket_never_breaks_a_request`. One is a disclosure bug, the
other is an availability bug where the observability takes down the thing it
was added to observe - and both are the kind that ship green.
"""
from __future__ import annotations

import asyncio
import io
import json
import logging
from pathlib import Path
import socket

import pytest

from muster import telemetry


@pytest.fixture()
def emitter():
    """Disabled, which is the default everywhere except the pod. Tests opt into
    bounded recording so behaviour is assertable with no agent."""
    return telemetry.Telemetry(record=True)


# ---- the two that carry the security ------------------------------------


def test_a_pairing_code_never_reaches_a_log_line():
    """A code is short-lived but it is live WHILE it is in the log, and a log
    is the one place a secret cannot be deleted from afterwards.

    Not truncated either: 6 digits is 10^6, and a prefix narrows that to
    something a script walks well inside the code's lifetime.
    """
    stream = io.StringIO()
    telemetry.configure_logging(stream)
    telemetry.event("device presented", code="123456", device_name="pixel-6a")

    written = stream.getvalue()
    assert "123456" not in written, "the pairing code was written to the log"
    payload = json.loads(written)
    assert payload["device_name"] == "pixel-6a", "the useful fields survived"
    assert payload["redacted"] == ["code"], "the drop is recorded, not silent"


@pytest.mark.parametrize(
    "field",
    [
        "code", "pairing_code", "token", "admin_token", "secret",
        # Managed application configuration. muster pushes another app's
        # settings to a device, and two of the ones it pushes for zippie -
        # `announceToken` and `ddClientToken` - are credentials.
        "announceToken", "announce_token", "ddClientToken", "dd_client_token",
    ],
)
def test_every_named_secret_is_dropped(field):
    stream = io.StringIO()
    telemetry.configure_logging(stream)
    telemetry.event("something happened", **{field: "s3cret-value"})
    assert "s3cret-value" not in stream.getvalue()


@pytest.mark.parametrize("field", ["value", "values"])
def test_a_bare_configuration_value_is_dropped_whatever_it_is_called(field):
    """A CONFIGURATION VALUE IS A CREDENTIAL UNTIL PROVEN OTHERWISE.

    muster cannot know which of another app's keys are secret - `announceToken`
    is, `ddSite` is not, and the next app draws that line somewhere else. A
    list of the key names we happen to know today is a list that rots silently
    the first time somebody adds a key; refusing the FIELD a value would arrive
    in does not, because there is nowhere else for one to go.
    """
    stream = io.StringIO()
    telemetry.configure_logging(stream)
    telemetry.event("app configured", package="app.zippie.companion",
                    **{field: "zk_live_7f3a91c4e08b46d2a5"})

    written = stream.getvalue()
    assert "zk_live_7f3a91c4e08b46d2a5" not in written
    payload = json.loads(written)
    assert payload["package"] == "app.zippie.companion", "the useful field survived"
    assert payload["redacted"] == [field], "the drop is recorded, not silent"


@pytest.mark.parametrize(
    "field",
    ["config", "configuration", "content", "contents", "file", "files", "payload", "body"],
)
def test_a_configuration_in_flight_to_a_device_is_dropped(field):
    """THE SAME RULE, NOW THAT CONFIGURATION TRAVELS OVER HTTP (muster#46).

    A device fetches its own `app-config` file, so the whole credential-bearing
    file is a string in this process and one f-string away from a log line. The
    field it would arrive in has an obvious name and none of them is safe, so
    they are refused - and the fix at the call site is to name the field for the
    safe thing being logged, which is `file_names` and which a reviewer can see.
    """
    stream = io.StringIO()
    telemetry.configure_logging(stream)
    telemetry.event(
        "device configuration served",
        key_id="a" * 64,
        **{field: "set app.zippie.companion announceToken zk_live_7f3a91c4e08b46d2a5"},
    )

    written = stream.getvalue()
    assert "zk_live_7f3a91c4e08b46d2a5" not in written
    payload = json.loads(written)
    assert payload["key_id"] == "a" * 64, "the useful field survived"
    assert payload["redacted"] == [field], "the drop is recorded, not silent"


def test_the_names_of_the_files_served_are_not_dropped():
    """The other half. A guard that also swallowed `file_names` would leave a
    fetch unanswerable - "which configuration did this device get" is the first
    question anybody asks about a device that came up wrong."""
    stream = io.StringIO()
    telemetry.configure_logging(stream)
    telemetry.event(
        "device configuration served",
        revision="deadbeef",
        file_names=["app-config", "restrictions"],
    )
    payload = json.loads(stream.getvalue())
    assert payload["file_names"] == ["app-config", "restrictions"]
    assert "redacted" not in payload


def test_a_failing_socket_never_breaks_a_request(monkeypatch):
    """A metric is not worth a 500 on the endpoint a device in a hotel is
    trying to reach. The emitter must swallow the error and carry on."""
    live = telemetry.Telemetry(host="203.0.113.1")

    class Broken:
        def sendto(self, *_args):
            raise OSError("network is unreachable")

        def close(self):
            pass

    monkeypatch.setattr(socket, "socket", lambda *a, **k: Broken())
    live.count("enroll.code.minted")          # must not raise
    live.gauge("whatever", 1.0)
    live.timing("whatever", 12.5)
    with live.timed("whatever"):
        pass


def test_an_exception_inside_timed_is_still_timed(emitter):
    """The failing case is the one worth timing: a CA call that has started
    taking seconds is a problem before it starts erroring."""
    with pytest.raises(ValueError):
        with emitter.timed("ca.issue.duration"):
            raise ValueError("boom")
    assert any("ca.issue.duration" in line for line in emitter.sent)


# ---- the wire format -----------------------------------------------------


def test_the_line_is_dogstatsd(emitter):
    emitter.count("enroll.code.minted")
    assert emitter.sent == ["custom.muster.enroll.code.minted:1|c"]


def test_tags_are_appended_in_dogstatsd_form(emitter):
    emitter.count("enroll.vouch.refused", tags=["reason:fingerprint-mismatch"])
    assert emitter.sent == [
        "custom.muster.enroll.vouch.refused:1|c|#reason:fingerprint-mismatch"
    ]


def test_check_in_absence_tick_emits_an_explicit_zero(emitter):
    emitter.check_in_absence_tick()
    assert emitter.sent == ["custom.muster.device.check_in:0|c"]


def test_successful_check_in_increments_the_same_series(emitter):
    emitter.check_in()
    assert emitter.sent == ["custom.muster.device.check_in:1|c"]


def test_periodic_check_in_task_emits_zeros_until_stopped(emitter, monkeypatch):
    from muster.api import _check_in_absence_ticks

    async def exercise():
        stop = asyncio.Event()
        emit = emitter.check_in_absence_tick

        def record_tick():
            emit()
            if len(emitter.sent) == 2:
                stop.set()

        monkeypatch.setattr(emitter, "check_in_absence_tick", record_tick)
        await asyncio.wait_for(_check_in_absence_ticks(emitter, stop, 0.01), timeout=5)

    asyncio.run(exercise())
    assert len(emitter.sent) == 2
    assert set(emitter.sent) == {"custom.muster.device.check_in:0|c"}


def test_check_in_metric_lifecycle_cancels_background_task(emitter, monkeypatch):
    import muster.api

    stopped = asyncio.Event()

    async def wait_for_cancellation(_emitter, _stop, _interval_s=60):
        try:
            await asyncio.Event().wait()
        finally:
            stopped.set()

    monkeypatch.setattr(muster.api, "_check_in_absence_ticks", wait_for_cancellation)

    async def exercise():
        async with muster.api._check_in_metric_lifecycle(emitter):
            await asyncio.sleep(0)
        assert stopped.is_set()

    asyncio.run(exercise())


def test_env_and_service_tags_ride_on_every_metric(monkeypatch):
    monkeypatch.setenv("DD_ENV", "prod")
    monkeypatch.setenv("DD_SERVICE", "muster")
    monkeypatch.delenv("DD_AGENT_HOST", raising=False)
    built = telemetry.Telemetry.from_env(record=True)
    built.count("enroll.code.minted")
    assert built.sent == ["custom.muster.enroll.code.minted:1|c|#env:prod,service:muster"]


def test_no_agent_host_means_disabled_not_broken(monkeypatch):
    """Runnable by somebody who has never heard of Datadog. This has to stay a
    supported mode rather than an error, or the tests and a laptop both fail."""
    monkeypatch.delenv("DD_AGENT_HOST", raising=False)
    built = telemetry.Telemetry.from_env()
    assert built.enabled is False
    built.count("enroll.code.minted")           # non-fatal no-op, retains nothing
    assert built.sent == []


def test_from_env_does_not_record_in_memory_when_agent_host_is_set(monkeypatch):
    """Production emitters deliver UDP datagrams without retaining history."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    sock.settimeout(1.0)
    _, udp_port = sock.getsockname()
    monkeypatch.setenv("DD_AGENT_HOST", "127.0.0.1")
    monkeypatch.setenv("DD_ENV", "prod")
    monkeypatch.setenv("DD_SERVICE", "muster")
    built = telemetry.Telemetry.from_env()
    built.port = udp_port
    try:
        assert built.enabled is True
        built.count("enroll.code.minted")
        assert built.sent == []
        datagram, _ = sock.recvfrom(4096)
        assert datagram == b"custom.muster.enroll.code.minted:1|c|#env:prod,service:muster"
    finally:
        built.close()
        sock.close()


def test_opt_in_recording_is_bounded():
    """Opt-in test recording keeps only the most recent `max_recorded` lines."""
    bounded = telemetry.Telemetry(record=True, max_recorded=4)
    for i in range(10):
        bounded.count(f"metric.{i}")
    assert bounded.sent == [
        "custom.muster.metric.6:1|c",
        "custom.muster.metric.7:1|c",
        "custom.muster.metric.8:1|c",
        "custom.muster.metric.9:1|c",
    ]


@pytest.mark.parametrize("bad_limit", [0, -1, True])
def test_opt_in_recording_rejects_non_positive_limit(bad_limit):
    with pytest.raises(ValueError, match="max_recorded"):
        telemetry.Telemetry(record=True, max_recorded=bad_limit)


def _drain_udp(sock: socket.socket, first_timeout: float = 1.0) -> int:
    """Wait briefly for the first UDP datagram, then drain any queued ones."""
    received = 0
    sock.settimeout(first_timeout)
    try:
        sock.recvfrom(4096)
        received += 1
    except TimeoutError:
        return 0
    sock.setblocking(False)
    while True:
        try:
            sock.recvfrom(4096)
            received += 1
        except BlockingIOError:
            return received


def test_unauthenticated_verify_flood_does_not_grow_telemetry_history():
    """Sustained unauthenticated requests must not retain emitted metrics."""
    import datetime as dt
    from fastapi.testclient import TestClient

    from muster.api import State, create_app
    from muster.ca import Authority
    from muster.enroll import Enrollment
    from muster.proof import Proofs

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    _, udp_port = sock.getsockname()

    def clock() -> float:
        return 1000.0

    authority = Authority.create(
        "muster test CA",
        clock=lambda: dt.datetime(2026, 8, 18, tzinfo=dt.timezone.utc),
    )
    emitter = telemetry.Telemetry(
        host="127.0.0.1",
        port=udp_port,
        extra_tags=["env:prod", "service:muster"],
    )
    state = State(
        enrollment=Enrollment(clock=clock),
        authority=authority,
        proofs=Proofs(
            clock=clock,
            ca_certificate=authority.certificate_chain[0],
            ca_chain=authority.certificate_chain,
        ),
        telemetry=emitter,
    )
    client = TestClient(create_app(state))
    payload = {"nonce": "marker", "signature_b64": "", "certificate_pem": ""}

    udp_received = 0
    try:
        for _ in range(2):
            for _ in range(5):
                response = client.post("/v1/auth/verify", json=payload)
                assert response.status_code == 400
            udp_received += _drain_udp(sock)
            assert len(state.telemetry.sent) == 0
        assert udp_received > 0
    finally:
        emitter.close()
        sock.close()


def test_high_volume_count_burst_does_not_grow_telemetry_history():
    """High-volume metric emission with record=False never retains history."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    _, udp_port = sock.getsockname()
    emitter = telemetry.Telemetry(
        host="127.0.0.1",
        port=udp_port,
        extra_tags=["env:prod", "service:muster"],
        record=False,
    )

    udp_received = 0
    try:
        for _ in range(10):
            for _ in range(500):
                emitter.count("proof.refused", tags=["verdict:unknown_nonce"])
            udp_received += _drain_udp(sock)
            assert len(emitter.sent) == 0
        assert udp_received > 0
    finally:
        emitter.close()
        sock.close()


def test_the_prefix_is_custom_muster(emitter):
    """`custom.` separates what this estate emits from what an integration
    invented, and matches custom.zippie."""
    emitter.gauge("anything", 1)
    assert emitter.sent[0].startswith("custom.muster.")


# ---- the log format ------------------------------------------------------


def test_a_log_line_is_one_json_object(monkeypatch):
    """The agent collects these with source:python, so structure here is the
    difference between a facet and a grep somebody invents under pressure."""
    monkeypatch.setenv("DD_SERVICE", "muster")
    stream = io.StringIO()
    telemetry.configure_logging(stream)
    telemetry.event("certificate issued", serial="ab12", device_name="pixel-6a")

    payload = json.loads(stream.getvalue())
    assert payload["message"] == "certificate issued"
    assert payload["level"] == "INFO"
    assert payload["service"] == "muster"
    assert payload["serial"] == "ab12"
    assert payload["timestamp"].endswith("Z")


def test_logging_is_not_duplicated_by_the_root_logger():
    """propagate=False, or every line appears twice - once as JSON here and
    once as plain text through the root handler."""
    stream = io.StringIO()
    telemetry.configure_logging(stream)
    telemetry.event("once")
    assert stream.getvalue().count('"message":"once"') == 1


def test_uvicorn_logs_are_json_too(monkeypatch):
    """Half a stream in JSON and half in uvicorn's default text is worse than
    either alone: the status code and path - where "what is failing" lives -
    stay a string nobody can facet on while everything around them is
    structured."""
    stream = io.StringIO()
    telemetry.configure_logging(stream)

    import logging
    logging.getLogger("uvicorn.access").info('%s - "%s %s" %d', "10.0.0.1", "GET", "/readyz", 200)

    payload = json.loads(stream.getvalue())
    assert payload["message"] == '10.0.0.1 - "GET /readyz" 200'
    assert payload["level"] == "INFO"


@pytest.mark.parametrize(
    ("target", "status", "logged_target"),
    [
        ("/auth/callback?code=example-code&state=example-state", 303, "/auth/callback"),
        ("/auth/callback/?code=example-code&state=example-state", 307, "/auth/callback/"),
        ("/auth/callback", 400, "/auth/callback"),
        ("/auth/callback-help?topic=signin", 404, "/auth/callback-help?topic=signin"),
    ],
)
def test_oauth_callback_access_log_omits_query(target, status, logged_target):
    stream = io.StringIO()
    telemetry.configure_logging(stream)

    logging.getLogger("uvicorn.access").info(
        '%s - "%s %s HTTP/%s" %d', "192.0.2.1:12345", "GET", target, "1.1", status
    )

    written = stream.getvalue()
    assert "example-code" not in written
    assert "example-state" not in written
    assert json.loads(written)["message"] == (
        f'192.0.2.1:12345 - "GET {logged_target} HTTP/1.1" {status}'
    )


def test_uvicorn_logs_are_not_duplicated():
    stream = io.StringIO()
    telemetry.configure_logging(stream)
    import logging
    logging.getLogger("uvicorn.error").info("started")
    assert stream.getvalue().count('"message":"started"') == 1


def test_diagnostic_sanitizer_removes_secret_values_in_one_place():
    unsafe = (
        'configuration: {"password": "NEVER_EMIT_SENTINEL"}',
        "request: Authorization: Bearer NEVER_EMIT_SENTINEL",
        'configuration: {"ddClientToken":"NEVER_EMIT_SENTINEL"}',
        "key: -----BEGIN PRIVATE KEY-----NEVER_EMIT_SENTINEL",
        "endpoint: https://operator:NEVER_EMIT_SENTINEL@example.invalid/path",
    )
    for line in unsafe:
        safe = telemetry.sanitize_diagnostic(line)
        assert "NEVER_EMIT_SENTINEL" not in safe
        assert "[REDACTED" in safe


def test_diagnostic_sanitizer_bounds_the_output():
    safe = telemetry.sanitize_diagnostic("x" * (telemetry.DIAGNOSTIC_LINE_CHARS + 20))
    assert len(safe) <= telemetry.DIAGNOSTIC_LINE_CHARS


def test_udp_send_handles_lone_surrogates_and_out_of_range_ports():
    """Lone surrogates and invalid ports must never raise into request callers."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    sock.settimeout(1.0)
    _, udp_port = sock.getsockname()

    surrogate_emitter = telemetry.Telemetry(host="127.0.0.1", port=udp_port)
    default_port_emitter = telemetry.Telemetry(host="127.0.0.1", port=8125)
    bad_port_emitter = telemetry.Telemetry(host="127.0.0.1", port=70000)
    try:
        surrogate_emitter.count("test.metric", tags=["bad:\ud800"])
        datagram, _ = sock.recvfrom(4096)
        assert datagram.decode("utf-8") == "custom.muster.test.metric:1|c|#bad:?"

        default_port_emitter.count("test.metric", tags=["bad:\ud800"])
        bad_port_emitter.count("test.metric")
    finally:
        surrogate_emitter.close()
        default_port_emitter.close()
        bad_port_emitter.close()
        sock.close()


def test_udp_send_resets_and_recovers_after_socket_error(monkeypatch):
    """An OSError during UDP send resets the socket so subsequent sends recover."""
    delivered: list[bytes] = []
    closed_count = 0
    created_count = 0

    class FlakySocket:
        def __init__(self, fail_once: bool) -> None:
            self.fail_once = fail_once

        def sendto(self, payload: bytes, _addr: tuple[str, int]) -> int:
            if self.fail_once:
                raise OSError("network unreachable")
            delivered.append(payload)
            return len(payload)

        def close(self) -> None:
            nonlocal closed_count
            closed_count += 1

    def make_socket(*_args, **_kwargs):
        nonlocal created_count
        created_count += 1
        return FlakySocket(fail_once=(created_count == 1))

    monkeypatch.setattr(socket, "socket", make_socket)
    live = telemetry.Telemetry(host="203.0.113.1", port=8125)
    live.count("first.metric")
    live.count("second.metric")
    live.close()

    assert created_count == 2
    assert closed_count == 2
    assert delivered == [b"custom.muster.second.metric:1|c"]


def test_udp_send_swallows_type_and_value_errors(monkeypatch):
    """Invalid port types and ValueError from sendto never raise into callers."""
    bad_type = telemetry.Telemetry(host="127.0.0.1", port=None)  # type: ignore[arg-type]
    try:
        bad_type.count("bad.port.type")
    finally:
        bad_type.close()

    class ValueErrorSocket:
        def sendto(self, *_args):
            raise ValueError("invalid address")

        def close(self) -> None:
            pass

    monkeypatch.setattr(socket, "socket", lambda *a, **k: ValueErrorSocket())
    bad_val = telemetry.Telemetry(host="203.0.113.1", port=8125)
    bad_val.count("bad.port.value")
    bad_val.close()


def test_json_formatter_serializes_non_json_values_and_preserves_ordinary_fields():
    """Path, set, and custom objects serialize to valid JSON while normal fields stay intact."""
    class CustomObj:
        def __str__(self) -> str:
            return "custom-value"

    formatter = telemetry._JsonFormatter()
    record = logging.LogRecord(
        name="muster",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="structured event",
        args=(),
        exc_info=None,
    )
    record.fields = {
        "ordinary_str": "pixel-6a",
        "ordinary_int": 42,
        "ordinary_bool": True,
        "cert_path": Path("example/cert.pem"),
        "scopes": {"device"},
        "custom": CustomObj(),
    }

    rendered = formatter.format(record)
    payload = json.loads(rendered)
    assert payload["message"] == "structured event"
    assert payload["ordinary_str"] == "pixel-6a"
    assert payload["ordinary_int"] == 42
    assert payload["ordinary_bool"] is True
    assert payload["cert_path"] == "example/cert.pem"
    assert payload["scopes"] == "{'device'}"
    assert payload["custom"] == "custom-value"


def test_json_formatter_guards_broken_str_and_circular_fields():
    """Broken __str__ and circular structures still emit one valid JSON log line."""
    class BrokenStr:
        def __str__(self) -> str:
            raise RuntimeError("cannot stringify")

    formatter = telemetry._JsonFormatter()

    broken_record = logging.LogRecord(
        name="muster",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="broken field",
        args=(),
        exc_info=None,
    )
    broken_record.fields = {"bad": BrokenStr()}
    broken_payload = json.loads(formatter.format(broken_record))
    assert broken_payload["message"] == "broken field"
    assert broken_payload["bad"] == "<unserializable BrokenStr>"

    circular: dict[str, object] = {}
    circular["self"] = circular
    circular_record = logging.LogRecord(
        name="muster",
        level=logging.ERROR,
        pathname=__file__,
        lineno=1,
        msg="circular field",
        args=(),
        exc_info=None,
    )
    circular_record.fields = {"loop": circular}
    circular_payload = json.loads(formatter.format(circular_record))
    assert circular_payload["message"] == "circular field"
    assert circular_payload["level"] == "ERROR"
    assert circular_payload["serialization_error"] == "ValueError"

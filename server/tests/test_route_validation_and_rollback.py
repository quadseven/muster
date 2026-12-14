"""Regression tests for route ID validation, set_device_name sanitization,
PostgresRecords permanent-error rollback, and MemoryRecords UTF-8 code compare."""
from __future__ import annotations

import datetime as dt

import psycopg
import pytest
from fastapi.testclient import TestClient

from muster import short_renewal, telemetry
from muster.api import State, create_app
from muster.ca import Authority
from muster.enroll import Enrollment, PairingCode, Shape
from muster.kith import Kith, MemoryRecords, PostgresRecords
from tests.test_api import _ADMIN_PROVIDER, ADMIN, Clock
from tests.test_device_channel import _enrolled

VALID_KEY_ID = "a" * 64
START = dt.datetime(2026, 8, 19, 12, 0, tzinfo=dt.timezone.utc)


class _SpyKith:
    """Kith double that counts calls and fails loudly if touched."""

    def __init__(self) -> None:
        self.calls: list[str] = []

    def __getattr__(self, name: str):
        def _fail(*args, **kwargs):
            self.calls.append(name)
            raise AssertionError(f"kith.{name} should not have been called")

        return _fail


class _SpyShortRenewals:
    """ShortRenewals double that counts calls and fails loudly if touched."""

    def __init__(self) -> None:
        self.calls: list[str] = []

    def arm(self, *args, **kwargs):
        self.calls.append("arm")
        raise AssertionError("short_renewals.arm should not have been called")

    def disarm(self, *args, **kwargs):
        self.calls.append("disarm")
        raise AssertionError("short_renewals.disarm should not have been called")


class _SpyEnrollmentStore(MemoryRecords):
    """Ceremony store double that records pending lookups/mutations."""

    def __init__(self) -> None:
        super().__init__()
        self.pending_calls: list[str] = []

    def get_pending(self, request_id: str):
        self.pending_calls.append(f"get_pending:{request_id!r}")
        return super().get_pending(request_id)

    def take_pending(self, request_id: str, now: float | None = None):
        self.pending_calls.append(f"take_pending:{request_id!r}")
        return super().take_pending(request_id, now)

    def claim_pending(self, request_id: str, now: float, lease_s: float):
        self.pending_calls.append(f"claim_pending:{request_id!r}")
        return super().claim_pending(request_id, now, lease_s)


def _make_state(
    *,
    kith=None,
    short_renewals=None,
    enrollment: Enrollment | None = None,
) -> State:
    clock = Clock()
    start = dt.datetime.fromtimestamp(clock(), dt.timezone.utc)
    return State(
        enrollment=enrollment if enrollment is not None else Enrollment(clock=clock),
        authority=Authority.create("muster test CA", clock=lambda: start),
        sign_in=_ADMIN_PROVIDER.sign_in(),
        kith=kith if kith is not None else Kith(MemoryRecords()),
        short_renewals=short_renewals or short_renewal.ShortRenewals(MemoryRecords()),
        telemetry=telemetry.Telemetry(record=True),
    )


# ---- Requirement 1: vouch & decline request_id validation --------------------


@pytest.mark.parametrize(
    ("path_template", "payload"),
    [
        ("/v1/enroll/requests/{request_id}/vouch", {"fingerprint": "AA:BB"}),
        ("/v1/enroll/requests/{request_id}/decline", None),
    ],
)
@pytest.mark.parametrize(
    "bad_id",
    ["bad%00id", "bad.id", "a" * 65, "bad%20id"],
)
def test_vouch_and_decline_reject_malformed_request_id_without_querying_store(
    path_template, payload, bad_id
):
    store = _SpyEnrollmentStore()
    state = _make_state(enrollment=Enrollment(clock=Clock(), store=store))
    client = TestClient(create_app(state), raise_server_exceptions=False)

    res = client.post(
        path_template.format(request_id=bad_id),
        json=payload,
        cookies=ADMIN,
    )

    assert res.status_code == 404, res.text
    body = res.json()
    assert body["code"] == "not-pending"
    assert body["retryable"] is False
    assert store.pending_calls == []
    assert not [m for m in state.telemetry.sent if "enroll.store.unreachable" in m]


def test_vouch_and_decline_valid_unknown_request_id_queries_store():
    store = _SpyEnrollmentStore()
    state = _make_state(enrollment=Enrollment(clock=Clock(), store=store))
    client = TestClient(create_app(state), raise_server_exceptions=False)

    vouch_res = client.post(
        "/v1/enroll/requests/valid_req-123/vouch",
        json={"fingerprint": "AA:BB"},
        cookies=ADMIN,
    )
    decline_res = client.post(
        "/v1/enroll/requests/valid_req-456/decline",
        cookies=ADMIN,
    )

    assert vouch_res.status_code == 404
    assert vouch_res.json()["code"] == "not-pending"
    assert decline_res.status_code == 404
    assert decline_res.json()["code"] == "not-pending"
    assert len(store.pending_calls) == 2


# ---- Requirement 2: all seven /v1/kith/{key_id}* routes ----------------------


@pytest.mark.parametrize(
    ("method", "path_template", "payload"),
    [
        ("GET", "/v1/kith/{key_id}", None),
        ("POST", "/v1/kith/{key_id}/role", {"role": "router"}),
        ("POST", "/v1/kith/{key_id}/name", {"name": "kitchen"}),
        ("POST", "/v1/kith/{key_id}/wipe", {"wipe": True}),
        ("POST", "/v1/kith/{key_id}/reboot", {"reboot": True}),
        ("POST", "/v1/kith/{key_id}/revoke", {"revoked": True}),
        ("POST", "/v1/kith/{key_id}/short-renewal", {"armed": True}),
        ("POST", "/v1/kith/{key_id}/short-renewal", {"armed": False}),
    ],
)
@pytest.mark.parametrize(
    "bad_key_id",
    ["bad%00id", "not-a-hex-key", "A" * 64, "a" * 63, "a" * 65],
)
def test_kith_routes_reject_malformed_key_id_without_querying_stores(
    method, path_template, payload, bad_key_id
):
    spy_kith = _SpyKith()
    spy_short = _SpyShortRenewals()
    state = _make_state(kith=spy_kith, short_renewals=spy_short)
    client = TestClient(create_app(state), raise_server_exceptions=False)

    res = client.request(
        method,
        path_template.format(key_id=bad_key_id),
        json=payload,
        cookies=ADMIN,
    )

    assert res.status_code == 404, res.text
    body = res.json()
    assert body["detail"] == "no such device"
    assert body["retryable"] is False
    assert spy_kith.calls == []
    assert spy_short.calls == []
    assert not [
        m
        for m in state.telemetry.sent
        if "kith.read.poison" in m or "kith.read.refused" in m
    ]


# ---- Requirement 3: set_device_name control/NUL/surrogate & clear/cap --------


@pytest.mark.parametrize(
    "bad_name",
    ["bad\x00name", "bad\nname", "bad\x1bname", "bad\u009bname", "bad\x7fname"],
)
def test_set_device_name_rejects_control_chars_without_touching_kith(bad_name):
    spy_kith = _SpyKith()
    state = _make_state(kith=spy_kith)
    client = TestClient(create_app(state), raise_server_exceptions=False)

    res = client.post(
        f"/v1/kith/{VALID_KEY_ID}/name",
        json={"name": bad_name},
        cookies=ADMIN,
    )

    assert res.status_code == 400, res.text
    assert res.json()["retryable"] is False
    assert spy_kith.calls == []


def test_set_device_name_rejects_lone_surrogate_without_touching_kith():
    spy_kith = _SpyKith()
    state = _make_state(kith=spy_kith)
    client = TestClient(create_app(state), raise_server_exceptions=False)

    res = client.post(
        f"/v1/kith/{VALID_KEY_ID}/name",
        content=b'{"name": "bad\\ud800name"}',
        headers={"Content-Type": "application/json"},
        cookies=ADMIN,
    )

    assert res.status_code == 400, res.text
    assert res.json()["retryable"] is False
    assert spy_kith.calls == []


def test_set_device_name_preserves_ordinary_cap_and_clear_behavior():
    state = _make_state()
    _key, _identity, dev_key_id = _enrolled(state, record=True)
    client = TestClient(create_app(state), raise_server_exceptions=False)

    ok_200 = client.post(
        f"/v1/kith/{dev_key_id}/name",
        json={"name": "x" * 200},
        cookies=ADMIN,
    )
    assert ok_200.status_code == 200
    assert ok_200.json()["admin_name"] == "x" * 200

    too_long = client.post(
        f"/v1/kith/{dev_key_id}/name",
        json={"name": "x" * 201},
        cookies=ADMIN,
    )
    assert too_long.status_code == 400
    assert too_long.json()["retryable"] is False

    cleared = client.post(
        f"/v1/kith/{dev_key_id}/name",
        json={"name": "   "},
        cookies=ADMIN,
    )
    assert cleared.status_code == 200
    assert cleared.json()["admin_name"] is None


# ---- Requirements 4 & 5: PostgresRecords permanent-error rollback ------------


class _RecordingCursor:
    def __init__(self, conn: "_RecordingConnection") -> None:
        self._conn = conn
        self.rowcount = 1

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def execute(self, sql, params=None):
        if "CREATE TABLE IF NOT EXISTS kith_device" in sql:
            self._conn.schema_runs += 1
            return
        self._conn.query_attempts += 1
        if self._conn.next_error is not None:
            err = self._conn.next_error
            self._conn.next_error = None
            raise err

    def fetchone(self):
        return None

    def fetchall(self):
        return []


class _RecordingConnection:
    def __init__(
        self,
        *,
        next_error: BaseException | None = None,
        rollback_error: BaseException | None = None,
    ) -> None:
        self.next_error = next_error
        self.rollback_error = rollback_error
        self.schema_runs = 0
        self.query_attempts = 0
        self.commits = 0
        self.rollbacks = 0
        self.closes = 0

    def cursor(self):
        return _RecordingCursor(self)

    def commit(self):
        self.commits += 1

    def rollback(self):
        self.rollbacks += 1
        if self.rollback_error is not None:
            raise self.rollback_error

    def close(self):
        self.closes += 1


def test_postgres_permanent_error_rolls_back_and_keeps_connection_open():
    connections: list[_RecordingConnection] = []

    def connect(dsn, timeout):
        conn = _RecordingConnection()
        connections.append(conn)
        return conn

    records = PostgresRecords("postgresql://example.invalid/muster", connect=connect)
    # Warm the connection so it is reused on the failing query.
    records.record_seen(VALID_KEY_ID, START)
    connections[0].next_error = psycopg.DataError("invalid byte sequence for encoding")

    with pytest.raises(psycopg.DataError):
        records.member("bad\x00id")

    assert len(connections) == 1
    assert connections[0].closes == 0
    assert connections[0].schema_runs == 1
    assert connections[0].rollbacks == 1
    assert connections[0].query_attempts == 2  # 1 warm + 1 failed, no retry

    # Subsequent query reuses the same open connection without reconnecting.
    assert records.member(VALID_KEY_ID) is None
    assert len(connections) == 1
    assert connections[0].closes == 0
    assert connections[0].schema_runs == 1


def test_postgres_permanent_error_on_fresh_connection_rolls_back_without_closing():
    connections: list[_RecordingConnection] = []

    def connect(dsn, timeout):
        conn = _RecordingConnection(
            next_error=psycopg.DataError("invalid byte sequence for encoding")
        )
        connections.append(conn)
        return conn

    records = PostgresRecords("postgresql://example.invalid/muster", connect=connect)

    with pytest.raises(psycopg.DataError):
        records.member("bad\x00id")

    assert len(connections) == 1
    assert connections[0].closes == 0
    assert connections[0].schema_runs == 1
    assert connections[0].rollbacks == 1
    assert connections[0].query_attempts == 1


def test_postgres_permanent_error_closes_connection_only_if_rollback_fails():
    connections: list[_RecordingConnection] = []

    def connect(dsn, timeout):
        conn = _RecordingConnection()
        connections.append(conn)
        return conn

    records = PostgresRecords("postgresql://example.invalid/muster", connect=connect)
    records.record_seen(VALID_KEY_ID, START)
    connections[0].next_error = psycopg.DataError("invalid byte sequence")
    connections[0].rollback_error = psycopg.OperationalError("connection lost")

    with pytest.raises(psycopg.DataError):
        records.member("bad\x00id")

    assert len(connections) == 1
    assert connections[0].rollbacks == 1
    assert connections[0].closes == 1

    # Next query opens a fresh connection after the failed rollback dropped it.
    assert records.member(VALID_KEY_ID) is None
    assert len(connections) == 2


def test_postgres_transient_error_on_reused_connection_still_retries_once():
    connections: list[_RecordingConnection] = []

    def connect(dsn, timeout):
        conn = _RecordingConnection()
        connections.append(conn)
        return conn

    records = PostgresRecords("postgresql://example.invalid/muster", connect=connect)
    records.record_seen(VALID_KEY_ID, START)
    connections[0].next_error = psycopg.OperationalError("server closed socket")

    assert records.member(VALID_KEY_ID) is None
    assert len(connections) == 2
    assert connections[0].closes == 1
    assert connections[0].rollbacks == 0
    assert connections[1].closes == 0


# ---- Requirement 6: MemoryRecords.find_code / claim_code non-ASCII -----------


def test_memory_records_find_and_claim_code_handle_non_ascii_and_ascii():
    records = MemoryRecords()
    code = PairingCode(
        code="123456",
        created_at=1000.0,
        ttl_s=300.0,
        shape=Shape.TYPED,
    )
    assert records.put_code(code) is True

    assert records.find_code("12345\u00e9") is None
    assert records.claim_code("12345\u00e9", 1050.0) == (None, False)
    assert records.find_code("12345\ud800") is None
    assert records.claim_code("12345\ud800", 1050.0) == (None, False)

    found = records.find_code("123456")
    assert found is not None
    assert found.code == "123456"

    claimed, spent = records.claim_code("123456", 1050.0)
    assert spent is True
    assert claimed is not None
    assert claimed.code == "123456"

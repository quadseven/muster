"""Reusable compiled FastAPI app pool behind a test-only StateProxy.

Building a fresh FastAPI application per test repeats route registration,
middleware assembly, and TestClient portal startup hundreds of times. Because
muster's request handlers read attributes on `state` at request time (and only
`routes_revocation.register` inspects `state.authority.crl_url` and `ocsp_url`
at registration time), tests can reuse compiled `(proxy, app, client)` slots
keyed by `(crl_url, ocsp_url)` while keeping per-test `State` and cookies
strictly isolated.
"""
from __future__ import annotations

import contextlib
import datetime as dt
from collections.abc import Iterator
from dataclasses import dataclass

from fastapi import FastAPI
from fastapi.testclient import TestClient

from muster import kith as kith_store
from muster.api import State, create_app
from muster.ca import Authority
from muster.enroll import Enrollment


class _StateProxy:
    """Delegate attribute access to a swappable `State` instance."""

    def __init__(self, current: State) -> None:
        object.__setattr__(self, "_current", current)

    def _swap(self, target: State) -> None:
        object.__setattr__(self, "_current", target)

    def __getattr__(self, name: str):
        return getattr(object.__getattribute__(self, "_current"), name)

    def __setattr__(self, name: str, value) -> None:
        setattr(object.__getattribute__(self, "_current"), name, value)

    def __delattr__(self, name: str) -> None:
        delattr(object.__getattribute__(self, "_current"), name)


def _noop() -> None:
    return None


def _placeholder_state(crl_url: str, ocsp_url: str) -> State:
    """Build an idle placeholder `State` for a pooled `TestClient` lifespan.

    Its flusher and sweeper hooks are no-ops so idle pool slots do not keep
    named `kith-flusher` or `enroll-sweeper` threads alive while explicit
    lifespan tests assert thread start/stop behavior.
    """
    enrollment = Enrollment(clock=lambda: 0.0)
    enrollment.start_sweeping = _noop  # type: ignore[method-assign]
    enrollment.stop_sweeping = _noop  # type: ignore[method-assign]
    kith = kith_store.Kith(kith_store.MemoryRecords())
    kith.start_flushing = _noop  # type: ignore[method-assign]
    kith.stop_flushing = _noop  # type: ignore[method-assign]
    authority = Authority.create(
        "muster test pool placeholder CA",
        clock=lambda: dt.datetime(2026, 8, 18, tzinfo=dt.timezone.utc),
        crl_url=crl_url,
        ocsp_url=ocsp_url,
    )
    return State(enrollment=enrollment, authority=authority, kith=kith)


@dataclass
class _PoolSlot:
    key: tuple[str, str]
    placeholder: State
    proxy: _StateProxy
    app: FastAPI
    client: TestClient


class AppPool:
    """Session-scoped pool of entered `(StateProxy, FastAPI, TestClient)` slots."""

    def __init__(self) -> None:
        self._stack = contextlib.ExitStack()
        self._idle: dict[tuple[str, str], list[_PoolSlot]] = {}
        self._checked_out: list[_PoolSlot] = []

    def _new_slot(self, key: tuple[str, str]) -> _PoolSlot:
        crl_url, ocsp_url = key
        placeholder = _placeholder_state(crl_url, ocsp_url)
        proxy = _StateProxy(placeholder)
        app = create_app(proxy)  # type: ignore[arg-type]
        client = self._stack.enter_context(TestClient(app))
        return _PoolSlot(
            key=key,
            placeholder=placeholder,
            proxy=proxy,
            app=app,
            client=client,
        )

    def _acquire(
        self,
        state: State,
        *,
        raise_server_exceptions: bool = True,
    ) -> _PoolSlot:
        key = (state.authority.crl_url, state.authority.ocsp_url)
        idle_slots = self._idle.get(key)
        slot = idle_slots.pop() if idle_slots else self._new_slot(key)
        slot.client.cookies.clear()
        slot.client._transport.raise_server_exceptions = raise_server_exceptions
        slot.proxy._swap(state)
        self._checked_out.append(slot)
        return slot

    def _release_slot(self, slot: _PoolSlot) -> None:
        slot.client.cookies.clear()
        slot.client._transport.raise_server_exceptions = True
        slot.proxy._swap(slot.placeholder)
        self._idle.setdefault(slot.key, []).append(slot)

    def checkout(
        self,
        state: State,
        *,
        raise_server_exceptions: bool = True,
    ) -> TestClient:
        """Bind a pooled `TestClient` to `state` until the next `release_all`."""
        return self._acquire(
            state, raise_server_exceptions=raise_server_exceptions
        ).client

    @contextlib.contextmanager
    def use(
        self,
        state: State,
        *,
        raise_server_exceptions: bool = True,
    ) -> Iterator[TestClient]:
        """Check out a pooled `TestClient` for the duration of a `with` block."""
        slot = self._acquire(
            state, raise_server_exceptions=raise_server_exceptions
        )
        try:
            yield slot.client
        finally:
            if slot in self._checked_out:
                self._checked_out.remove(slot)
            self._release_slot(slot)

    def release_all(self) -> None:
        """Clear cookies and return all checked-out slots to the idle pool."""
        while self._checked_out:
            self._release_slot(self._checked_out.pop())

    def close(self) -> None:
        """Release every slot back to its placeholder and exit all TestClients."""
        self.release_all()
        self._idle.clear()
        self._stack.close()


_ACTIVE_POOL: AppPool | None = None


def set_active_pool(pool: AppPool | None) -> None:
    """Install or clear the session-wide `AppPool` used by `pooled_client`."""
    global _ACTIVE_POOL
    _ACTIVE_POOL = pool


def pooled_client(
    state: State,
    *,
    raise_server_exceptions: bool = True,
) -> TestClient:
    """Return a clean pooled `TestClient` bound to `state`.

    Falls back to a direct `TestClient(create_app(state))` if called outside a
    pytest session that initialized the shared pool.
    """
    if _ACTIVE_POOL is None:
        return TestClient(
            create_app(state),
            raise_server_exceptions=raise_server_exceptions,
        )
    return _ACTIVE_POOL.checkout(
        state, raise_server_exceptions=raise_server_exceptions
    )

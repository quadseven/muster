"""Where an operator's files live, and what a device is allowed to fetch.

The store exists because everything muster could apply used to travel over a
cable (muster#45). A wallpaper is the smallest case and the one that proves the
route; an APK is the same route with a bigger file behind it.

The tests that matter most are `test_a_name_cannot_walk_out_of_the_directory` -
the endpoint takes a name from an unauthenticated-until-proven caller and turns
it into a path - and `test_an_empty_directory_is_refused_rather_than_answered`,
which is the same reasoning `policy.NoSource` exists for.
"""
# Spark-authored: deepseek-v4-flash-0731 on an on-prem DGX Spark, 2026-09-04; review pending
from __future__ import annotations

import hashlib
import os
import pathlib

import pytest

from muster import assets


@pytest.fixture()
def store(tmp_path: pathlib.Path) -> assets.Assets:
    (tmp_path / "wall.png").write_bytes(b"\x89PNG\r\n\x1a\n" + b"pretend" * 10)
    return assets.Assets(root=tmp_path, configured=str(tmp_path))


def test_an_asset_comes_back_with_its_bytes_and_a_digest(store):
    asset = store.fetch("wall.png")
    assert asset.content.startswith(b"\x89PNG")
    assert asset.digest == hashlib.sha256(asset.content).hexdigest()


def test_the_digest_is_of_the_bytes_served_and_nothing_else(store, tmp_path):
    # Not of the name, not of the mtime. A device that re-applies because a
    # file was touched is the unconditional version wearing a disguise.
    first = store.fetch("wall.png").digest
    (tmp_path / "wall.png").touch()
    assert store.fetch("wall.png").digest == first


def test_a_changed_file_changes_the_digest(store, tmp_path):
    before = store.fetch("wall.png").digest
    (tmp_path / "wall.png").write_bytes(b"\x89PNG\r\n\x1a\ndifferent")
    assert store.fetch("wall.png").digest != before


def test_an_operator_upload_replaces_an_asset_atomically(store, tmp_path):
    content = b"new bytes"
    uploaded = store.put("wall.png", content)

    assert uploaded.content == content
    assert uploaded.digest == hashlib.sha256(content).hexdigest()
    assert store.fetch("wall.png") == uploaded
    assert not list(tmp_path.glob(".upload-*"))


def test_a_failed_upload_closes_its_temporary_file(store, tmp_path, monkeypatch):
    # muster#141: mkstemp hands back an open descriptor. If wrapping it in a
    # file object fails, nothing else will ever close it, and a store that
    # keeps failing uploads leaks one descriptor per attempt until the process
    # cannot open the files it serves.
    opened = []
    real_mkstemp = assets.tempfile.mkstemp

    def recording_mkstemp(*args, **kwargs):
        fd, path = real_mkstemp(*args, **kwargs)
        opened.append(fd)
        return fd, path

    def failing_fdopen(*args, **kwargs):
        raise OSError("simulated fdopen failure")

    monkeypatch.setattr(assets.tempfile, "mkstemp", recording_mkstemp)
    monkeypatch.setattr(assets.os, "fdopen", failing_fdopen)

    with pytest.raises(assets.Unavailable):
        store.put("wall.png", b"new bytes")

    assert len(opened) == 1
    with pytest.raises(OSError):
        os.fstat(opened[0])
    assert not list(tmp_path.glob(".upload-*"))


def test_an_operator_upload_uses_the_same_name_and_size_limits(store):
    with pytest.raises(assets.Unknown):
        store.put("../outside", b"x")
    with pytest.raises(assets.TooLarge):
        store.put("large.apk", b"x" * (assets.MAX_BYTES + 1))


@pytest.mark.parametrize(
    "name",
    [
        "../secret",
        "../../etc/passwd",
        "a/b.png",
        "/etc/passwd",
        "",
        ".",
        "..",
        ".hidden",
        "with space.png",
        "sub\\dir.png",
        "x" * 200,
    ],
)
def test_a_name_cannot_walk_out_of_the_directory(store, name):
    """The one input this module takes from outside, turned into a path.

    Refused by NAME rather than by resolving and comparing to the root: a
    check that resolves first has already followed a symlink by the time it
    compares.
    """
    with pytest.raises(assets.Unknown):
        store.fetch(name)


def test_a_symlink_out_of_the_directory_is_not_followed(tmp_path):
    root = tmp_path / "assets"
    root.mkdir()
    (tmp_path / "secret").write_bytes(b"the CA key")
    (root / "wall.png").symlink_to(tmp_path / "secret")
    store = assets.Assets(root=root, configured=str(root))
    with pytest.raises(assets.Unknown):
        store.fetch("wall.png")


def _as_kubernetes_mounts_a_secret(root: pathlib.Path, **files: bytes) -> None:
    """The layout a Secret volume actually has, which is not plain files.

    kubelet writes a timestamped directory, a `..data` symlink to it, and one
    symlink PER KEY pointing through `..data` - which is how a whole Secret is
    swapped atomically. Every asset muster serves is therefore a symlink.
    """
    data = root / "..2026_08_21_00_18_15.2564233962"
    data.mkdir(parents=True)
    for name, content in files.items():
        (data / name).write_bytes(content)
    (root / "..data").symlink_to(data.name)
    for name in files:
        (root / name).symlink_to(pathlib.Path("..data") / name)


def test_an_asset_mounted_the_way_kubernetes_mounts_one_is_served(tmp_path):
    """THE TEST THAT WAS MISSING, and it cost a deployment to find out.

    `tmp_path` fixtures write plain files; the only store muster has writes
    symlinks. A guard that refused every symlink passed every test here and
    refused every asset in production, while `/readyz` counted them - `is_file`
    follows a link and `is_symlink` does not - so the store reported one asset
    and served none.
    """
    root = tmp_path / "assets"
    root.mkdir()
    _as_kubernetes_mounts_a_secret(root, **{"wall.png": b"\x89PNG\r\n\x1a\nreal bytes"})
    store = assets.Assets(root=root, configured=str(root))

    asset = store.fetch("wall.png")
    assert asset.content.startswith(b"\x89PNG")
    assert asset.digest == hashlib.sha256(asset.content).hexdigest()


def test_readyz_and_fetch_agree_on_a_kubernetes_mount(tmp_path):
    """A count that disagrees with what can be fetched is worse than either
    number alone: it is what sent somebody to look at the policy file when the
    store was the problem."""
    root = tmp_path / "assets"
    root.mkdir()
    _as_kubernetes_mounts_a_secret(root, **{"wall.png": b"x", "other.png": b"y"})
    store = assets.Assets(root=root, configured=str(root))

    assert store.status()["assets"] == 2
    for name in ("wall.png", "other.png"):
        assert store.fetch(name).content


def test_the_secrets_own_dot_directories_are_not_assets(tmp_path):
    """`..data` and `..2026_...` are kubelet's, not an operator's."""
    root = tmp_path / "assets"
    root.mkdir()
    _as_kubernetes_mounts_a_secret(root, **{"wall.png": b"x"})
    store = assets.Assets(root=root, configured=str(root))

    assert store.names() == ["wall.png"]
    with pytest.raises(assets.Unknown):
        store.fetch("..data")


def test_an_asset_that_is_not_there_is_unknown(store):
    with pytest.raises(assets.Unknown):
        store.fetch("nothing.png")


def test_a_directory_is_not_an_asset(store, tmp_path):
    (tmp_path / "adir.png").mkdir()
    with pytest.raises(assets.Unknown):
        store.fetch("adir.png")


def test_an_asset_larger_than_the_cap_is_refused(tmp_path):
    """A 256Mi pod must not read an arbitrary file into memory to answer.

    Refused rather than streamed, because the digest this route's whole
    contract rests on cannot be computed without reading the file anyway.
    """
    (tmp_path / "big.png").write_bytes(b"\x00" * (assets.MAX_BYTES + 1))
    store = assets.Assets(root=tmp_path, configured=str(tmp_path))
    with pytest.raises(assets.TooLarge):
        store.fetch("big.png")


def test_no_directory_configured_is_refused_and_not_an_empty_answer():
    with pytest.raises(assets.NoSource):
        assets.Assets().fetch("wall.png")


def test_an_empty_directory_is_refused_rather_than_answered(tmp_path):
    """Same reasoning as policy.NoSource: an optional secret volume that does
    not exist mounts as an empty directory, and reads exactly like a store
    nobody has put anything in."""
    store = assets.Assets(root=tmp_path, configured=str(tmp_path))
    with pytest.raises(assets.NoSource):
        store.fetch("wall.png")


def test_status_counts_what_is_actually_there(store, tmp_path):
    assert store.status()["assets"] == 1
    (tmp_path / "second.png").write_bytes(b"\x89PNG\r\n\x1a\nx")
    assert store.status()["assets"] == 2


def test_status_of_an_unconfigured_store_says_so():
    status = assets.Assets().status()
    assert status["readable"] is False
    assert status["assets"] == 0


def test_a_media_type_is_decided_by_a_closed_map(store, tmp_path):
    assert store.fetch("wall.png").media_type == "image/png"
    (tmp_path / "app.apk").write_bytes(b"PK\x03\x04")
    assert store.fetch("app.apk").media_type == "application/vnd.android.package-archive"
    (tmp_path / "mystery.dat").write_bytes(b"?")
    assert store.fetch("mystery.dat").media_type == "application/octet-stream"


def test_an_asset_never_prints_its_own_bytes(store):
    """The same reason policy.Configuration overrides __str__: this object will
    end up in an f-string in a log line the first time somebody debugs a fetch,
    and a megabyte of PNG in a log is the good outcome - an APK is worse."""
    asset = store.fetch("wall.png")
    assert "PNG" not in str(asset)
    assert asset.name in str(asset)
    assert asset.digest[:12] in str(asset)


def test_from_env_never_refuses_to_start(monkeypatch, tmp_path):
    """A control plane that will not come up has stopped every device in the
    estate renewing. Same argument as policy.from_env."""
    monkeypatch.setenv("MUSTER_ASSET_DIR", str(tmp_path / "not-there"))
    store = assets.from_env()
    assert store.root is None
    assert store.configured.endswith("not-there")


def test_from_env_unset_is_a_store_that_holds_nothing(monkeypatch):
    monkeypatch.delenv("MUSTER_ASSET_DIR", raising=False)
    assert assets.from_env().root is None


# ---- a store that can hang (muster#75) -----------------------------------
#
# The asset store moves off a Secret volume and onto the UNAS over SMB, which
# is the only way an APK fits. That storage has a property a tmpfs does not:
# UNAVAILABILITY BLOCKS RATHER THAN ERRORING. A measured 90s host-level drop
# hung `ls` for 106 SECONDS and then returned success.
#
# muster is a control plane. If a filesystem touch can hang a request thread
# indefinitely, a NAS hiccup stops enrollment and renewal - and a device that
# cannot renew lapses, which on a Device Owner phone means a wipe. So every
# touch is bounded, and the bound is what these tests hold.


def _hanging_until_released(monkeypatch, target: str):
    """Block one filesystem call until the returned event is set.

    The pool has four workers; releasing the event in `finally` gives the
    worker back so wedged-store tests never leak threads across the suite."""
    import threading

    release = threading.Event()

    def _until_released(*args, **kwargs):
        release.wait(30)

    monkeypatch.setattr(assets, target, _until_released, raising=False)
    return release


class _CappedFuture:
    """Wrap a Future to record each timeout passed to `result()` and cap the wait."""

    def __init__(self, inner, recorded: list[float], cap_s: float) -> None:
        self._inner = inner
        self._recorded = recorded
        self._cap_s = cap_s

    def result(self, timeout=None):
        if timeout is not None:
            self._recorded.append(timeout)
            timeout = min(timeout, self._cap_s)
        return self._inner.result(timeout=timeout)

    def cancel(self) -> bool:
        return self._inner.cancel()


def test_a_wedged_store_is_reported_rather_than_waited_on(tmp_path, monkeypatch):
    """THE TEST THIS SECTION EXISTS FOR. A read that never returns must become
    an answer, because the alternative is a request thread muster never gets
    back."""
    import time

    store = assets.Assets(root=tmp_path, configured=str(tmp_path))
    (tmp_path / "wall.png").write_bytes(b"\x89PNG")
    monkeypatch.setattr(assets, "STORAGE_TIMEOUT_S", 0.02)
    release = _hanging_until_released(monkeypatch, "_read_bytes")
    try:
        started = time.monotonic()
        with pytest.raises(assets.Unavailable):
            store.fetch("wall.png")
        assert time.monotonic() - started < 5, "muster waited on a wedged store"
    finally:
        release.set()


def test_a_wedged_listing_is_reported_as_unavailable_not_as_no_store(
    tmp_path, monkeypatch
):
    """`fetch` used to ask `names()`, which folds a wedged share into an empty
    list for /readyz's sake - so a share that stopped answering was reported as
    "the store holds nothing, check the PVC". Both are 503 to the device; the
    metric and the place an operator goes to look were wrong."""
    import time

    store = assets.Assets(root=tmp_path, configured=str(tmp_path))
    (tmp_path / "wall.png").write_bytes(b"\x89PNG")
    monkeypatch.setattr(assets, "STORAGE_TIMEOUT_S", 0.02)
    release = _hanging_until_released(monkeypatch, "_list_names")
    try:
        started = time.monotonic()
        with pytest.raises(assets.Unavailable):
            store.fetch("missing.png")
        assert time.monotonic() - started < 5, "muster waited on a wedged store"
    finally:
        release.set()


def test_resolving_the_name_is_bounded_like_every_other_touch(tmp_path, monkeypatch):
    """`resolve` and `is_file` stat every path component on the share. They
    used to run on the request thread, outside the bound, so a mount that
    answered the listing from cache and then wedged hung the request there."""
    import time

    store = assets.Assets(root=tmp_path, configured=str(tmp_path))
    (tmp_path / "wall.png").write_bytes(b"\x89PNG")
    monkeypatch.setattr(assets, "STORAGE_TIMEOUT_S", 0.02)
    release = _hanging_until_released(monkeypatch, "_locate")
    try:
        started = time.monotonic()
        with pytest.raises(assets.Unavailable):
            store.fetch("wall.png")
        assert time.monotonic() - started < 5, "muster waited on a wedged resolve"
    finally:
        release.set()


def test_a_touch_that_timed_out_before_starting_never_runs(tmp_path, monkeypatch):
    """`submit` never refuses, so once the workers are wedged every later touch
    queues behind them. Each caller gets its `Unavailable` on time - but when
    the share comes back the pool used to drain that backlog of abandoned
    reads ahead of the live requests. A timed-out touch that has not started
    is cancelled instead."""
    import concurrent.futures
    import threading

    workers = 2
    monkeypatch.setattr(assets, "STORAGE_TIMEOUT_S", 0.02)
    release = threading.Event()
    started = threading.Event()
    started_lock = threading.Lock()
    started_count = 0
    ran = []

    def wedged(root):
        nonlocal started_count
        with started_lock:
            started_count += 1
            if started_count >= workers:
                started.set()
        release.wait(10)
        ran.append(root)
        return []

    queued = 3
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        monkeypatch.setattr(assets, "_storage", pool)
        try:
            for _ in range(workers):
                pool.submit(wedged, tmp_path)
            assert started.wait(timeout=5.0)
            for _ in range(queued):
                with pytest.raises(assets.Unavailable):
                    assets._bounded(wedged, tmp_path)
        finally:
            release.set()
        # Everything that was going to run has run once this sentinel has.
        pool.submit(lambda: None).result(timeout=10)

    # At most one per worker could have started before its caller gave up;
    # without the cancel every queued one ran as well.
    assert len(ran) <= workers, f"{len(ran) - workers} abandoned touches still ran"


def test_a_wedged_store_does_not_hang_readyz(tmp_path, monkeypatch):
    """`status()` is what /readyz publishes. If it can hang, a NAS hiccup makes
    the kubelet kill a pod whose restart cannot fix a wedged mount - so it
    answers, and says the store is unavailable."""
    import time

    store = assets.Assets(root=tmp_path, configured=str(tmp_path))
    monkeypatch.setattr(assets, "STORAGE_TIMEOUT_S", 0.02)
    release = _hanging_until_released(monkeypatch, "_list_names")
    try:
        started = time.monotonic()
        status = store.status()
        assert time.monotonic() - started < 5, "status() waited on a wedged store"
    finally:
        release.set()
    assert status["readable"] is False
    assert status["assets"] == 0


# The readiness probe's own budget, from the Deployment manifest in the
# operator's ops repository.
#
# WHAT THIS IS A COPY OF, AND FROM WHERE. The real value lives in
# path/to/muster/deployment.yaml (readinessProbe.timeoutSeconds),
# which this repo cannot see. It is written down here to hold muster's internal
# storage bound - `assets.STORAGE_TIMEOUT_S` - inside it, and the date is the
# day it was read off the live pod.
#
# THE INVARIANT IT CARRIES, IN WORDS: INTERNAL BOUND < PROBE TIMEOUT, WITH ROOM.
# STORAGE_TIMEOUT_S has to fit comfortably inside this budget, because if the two
# are equal a stalled share spends the whole budget deciding it is unreachable
# and the kubelet gives up at the same instant - the pod leaves the Service. The
# two tests below are what hold that. THIS COPY GOES STALE - and this constant
# stops meaning anything - the moment the manifest's timeoutSeconds is lowered,
# which is the one change nothing in this repo would otherwise notice.
READINESS_PROBE_TIMEOUT_S = 5.0  # kubectl, 2026-09-03

# How much of that budget muster's own bound is allowed to spend. Named once
# and read by both assertions below, because a margin repeated at two call
# sites is the same kind of unenforced copy this whole section is about - one
# of the two gets tuned and the pair stops meaning anything.
PROBE_BUDGET_SHARE = 0.6


def test_storage_timeout_keeps_room_under_the_readiness_probe():
    """The RELATIONSHIP, with a margin - not a matched pair of literals.

    `STORAGE_TIMEOUT_S` is the internal bound and the probe's timeout is the
    budget it has to fit inside, because equal budgets mean a stalled share
    spends the whole probe deciding it is unreachable and the kubelet pulls the
    pod at the same instant. So this asserts the room between them, as a ratio,
    and survives EITHER number moving as long as the room stays. The probe
    timeout's real value lives in the ops repo's
    path/to/muster/deployment.yaml (readinessProbe.timeoutSeconds),
    so when the two drift, that manifest is the source that wins and this copy
    in the constant above is what has gone stale.
    """
    assert assets.STORAGE_TIMEOUT_S < READINESS_PROBE_TIMEOUT_S * PROBE_BUDGET_SHARE


def test_readyz_answers_while_the_asset_store_hangs(tmp_path, monkeypatch):
    """The bound has to fit INSIDE the probe, not merely exist.

    THE TEST ABOVE CANNOT CATCH THIS AND THAT IS WHY THIS ONE EXISTS. It sets
    `STORAGE_TIMEOUT_S` to 0.02 before hanging the store, so it proves the
    mechanism works while saying nothing about the number that ships. The
    number that shipped was 5.0 - exactly the probe's timeout - so a stalled
    share spent the entire budget deciding it was unreachable and the kubelet
    gave up at the same instant. The pod left the Service twice in 24 hours
    and `status()` was never once at fault: it answered, just never in time.

    So this one leaves `STORAGE_TIMEOUT_S` untouched, records every timeout
    `_bounded` passes to `future.result(timeout=...)`, and asserts the total
    fits inside the probe's budget while capping the real wait.
    """
    store = assets.Assets(root=tmp_path, configured=str(tmp_path))
    release = _hanging_until_released(monkeypatch, "_list_names")
    real_submit = assets._storage.submit
    recorded_timeouts: list[float] = []

    def recording_submit(fn, *args, **kwargs):
        return _CappedFuture(real_submit(fn, *args, **kwargs), recorded_timeouts, 0.02)

    monkeypatch.setattr(assets._storage, "submit", recording_submit)
    try:
        status = store.status()
    finally:
        release.set()

    assert status["readable"] is False
    assert recorded_timeouts
    total_timeout = sum(recorded_timeouts)
    # Sixty percent of the budget, so a slow CI box has room and a change that
    # eats the whole probe still fails here.
    assert total_timeout < READINESS_PROBE_TIMEOUT_S * PROBE_BUDGET_SHARE, (
        f"a hung asset store held /readyz for {total_timeout:.1f}s against a "
        f"{READINESS_PROBE_TIMEOUT_S}s readiness probe. The pod gets pulled "
        f"from the Service for a wallpaper share being slow, which is the "
        f"outcome readyz's own docstring says it exists to prevent. That probe "
        f"timeout's REAL value lives in the operator's ops repo, in "
        f"path/to/muster/deployment.yaml "
        f"(readinessProbe.timeoutSeconds) - which this repo cannot see - and "
        f"{READINESS_PROBE_TIMEOUT_S}s here is only a recorded copy of it. "
        f"Lower assets.STORAGE_TIMEOUT_S."
    )


def test_a_healthy_store_is_not_slowed_down_by_the_bound(tmp_path):
    (tmp_path / "wall.png").write_bytes(b"\x89PNG\r\n\x1a\n")
    store = assets.Assets(root=tmp_path, configured=str(tmp_path))
    assert store.fetch("wall.png").content.startswith(b"\x89PNG")
    assert store.status()["assets"] == 1


def test_an_apk_sized_asset_is_servable(tmp_path):
    """The whole reason this store is moving off a Secret. An agent APK is
    ~12.7 MB and a Secret tops out near 1 MB."""
    big = b"PK\x03\x04" + b"\x00" * (13 * 1024 * 1024)
    (tmp_path / "agent.apk").write_bytes(big)
    store = assets.Assets(root=tmp_path, configured=str(tmp_path))
    asset = store.fetch("agent.apk")
    assert len(asset.content) == len(big)
    assert asset.media_type == "application/vnd.android.package-archive"


def _populate_store(root: pathlib.Path, count: int) -> assets.Assets:
    for i in range(count):
        (root / f"asset_{i:03d}.png").write_bytes(b"payload")
    return assets.Assets(root=root, configured=str(root))


def _count_storage_calls(monkeypatch) -> dict[str, int]:
    counts = {"bounded": 0, "scandir": 0, "stat": 0}
    real_bounded = assets._bounded
    real_scandir = assets.os.scandir
    real_stat = assets.os.stat

    def counting_bounded(*args, **kwargs):
        counts["bounded"] += 1
        return real_bounded(*args, **kwargs)

    def counting_scandir(*args, **kwargs):
        counts["scandir"] += 1
        return real_scandir(*args, **kwargs)

    def counting_stat(*args, **kwargs):
        counts["stat"] += 1
        return real_stat(*args, **kwargs)

    monkeypatch.setattr(assets, "_bounded", counting_bounded)
    monkeypatch.setattr(assets.os, "scandir", counting_scandir)
    monkeypatch.setattr(assets.os, "stat", counting_stat)
    return counts


def test_status_uses_one_bounded_scandir_without_per_file_stat(tmp_path, monkeypatch):
    store = _populate_store(tmp_path, 100)
    counts = _count_storage_calls(monkeypatch)

    status = store.status()

    assert status == {
        "directory": str(tmp_path),
        "readable": True,
        "assets": 100,
    }
    assert counts["bounded"] == 1
    assert counts["scandir"] == 1
    assert counts["stat"] == 0


def test_fetch_uses_one_bounded_touch_and_constant_stat_calls(tmp_path, monkeypatch):
    store = _populate_store(tmp_path, 100)
    counts = _count_storage_calls(monkeypatch)

    asset = store.fetch("asset_042.png")

    assert asset.content == b"payload"
    assert counts["bounded"] == 1
    assert counts["scandir"] == 0
    assert counts["stat"] == 1


def test_fetch_invalid_name_skips_storage_io(store, monkeypatch):
    counts = _count_storage_calls(monkeypatch)

    with pytest.raises(assets.Unknown):
        store.fetch("../secret")

    assert counts["bounded"] == 0
    assert counts["scandir"] == 0
    assert counts["stat"] == 0


@pytest.mark.parametrize(
    "error",
    [assets.Unavailable("timed out"), OSError("share unreachable")],
)
def test_status_failure_emits_telemetry_once(tmp_path, monkeypatch, error):
    store = assets.Assets(root=tmp_path, configured=str(tmp_path))
    events = []

    def failing_list(_root):
        raise error

    def record_event(message, **fields):
        events.append((message, fields))

    monkeypatch.setattr(assets, "_list_names", failing_list)
    monkeypatch.setattr(assets.telemetry, "event", record_event)

    status = store.status()

    assert status == {
        "directory": str(tmp_path),
        "readable": False,
        "assets": 0,
    }
    assert events == [
        (
            "asset store did not answer",
            {"detail": str(error), "seconds": assets.STORAGE_TIMEOUT_S},
        )
    ]


def test_list_names_skips_symlink_loop_and_eacces_entries(tmp_path):
    """Per-entry ELOOP or EACCES must not abort listing or cause false NoSource."""
    asset_dir = tmp_path / "store"
    asset_dir.mkdir()
    (asset_dir / "wall.png").write_bytes(b"ok")
    (asset_dir / "loop.png").symlink_to(asset_dir / "loop.png")
    locked = tmp_path / "locked"
    locked.mkdir()
    secret = locked / "hidden.png"
    secret.write_bytes(b"secret")
    (asset_dir / "denied.png").symlink_to(secret)
    locked.chmod(0o000)
    try:
        store = assets.Assets(root=asset_dir, configured=str(asset_dir))
        assert store.status() == {
            "directory": str(asset_dir),
            "readable": True,
            "assets": 1,
        }
        with pytest.raises(assets.Unknown):
            store.fetch("missing.png")
    finally:
        locked.chmod(0o700)


def test_fetch_enforces_max_bytes_when_file_grows_after_stat(tmp_path, monkeypatch):
    """Concurrent growth past MAX_BYTES after stat must raise TooLarge with a bounded read."""
    target = tmp_path / "wall.png"
    target.write_bytes(b"a" * 8)
    monkeypatch.setattr(assets, "MAX_BYTES", 16)
    real_locate = assets._locate
    real_read = assets._read_bytes
    read_sizes: list[int] = []

    def growing_locate(root, name):
        path, st = real_locate(root, name)
        path.write_bytes(b"b" * 64)
        return path, st

    def recording_read(path):
        data = real_read(path)
        read_sizes.append(len(data))
        return data

    monkeypatch.setattr(assets, "_locate", growing_locate)
    monkeypatch.setattr(assets, "_read_bytes", recording_read)
    store = assets.Assets(root=tmp_path, configured=str(tmp_path))

    with pytest.raises(assets.TooLarge):
        store.fetch("wall.png")
    assert read_sizes == [17]


def test_replace_file_cleans_up_temp_file_on_non_oserror(tmp_path, monkeypatch):
    """Non-OSError failures during upload must still unlink the .upload-* temp file."""
    def failing_replace(_src, _dst):
        raise RuntimeError("simulated non-oserror")

    monkeypatch.setattr(assets.os, "replace", failing_replace)

    with pytest.raises(RuntimeError, match="simulated non-oserror"):
        assets._replace_file(tmp_path, "wall.png", b"payload")
    assert list(tmp_path.glob(".upload-*")) == []


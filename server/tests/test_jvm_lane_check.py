"""Tests for persistent JAR caching and retries in agent/tools/jvm-lane-check.sh."""

from __future__ import annotations

import hashlib
import http.server
import os
import shutil
import stat
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "agent" / "tools" / "jvm-lane-check.sh"

ALPHA_JAR = b"alpha-jar-bytes-v1"
BETA_JAR = b"beta-jar-bytes-v1"
ALPHA_SHA = hashlib.sha256(ALPHA_JAR).hexdigest()
BETA_SHA = hashlib.sha256(BETA_JAR).hexdigest()

LOCK_ENTRIES = (
    ("com.example.alpha", "alpha-lib", "1.0.0", ALPHA_SHA, ALPHA_JAR),
    ("com.example.beta", "beta-lib", "2.1.0", BETA_SHA, BETA_JAR),
)


class _StubMavenServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True

    def __init__(
        self,
        payloads: dict[str, bytes],
        *,
        rate_limit_count: int = 0,
        retry_after: str | None = None,
        delay_seconds: float = 0.0,
    ) -> None:
        self.payloads = payloads
        self.rate_limit_count = rate_limit_count
        self.retry_after = retry_after
        self.delay_seconds = delay_seconds
        self.lock = threading.Lock()
        self.requests: list[str] = []
        self.per_path_429: dict[str, int] = {}
        super().__init__(("127.0.0.1", 0), _StubMavenHandler)

    @property
    def base_url(self) -> str:
        host, port = self.server_address
        return f"http://{host}:{port}"


class _StubMavenHandler(http.server.BaseHTTPRequestHandler):
    server: _StubMavenServer

    def log_message(self, format: str, *args: object) -> None:
        return

    def do_GET(self) -> None:
        with self.server.lock:
            self.server.requests.append(self.path)
            seen_429 = self.server.per_path_429.get(self.path, 0)
            should_limit = seen_429 < self.server.rate_limit_count
            if should_limit:
                self.server.per_path_429[self.path] = seen_429 + 1

        if self.server.delay_seconds > 0:
            time.sleep(self.server.delay_seconds)

        if should_limit:
            self.send_response(429)
            if self.server.retry_after is not None:
                self.send_header("Retry-After", self.server.retry_after)
            self.end_headers()
            self.wfile.write(b"rate limited")
            return

        body = self.server.payloads.get(self.path)
        if body is None:
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _start_server(
    payloads: dict[str, bytes],
    *,
    rate_limit_count: int = 0,
    retry_after: str | None = None,
    delay_seconds: float = 0.0,
) -> tuple[_StubMavenServer, threading.Thread]:
    server = _StubMavenServer(
        payloads,
        rate_limit_count=rate_limit_count,
        retry_after=retry_after,
        delay_seconds=delay_seconds,
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


def _default_payloads() -> dict[str, bytes]:
    result: dict[str, bytes] = {}
    for group, artifact, version, _sha, body in LOCK_ENTRIES:
        rel = f"/{group.replace('.', '/')}/{artifact}/{version}/{artifact}-{version}.jar"
        result[rel] = body
    return result


def _setup_workspace(tmp_path: Path) -> Path:
    tools = tmp_path / "agent" / "tools"
    tools.mkdir(parents=True)
    (tmp_path / "agent" / "android" / "app").mkdir(parents=True)

    script = tools / "jvm-lane-check.sh"
    shutil.copy2(SCRIPT, script)

    lock_lines = [
        f"{sha}  {group}:{artifact}:{version}"
        for group, artifact, version, sha, _body in LOCK_ENTRIES
    ]
    (tools / "jvm-dependencies.lock").write_text("\n".join(lock_lines) + "\n")

    stub_tests = tools / "jvm-tests.sh"
    stub_tests.write_text(
        "#!/bin/bash\n"
        "set -euo pipefail\n"
        'echo "GRADLE_USER_HOME=$GRADLE_USER_HOME"\n'
        'echo "TMPDIR=$TMPDIR"\n'
    )
    stub_tests.chmod(stub_tests.stat().st_mode | stat.S_IXUSR)
    return script


def _run_lane_check(
    script: Path,
    base_url: str,
    extra_env: dict[str, str],
) -> subprocess.CompletedProcess[str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "MUSTER_MAVEN_REPO_URL": base_url,
        **extra_env,
    }
    return subprocess.run(
        ["bash", str(script)],
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )


def _jar_path(cache_home: Path, entry: tuple[str, str, str, str, bytes], hash_dir: str | None = None) -> Path:
    group, artifact, version, sha, _body = entry
    subdir = sha if hash_dir is None else hash_dir
    return (
        cache_home
        / "caches"
        / "modules-2"
        / "files-2.1"
        / group
        / artifact
        / version
        / subdir
        / f"{artifact}-{version}.jar"
    )


def _set_tree_mode(root: Path, dir_mode: int, file_mode: int) -> None:
    paths = sorted(root.rglob("*"), reverse=True)
    for path in paths:
        path.chmod(dir_mode if path.is_dir() else file_mode)
    root.chmod(dir_mode)


def test_warm_cache_reuses_verified_jars_without_network(tmp_path: Path) -> None:
    script = _setup_workspace(tmp_path)
    cache_home = tmp_path / "persistent-cache"
    server, _thread = _start_server(_default_payloads())
    try:
        cold = _run_lane_check(script, server.base_url, {"GRADLE_USER_HOME": str(cache_home)})
        assert cold.returncode == 0, cold.stderr
        assert len(server.requests) == 2

        server.requests.clear()
        warm = _run_lane_check(script, server.base_url, {"GRADLE_USER_HOME": str(cache_home)})
        assert warm.returncode == 0, warm.stderr
        assert server.requests == []
        assert f"GRADLE_USER_HOME={cache_home}" in warm.stdout
        assert f"TMPDIR={cache_home}" not in warm.stdout
    finally:
        server.shutdown()


def test_read_only_gradle_user_home_passes_without_writes(tmp_path: Path) -> None:
    script = _setup_workspace(tmp_path)
    cache_home = tmp_path / "ro-gradle-home"
    for entry in LOCK_ENTRIES:
        target = _jar_path(cache_home, entry, hash_dir="deadbeef0123456789")
        target.parent.mkdir(parents=True)
        target.write_bytes(entry[4])

    _set_tree_mode(cache_home, 0o555, 0o444)
    server, _thread = _start_server(_default_payloads())
    try:
        run = _run_lane_check(script, server.base_url, {"GRADLE_USER_HOME": str(cache_home)})
        assert run.returncode == 0, run.stderr
        assert server.requests == []
    finally:
        server.shutdown()
        _set_tree_mode(cache_home, 0o755, 0o644)


def test_corrupted_cached_jar_recovers_via_atomic_download(tmp_path: Path) -> None:
    script = _setup_workspace(tmp_path)
    cache_home = tmp_path / "cache"
    server, _thread = _start_server(_default_payloads())
    try:
        first = _run_lane_check(script, server.base_url, {"GRADLE_USER_HOME": str(cache_home)})
        assert first.returncode == 0, first.stderr

        corrupted = _jar_path(cache_home, LOCK_ENTRIES[0])
        corrupted.write_bytes(b"truncated-corrupt-bytes")
        server.requests.clear()

        second = _run_lane_check(script, server.base_url, {"GRADLE_USER_HOME": str(cache_home)})
        assert second.returncode == 0, second.stderr
        assert len(server.requests) == 1
        assert corrupted.read_bytes() == ALPHA_JAR
        assert not list(corrupted.parent.glob("*.tmp.*"))
    finally:
        server.shutdown()


def test_concurrent_runs_stage_atomically(tmp_path: Path) -> None:
    script = _setup_workspace(tmp_path)
    cache_home = tmp_path / "shared-cache"
    server, _thread = _start_server(_default_payloads(), delay_seconds=0.15)
    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [
                pool.submit(_run_lane_check, script, server.base_url, {"GRADLE_USER_HOME": str(cache_home)})
                for _ in range(2)
            ]
            results = [future.result() for future in futures]

        assert all(result.returncode == 0 for result in results), [r.stderr for r in results]
        for entry in LOCK_ENTRIES:
            jar = _jar_path(cache_home, entry)
            assert jar.read_bytes() == entry[4]
            assert not list(jar.parent.glob("*.tmp.*"))
    finally:
        server.shutdown()


@pytest.mark.parametrize("entry_index", [0, 1], ids=[entry[1] for entry in LOCK_ENTRIES])
def test_http_429_retries_with_backoff_and_recovers(tmp_path: Path, entry_index: int) -> None:
    script = _setup_workspace(tmp_path)
    cache_home = tmp_path / "retry-cache"
    # One jar per case: the other jar lies verified in the cache, so this run
    # downloads exactly one jar and meets its three consecutive 429s alone.
    # Three exceed the old --retry 2 limit and prove backoff recovery. The two
    # cases together cover the same eight requests one sequential test used to
    # pay for, with the suite's workers playing them side by side.
    other = LOCK_ENTRIES[1 - entry_index]
    seeded = _jar_path(cache_home, other)
    seeded.parent.mkdir(parents=True)
    seeded.write_bytes(other[4])
    server, _thread = _start_server(_default_payloads(), rate_limit_count=3, retry_after="1")
    try:
        run = _run_lane_check(script, server.base_url, {"GRADLE_USER_HOME": str(cache_home)})
        assert run.returncode == 0, run.stderr
        own = LOCK_ENTRIES[entry_index]
        own_rel = f"/{own[0].replace('.', '/')}/{own[1]}/{own[2]}/{own[1]}-{own[2]}.jar"
        assert server.requests == [own_rel] * 4
        assert _jar_path(cache_home, own).read_bytes() == own[4]
    finally:
        server.shutdown()


def test_bad_upstream_digest_fails_and_cleans_temp_file(tmp_path: Path) -> None:
    script = _setup_workspace(tmp_path)
    cache_home = tmp_path / "bad-digest-cache"
    bad_payloads = _default_payloads()
    first_key = next(iter(bad_payloads))
    bad_payloads[first_key] = b"tampered-jar-bytes"
    server, _thread = _start_server(bad_payloads)
    try:
        run = _run_lane_check(script, server.base_url, {"GRADLE_USER_HOME": str(cache_home)})
        assert run.returncode != 0
        target = _jar_path(cache_home, LOCK_ENTRIES[0])
        assert not target.exists()
        assert not list(target.parent.glob("*.tmp.*"))
    finally:
        server.shutdown()


def test_xdg_cache_home_persists_when_gradle_user_home_unset(tmp_path: Path) -> None:
    script = _setup_workspace(tmp_path)
    xdg_home = tmp_path / "xdg-cache"
    expected_cache = xdg_home / "muster-jvm-lane"
    server, _thread = _start_server(_default_payloads())
    try:
        cold = _run_lane_check(script, server.base_url, {"XDG_CACHE_HOME": str(xdg_home)})
        assert cold.returncode == 0, cold.stderr
        assert f"GRADLE_USER_HOME={expected_cache}" in cold.stdout

        server.requests.clear()
        warm = _run_lane_check(script, server.base_url, {"XDG_CACHE_HOME": str(xdg_home)})
        assert warm.returncode == 0, warm.stderr
        assert server.requests == []
    finally:
        server.shutdown()

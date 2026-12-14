"""Operator files a proven device may fetch from persistent asset storage.

The administrator upload route writes to the configured asset mount. The
device fetch route reads the same store, computes a digest over the returned
bytes, and never offers asset enumeration. Policy remains the only source that
tells a device which asset to apply.
"""
from __future__ import annotations

import concurrent.futures
import contextlib
import hashlib
import os
import pathlib
import re
import stat
import tempfile
from dataclasses import dataclass

from muster import telemetry

# The most bytes muster will read into memory to answer one request.
#
# A CAP RATHER THAN A STREAM, and the reason is this route's contract. The
# device verifies a digest, so the file has to be read through to serve it
# whatever happens; streaming would move where the memory goes rather than
# remove it. The pod's limit is 256Mi, so an uncapped read of a file an operator
# put in the wrong place is the pod being OOM-killed - which takes every other
# device's renewal down with it.
#
# RAISED FROM 8 MiB WHEN THE STORE MOVED OFF A SECRET (muster#75). The agent
# APK is ~12.7 MB, which is what the move was for - a Secret tops out near a
# megabyte, so the old ceiling was never the binding one and 8 MiB would have
# refused the first thing anybody wanted to serve. 32 MiB leaves room for an
# APK to grow without leaving room for a mistake.
MAX_BYTES = 32 * 1024 * 1024

# What an asset may be called. A CLOSED PATTERN, checked before the name is ever
# joined to a path.
#
# Refused BY NAME rather than by resolving and comparing against the root: a
# check that resolves first has already followed a symlink by the time it has
# something to compare. Both are done below - this one decides, and the symlink
# check catches a store somebody has pointed at something odd.
#
# No leading dot, so an editor backup or a `..` cannot be addressed. No slash or
# backslash, so nothing can leave the directory. No spaces, because a name that
# needs quoting in a shell is a name that will be mistyped in a policy file.
_NAME = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}\Z")

# What a device is told the bytes are. A CLOSED MAP with a boring default: an
# extension-to-type guess out of the standard library would let a file name
# decide a `Content-Type`, and `text/html` from muster's own origin is worth
# more to an attacker than the file is.
_MEDIA_TYPES = {
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".webp": "image/webp",
    ".apk": "application/vnd.android.package-archive",
}
_DEFAULT_MEDIA_TYPE = "application/octet-stream"


# How long muster will wait for the storage under it, per touch.
#
# THIS EXISTS BECAUSE OF WHAT THE UNAS DOES WHEN IT GOES AWAY. SMB
# unavailability BLOCKS rather than erroring: a measured 90-second host-level
# drop hung a plain `ls` for 106 SECONDS and then returned success. `soft` does
# not produce EIO, and a pod with a wedged write sat in D state for nineteen
# minutes.
#
# muster is a control plane. An unbounded touch is a request thread it never
# gets back, and enough of those stop enrollment and renewal - a device that
# cannot renew LAPSES, and lapse on a Device Owner phone means a wipe. So a
# wallpaper nobody can read must degrade to "no wallpaper", never to "no
# certificates".
#
# TWO SECONDS, AND THE NUMBER IS SET BY THE READINESS PROBE RATHER THAN BY THE
# NAS. This was 5.0, which is exactly what the probe allows /readyz, and equal
# budgets mean the graceful path can never win: a stalled share burned the full
# five seconds deciding it was unreachable, the kubelet gave up at five seconds
# too, and the pod left the Service instead of reporting a degraded store. That
# is precisely the outcome `readyz` says it exists to prevent - "the store is
# REPORTED here and never gates the verdict" - defeated by a number rather than
# by any logic.
#
# Measured on the live pod 2026-09-03: a healthy listing is 3-13ms and /readyz
# end to end is ~50ms, so two seconds is roughly 150x the healthy case and
# still leaves three seconds of the probe's budget spare. It happened twice in
# 24 hours, at 05:40 on consecutive days.
#
# ANY CHANGE HERE HAS TO STAY UNDER THE PROBE TIMEOUT, and the tests named
# `test_storage_timeout_keeps_room_under_the_readiness_probe` and
# `test_readyz_answers_while_the_asset_store_hangs` are what hold that, because
# the probe timeout is a copy - `READINESS_PROBE_TIMEOUT_S` in that same test
# file - of a number in a manifest this repo does not contain.
STORAGE_TIMEOUT_S = 2.0

# How many storage touches may be in flight at once.
#
# A timeout STOPS WAITING; it cannot stop the thread, which stays blocked in the
# kernel until the mount recovers. Without a ceiling those accumulate one per
# request for as long as the NAS is away. The pool bounds them, and a request
# that cannot get a slot is refused immediately - which is the right answer,
# because it is the same answer the slot would have given it.
_STORAGE_WORKERS = 4
_storage = concurrent.futures.ThreadPoolExecutor(
    max_workers=_STORAGE_WORKERS, thread_name_prefix="muster-assets"
)


def _read_bytes(path: pathlib.Path) -> bytes:
    """Isolated so a test can make it hang, which is the only way to test this."""
    with path.open("rb") as handle:
        return handle.read(MAX_BYTES + 1)


def _locate(root: pathlib.Path, name: str) -> tuple[pathlib.Path, os.stat_result]:
    """The file behind a name and its stat result, contained in the store, or `Unknown`.

    RESOLVED AND THEN CONTAINED, rather than "refuse every symlink".

    Refusing symlinks outright is what shipped first, and it refused the
    only deployment this store actually has. A Kubernetes Secret volume
    does not place files: it places a timestamped directory, a `..data`
    symlink to it, and one symlink PER KEY pointing through `..data` -
    which is how it swaps a whole Secret atomically. Every asset muster
    serves is therefore a symlink, and the guard rejected all of them
    while `/readyz` went on counting them (`is_file` follows a link and
    `is_symlink` does not), so the store reported one asset and served
    none.

    What that guard was actually for is a link pointing OUT of the store,
    and containment is the check for that: resolve, then require the
    result to still be inside the resolved root. `..data/wall.png`
    resolves to a sibling of the root's own subdirectory and stays inside;
    a link to /etc/muster/ca does not.

    ONE BOUNDED TOUCH, like the listing and the read. `resolve` and
    `stat` touch every component of the path on the share, so run on the
    request thread they would hang it on a wedged mount exactly as an
    unbounded read would - the thread this module exists to get back.
    """
    try:
        real_root = root.resolve(strict=True)
        path = (real_root / name).resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        # RuntimeError is a symlink loop. Both are "no such asset" to the
        # caller, for the reason `Unknown` gives.
        raise Unknown(f"no asset named '{name}': {exc}") from exc
    if not path.is_relative_to(real_root):
        raise Unknown(f"no asset named '{name}'")
    try:
        st = os.stat(path)
    except OSError as exc:
        raise Unreadable(f"'{name}' could not be measured: {exc}") from exc
    if not stat.S_ISREG(st.st_mode):
        raise Unknown(f"no asset named '{name}'")
    return path, st


def _is_asset_entry(entry: os.DirEntry[str]) -> bool:
    if not _NAME.match(entry.name):
        return False
    try:
        return entry.is_file(follow_symlinks=True)
    except OSError:
        return False


def _list_names(root: pathlib.Path) -> list[str]:
    """Isolated for the same reason as `_read_bytes`."""
    with os.scandir(root) as entries:
        return sorted(entry.name for entry in entries if _is_asset_entry(entry))


def _fetch_bytes(root: pathlib.Path, name: str) -> bytes:
    """Locate, size-check, and read one asset inside a single storage touch."""
    try:
        path, st = _locate(root, name)
    except Unknown:
        # NOT `self.names()`, which folds a wedged share into an empty list
        # for /readyz's sake. Here that would turn "the share stopped
        # answering" into "check the PVC": a 503 either way, but the wrong
        # metric, and the wrong place for an operator to go and look.
        try:
            held = _list_names(root)
        except OSError:
            held = []
        if not held:
            # See NoSource. An empty store is a deleted secret at least as often
            # as it is a store nobody has filled, and only one of those two
            # readings sends somebody to look at the right thing.
            raise NoSource(
                f"the asset store {root} holds nothing. An empty store is "
                "not the same as a missing asset - check the muster-assets PVC."
            ) from None
        raise
    if st.st_size > MAX_BYTES:
        raise TooLarge(
            f"'{name}' is {st.st_size} bytes and muster serves at most {MAX_BYTES}"
        )
    try:
        content = _read_bytes(path)
    except OSError as exc:
        raise Unreadable(
            f"'{name}' is in the store and could not be read: {exc}"
        ) from exc
    if len(content) > MAX_BYTES:
        raise TooLarge(
            f"'{name}' exceeds the {MAX_BYTES}-byte limit muster will serve"
        )
    return content


def _replace_file(root: pathlib.Path, name: str, content: bytes) -> None:
    """Publish complete bytes atomically, so readers never see a partial file."""
    fd, temporary = tempfile.mkstemp(prefix=".upload-", dir=root)
    try:
        try:
            target = os.fdopen(fd, "wb")
        except BaseException:
            # Until fdopen succeeds nothing owns the descriptor, so a failure
            # here would leak it (muster#141). Once it does, `with` closes it.
            os.close(fd)
            raise
        with target:
            target.write(content)
            target.flush()
            os.fsync(target.fileno())
        os.replace(temporary, root / name)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(temporary)
        raise


def _bounded(work, *args):
    """Run one storage touch, or raise `Unavailable` rather than wait forever."""
    try:
        future = _storage.submit(work, *args)
    except RuntimeError as exc:  # interpreter shutting down
        raise Unavailable(f"muster is stopping: {exc}") from exc
    try:
        return future.result(timeout=STORAGE_TIMEOUT_S)
    except concurrent.futures.TimeoutError as slow:
        # CANCELLED IF IT HAS NOT STARTED, ABANDONED IF IT HAS. A running touch
        # cannot be interrupted - the thread is blocked in a syscall the
        # interpreter does not reach into - and `_STORAGE_WORKERS` is what
        # stops abandoning one per request from growing without bound. But
        # `submit` never refuses: once the workers are wedged, every later
        # touch queues behind them, and when the share comes back the pool
        # drains a backlog of reads and publishes nobody is waiting for ahead
        # of the live requests. `cancel` drops the queued ones.
        future.cancel()
        raise Unavailable(
            f"the asset store did not answer within {STORAGE_TIMEOUT_S}s. The "
            "share is unreachable or wedged; muster is otherwise unaffected."
        ) from slow


class Unavailable(Exception):
    """The storage under the store did not answer. NOT "there is no asset".

    A SEPARATE FAILURE FROM `NoSource`, and the difference is where somebody
    goes to look. `NoSource` is a Secret that was never created - an operator
    fixes it. This is a share that stopped answering - it usually fixes itself,
    and the device should come back rather than conclude its policy was
    withdrawn.
    """


class Unknown(Exception):
    """No asset by that name. Also what an unusable name gets, deliberately.

    A caller asking for `../../etc/passwd` and a caller asking for a file that
    was never uploaded are told the same thing, because the difference is only
    ever useful to the first one.
    """


class Unreadable(Exception):
    """An asset is there and could not be read. NOT "there is none"."""


class TooLarge(Exception):
    """An asset is there and is bigger than muster will serve."""


class NoSource(Exception):
    """muster has no asset store. NOT "the store is empty".

    The same failure `policy.NoSource` exists for: an OPTIONAL secret volume
    that does not exist is mounted as an EMPTY DIRECTORY, so a secret that was
    deleted, misnamed or never created is indistinguishable from a store nobody
    has put anything in. Here that would mean answering "no such asset" for a
    wallpaper that is configured and present, and the device would report a
    missing asset rather than a missing store.
    """


@dataclass(frozen=True)
class Asset:
    """One file, read, with the digest of exactly the bytes in `content`.

    `__str__` IS OVERRIDDEN for the same reason `policy.Configuration` overrides
    it: this object ends up in an f-string in a log line the first time somebody
    debugs a fetch, and the generated `__repr__` prints every field. One of
    those fields is a megabyte of PNG, and the next one will be an APK.
    """

    name: str
    content: bytes
    digest: str

    @property
    def media_type(self) -> str:
        return _MEDIA_TYPES.get(
            pathlib.PurePosixPath(self.name).suffix.lower(), _DEFAULT_MEDIA_TYPE
        )

    def __str__(self) -> str:
        return f"{self.name} ({len(self.content)} bytes, sha256:{self.digest[:12]})"

    __repr__ = __str__


@dataclass
class Assets:
    """The store, read on demand.

    READ ON DEMAND for the same reason `policy.Policies` is: an operator
    replacing a wallpaper should not need a rollout, and a Secret update lands
    in the pod's filesystem within a minute or so.
    """

    root: pathlib.Path | None = None
    # Only for status(): the operator asked for a directory that is not there.
    configured: str = ""

    def names(self) -> list[str]:
        """What is actually in the store, by the same rules `fetch` applies.

        Not served to a device - see the module docstring - but the number is
        what tells a live store from a secret somebody deleted, and a name that
        `fetch` would refuse should not be counted as an asset.
        """
        if self.root is None:
            return []
        try:
            return _bounded(_list_names, self.root)
        except (OSError, Unavailable):
            # A directory that cannot be listed is not an empty one. Reported as
            # nothing here and refused by `fetch`, which is the same answer -
            # and `Unavailable` is caught alongside OSError on purpose, because
            # `status()` feeds /readyz and MUST answer. A readiness probe that
            # hangs on a wedged share gets the pod killed, and a restart cannot
            # unwedge a mount.
            return []

    def _probe_names(self) -> list[str] | None:
        if self.root is None:
            return None
        try:
            return _bounded(_list_names, self.root)
        except (OSError, Unavailable) as gone:
            # SAID OUT LOUD, because this used to be swallowed in silence. A
            # stalled share then looked identical to a healthy one in the log:
            # /readyz still answered 200, just slowly, with `readable: false`
            # buried in a body nothing records. Two readiness outages were
            # diagnosed from the SHAPE of the access log rather than from any
            # line saying the store had gone away.
            telemetry.event(
                "asset store did not answer",
                detail=str(gone),
                seconds=STORAGE_TIMEOUT_S,
            )
            return None

    def status(self) -> dict:
        """Said out loud at boot and on /readyz.

        `assets` IS THE FIELD THAT MATTERS, for the reason `policy.status`
        reports a count rather than a boolean: an absent optional secret volume
        still produces a readable, empty directory.
        """
        # ASKED ONCE, because on a wedged share each call costs the timeout and
        # this runs on /readyz every ten seconds.
        held = self._probe_names()
        return {
            "directory": self.configured or (str(self.root) if self.root else ""),
            # `readable` NOW MEANS "muster can actually read it", not "a path was
            # configured". On a Secret volume those were the same thing; on a
            # share that can stop answering they are not, and the whole point of
            # this field is to tell a live store from one that is gone.
            "readable": held is not None,
            "assets": len(held) if held is not None else 0,
        }

    def reachable(self) -> bool:
        """Does the storage answer at all, within the bound?

        Separate from `names()` because "the share is gone" and "the share is
        empty" are different answers and only one of them is an operator's
        fault.
        """
        return self._probe_names() is not None

    def fetch(self, name: str) -> Asset:
        """One asset, or a refusal that says which kind of nothing this is."""
        if self.root is None:
            raise NoSource(
                "this muster has no asset store, so it cannot serve a file "
                f"(MUSTER_ASSET_DIR={self.configured or 'unset'})"
            )
        if not _NAME.match(name or ""):
            raise Unknown(f"'{name}' is not a name an asset can have")
        content = _bounded(_fetch_bytes, self.root, name)
        return Asset(name=name, content=content, digest=hashlib.sha256(content).hexdigest())

    def put(self, name: str, content: bytes) -> Asset:
        """Replace one named asset after the complete upload has arrived."""
        if self.root is None:
            raise NoSource("muster has no writable asset store")
        if not _NAME.fullmatch(name or ""):
            raise Unknown(f"'{name}' is not a name an asset can have")
        if len(content) > MAX_BYTES:
            raise TooLarge(f"asset is {len(content)} bytes; maximum is {MAX_BYTES}")
        try:
            _bounded(_replace_file, self.root, name, content)
        except OSError as exc:
            raise Unavailable(f"asset store could not publish '{name}': {exc}") from exc
        return Asset(name=name, content=content, digest=hashlib.sha256(content).hexdigest())


def from_env() -> Assets:
    """Wire from the environment, and never refuse to start over it.

    Same argument as `policy.from_env`: a control plane that will not come up
    has stopped every device in the estate renewing, and lapse is a pairing code
    and a human holding the handset. What stops "optional" turning into
    "silently absent" is `status()`, reported at boot and on /readyz.
    """
    configured = os.environ.get("MUSTER_ASSET_DIR", "").strip()
    if not configured:
        return Assets()
    path = pathlib.Path(configured)
    if not path.is_dir():
        return Assets(root=None, configured=configured)
    return Assets(root=path, configured=configured)

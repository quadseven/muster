"""What one device is told to be, and where that comes from.

WHY THIS EXISTS (muster#46). Until it did, every configuration muster could
apply traveled over a cable: `place_file` writes into the agent's own files
directory through `adb shell run-as`. So a device that provisioned by QR and
enrolled over the air came up owned, restricted by nothing, showing every app
it shipped with, and identical to a factory phone until somebody enabled
wireless debugging and pushed six files.

That route also has an expiry date on it. `run-as` needs a DEBUGGABLE package,
so it stops working the day the release-signed agent ships - which is the day
the project becomes real. `place_file` stays for the cable case and for a device
that has not enrolled yet. It is the bootstrap, not the mechanism.

THE FILES ARE THE INTERFACE, AND THEY ARE THE SAME FILES. What is served here
is the exact byte content the agent already reads out of its own device-
protected storage: `restrictions`, `visible-apps`, `app-config`. The agent
writes what it fetches into those paths and the existing stewards reconcile from
there, both ways, with their existing read-back guards. Building a second apply
path would mean two vocabularies, two sets of refusals, and one of them
untested on a handset.

WHERE IT COMES FROM: a directory, because the alternative is a table nothing
writes to. A console for editing policy is muster#36; until that exists, a
database schema here would be a mechanism with no operator, which is the
"configured but absent" failure this estate keeps rediscovering. A directory is
a Secret in the pod, and the same text an operator once wrote for the retired
`muster restrictions --file` (muster#90).

    <root>/kith.restrictions              every device in the kith
    <root>/kith.visible-apps
    <root>/kith.wallpaper
    <root>/<key_id>.restrictions          this device only
    <root>/<key_id>.visible-apps
    <root>/<key_id>.wallpaper
    <root>/<key_id>.app-config
    <root>/<key_id>.wifi
    <root>/<key_id>.wipe             this device only, and NEVER the kith or a role

FLAT, WITH A DOT, AND NOT NESTED DIRECTORIES. A Kubernetes Secret key may not
contain a slash (`[-._a-zA-Z0-9]+`), so a nested layout can only be produced by
enumerating every file in the volume's `items:` - which would make adding a
device an edit to the deployment manifest. Flat names are what
`kubectl create secret generic muster-policy --from-file=...` writes directly.

The split is on the FIRST dot and it cannot be ambiguous: a key_id is 64 hex
characters, so no scope contains a dot, and no managed file name does either.

`kith.app-config` IS NEVER READ, ON PURPOSE. `app-config` is the file that
carries credentials - `announceToken` is a write token, `ddClientToken` is a
telemetry one - and a credential under the shared scope is a credential handed
to every device in the estate. Refusing to serve it is loud; serving it widely
is silent, and silent is how a token ends up on a phone in a drawer that
somebody later sells.

`kith.wifi` AND `role-*.wifi` ARE NEVER READ EITHER (muster#195). The wifi file
holds a network passphrase, so it is device scope only, like `wipe` and
`reboot` but for the opposite reason: not because it is dangerous to share by
typo, but because it is a credential. Where one of those files exists it is
REFUSED OUT LOUD (a log line naming the file, never its content) rather than
ignored, because an operator who wrote it believes devices will join a network
and nothing else would tell them otherwise.

WHAT IS NOT HERE, AND HOW THE WALLPAPER GETS AROUND IT. Anything that is not
text. A PNG inside this JSON body - a megabyte of base64 in a response that
already carries a device's write tokens - would be a decision made by accident,
so the bytes travel over their own route (`muster/assets.py`, muster#45) and
what travels HERE is a `wallpaper` file that NAMES one:

    image wall.png sha256 3f2a...
    surfaces system lock

That keeps this closed vocabulary the only thing deciding what a device acts on.
The device fetches the named asset, checks it against the digest it was given
here, and applies it - so a substituted asset is caught by a policy file the
device fetched over its own identity, rather than trusted because it arrived.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import ipaddress
import json
import os
import pathlib
import re
import stat
from collections.abc import Callable
from dataclasses import dataclass, field

from . import telemetry

# The closed vocabulary of file names that may travel to a device.
#
# A CLOSED SET RATHER THAN "WHATEVER IS IN THE DIRECTORY", because the device
# writes what it is served into its own files directory. An open set is a remote
# write primitive over the agent's private storage, and the first thing it would
# be pointed at is `server-url` - the file that decides which control plane the
# device answers to. It also keeps an editor backup out of a phone.
# The one managed file that is NEVER sourced from the shared or role scopes,
# and is not even read from the policy directory. It is synthesized from the
# kith's `wipe_pending_at` state, because the decision to erase a device must
# be a membership transition rather than a Secret edit. A wipe file one typo
# away from `kith` scope is a fleet-wide factory reset, so it is device scope
# by construction and has no file-name fallback.
WIPE_FILE = "wipe"
WIPE_COMMAND = "wipe\n"

# The same shape as WIPE_FILE, one severity down (muster#58): synthesized from
# `reboot_requested_at`, not read from the policy directory, closed vocabulary
# for the same reason - a reboot file one typo away from `kith` scope is a
# fleet-wide reboot. UNLIKE wipe it does NOT short-circuit `for_device` below:
# a reboot is not urgent enough to justify skipping the rest of policy, and a
# device only one check-in away from its next chance to receive it costs
# nothing a wipe-pending device's delay would.
REBOOT_FILE = "reboot"
REBOOT_COMMAND = "reboot\n"

# The per-device wifi network (muster#195): which network a handset must be
# able to join, so a phone that forgot it rejoins at its next check-in without a
# person holding the enrollment QR. Device scope ONLY and read from the policy
# directory (unlike wipe/reboot): it holds a passphrase, so `kith.wifi` and
# `role-*.wifi` are refused and logged, never served. See `WifiNetwork`.
WIFI_FILE = "wifi"
RELAY_DECLARATIONS = "zippie-relays.json"
RELAY_ROSTER = "relay-roster"

MANAGED_FILES: tuple[str, ...] = (
    "restrictions",
    "visible-apps",
    # Switches telephony off on an appliance: `block-outgoing` sets
    # `UserManager.DISALLOW_OUTGOING_CALLS`, and `block-incoming` hides the
    # dialer and in-call packages. Read back from the platform, like every
    # other policy file - what is applied is what the device says is in force.
    "telephony",
    "app-config",
    # NAMES an asset and the digest to expect; it is not the image. See the
    # module docstring. Text, like everything else here, which is what lets it
    # travel the route that already exists rather than needing a second one.
    "wallpaper",
    # NAMES applications, the assets carrying them and the digests to expect.
    # A reference like `wallpaper`, for the same reason: an APK is twelve
    # megabytes and does not travel in a JSON body.
    "install-apps",
    # The instruction to erase the device. It is in the closed vocabulary so
    # the agent writes it into device-protected storage and WipeSteward reads
    # it, but it is not read from the policy directory: `for_device` returns it
    # only when the kith says this device is wipe-pending.
    WIPE_FILE,
    # The instruction to reboot the device (muster#58). Same closed-vocabulary
    # reasoning as WIPE_FILE; RebootSteward reads it. `for_device` returns it
    # only when the kith says this device is reboot-requested.
    REBOOT_FILE,
    # The network this device must be able to join. Text like everything else
    # here; the credential travels only to the device it names (muster#195).
    WIFI_FILE,
    # The Private DNS provider hostname (muster#262). The agent owns its
    # vocabulary and refuses a file it cannot read, as with telephony.
    "private-dns",
)

# The half of that vocabulary a device may inherit from the kith.
#
# `app-config` is deliberately not here. See the module docstring: it is the
# file that holds credentials, and the shared directory is read by every device.
# `wallpaper` IS here: it names an asset and a digest, neither of which is a
# secret, and one background for the whole kith is the ordinary case.
#
# `wipe` is NOT here, and never may be. A wipe file under the shared scope is
# a fleet-wide factory reset one typo away. It is synthesized from the kith's
# wipe-pending state and never read from this directory.
SHARED_FILES: tuple[str, ...] = (
    "restrictions",
    "visible-apps",
    # A per-device-group switch: every device with this role, or the whole
    # kith, carries the same telephony policy. It is not a credential.
    "telephony",
    "wallpaper",
    # HERE, unlike `app-config`: it names public artefacts and their digests,
    # none of which is a credential, and "every device carries the agent" is
    # the ordinary case rather than the exception.
    "install-apps",
    # A hostname, not a credential: one resolver for a role or the whole kith
    # is the ordinary case (muster#262).
    "private-dns",
)

# The one managed file that merges across scopes instead of falling back per
# file (muster#109). Every other file is replaced wholesale by the most
# specific scope that names it, and for most files that is right. For
# `install-apps` it has a sharp consequence: the moment a device has a role,
# `role-<name>.install-apps` REPLACES `kith.install-apps`, so "every device
# runs the current agent" cannot be expressed at the kith level at all. The
# line has to be repeated in every role file, forever, and the failure mode
# when someone forgets is a device that never updates and says nothing.
#
# So `install-apps` merges BY PACKAGE NAME, most specific scope winning per
# package: the kith says "everyone runs agent N" and a role pins its own apps,
# and the per-file rule stands everywhere else. The merge emits one line per
# package ACROSS scopes, and passes every line through WITHIN the winning
# scope (muster#230). The agent REFUSES a file that names a package twice
# (AppInstallPolicy.read): two lines for one package in one file is an
# unfinished edit, and silently picking one installs software nobody chose. So
# a duplicate inside the scope that wins a package reaches the agent as
# written, and the agent's refusal is what the operator sees.
INSTALL_APPS_FILE = "install-apps"


@dataclass(frozen=True)
class ShadowedInstall:
    """One kith-level `install-apps` line a more specific scope replaced.

    THE OVERRIDE, NOT THE WITHDRAWAL (muster#181). A role may pin its own
    version of a package the kith names - that is the merge's job, and the
    device gets the more specific line. What the override must not be is
    silent: an operator who writes "every device runs agent N" at the kith
    level deserves to see, on the device's report, which devices are carrying
    a different line for that package.
    """

    package: str
    # The kith's line for this package, which this device does not get.
    shadowed_line: str
    # "role" or "device": whose file carries the winning line.
    scope: str
    # The role's name when `scope` is "role", empty otherwise.
    role: str
    # The line the device is actually served.
    winner_line: str

# The scope every device in the kith reads from, when it has no file of its own.
# CONTEXT.md's word for "the set of devices muster recognizes", used here rather
# than "default" so the directory says which devices it applies to.
KITH_SCOPE = "kith"

# The scope a ROLE reads from, and the prefix is what keeps the three kinds of
# scope apart in one flat directory (muster#70). A role says what is DIFFERENT
# about a set of devices - "these are zippie androids" - and sits between the
# device and the kith:
#
#     <key_id>.restrictions        this device
#     role-zippie.restrictions     every device with this role
#     kith.restrictions            every device
#
# PREFIXED RATHER THAN BARE, so a role can never be mistaken for the other two.
# `kith` is a reserved word and a key_id is 64 hex characters; a bare role could
# collide with either, and the collision would be an operator addressing a
# device's policy by naming a role after it.
ROLE_SCOPE_PREFIX = "role-"

# Which files a role may carry, and it is ALL of them - including `app-config`,
# which the kith may not.
#
# THIS IS A SECURITY DECISION AND IT IS THE POINT OF ROLES. `kith.app-config` is
# never read because that file holds write tokens and the kith is every device
# in the estate. One value also goes to the router, and only when its own
# device file assigns the current datapath key.
#
# It is still a credential shared by every device carrying the role. That is the
# trade, made deliberately - a role is a statement that these devices are
# interchangeable, and interchangeable devices share what they run.
#
# `wipe` and `reboot` are excluded even though roles may carry every other
# managed file. A role means "these devices are interchangeable", which is
# precisely the wrong scope for an instruction that acts on ONE device - a
# reboot typo'd into a role file restarts a fleet, not the one device that
# needed it. Both are device scope only, by construction, not by operator
# discipline.
#
# `wifi` is excluded for the opposite reason: it is a credential, and a role is
# precisely the scope the kith's own rule refuses for the shared one. A
# passphrase per device is the whole decision (muster#195).
ROLE_FILES: tuple[str, ...] = tuple(
    name
    for name in MANAGED_FILES
    if name not in (WIPE_FILE, REBOOT_FILE, WIFI_FILE)
)

# Same shape as enroll._ROLE, and checked again here on purpose. By the time a
# role reaches this module it is about to become half of a path.
_ROLE = re.compile(r"^[a-z]([a-z0-9-]{0,29}[a-z0-9])?\Z")

# A key_id is `hashlib.sha256(...).hexdigest()` (muster/enroll.py), so nothing
# that reaches this module can contain a path separator. Checked anyway, at this
# module's own boundary rather than trusting the one caller it has today: the
# difference between a lookup and an arbitrary read of the pod's filesystem is
# not a property to leave resting on a function two files away.
_KEY_ID = re.compile(r"^[0-9a-f]{64}\Z")

# The most one policy file may hold (muster#230). Policy is short text, and
# `/v1/device/config` answers every device while the roll re-reads every
# device's policy, so an unbounded read is unbounded memory per request. Past
# this a file is Unreadable, the same refusal a bad byte gets, which is what
# `assets.MAX_BYTES` does for the bytes that travel on their own route.
MAX_BYTES = 1024 * 1024


class Unreadable(Exception):
    """A configured file exists and could not be read. NOT "there is none"."""


class UnusableScope(Unreadable, ValueError):
    """A key_id or role that cannot become half of a file name (muster#230).

    AN UNREADABLE, so every caller that already refuses an unreadable policy
    refuses this too: `/v1/device/config` answers its uncached 503 through
    `refusing`, and the roll's `drift` and `concerns` say `known: false`. A
    role reaches here from a kith row, and a hand-edited row or a tightened
    pattern after rows exist was a ValueError nothing caught, which is a 500.
    Still a ValueError, because it is also a bad argument.
    """


class InstallConflict(Unreadable):
    """Two places say what this device installs, or one says what it may not.

    AN UNREADABLE, so it takes the paths that already exist: the device is
    answered 503 and keeps everything it has, and the roll's `drift` and
    `concerns` say `known: false` with this reason. Serving the rest without
    the line was the other choice, and it is worse: the device would withdraw
    a file on an answer muster knows to be wrong.
    """


class NoSource(Exception):
    """muster cannot say what this device should be. NOT "it should be nothing".

    THE FAILURE THIS EXISTS TO STOP, and it is the one that would actually have
    happened. `muster-policy` is an OPTIONAL secret volume, and kubelet mounts an
    optional secret that does not exist as an EMPTY DIRECTORY. A secret that was
    deleted, misnamed, or never created therefore reads exactly like a policy
    directory nobody has put anything in - and an empty answer, served with a
    200, is an authoritative instruction to the whole fleet to delete every file
    muster manages. One typo in a secret name, and every device withdraws its
    configuration on its next boot.

    So an empty source is a REFUSAL, not an answer. Saying "assert nothing" is
    still possible and is still one file: an empty `kith.restrictions` withdraws
    every restriction, which is the vocabulary the agent already speaks
    (docs/policy.md - an absent file and an empty file mean different things).
    What is no longer possible is saying it by accident.
    """


def _valid_console_pin(value: object) -> bool:
    if not isinstance(value, str) or len(value) != 44:
        return False
    try:
        digest = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        return False
    return len(digest) == 32 and base64.b64encode(digest).decode("ascii") == value


def _valid_relay_fields(row: object) -> bool:
    if not isinstance(row, dict) or row.keys() - {"console_spki_sha256"} != {
        "phone", "router", "name", "home_host", "listen_port", "home_port",
        "announce_token", "console_host", "wifi_ssid",
    }:
        return False
    if "console_spki_sha256" in row and not _valid_console_pin(row["console_spki_sha256"]):
        return False
    for field, pattern in (
        ("phone", _KEY_ID),
        ("router", _KEY_ID),
        ("console_host", re.compile(r"[0-9.]{7,15}:[0-9]{1,5}")),
        ("name", re.compile(r"[a-z0-9][a-z0-9-]{0,30}[a-z0-9]")),
        ("home_host", re.compile(r"[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}")),
        ("announce_token", re.compile(r"[a-zA-Z0-9_-]{32,128}")),
    ):
        value = row[field]
        if not isinstance(value, str) or not pattern.fullmatch(value):
            return False
    return True


def _valid_relay(row: object) -> bool:
    if not _valid_relay_fields(row):
        return False
    ssid = row["wifi_ssid"]
    if (
        not isinstance(ssid, str)
        or not ssid.isprintable()
        or ssid != ssid.strip()
        or not 1 <= len(ssid.encode("utf-8")) <= 32
    ):
        return False
    host, _, port = row["console_host"].rpartition(":")
    try:
        console_ip = ipaddress.IPv4Address(host)
    except ipaddress.AddressValueError:
        return False
    return (
        (console_ip.is_private or console_ip.is_link_local)
        and row["phone"] != row["router"]
        and type(row["listen_port"]) is int
        and row["listen_port"] == 51999
        and type(row["home_port"]) is int
        and row["home_port"] == 51902
        and 0 < int(port) <= 65535
    )


def _relay_app_config(existing: str, binding: dict) -> str:
    """Replace only settings owned by this binding, retaining other app policy."""
    settings = {
        "relayName": binding["name"],
        "listenPort": binding["listen_port"],
        "homeHost": binding["home_host"],
        "consoleLanHost": binding["console_host"],
        "homePort": binding["home_port"],
        "announceToken": binding["announce_token"],
        "autoStartRelay": "true",
    }
    if "console_spki_sha256" in binding:
        settings["consoleSpkiSha256"] = binding["console_spki_sha256"]
    subject = "app.zippie.companion"
    lines = []
    for line in existing.splitlines():
        words = line.split(maxsplit=3)
        if len(words) >= 3 and words[1] == subject and words[2] in settings:
            continue
        lines.append(line)
    lines.extend(f"set {subject} {name} {value}" for name, value in settings.items())
    return "\n".join(lines) + "\n"


@dataclass(frozen=True)
class Configuration:
    """What one device is told to be, ready to go on the wire.

    `__str__` IS OVERRIDDEN EVEN THOUGH THIS IS A DATACLASS, for the same reason
    `AppConfigPolicy` overrides it in the agent: the generated one prints every
    field, one of those fields is a write token, and this object is going to
    end up in an f-string in a log line the first time somebody debugs a fetch.
    Names and the revision are what a log is for.
    """

    key_id: str
    files: dict[str, str]
    revision: str
    role: str = ""

    def __str__(self) -> str:
        role = f" role={self.role}" if self.role else ""
        return f"revision={self.revision}{role} files={sorted(self.files)}"

    __repr__ = __str__


def _revision(files: dict[str, str]) -> str:
    """A name for exactly this configuration, stable across pods and restarts.

    STABLE, NOT MINTED PER READ. A random value regenerated on every fetch would
    have every device rewriting identical files and reporting a policy change
    that did not happen, and would make "are these two devices on the same
    policy" unanswerable. So it is a digest of the served content.

    THE DIGEST COVERS CREDENTIALS, AND THAT IS ACCEPTED RATHER THAN OVERLOOKED.
    A digest is a confirmation oracle for anybody who can already guess the
    whole payload byte for byte, and the people who see this value are the
    device that already holds the payload and whoever reads muster's logs. It is
    deliberately NOT a metric tag: that would be per-device cardinality as well
    as a wider audience.
    """
    canonical = json.dumps(files, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()[:32]


def _read(path: pathlib.Path) -> str:
    """One file, or Unreadable. Never a silent empty string.

    An empty string is a real instruction here - an empty `restrictions` file
    means "withdraw everything" - so a read that fails must not be able to
    produce one. That is the whole reason this is not `path.read_text()` with a
    default.
    """
    try:
        with path.open("rb") as handle:
            raw = handle.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise Unreadable(
                f"{path.name} is configured for this device and is larger than "
                f"the {MAX_BYTES} bytes muster serves from one policy file"
            )
        return raw.decode("utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise Unreadable(
            f"{path.name} is configured for this device and could not be read: {exc}"
        ) from exc


def _present(path: pathlib.Path) -> bool:
    """Whether a scope holds this file, or Unreadable when it cannot say.

    NOT `is_file()`, which answers False for a link to nowhere and for a link
    loop (muster#230). Absent means "fall back to the broader scope", so a
    corrupted per-device override read as absent silently became the role's
    or the kith's policy. On a Secret volume every file is a link through
    `..data`, and a half-swapped mount is exactly a dangling link. A name that
    exists and cannot be followed is therefore a refusal, not an absence.
    """
    if not os.path.lexists(path):
        return False
    try:
        mode = path.stat().st_mode
    except OSError as exc:
        raise Unreadable(
            f"{path.name} is configured for this device and could not be "
            f"followed: {exc.strerror or exc}"
        ) from exc
    return stat.S_ISREG(mode)


def _is_scope(scope: str) -> bool:
    """Whether the part of a file name before the first dot names a scope."""
    if scope == KITH_SCOPE or _KEY_ID.match(scope):
        return True
    role = scope.removeprefix(ROLE_SCOPE_PREFIX)
    return role != scope and bool(_ROLE.match(role))


def _is_managed_policy_file(entry: pathlib.Path) -> bool:
    """Whether one directory entry is a managed policy file muster would serve.

    By FILE NAME, not by scope: a role file is policy too, and a directory
    holding only role files must not read as empty - that is what tells a live
    directory from a deleted secret.
    """
    try:
        if not entry.is_file():
            return False
    except OSError:
        return False
    if entry.name == RELAY_DECLARATIONS:
        return True
    scope, sep, name = entry.name.partition(".")
    # Only a file some scope can serve. A renamed `old.restrictions` is not
    # policy: counting it made a directory whose only real file an operator
    # renamed away read as a live source, and every device was served an
    # authoritative empty answer, the withdrawal NoSource exists to stop.
    if not sep or not _is_scope(scope) or name not in MANAGED_FILES:
        return False
    # Wipe and reboot are synthesized from the kith, never read from here.
    # Counting a stray `kith.wipe` or `kith.reboot` as policy would make a
    # directory holding only that dangerous typo look like a live source and
    # serve an empty configuration to devices.
    if name in (WIPE_FILE, REBOOT_FILE):
        return False
    # A wifi file counts only as a device's own. A stray `kith.wifi` or
    # `role-*.wifi` is refused, so a directory holding only that must not read
    # as a live source either.
    if name == WIFI_FILE:
        return bool(_KEY_ID.match(scope))
    return True


def _is_install_dir_name(name: str) -> bool:
    """`<key_id>.install-apps`: one device, one kind of file."""
    scope, _, file_name = name.partition(".")
    return bool(_KEY_ID.match(scope)) and file_name == INSTALL_APPS_FILE


def _refuse_unusable_scope(key_id: str, role: str) -> None:
    """Both halves of a scope name, checked before either becomes a path.

    THE SECOND DOOR. `enroll.mint` refuses a bad role at the first one, and this
    module checks again because the difference between a lookup and an arbitrary
    read of the pod's filesystem is not a property to leave resting on a
    function two modules away.

    Extracted from `for_device` rather than inlined: it is the same two
    questions for every caller, and keeping them here is what lets the answer
    below read as scope resolution rather than as validation with resolution
    buried in it.
    """
    if not _KEY_ID.match(key_id):
        raise UnusableScope(
            "a key_id is 64 lowercase hex characters; this is not one"
        )
    if role and not _ROLE.match(role):
        raise UnusableScope(
            f"'{role}' is not a role: lowercase letters, digits and dashes, "
            "starting with a letter. A role becomes half of a file name here."
        )


# The router's splitlines() accepts these in addition to CR and LF.
_ROUTER_ONLY_BREAK = re.compile(r"[\v\f\x1c-\x1e\x85\u2028\u2029]")


def _announce_token(text: str) -> str | None:
    """Read one string assignment with the same field boundaries as the agent."""
    token = None
    # The phone splits lines only at CR and LF. Other line breaks inside
    # a value must never become extra directives on the router.
    for raw in re.split(r"[\r\n]", text):
        words = raw.strip().split(None, 3)
        if words[1:3] != ["app.zippie.companion", "announceToken"]:
            continue
        verb = words[0].lower()
        if verb not in ("set", "set-bool"):
            continue
        if verb != "set" or len(words) != 4 or token is not None:
            raise Unreadable("announceToken requires one nonblank string assignment")
        token = words[3]
        if _ROUTER_ONLY_BREAK.search(token):
            raise Unreadable("announceToken must fit on one router line")
    return token


def _install_package(line: str) -> str | None:
    """The package an `install` line names, or None for any other line.

    The keyword is case-insensitive, exactly like the agent reads it
    (AppInstallPolicy.read: `words[0].lowercase() != INSTALL`). The package is
    NOT normalized: the agent keys its own table by the raw package string, so
    `App.foo` and `app.foo` are two packages to it, not one. Normalizing case
    here would merge what the agent keeps apart.
    """
    words = line.split()
    if len(words) >= 2 and words[0].lower() == "install":
        return words[1]
    return None


def _merge_install_apps(scoped: list[str]) -> str:
    """Merge `install-apps` file texts, least specific scope first.

    Lines whose first word is `install` and that have a second word are keyed
    by package name (that word, exactly as the agent reads it - the keyword is
    case-insensitive there, the package is not), whether or not the rest of the
    line parses: the most specific scope naming a package wins it, every line
    that scope has for the package is kept, and every other scope's lines for
    it are dropped. Keeping ALL of the winner's lines is deliberate
    (muster#230): a file naming one package twice is one the agent refuses,
    and deduplicating it here would hide that. So a malformed `install <package>`
    from the winning scope reaches the device, which refuses it loudly instead
    of quietly falling back to a broader scope; a malformed one in a broader
    scope that a more specific line shadows is dropped with the rest.
    Everything else - comments, blank lines, and lines that are not
    `install <package>` at all - passes through untouched, in scope order, so
    the served file keeps its comments.

    Pure text: this deliberately does not validate the lines. The agent is the
    validator, and a server that second-guessed the grammar would be a second
    vocabulary nobody asked for.
    """

    # The most specific scope naming a package wins it. Later scopes are more
    # specific, so the last index seen is the winner.
    winners: dict[str, int] = {}
    for index, text in enumerate(scoped):
        for line in text.splitlines():
            package = _install_package(line)
            if package is not None:
                winners[package] = index

    # Least specific first, so the served file still reads kith, then role,
    # then device. Only the winning scope's lines for a package are emitted,
    # so the identical-line case (kith and role carrying the same line) still
    # reaches the device once, and a duplicate within one file reaches it
    # twice, which the agent refuses.
    out: list[str] = []
    for index, text in enumerate(scoped):
        for line in text.splitlines():
            package = _install_package(line)
            if package is None or winners[package] == index:
                out.append(line)
    return "\n".join(out) + ("\n" if out else "")


# The only line the install directory may hold. It has no room for
# `replace-if-signer-differs`, which deletes an app's data: a job that writes
# this directory can move a version and nothing else.
_INSTALL_DIR_LINE = re.compile(
    r"install [A-Za-z][A-Za-z0-9_.]* [A-Za-z0-9][A-Za-z0-9._-]{0,63}"
    r" sha256 [0-9a-f]{64} version [0-9]{1,10}"
)

_VERSION_CODE = re.compile(r"\+?[0-9]+")


def expected_versions(install_apps: str) -> dict[str, int | None]:
    """Each package an `install-apps` text names, to the versionCode it asks for.

    THE NUMBER DRIFT IS MEASURED AGAINST (muster#162), read from the same text
    a device is served rather than kept anywhere else, so what muster
    calls "behind" and what the agent will install can never disagree.

    Only the positions the agent reads the version from are read here:
    `install <package> <asset> sha256 <hex> version <code> [flag]`. Everything
    else about a line is the agent's to validate, as `_merge_install_apps`
    says. A line naming a package with no version muster can read maps to
    None rather than being dropped: the agent refuses that line, so nothing
    will update the package, and leaving it out would hide exactly that.
    """
    expected: dict[str, int | None] = {}
    for line in install_apps.splitlines():
        package = _install_package(line)
        if package is not None:
            expected[package] = _version_of(line.split())
    return expected


def _version_of(words: list[str]) -> int | None:
    """The versionCode an `install` line's words ask for, or None if unreadable."""
    shaped = len(words) in (7, 8) and words[3] == "sha256" and words[5] == "version"
    # ASCII digits with an optional plus, like the agent's `toLongOrNull` then
    # `code < 0`. Not `str.isdigit`, which says yes to digits `int` refuses.
    if not (shaped and _VERSION_CODE.fullmatch(words[6])):
        return None
    try:
        return int(words[6])
    except ValueError:
        return None


# Security types a wifi file may name. The same words the provisioning QR
# carries in PROVISIONING_WIFI_SECURITY_TYPE, so the file and the QR share one
# vocabulary and cannot disagree about it (muster#195).
WIFI_SECURITY_TYPES: tuple[str, ...] = ("WPA", "WEP", "NONE")

_WIFI_KEYS = ("ssid", "security", "passphrase")


class BadWifi(Exception):
    """A wifi file muster will not serve. The message names no value."""


@dataclass(frozen=True)
class WifiNetwork:
    """One device's wifi network, parsed from `<key_id>.wifi`.

    The file is lines of `<key> <value to end of line>`:

        ssid house
        security WPA
        passphrase correct horse battery staple

    `security` defaults to WPA when omitted, exactly as the QR endpoint does.
    `passphrase` is required unless security is NONE.

    THE PASSPHRASE NEVER PRINTS: it is excluded from the generated repr, and
    `__str__` is explicit, because those are what a log line, an assertion
    message or an f-string reach for.
    """

    ssid: str
    security: str = "WPA"
    passphrase: str = field(default="", repr=False)

    def __str__(self) -> str:
        return f"WifiNetwork(ssid={self.ssid!r}, security={self.security})"

    @classmethod
    def parse(cls, text: str) -> "WifiNetwork":
        values: dict[str, str] = {}
        for line in text.splitlines():
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            key, _, value = line.strip().partition(" ")
            if key not in _WIFI_KEYS:
                raise BadWifi("a line names a key wifi does not have")
            if key in values:
                raise BadWifi(f"{key} is named twice")
            values[key] = value.strip()
        ssid = values.get("ssid", "")
        if not ssid or len(ssid.encode()) > 32:
            raise BadWifi("ssid must be 1 to 32 bytes")
        security = values.get("security", "WPA") or "WPA"
        if security not in WIFI_SECURITY_TYPES:
            raise BadWifi(f"security must be one of {list(WIFI_SECURITY_TYPES)}")
        passphrase = values.get("passphrase", "")
        if security != "NONE" and not passphrase:
            raise BadWifi(f"security {security} needs a passphrase")
        return cls(ssid=ssid, security=security, passphrase=passphrase)


@dataclass
class Policies:
    """The directory, read on demand.

    READ ON DEMAND RATHER THAN CACHED AT STARTUP, because the point of a
    directory is that an operator can change it without a rollout. A ConfigMap
    update lands in the pod's filesystem within a minute or so; a copy taken at
    boot would mean every policy change needed a restart, which is a rollout
    wearing a different hat.

    `root=None` is a supported mode and the default, for the same reason
    `Telemetry` defaults to a disabled emitter and `Kith` to an in-memory one:
    every call site can then ask unconditionally, and there is no `if
    state.policies:` to forget on the one path nobody exercises.
    """

    root: pathlib.Path | None = None
    # Only for status(): the operator asked for a directory that is not there.
    # Kept as text so that "which path did it want" survives into /readyz.
    configured: str = ""
    # A second directory, holding `<key_id>.install-apps` and nothing else, so
    # that whatever publishes a build can be given that and not the policy.
    # Same rule for `install_configured` as for `configured` above.
    install_root: pathlib.Path | None = None
    install_configured: str = ""
    # The packages that directory may name. Empty means any.
    install_packages: frozenset[str] = frozenset()

    def files_held(self) -> int:
        """How many files muster would serve from, across every device.

        COUNTED RATHER THAN ASSUMED, because "the volume is mounted" is not the
        question anybody has - an optional secret that does not exist mounts as
        an empty directory, so a mount point proves nothing. This is the number
        that tells a live policy source from a secret somebody deleted, and it
        is why `status()` reports it rather than a boolean.

        `iterdir` and not a recursive walk: the layout is flat by construction,
        and this runs on /readyz every ten seconds.
        """
        if self.root is None:
            return 0
        try:
            return sum(
                _is_managed_policy_file(entry) for entry in self.root.iterdir()
            )
        except OSError:
            # A directory that cannot be listed is not an empty one. Reported as
            # zero here and refused by `for_device`, which is the same answer.
            return 0

    def _has_managed_files(self) -> bool:
        """Whether the policy directory holds at least one managed file.

        Short-circuits on the first managed entry instead of scanning the full
        directory like `files_held()`, which `status()` still uses for the
        exact count.
        """
        if self.root is None:
            return False
        try:
            return any(
                _is_managed_policy_file(entry) for entry in self.root.iterdir()
            )
        except OSError:
            return False

    def status(self) -> dict:
        """Said out loud at boot and on /readyz.

        `files` IS THE FIELD THAT MATTERS. A policy directory that did not mount
        and a fleet nobody has configured yet answer every device identically,
        and `readable` alone cannot tell them apart - an optional secret volume
        that is absent still produces a readable, empty directory. A count can.
        """
        said = {
            "directory": self.configured or (str(self.root) if self.root else ""),
            "readable": self.root is not None,
            "files": self.files_held(),
        }
        if self.install_configured or self.install_root:
            said["install_directory"] = self.install_configured or str(self.install_root)
            said["install_files"] = self._install_files_held()
        return said

    def _install_files_held(self) -> int:
        """How many devices the install directory speaks for. Zero if unreadable,
        which `for_device` refuses, exactly as `files_held` has it."""
        if self.install_root is None:
            return 0
        try:
            return sum(
                entry.is_file() and _is_install_dir_name(entry.name)
                for entry in self.install_root.iterdir()
            )
        except OSError:
            return 0

    def device_files(self, key_id: str) -> list[str]:
        """The managed files this device's own scope holds, by name in the directory.

        THE REPORT FOR A FORGOTTEN DEVICE (muster#370). Its files are never
        served: the device channel refuses the key before any policy is read.
        They are listed so an administrator sees what a forget leaves behind.
        An unreadable directory raises `Unreadable`: a listing that could not be
        read is not an empty one, and reporting "none" would hide the files.
        """
        if self.root is None:
            return []
        try:
            entries = list(self.root.iterdir())
        except OSError as exc:
            raise Unreadable(
                f"the policy directory {self.root} cannot be listed: {exc}"
            ) from exc
        prefix = f"{key_id}."
        held = {
            entry.name
            for entry in entries
            if entry.name.startswith(prefix) and _is_managed_policy_file(entry)
        }
        if self.install_root is not None:
            published = f"{key_id}.{INSTALL_APPS_FILE}"
            if _present(self.install_root / published):
                held.add(published)
        return sorted(held)

    def _install_scope_texts(self, key_id: str, role: str) -> list[tuple[str, str]]:
        """The `install-apps` file texts present, with their scope, least
        specific scope first.

        Extracted from `_install_apps_scopes`: the merge needs every scope's
        text, and the shadowing report needs to know which scope each text
        came from. The SHARED_FILES / ROLE_FILES memberships are the same
        gates the per-file fallback applies - a scope that may not carry this
        file may not merge into it either.
        """
        scoped: list[tuple[str, str]] = []
        theirs = self.root / f"{KITH_SCOPE}.{INSTALL_APPS_FILE}"
        if INSTALL_APPS_FILE in SHARED_FILES and _present(theirs):
            scoped.append((KITH_SCOPE, _read(theirs)))
        if role and INSTALL_APPS_FILE in ROLE_FILES:
            ours = self.root / f"{ROLE_SCOPE_PREFIX}{role}.{INSTALL_APPS_FILE}"
            if _present(ours):
                scoped.append(("role", _read(ours)))
        mine = self.root / f"{key_id}.{INSTALL_APPS_FILE}"
        own = _read(mine) if _present(mine) else None
        if own is not None:
            scoped.append(("device", own))
        published = self._published_install_text(key_id)
        if published is not None:
            self._refuse_two_places(own or "", published)
            scoped.append(("device", published))
        return scoped

    def _published_install_text(self, key_id: str) -> str | None:
        """This device's file in the install directory, or None without one.

        CHECKED BECAUSE A PROGRAM WRITES IT. The policy directory is an
        operator's and its lines are the agent's to judge. This one is written
        by whatever publishes a build, so a line outside what it is for is
        refused here, before it reaches a device.
        """
        if self.install_root is None:
            if self.install_configured:
                raise Unreadable(
                    "the install directory is configured and is not there "
                    f"(MUSTER_INSTALL_DIR={self.install_configured})"
                )
            return None
        self._report_strays()
        published = self.install_root / f"{key_id}.{INSTALL_APPS_FILE}"
        if not _present(published):
            return None
        text = _read(published)
        for line in text.splitlines():
            if not line.strip() or line.startswith("#"):
                continue
            if not _INSTALL_DIR_LINE.fullmatch(line):
                raise InstallConflict(
                    "the install directory holds a line for this device that is "
                    "not a plain install line"
                )
            package = line.split()[1]
            if self.install_packages and package not in self.install_packages:
                raise InstallConflict(
                    f"the install directory names {package} for this device, "
                    "which MUSTER_INSTALL_PACKAGES does not allow"
                )
        return text

    def _report_strays(self) -> None:
        """Say which files in the install directory are not served, by name.

        REFUSED AND LOGGED, as a shared wifi file is: somebody who puts
        `kith.install-apps` or a setting there expects devices to get it. Names
        that start with a dot are Kubernetes' own, in every mounted object.
        """
        try:
            names = sorted(entry.name for entry in self.install_root.iterdir())
        except OSError as exc:
            raise Unreadable(f"the install directory cannot be listed: {exc}") from exc
        refused = [
            name
            for name in names
            if not name.startswith(".") and not _is_install_dir_name(name)
        ]
        if refused:
            telemetry.event(
                "muster refuses a file in the install directory: it serves "
                "<key_id>.install-apps from there and nothing else",
                refused_files=refused,
            )

    @staticmethod
    def _refuse_two_places(own: str, published: str) -> None:
        """Refuse a device whose own policy file names a published package too.

        EQUAL LINES ARE REFUSED AS WELL. They agree today and stop agreeing at
        the next build, when the older one would be the surprise. A kith or
        role line is not a conflict: the device's own scope wins over those by
        the merge's documented rule, and `install_apps_shadowed` reports it.
        """
        named = {_install_package(line) for line in own.splitlines()}
        both = sorted(
            {p for line in published.splitlines() if (p := _install_package(line))}
            & {p for p in named if p}
        )
        if both:
            raise InstallConflict(
                f"{', '.join(both)} has an install line for this device in the "
                "policy directory and in the install directory. Remove one"
            )

    def _install_apps_scopes(self, key_id: str, role: str) -> list[str]:
        """The `install-apps` file texts present, least specific scope first."""
        return [text for _, text in self._install_scope_texts(key_id, role)]

    def install_apps_shadowed(self, key_id: str, role: str) -> list[ShadowedInstall]:
        """Kith-level `install-apps` lines this device does not get (muster#181).

        One entry per kith-level package a role or device file replaced with a
        DIFFERENT line, in the order the kith file declares them, so the
        concern reads in the same order as the file that states the intent.
        The identical-line case is not a concern: the merge serves it once and
        the device gets exactly what the kith said. Non-`install` lines are
        not keyed by the merge and cannot be shadowed, so they are skipped.
        """
        _refuse_unusable_scope(key_id, role)
        if self.root is None:
            # The same refusal `for_device` makes: without a directory there
            # is no kith file to be shadowed, and an empty answer would read
            # as "nothing is shadowed" rather than "muster cannot say".
            raise NoSource(
                "this muster has no policy directory, so it cannot say what a "
                f"device should be (MUSTER_POLICY_DIR={self.configured or 'unset'})"
            )
        if not self._has_managed_files():
            # THE SAME LINE `for_device` DRAWS, and the comment above already
            # gives the reason. Without this an empty directory answered `[]`,
            # so one roll entry could carry `drift: known false` and
            # `concerns: known true` about the same unreadable policy.
            raise NoSource(
                f"the policy directory {self.root} holds nothing muster manages. "
                "An empty directory is not an instruction to withdraw policy - "
                "write an empty kith.restrictions to say that deliberately."
            )
        scoped = self._install_scope_texts(key_id, role)
        kith_text = next(
            (text for scope, text in scoped if scope == KITH_SCOPE), None
        )
        if kith_text is None:
            # Shadowing is kith lines being replaced; with no kith file there
            # is nothing to replace.
            return []
        # Most specific first: the first scope naming a package wins it, which
        # is exactly the merge's rule - this report describes the merge, it
        # does not recompute it a different way.
        winners: dict[str, tuple[str, str]] = {}
        for scope, text in reversed(scoped):
            for line in text.splitlines():
                package = _install_package(line)
                if package is not None and package not in winners:
                    winners[package] = (scope, line)
        shadowed: list[ShadowedInstall] = []
        for line in kith_text.splitlines():
            package = _install_package(line)
            if package is None:
                continue
            scope, winner = winners[package]
            if scope != KITH_SCOPE and winner != line:
                shadowed.append(
                    ShadowedInstall(
                        package=package,
                        shadowed_line=line,
                        scope=scope,
                        role=role if scope == "role" else "",
                        winner_line=winner,
                    )
                )
        return shadowed

    def _wifi_text(self, key_id: str, role: str) -> str | None:
        """This device's own wifi file, or None. Never any other scope.

        A `kith.wifi` or `role-<name>.wifi` is REFUSED AND LOGGED (muster#195):
        it holds a passphrase, and the operator who wrote it expects devices to
        join a network, so ignoring it silently would be the "configured but
        absent" failure. The log names the file and never its content.
        The file must fit the policy size limit, decode as UTF-8, and parse.
        On failure, the log gives a reason without file content and the rest
        of the device's configuration is still served.
        """
        refused = [f"{KITH_SCOPE}.{WIFI_FILE}"]
        if role:
            refused.append(f"{ROLE_SCOPE_PREFIX}{role}.{WIFI_FILE}")
        for name in refused:
            shared = self.root / name
            try:
                is_shared = shared.is_file()
            except OSError:
                is_shared = os.path.lexists(shared)
            if is_shared:
                telemetry.event(
                    "muster refuses a shared wifi file: it holds a passphrase "
                    "and is served to one device only",
                    key_id=key_id,
                    refused_file=name,
                )
        mine = self.root / f"{key_id}.{WIFI_FILE}"
        try:
            if not mine.is_file():
                return None
        except OSError:
            telemetry.event(
                "muster will not serve a wifi file it cannot parse",
                key_id=key_id,
                reason="the file could not be read as UTF-8 within the policy size limit",
            )
            return None
        try:
            # Preserve the universal newline handling of read_text.
            text = _read(mine).replace("\r\n", "\n").replace("\r", "\n")
        except Unreadable:
            # Unlike every other managed file (see `_read`), an unreadable wifi
            # file is treated as unparsable: not served, and the rest of the
            # device's configuration still is. The reason is fixed text; the
            # exception is never logged because it could echo file content.
            telemetry.event(
                "muster will not serve a wifi file it cannot parse",
                key_id=key_id,
                reason="the file could not be read as UTF-8 within the policy size limit",
            )
            return None
        try:
            WifiNetwork.parse(text)
        except BadWifi as bad:
            telemetry.event(
                "muster will not serve a wifi file it cannot parse",
                key_id=key_id,
                reason=str(bad),
            )
            return None
        return text

    def _app_config(self, text: str, *, device_scope: bool) -> str:
        """Only a device already assigned the current datapath key gets the token."""
        router = False
        for raw in text.splitlines():
            words = raw.split(None, 3)
            if len(words) < 3 or words[1] != "zippie.datapath":
                continue
            if words[0].lower() in ("set", "set-bool") and words[2] == "console.token":
                raise Unreadable("console.token is derived and cannot be set directly")
            if len(words) == 4 and words[0] == "set" and words[2] == "key.current":
                router = True
        if not device_scope or not router:
            return text

        # A line break understood only by the router could turn part of
        # an unrelated phone value into an apparent key assignment.
        if _ROUTER_ONLY_BREAK.search(text):
            raise Unreadable("ambiguous line breaks in router app-config")

        source = self.root / f"{ROLE_SCOPE_PREFIX}zippie.app-config"
        if not _present(source):
            return text
        token = _announce_token(_read(source))
        if token is None:
            return text
        separator = "" if text.endswith(("\r", "\n")) else "\n"
        result = f"{text}{separator}set zippie.datapath console.token {token}\n"
        if len(result.encode("utf-8")) > MAX_BYTES:
            raise Unreadable("derived app-config exceeds the policy size limit")
        return result

    def _text_for(self, name: str, key_id: str, role: str) -> str | None:
        """One managed file's served text for this device, or None when no scope
        holds it. Extracted from `for_device`'s loop so the per-file fallback and
        the one merged file read as two short cases instead of one tall one."""
        if name == INSTALL_APPS_FILE:
            # muster#109: merged by package across scopes, most specific
            # winning per package, instead of the per-file fallback every
            # other file uses below. Absent everywhere stays absent: a
            # merged-from-nothing empty file would read as "withdraw every
            # install", and an absent file and an empty file mean different
            # things to the agent.
            scoped = self._install_apps_scopes(key_id, role)
            return _merge_install_apps(scoped) if scoped else None
        if name == WIFI_FILE:
            return self._wifi_text(key_id, role)
        # `_present`, not `is_file()`: a link that cannot be followed is a
        # refusal, never a fall-through to a broader scope (muster#230).
        mine = self.root / f"{key_id}.{name}"
        if _present(mine):
            if name == "app-config":
                return self._app_config(_read(mine), device_scope=True)
            return _read(mine)
        # Then the role, if this device has one. Role files include
        # `app-config` where the kith's does not - see ROLE_FILES.
        if role and name in ROLE_FILES:
            ours = self.root / f"{ROLE_SCOPE_PREFIX}{role}.{name}"
            if _present(ours):
                if name == "app-config":
                    return self._app_config(_read(ours), device_scope=False)
                return _read(ours)
        # Falling through to the shared scope is what makes one edit reach a
        # fleet. `app-config` never gets here - see SHARED_FILES.
        theirs = self.root / f"{KITH_SCOPE}.{name}"
        if name in SHARED_FILES and _present(theirs):
            return _read(theirs)
        return None

    def _relay_declarations(self) -> list[dict]:
        source = self.root / RELAY_DECLARATIONS
        if not _present(source):
            return []
        try:
            rows = json.loads(_read(source))
        except (ValueError, RecursionError):
            raise Unreadable("relay policy is not valid JSON") from None
        if not isinstance(rows, list) or len(rows) > 64:
            raise Unreadable("relay policy must contain at most 64 declarations")
        phones = set()
        names = set()
        tokens = set()
        pins: dict[str, str | None] = {}
        for row in rows:
            if not _valid_relay(row):
                raise Unreadable("relay policy contains an invalid declaration")
            pin = row.get("console_spki_sha256")
            if pins.setdefault(row["router"], pin) != pin:
                raise Unreadable("relay policy contains conflicting console pins")
            phone = row["phone"]
            name = (row["router"], row["name"])
            token = row["announce_token"]
            if phone in phones or name in names or token in tokens:
                raise Unreadable("relay policy contains a duplicate declaration")
            phones.add(phone)
            names.add(name)
            tokens.add(token)
        if phones.intersection(row["router"] for row in rows):
            raise Unreadable("a relay cannot also be a router")
        return rows

    def _add_relay_policy(
        self, files: dict[str, str], key_id: str, relay_allowed: Callable[[str], bool]
    ) -> None:
        rows = self._relay_declarations()
        binding = next((row for row in rows if row["phone"] == key_id), None)
        wifi = WifiNetwork.parse(files[WIFI_FILE]) if binding is not None and WIFI_FILE in files else None
        if (
            binding is not None
            and wifi is not None
            and wifi.ssid == binding["wifi_ssid"]
            and relay_allowed(binding["router"])
        ):
            files["app-config"] = _relay_app_config(files.get("app-config", ""), binding)

        assigned = [row for row in rows if row["router"] == key_id]
        if assigned:
            files[RELAY_ROSTER] = json.dumps(
                [
                    {field: row[field] for field in ("name", "listen_port", "announce_token")}
                    for row in assigned if relay_allowed(row["phone"])
                ],
                sort_keys=True,
            )

    def for_device(
        self,
        key_id: str,
        role: str = "",
        wipe_pending: bool = False,
        reboot_requested: bool = False,
        relay_allowed: Callable[[str], bool] | None = None,
    ) -> Configuration:
        """What this device is told to be, most specific scope first.

        THE ORDER IS device, then role, then kith, and it is a fallback per FILE
        rather than per device. A role says what is different about a set of
        devices; requiring it to restate the fleet's whole policy is how the two
        drift, and the drift is silent because both files look maintained.

        WIPE IS THE ONE FILE THAT DOES NOT COME FROM THIS DIRECTORY. It is
        synthesized from the kith's `wipe_pending_at` and returned before any
        policy read, so an absent policy secret or an unreadable file cannot
        stand between a wipe instruction and the device that must receive it.
        That is also why it cannot be authored as `kith.wipe` or `role-*.wipe`:
        the shared and role scopes are intentionally not consulted for this
        name.

        REBOOT IS THE SAME SHAPE, ONE SEVERITY DOWN, WITH ONE DIFFERENCE
        (muster#58): it does NOT short-circuit the rest of policy the way wipe
        does. Wipe skips a broken policy volume because the device is about to
        be erased and nothing else matters; a reboot instruction delayed one
        check-in by an unrelated policy read failure costs nothing comparable,
        so it is merged into the normal `files` map below instead.
        """
        _refuse_unusable_scope(key_id, role)

        # WIPE-PENDING DOES NOT NEED THE REST OF POLICY, and it must not wait
        # for it. The device is about to be erased; a broken policy volume is
        # not a reason to leave the wipe undelivered, and a shorter answer is
        # safe here because the next thing the device does is erase itself.
        if wipe_pending:
            files = {WIPE_FILE: WIPE_COMMAND}
            return Configuration(
                key_id=key_id,
                files=files,
                revision=_revision(files),
                role=role,
            )

        if self.root is None:
            raise NoSource(
                "this muster has no policy directory, so it cannot say what a "
                f"device should be (MUSTER_POLICY_DIR={self.configured or 'unset'})"
            )
        if not self._has_managed_files():
            # See NoSource. An empty directory is a deleted secret at least as
            # often as it is a deliberate instruction, and only one of those two
            # readings is recoverable.
            raise NoSource(
                f"the policy directory {self.root} holds nothing muster manages. "
                "An empty directory is not an instruction to withdraw policy - "
                "write an empty kith.restrictions to say that deliberately."
            )

        files: dict[str, str] = {}
        for name in MANAGED_FILES:
            # Wipe and reboot are not read here, even from `<key_id>.wipe` or
            # `<key_id>.reboot`. Both are managed names whose source is
            # membership state, not an operator editing a Secret, because
            # either file must not be able to become a shared file through a
            # filename typo.
            if name in (WIPE_FILE, REBOOT_FILE):
                continue
            text = self._text_for(name, key_id, role)
            if text is not None:
                files[name] = text
        # MERGED IN, NOT SHORT-CIRCUITED - see the docstring above for why this
        # differs from wipe.
        if relay_allowed is not None:
            self._add_relay_policy(files, key_id, relay_allowed)
        if reboot_requested:
            files[REBOOT_FILE] = REBOOT_COMMAND
        return Configuration(
            key_id=key_id, files=files, revision=_revision(files), role=role
        )


def from_env() -> Policies:
    """Wire from the environment, and never refuse to start over it.

    A missing or unmountable policy directory must NOT crash the pod. The same
    argument as the kith store: a control plane that refuses to come up has
    stopped every device in the estate renewing, and lapse is a pairing code and
    a human holding the handset. What stops "optional" turning into "silently
    absent" is `status()`, which is reported at boot and on /readyz.
    """
    configured = os.environ.get("MUSTER_POLICY_DIR", "").strip()
    if not configured:
        return Policies()
    installs = os.environ.get("MUSTER_INSTALL_DIR", "").strip()
    return Policies(
        root=_directory(configured),
        configured=configured,
        install_root=_directory(installs) if installs else None,
        install_configured=installs,
        install_packages=frozenset(
            os.environ.get("MUSTER_INSTALL_PACKAGES", "").split()
        ),
    )


def _directory(configured: str) -> pathlib.Path | None:
    path = pathlib.Path(configured)
    return path if path.is_dir() else None

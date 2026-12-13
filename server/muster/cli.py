"""`muster` on the command line.

Thin on purpose. Every decision lives in enroll.py or provision.py where it can
be tested without a device or a network; this file turns arguments into calls
and verdicts into exit codes.

EXIT CODES ARE THE INTERFACE. This gets run from scripts and from CI, where a
human is not reading the prose:

    0  it worked, or the device is ready
    2  refused - the device cannot be provisioned, and the reason is on stderr
    3  it tried and the device did not end up owned
"""
from __future__ import annotations

import argparse
import hashlib
import pathlib
import sys

from cryptography.hazmat.primitives import hashes

from muster import assets
from muster.ca import Authority
from muster.provision import (
    ADMIN_COMPONENT,
    DEVICE_FILES,
    Adb,
    device_state,
    place_file,
    preflight,
    set_device_owner,
)


def cmd_preflight(args) -> int:
    result = preflight(Adb(args.adb), args.serial)
    print(f"{args.serial}: {result.verdict.value}")
    if result.owner:
        print(f"  owner: {result.owner}")
    if result.accounts:
        print(f"  accounts: {', '.join(result.accounts)}")
    if result.detail:
        print(f"  {result.detail}", file=sys.stdout if result.ok else sys.stderr)
    return 0 if result.ok else 2


def cmd_provision(args) -> int:
    """Preflight, install, own, and confirm - refusing before it acts.

    The preflight is NOT optional and there is deliberately no --force. The
    failure it prevents costs a factory reset to recover from, and a flag that
    skips it would be used exactly once, at 1am, on the wrong device.
    """
    adb = Adb(args.adb)

    result = preflight(adb, args.serial)
    if not result.ok:
        print(f"refusing: {result.verdict.value}", file=sys.stderr)
        print(f"  {result.detail}", file=sys.stderr)
        return 2
    print(f"{args.serial}: {result.detail} (API {result.sdk})")

    print(f"installing {args.apk}")
    rc, out = adb.install(args.serial, args.apk)
    if rc != 0:
        print(
            f"install failed:\n{out}\n"
            "Next: verify the APK path exists, check `adb devices`, and confirm "
            "the APK matches the device ABI and minSdk.",
            file=sys.stderr,
        )
        return 3

    print(f"setting device owner to {args.component}")
    if not set_device_owner(adb, args.serial, args.component):
        print(
            "the device did not end up owned. It installed, so the APK is fine - "
            "the usual cause is an account or a leftover profile that the "
            "preflight could not see. Next: inspect `adb shell dumpsys device_policy`, "
            "remove any remaining accounts or work profiles, or factory reset "
            "before retrying `muster provision`.",
            file=sys.stderr,
        )
        return 3

    # Anything else the operator wants on the phone, installed while the cable
    # is still attached. A device provisioned this way is NOT enrolled in
    # managed Google Play, so nothing reconciles the app set and deletes these
    # afterwards - which is the whole reason this route is worth taking.
    for extra in args.also_install or []:
        print(f"installing {extra}")
        rc, out = adb.install(args.serial, extra)
        if rc != 0:
            print(
                f"install of {extra} failed:\n{out}\n"
                "Next: verify the APK path and device connection (`adb devices`), "
                "then retry or install it with `adb install -r`.",
                file=sys.stderr,
            )
            return 3

    if args.server_url:
        # Written to the device rather than compiled in: a hostname baked into a
        # Device Owner APK cannot change without a release, and a release there
        # eventually costs a factory reset.
        package = args.component.split("/")[0]
        files = DEVICE_FILES.format(package=package)
        placed = place_file(
            adb, args.serial, package, f"{files}/server-url", args.server_url.encode()
        )
        if not placed.ok:
            print(
                f"the server URL did not land: {placed.detail}\n"
                "Next: verify `adb devices` and a debuggable agent build, or "
                "enter the server URL on the device enrollment screen.",
                file=sys.stderr,
            )
            return 3
        print(f"server url: {args.server_url}")

    print("device owner set and confirmed by the device")
    return cmd_verify(args)


def cmd_verify(args) -> int:
    """Read the device back and say what it actually is.

    Separate from provisioning so it can be run at any time - a week later, on a
    phone somebody else touched - and so provisioning ends by proving its own
    work rather than by reporting that its last command returned zero.
    """
    adb = Adb(args.adb)
    state_name = adb.devices().get(args.serial)
    if state_name is None:
        print(
            f"refusing: {args.serial} is not connected. Check `adb devices`, "
            "verify the cable or wireless forward is up, and confirm adb is "
            "installed (or pass --adb).",
            file=sys.stderr,
        )
        return 2
    if state_name != "device":
        print(
            f"refusing: {args.serial} is in state '{state_name}'. Unlock the "
            "device and accept the USB debugging prompt, then retry `muster verify`.",
            file=sys.stderr,
        )
        return 2

    state = device_state(adb, args.serial, tuple(args.package or []))

    print(f"{args.serial}: API {state.sdk}")
    print(f"  owner: {state.owner or '(none)'}")
    for pkg in state.packages:
        if pkg.present:
            print(f"  {pkg.package}: {pkg.version_name} (code {pkg.version_code})")
        else:
            print(f"  {pkg.package}: NOT INSTALLED")

    problems = []
    if not state.owned_by(args.component):
        problems.append(
            f"expected owner {args.component}, found {state.owner or 'none'} "
            "(run `muster preflight` or re-provision with `muster provision`)"
        )
    problems += [
        f"{p.package} is not installed "
        "(install it with `adb install` or `--also-install` during `muster provision`)"
        for p in state.packages
        if not p.present
    ]

    for problem in problems:
        print(f"  problem: {problem}", file=sys.stderr)
    return 0 if not problems else 3


def cmd_asset(args) -> int:
    """Print an asset digest and the policy stanza that names it.

    THE DIGEST IS COMPUTED FROM THE FILE ON DISK, which is the whole point.
    Typing a digest by hand into a policy file is how a wallpaper never applies
    and nothing says why.
    """
    source = pathlib.Path(args.image)
    if not source.is_file():
        print(f"no image at {source}", file=sys.stderr)
        return 2

    name = args.name or source.name
    if not assets._NAME.match(name):
        print(
            f"'{name}' is not a name an asset can have: letters, digits, dot, "
            "dash and underscore, starting with a letter or digit, and no "
            "longer than 64 characters. Use --name to give it one.",
            file=sys.stderr,
        )
        return 2

    body = source.read_bytes()
    if len(body) > assets.MAX_BYTES:
        print(
            f"{source} is {len(body)} bytes; muster serves at most "
            f"{assets.MAX_BYTES}",
            file=sys.stderr,
        )
        return 2

    digest = hashlib.sha256(body).hexdigest()
    surfaces = " ".join(args.surfaces)
    print(f"{name}  {len(body)} bytes  sha256 {digest}")
    print()
    print("Upload the bytes with an administrator session:")
    print(f"  PUT /v1/assets/{name} (raw request body)")
    print("  The response includes the sha256 digest to put in policy.")
    print()
    print(f"Then write this as the '{args.scope}.wallpaper' policy file:")
    print()
    print(f"  image {name} sha256 {digest}")
    print(f"  surfaces {surfaces}")
    print()
    print("The device fetches it at its next check-in.")
    return 0


# Retired commands, muster#90. Each name still answers so that a script or a
# habit that runs one stops here and is told where that policy lives now,
# instead of getting argparse's "invalid choice" or a silent no-op. They wrote a
# second copy of policy the control plane already serves - a second writer for
# the reconciler to fight - through a `run-as` route the release-signed agent
# refuses outright.
RETIRED = {
    "restrictions": (
        "muster restrictions is retired: put the restrictions in the "
        "muster-policy Secret as kith.restrictions or <key_id>.restrictions, "
        "and the device fetches them over POST /v1/device/config"
    ),
    "wallpaper": (
        "muster wallpaper is retired: run `muster asset <image>`, upload it "
        "with PUT /v1/assets/{name}, and name it in the kith.wallpaper or "
        "<key_id>.wallpaper policy; the device fetches it over "
        "POST /v1/device/config"
    ),
}


def cmd_retired(args) -> int:
    print(RETIRED[args.command], file=sys.stderr)
    return 2


def cmd_visible_apps(args) -> int:
    """Push the allowlist of applications the agent leaves on the launcher.

    Same shape as the restrictions file beside it, for the same reason: this app
    is Device Owner, so anything baked into the APK can only be changed by a
    release, and a release eventually costs a factory reset when the signing key
    moves.

    AN EMPTY FILE IS A VALID INSTRUCTION and means "nothing stays" - every
    application with an icon goes except the handful the agent will never hide.
    Not pushing a file at all means something different: the device's launcher is
    left exactly as it is. That distinction is the difference between a device
    nobody has configured yet and one somebody deliberately stripped.

    NOT VALIDATED HERE, DELIBERATELY. Which packages exist is a question only the
    handset can answer, and which packages are load-bearing lives in the agent,
    in AppVisibilityPolicy. A second copy of either in this file would be free to
    drift from it. The agent names every line it will not act on, and every
    package it keeps visible against the file's wishes:

        adb logcat -s muster

    The allowlist is reconciled at boot, so this takes effect on the next one.
    """
    adb = Adb(args.adb)
    source = pathlib.Path(args.file)
    if not source.is_file():
        print(f"no visible-apps file at {source}", file=sys.stderr)
        return 2

    files = DEVICE_FILES.format(package=args.package)
    placed = place_file(
        adb, args.serial, args.package, f"{files}/visible-apps", source.read_bytes()
    )
    if not placed.ok:
        print(placed.detail, file=sys.stderr)
        return 3
    print(f"placed: {placed.detail}")
    # WHAT THIS COMMAND KNOWS AND WHAT IT DOES NOT. The sha256 above is the
    # device's own, so the file is on it. Nothing here has asked whether the
    # agent will act on the file: it goes inert if this device is not owned by
    # muster, if the APK shipped without its package queries, or if the file
    # names things it will not act on - and none of that is visible from a
    # laptop. Saying "the agent reconciles at the next boot" flatly would be
    # asserting the one half this command cannot see, which is the habit
    # `provision.py` exists to break.
    print("that is the file on the device, and all this command can prove.")
    print("whether the agent acts on it - and anything refused, withheld, or")
    print("kept visible against it - is only visible on the device:")
    print("  adb logcat -s muster")
    return 0


def cmd_app_config(args) -> int:
    """Push the managed configuration the agent applies to other apps at boot.

    THIS IS THE STEP THAT TURNS AN INSTALLED APP INTO A CONTRIBUTING ONE. A
    Device Owner can set application restrictions, which an app reads through
    `RestrictionsManager` - so the credential a person used to have to type into
    the phone becomes a line in a file. Measured on <device-serial> on
    2026-08-19: app.zippie.companion was installed, running, and absent from its
    bond, because nothing could give it a write token.

    Same shape as `restrictions` beside it, and NOT VALIDATED HERE for the same
    reason: the vocabulary lives in the agent, in `AppConfigPolicy`, and a
    second copy in this file would be free to drift from it. The agent names
    every line it will not act on, by line number:

        adb logcat -s muster

    THE FILE HOLDS CREDENTIALS, which is what makes this command different from
    every other one here. Nothing prints its contents, and `place_file` is told
    the payload is secret so that a failing device is not quoted back verbatim -
    an adb that allocates a pty answers a write by echoing the whole payload.
    """
    adb = Adb(args.adb)
    source = pathlib.Path(args.file)
    if not source.is_file():
        print(f"no app configuration file at {source}", file=sys.stderr)
        return 2

    files = DEVICE_FILES.format(package=args.package)
    placed = place_file(
        adb,
        args.serial,
        args.package,
        f"{files}/app-config",
        source.read_bytes(),
        secret=True,
    )
    if not placed.ok:
        print(placed.detail, file=sys.stderr)
        return 3
    print(f"placed: {placed.detail}")
    # Same honesty as `visible-apps` above, and it bites harder here: this
    # command cannot see whether the device is owned by muster, whether the
    # configured app is even installed, or whether it read the bundle. The
    # thing that settles all three is the configured app doing its job.
    print("that is the file on the device, and all this command can prove.")
    print("whether the agent applies it - and anything refused, by line")
    print("number - is only visible on the device:")
    print("  adb logcat -s muster")
    return 0


def cmd_telephony(args) -> int:
    """Push the telephony file the agent reconciles against at boot.

    Same shape as the restrictions file beside it, for the same reason: this
    app is Device Owner, so anything baked into the APK can only be changed by
    a release, and a release eventually costs a factory reset when the signing
    key moves.

    AN EMPTY FILE IS A VALID INSTRUCTION and means "no telephony restrictions"
    - the agent withdraws everything it previously set. Not pushing a file at
    all means something different: the device is left exactly as it is.

    NOT VALIDATED HERE, DELIBERATELY. The vocabulary of telephony names lives
    in the agent, in TelephonyPolicy, and a second copy in this file would be
    free to drift from it - at which point the CLI would confidently accept an
    instruction the device refuses. The agent names every line it will not act
    on:

        adb logcat -s muster

    `block-outgoing` becomes `no_outgoing_calls` on the device, which the
    platform enforces (emergency calls always bypass it). `block-incoming` has
    no restriction key, so the agent's call screener rejects incoming calls
    instead, once a person on the device has allowed Muster as the
    call-screening app. Voicemail is the carrier's: an MMI divert code or a
    data-only SIM. The agent applies what it can and reports what it cannot.

    Telephony is reconciled at boot, so this takes effect on the next one.
    """
    adb = Adb(args.adb)
    source = pathlib.Path(args.file)
    if not source.is_file():
        print(f"no telephony file at {source}", file=sys.stderr)
        return 2

    files = DEVICE_FILES.format(package=args.package)
    placed = place_file(
        adb, args.serial, args.package, f"{files}/telephony", source.read_bytes()
    )
    if not placed.ok:
        print(placed.detail, file=sys.stderr)
        return 3
    print(f"placed: {placed.detail}")
    print("the agent reconciles at the next boot; anything refused is named in")
    print("  adb logcat -s muster")
    print("block-incoming needs Muster allowed as the call-screening app on the")
    print("device; voicemail is the carrier's - set an MMI divert or a data-only plan")
    return 0


def cmd_init_ca(args) -> int:
    """Create a local CA key pair on disk without overwriting an existing one.

    There is deliberately no --force flag: overwriting a live CA silently
    orphans every device it has ever issued to.
    """
    common_name = args.common_name.strip()
    if not common_name:
        print("refusing: --common-name must not be empty", file=sys.stderr)
        return 2
    if args.valid_days <= 0:
        print(
            f"refusing: --valid-days must be a positive integer, got {args.valid_days}",
            file=sys.stderr,
        )
        return 2

    out_dir = pathlib.Path(args.out_dir)
    if out_dir.exists() and not out_dir.is_dir():
        print(f"refusing: {out_dir} exists and is not a directory", file=sys.stderr)
        return 2

    authority = Authority.create(common_name, valid_days=args.valid_days)
    try:
        key_path, cert_path = authority.write_pem_files(out_dir)
    except FileExistsError as exc:
        print(
            f"{exc}. Replacing a live CA orphans every enrolled device.",
            file=sys.stderr,
        )
        return 2
    except OSError as exc:
        print(f"refusing: could not write CA files in {out_dir}: {exc}", file=sys.stderr)
        return 2

    cert = authority.certificate_chain[0]
    resolved_key = key_path.resolve()
    resolved_cert = cert_path.resolve()
    fingerprint = cert.fingerprint(hashes.SHA256()).hex()

    print("Local CA created.")
    print(f"  subject:  {cert.subject.rfc4514_string()}")
    print(f"  serial:   {cert.serial_number}")
    print(f"  expires:  {cert.not_valid_after_utc.isoformat()}")
    print(f"  sha256:   {fingerprint}")
    print(f"  key:      {resolved_key}")
    print(f"  cert:     {resolved_cert}")
    print()
    print(f"MUSTER_CA_KEY={resolved_key}")
    print(f"MUSTER_CA_CERT={resolved_cert}")
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="muster")
    parser.add_argument("--adb", default="adb", help="path to the adb binary")
    sub = parser.add_subparsers(dest="command", required=True)

    pf = sub.add_parser(
        "preflight", help="can this device be provisioned? changes nothing"
    )
    pf.add_argument("serial")
    pf.set_defaults(func=cmd_preflight)

    pv = sub.add_parser("provision", help="install the agent and take ownership")
    pv.add_argument("serial")
    pv.add_argument("--apk", required=True, help="path to the agent APK")
    pv.add_argument("--component", default=ADMIN_COMPONENT)
    pv.add_argument(
        "--also-install",
        action="append",
        metavar="APK",
        help="another APK to install once ownership is taken; repeatable",
    )
    pv.add_argument(
        "--package",
        action="append",
        help="package to assert is present afterwards; repeatable",
    )
    pv.add_argument(
        "--server-url",
        help="base URL of the muster control plane, written to the device",
    )
    pv.set_defaults(func=cmd_provision)

    vf = sub.add_parser("verify", help="read a device back and say what it is")
    vf.add_argument("serial")
    vf.add_argument("--component", default=ADMIN_COMPONENT)
    vf.add_argument(
        "--package",
        action="append",
        help="package to assert is present; repeatable",
    )
    vf.set_defaults(func=cmd_verify)

    at = sub.add_parser(
        "asset",
        help="prepare an image for the asset store and print how to publish it",
    )
    at.add_argument("image", help="path to the file to publish")
    at.add_argument(
        "--name",
        default="",
        help="what devices will call it (default: the file's own name)",
    )
    at.add_argument(
        "--scope",
        default="kith",
        help="'kith' for every device, or a 64-character key_id for one",
    )
    at.add_argument(
        "--surfaces",
        nargs="+",
        default=["system", "lock"],
        choices=["system", "lock"],
        help="which screens the wallpaper goes on (default: both)",
    )
    at.set_defaults(func=cmd_asset)

    va = sub.add_parser(
        "visible-apps",
        help="push the allowlist of applications that stay on the launcher",
    )
    va.add_argument("serial")
    va.add_argument(
        "--file",
        required=True,
        help=(
            "allowlist: one package name per line, # comments, empty means "
            "nothing stays visible"
        ),
    )
    va.add_argument("--package", default="app.muster.agent")
    va.set_defaults(func=cmd_visible_apps)

    ac = sub.add_parser(
        "app-config", help="push the configuration the agent gives other apps"
    )
    ac.add_argument("serial")
    ac.add_argument(
        "--file",
        required=True,
        help=(
            "app configuration: 'set <package> <key> <value>', "
            "'set-bool <package> <key> true|false', 'grant <package> <permission>'"
        ),
    )
    ac.add_argument(
        "--package",
        default="app.muster.agent",
        help=(
            "the AGENT's package, which is where the file is written. The apps "
            "being configured are named on every line inside it"
        ),
    )
    ac.set_defaults(func=cmd_app_config)

    t = sub.add_parser(
        "telephony", help="push the telephony the agent should enforce"
    )
    t.add_argument("serial")
    t.add_argument(
        "--file",
        required=True,
        help=(
            "telephony file: 'block-outgoing' and/or 'block-incoming', one per "
            "line, # comments, empty means none"
        ),
    )
    t.add_argument("--package", default="app.muster.agent")
    t.set_defaults(func=cmd_telephony)

    ic = sub.add_parser(
        "init-ca",
        help="generate local CA key.pem and cert.pem files without AWS SSM",
    )
    ic.add_argument(
        "--out-dir",
        required=True,
        type=pathlib.Path,
        help="directory to write key.pem (0600) and cert.pem (0644) into",
    )
    ic.add_argument(
        "--common-name",
        default="muster local root",
        help="Common Name for the CA certificate (default: 'muster local root')",
    )
    ic.add_argument(
        "--valid-days",
        type=int,
        default=3650,
        help="certificate validity period in days (default: 3650)",
    )
    ic.set_defaults(func=cmd_init_ca)

    # No arguments and no help of their own: whatever follows a retired name is
    # swallowed so the refusal is one line, not a usage error about an option
    # that no longer exists.
    for name in RETIRED:
        retired = sub.add_parser(name, add_help=False)
        retired.set_defaults(func=cmd_retired, retired=True)

    args, extra = parser.parse_known_args(argv)
    if extra and not getattr(args, "retired", False):
        parser.error(f"unrecognized arguments: {' '.join(extra)}")
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())

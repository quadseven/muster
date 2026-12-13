"""What the exit codes say, on every command that writes to a device.

EXIT CODES ARE THE INTERFACE (`cli.py`), and until now nothing checked them.
That mattered here: `muster restrictions` (retired since, muster#90) spent two
releases writing to a directory the shell cannot enter, and the only thing standing between that and a
tool which silently does nothing was one read-back at the end of the command.
These tests are that guard, held from the outside.

The device is `RunAsAdb` from `test_provision.py` - a fake that refuses shell
writes into the app's directory because a real one does.
"""
from __future__ import annotations

import argparse
import datetime as dt
import stat

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from muster import cli, provision
from muster.ca import Authority
from muster.policy import MANAGED_FILES
from muster.provision import DEVICE_FILES, MIN_SDK
from tests.test_provision import (
    NO_SUCH_PACKAGE,
    OWNED_BY_MUSTER,
    OWNED_BY_OSS_MDM,
    WITH_ACCOUNT,
    FakeAdb,
    PackageAdb,
    RunAsAdb,
)

AGENT_FILES = DEVICE_FILES.format(package="app.muster.agent")


@pytest.fixture
def device(monkeypatch):
    """One device, handed to whatever the CLI builds."""
    adb = RunAsAdb()
    monkeypatch.setattr(cli, "Adb", lambda binary="adb": adb)
    return adb


def test_a_file_that_is_not_there_is_refused_before_the_device_is_touched(
    device, tmp_path
):
    """Exit 2 is "refused", not "tried and failed" - and nothing should have
    been said to the phone at all."""
    missing = str(tmp_path / "nope")
    assert cli.main(["visible-apps", "fake-serial", "--file", missing]) == 2
    assert device.written == []
    assert device.as_calls == []


def test_a_visible_apps_allowlist_reaches_the_device(device, tmp_path):
    """The file the agent hides applications from. It goes to the same
    device-protected directory the shell cannot write to, through the app."""
    allowlist = tmp_path / "kitchen.visible-apps"
    allowlist.write_text("app.muster.agent\ncom.android.settings\n")

    assert cli.main(["visible-apps", "fake-serial", "--file", str(allowlist)]) == 0
    assert device.stored[f"{AGENT_FILES}/visible-apps"] == allowlist.read_bytes()


def test_an_empty_visible_apps_file_reaches_the_device(device, tmp_path):
    """Empty means "nothing stays visible", which is the strongest instruction
    this file can carry. Refusing to send it, or reading the zero-byte read-back
    as a failed write, would both leave the operator guessing."""
    allowlist = tmp_path / "bare.visible-apps"
    allowlist.write_text("")

    assert cli.main(["visible-apps", "fake-serial", "--file", str(allowlist)]) == 0
    assert device.stored[f"{AGENT_FILES}/visible-apps"] == b""


def test_a_visible_apps_file_the_device_did_not_take_exits_three(
    monkeypatch, tmp_path, capsys
):
    """An allowlist that never landed is worse than no allowlist: the operator
    walks away believing a phone has been stripped down and it has not."""

    class Deaf(RunAsAdb):
        def write_as(self, serial, package, remote, data, timeout=300.0):
            return 0, ""

    monkeypatch.setattr(cli, "Adb", lambda binary="adb": Deaf())
    allowlist = tmp_path / "kitchen.visible-apps"
    allowlist.write_text("app.muster.agent\n")

    assert cli.main(["visible-apps", "fake-serial", "--file", str(allowlist)]) == 3
    assert "cannot prove" in capsys.readouterr().err


def test_a_missing_visible_apps_file_is_refused_before_the_device_is_touched(
    device, tmp_path
):
    """Exit 2 is "refused", and nothing should have been said to the phone."""
    missing = str(tmp_path / "nope")
    assert cli.main(["visible-apps", "fake-serial", "--file", missing]) == 2
    assert device.written == []
    assert device.as_calls == []


def test_the_server_url_reaches_the_device_through_the_app(device, tmp_path):
    """`muster provision --server-url` is not named in #20 and had the same
    defect: `mkdir -p` and a `printf %s '<url>' >` redirect, both as the shell
    user, into a directory only the app can write to. It also interpolated an
    operator-supplied URL into a single-quoted shell string.

    Nothing exercised this command before. It is the third writer of a file the
    agent reads, so it goes the same way as the other two.
    """
    apk = tmp_path / "agent.apk"
    apk.write_bytes(b"not really an apk, and nothing here opens it")

    rc = cli.main([
        "provision", "fake-serial", "--apk", str(apk),
        "--server-url", "https://enroll.muster.example",
    ])

    assert rc == 0
    assert device.stored[f"{AGENT_FILES}/server-url"] == b"https://enroll.muster.example"


def test_a_server_url_the_device_did_not_take_fails_provisioning(monkeypatch, tmp_path):
    """A phone that is owned but has no address to enroll against is the state
    that looks provisioned and is not - recoverable only over the cable this
    step exists to finish with."""

    class Deaf(RunAsAdb):
        def write_as(self, serial, package, remote, data, timeout=300.0):
            return 0, ""

    monkeypatch.setattr(cli, "Adb", lambda binary="adb": Deaf())
    apk = tmp_path / "agent.apk"
    apk.write_bytes(b"not really an apk")

    rc = cli.main([
        "provision", "fake-serial", "--apk", str(apk),
        "--server-url", "https://enroll.muster.example",
    ])
    assert rc == 3


# ---- app configuration ---------------------------------------------------

# A write token, which is the whole point of the file: it is the credential a
# person used to have to type into a phone by hand. Invented for this test and
# never valid anywhere - and it has to LOOK like a credential, because these
# tests assert that a thing shaped like this never reaches a terminal.
TOKEN = "zk_live_7f3a91c4e08b46d2a5"  # noqa: S105 - fixture, not a real secret
APP_CONFIG = (
    "# the kitchen leg\n"
    f"set app.zippie.companion announceToken {TOKEN}\n"
    "set-bool app.zippie.companion autoStartRelay true\n"
    "grant app.zippie.companion android.permission.POST_NOTIFICATIONS\n"
)


def test_an_app_configuration_reaches_the_device_through_the_app(device, tmp_path):
    """The fourth file the agent reads, going the same way as the other three:
    written as the app, verified by the sha256 the device computes."""
    config = tmp_path / "kitchen.appconfig"
    config.write_text(APP_CONFIG)

    assert cli.main(["app-config", "fake-serial", "--file", str(config)]) == 0
    assert device.stored[f"{AGENT_FILES}/app-config"] == APP_CONFIG.encode()


def test_a_device_configured_by_hand_holds_the_files_a_fetch_would_write(
    device, tmp_path
):
    """The cable and the fetch must land the same files in the same directory.

    `POST /v1/device/config` serves names from MANAGED_FILES, and the agent
    writes them into the device-protected directory these commands write to.
    A command that wrote any other name would configure a device in a way the
    fetch could never reproduce or withdraw - so a device set up only over the
    air would differ from one set up by hand. `wallpaper.png` is the one
    exception: it is the image the agent itself fetches as an asset, named by
    the managed `wallpaper` file, not a file muster serves.

    `restrictions` and `wallpaper` have no cable command any more (muster#90);
    they reach a device only by fetch.
    """
    allowlist = tmp_path / "kitchen.visible-apps"
    allowlist.write_text("app.muster.agent\n")
    telephony = tmp_path / "kitchen.telephony"
    telephony.write_text("block-outgoing\n")
    config = tmp_path / "kitchen.appconfig"
    config.write_text(APP_CONFIG)

    for command in (
        ["visible-apps", "fake-serial", "--file", str(allowlist)],
        ["telephony", "fake-serial", "--file", str(telephony)],
        ["app-config", "fake-serial", "--file", str(config)],
    ):
        assert cli.main(command) == 0

    written = {path.removeprefix(f"{AGENT_FILES}/") for path in device.stored}
    assert all(path.startswith(f"{AGENT_FILES}/") for path in device.stored)
    assert written == {"visible-apps", "telephony", "app-config"}
    assert written <= set(MANAGED_FILES)


def test_an_app_configuration_the_device_did_not_take_exits_three(monkeypatch, tmp_path):
    """A device that holds no file must not leave the operator believing an app
    on it has been configured - which here means believing a phone is about to
    start relaying when nothing told it to."""

    class Deaf(RunAsAdb):
        def write_as(self, serial, package, remote, data, timeout=300.0):
            return 0, ""

    monkeypatch.setattr(cli, "Adb", lambda binary="adb": Deaf())
    config = tmp_path / "kitchen.appconfig"
    config.write_text(APP_CONFIG)

    assert cli.main(["app-config", "fake-serial", "--file", str(config)]) == 3


def test_a_token_never_reaches_the_operators_terminal(monkeypatch, tmp_path, capsys):
    """THE test this feature has to pass, held from the outside.

    An adb without shell protocol v2 runs the remote command under a pty, and a
    pty echoes stdin back on stdout - so the device's answer to this write is
    the write token. Everything about that is ordinary except that the command
    then quotes it, and a credential printed to a terminal is in a scrollback
    and in a CI log forever.
    """

    class Parrot(RunAsAdb):
        def write_as(self, serial, package, remote, data, timeout=300.0):
            return 0, data.decode() + "run-as: package not debuggable: x\n"

    monkeypatch.setattr(cli, "Adb", lambda binary="adb": Parrot())
    config = tmp_path / "kitchen.appconfig"
    config.write_text(APP_CONFIG)

    assert cli.main(["app-config", "fake-serial", "--file", str(config)]) == 3
    said = capsys.readouterr()
    assert TOKEN not in said.out + said.err
    assert "announceToken" not in said.out + said.err


def test_a_missing_app_configuration_is_refused_before_the_device_is_touched(
    device, tmp_path
):
    """Exit 2 is "refused", not "tried and failed"."""
    missing = str(tmp_path / "nope")
    assert cli.main(["app-config", "fake-serial", "--file", missing]) == 2
    assert device.written == []
    assert device.as_calls == []


# --------------------------------------------------------------------------
# `muster asset` (muster#45)


def _asset_output(capsys, tmp_path, **kwargs) -> str:
    import hashlib

    from muster import cli

    image = tmp_path / "wall.png"
    image.write_bytes(b"\x89PNG\r\n\x1a\n" + b"x" * 100)
    args = argparse.Namespace(
        image=str(image), name="", scope="kith", surfaces=["system", "lock"], **kwargs
    )
    assert cli.cmd_asset(args) == 0
    out = capsys.readouterr().out
    assert hashlib.sha256(image.read_bytes()).hexdigest() in out
    return out


def test_asset_prints_the_control_plane_upload_route(capsys, tmp_path):
    out = _asset_output(capsys, tmp_path)
    assert "PUT /v1/assets/wall.png" in out


def test_asset_prints_the_policy_stanza_the_device_will_read(capsys, tmp_path):
    out = _asset_output(capsys, tmp_path)
    assert "image wall.png sha256 " in out
    assert "surfaces system lock" in out
    assert "kith.wallpaper" in out


def test_asset_refuses_a_name_no_asset_can_have(tmp_path):
    from muster import cli

    image = tmp_path / "wall.png"
    image.write_bytes(b"\x89PNG")
    args = argparse.Namespace(
        image=str(image), name="../../etc/passwd", scope="kith", surfaces=["system"]
    )
    assert cli.cmd_asset(args) == 2


def test_asset_refuses_a_file_that_is_not_there(tmp_path):
    from muster import cli

    args = argparse.Namespace(
        image=str(tmp_path / "nope.png"), name="", scope="kith", surfaces=["system"]
    )
    assert cli.cmd_asset(args) == 2


# ---- the two retired commands (muster#90) ---------------------------------
#
# `muster restrictions` and `muster wallpaper` wrote a second copy of policy the
# control plane already serves, through a `run-as` route the release-signed
# agent refuses. They are retired, not moved. A retired name must still answer:
# a script that runs one has to stop and be told where the policy lives now,
# not get argparse's "invalid choice" or, worse, a silent success.


@pytest.mark.parametrize(
    "argv, route",
    [
        (
            ["restrictions", "fake-serial", "--file", "kitchen.restrictions"],
            "POST /v1/device/config",
        ),
        (["restrictions"], "kith.restrictions"),
        (
            ["wallpaper", "fake-serial", "--image", "kitchen.png"],
            "PUT /v1/assets/",
        ),
        (["wallpaper", "--help"], "muster asset"),
    ],
)
def test_a_retired_command_refuses_and_names_the_control_plane_route(
    device, capsys, argv, route
):
    assert cli.main(argv) == 2
    captured = capsys.readouterr()
    lines = captured.err.strip().splitlines()
    assert len(lines) == 1, f"one line, not a usage dump: {captured.err!r}"
    assert "retired" in lines[0]
    assert route in lines[0]
    assert "POST /v1/device/config" in lines[0]
    assert device.written == []
    assert device.as_calls == []


def test_a_live_command_still_rejects_arguments_it_does_not_take(device):
    """Retired names swallow whatever they are given so they can refuse in one
    line. That must not leak: every other command still errors on a stray
    argument rather than ignoring it."""
    with pytest.raises(SystemExit) as raised:
        cli.main(["verify", "fake-serial", "--image", "kitchen.png"])
    assert raised.value.code == 2
    assert device.as_calls == []


def test_the_commands_that_stay_still_parse_and_run(device, tmp_path, capsys):
    """No collateral removal: `asset` and every remaining place_file command
    still work against the fake adb after the two retired ones went."""
    image = tmp_path / "kitchen.png"
    image.write_bytes(b"\x89PNG\r\n\x1a\n")
    assert cli.main(["asset", str(image)]) == 0
    assert "PUT /v1/assets/kitchen.png" in capsys.readouterr().out

    allowlist = tmp_path / "kitchen.visible-apps"
    allowlist.write_text("app.muster.agent\n")
    telephony = tmp_path / "kitchen.telephony"
    telephony.write_text("block-outgoing\n")
    config = tmp_path / "kitchen.appconfig"
    config.write_text(APP_CONFIG)
    for command in (
        ["visible-apps", "fake-serial", "--file", str(allowlist)],
        ["telephony", "fake-serial", "--file", str(telephony)],
        ["app-config", "fake-serial", "--file", str(config)],
    ):
        assert cli.main(command) == 0, command
    assert set(device.stored) == {
        f"{AGENT_FILES}/visible-apps",
        f"{AGENT_FILES}/telephony",
        f"{AGENT_FILES}/app-config",
    }


def test_no_doc_tells_an_operator_to_run_a_retired_command():
    """A doc that still shows `muster.cli restrictions <serial> ...` sends the
    operator to a command that now only refuses. History may name the commands;
    an instruction to run one may not."""
    import pathlib
    import re

    docs = pathlib.Path(__file__).resolve().parents[2] / "docs"
    invocation = re.compile(
        r"muster(?:\.cli)?\s+(?:restrictions|wallpaper)\s+(?:<|--|[\w.-]*serial)"
    )
    offenders = [
        f"{path.name}:{number}: {line.strip()}"
        for path in sorted(docs.rglob("*.md"))
        for number, line in enumerate(path.read_text().splitlines(), 1)
        if invocation.search(line)
    ]
    assert offenders == [], "\n".join(offenders)


# ---- `muster init-ca` -----------------------------------------------------


def test_init_ca_creates_loadable_ca_and_prints_env_config(tmp_path, capsys):
    """`init-ca` creates 0600 key.pem and 0644 cert.pem, prints metadata and
    MUSTER_CA_* lines without leaking key material, and round-trips through
    `Authority.load` to issue a valid device certificate."""
    out_dir = tmp_path / "new-ca"

    assert cli.main(["init-ca", "--out-dir", str(out_dir)]) == 0
    captured = capsys.readouterr()

    key_path = out_dir / "key.pem"
    cert_path = out_dir / "cert.pem"
    assert key_path.is_file()
    assert cert_path.is_file()
    assert stat.S_IMODE(key_path.stat().st_mode) == 0o600
    assert stat.S_IMODE(cert_path.stat().st_mode) == 0o644

    key_text = key_path.read_text(encoding="utf-8")
    combined_output = captured.out + captured.err
    assert "PRIVATE KEY" not in combined_output
    for line in key_text.splitlines():
        if line and not line.startswith("-----"):
            assert line not in combined_output

    authority = Authority.load(key_path, cert_path)
    ca_cert = authority.certificate_chain[0]
    fingerprint = ca_cert.fingerprint(hashes.SHA256()).hex()
    assert ca_cert.subject.rfc4514_string() in captured.out
    assert str(ca_cert.serial_number) in captured.out
    assert ca_cert.not_valid_after_utc.isoformat() in captured.out
    assert fingerprint in captured.out
    assert f"MUSTER_CA_KEY={key_path.resolve()}" in captured.out
    assert f"MUSTER_CA_CERT={cert_path.resolve()}" in captured.out

    device_key = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "device")]))
        .sign(device_key, hashes.SHA256())
    )
    identity = authority.issue(csr.public_bytes(serialization.Encoding.DER), "pixel-9")
    device_cert = x509.load_pem_x509_certificate(identity.certificate_pem)
    device_cert.verify_directly_issued_by(ca_cert)
    assert (
        device_cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
        == "pixel-9"
    )


def test_init_ca_supports_custom_common_name_and_valid_days(tmp_path, capsys):
    out_dir = tmp_path / "custom-ca"

    rc = cli.main(
        [
            "init-ca",
            "--out-dir",
            str(out_dir),
            "--common-name",
            "household test CA",
            "--valid-days",
            "365",
        ]
    )
    assert rc == 0
    authority = Authority.load(out_dir / "key.pem", out_dir / "cert.pem")
    ca_cert = authority.certificate_chain[0]
    cn = ca_cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
    assert cn == "household test CA"
    lifetime = ca_cert.not_valid_after_utc - ca_cert.not_valid_before_utc
    # Includes 12-hour BACKDATE from Authority.create.
    assert dt.timedelta(days=365) <= lifetime <= dt.timedelta(days=366)
    assert "CN=household test CA" in capsys.readouterr().out


@pytest.mark.parametrize(
    "existing_names",
    [("key.pem",), ("cert.pem",), ("key.pem", "cert.pem")],
)
def test_init_ca_refuses_to_overwrite_existing_files(tmp_path, capsys, existing_names):
    """Running `init-ca` when either key.pem or cert.pem already exists exits 2,
    explains the refusal on stderr, and leaves existing files untouched."""
    out_dir = tmp_path / "live-ca"
    out_dir.mkdir()
    sentinels = {}
    for name in existing_names:
        path = out_dir / name
        data = f"existing-{name}".encode()
        path.write_bytes(data)
        sentinels[name] = data

    rc = cli.main(["init-ca", "--out-dir", str(out_dir)])
    assert rc == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "refusing" in captured.err.lower()
    assert "PRIVATE KEY" not in captured.err

    for name in ("key.pem", "cert.pem"):
        path = out_dir / name
        if name in sentinels:
            assert path.read_bytes() == sentinels[name]
        else:
            assert not path.exists()


def test_init_ca_has_no_force_flag(tmp_path):
    """Overwriting a live CA orphans every enrolled device, so `--force` must
    not exist."""
    out_dir = tmp_path / "ca"
    with pytest.raises(SystemExit) as raised:
        cli.main(["init-ca", "--out-dir", str(out_dir), "--force"])
    assert raised.value.code == 2
    assert not out_dir.exists()


@pytest.mark.parametrize(
    "extra_args",
    [
        ["--valid-days", "0"],
        ["--valid-days", "-5"],
        ["--common-name", "   "],
    ],
)
def test_init_ca_refuses_invalid_options(tmp_path, capsys, extra_args):
    out_dir = tmp_path / "ca"
    assert cli.main(["init-ca", "--out-dir", str(out_dir), *extra_args]) == 2
    assert "refusing" in capsys.readouterr().err.lower()
    assert not out_dir.exists()


def test_init_ca_refuses_file_as_out_dir(tmp_path, capsys):
    not_a_dir = tmp_path / "plain-file"
    not_a_dir.write_text("occupied", encoding="utf-8")

    assert cli.main(["init-ca", "--out-dir", str(not_a_dir)]) == 2
    assert "not a directory" in capsys.readouterr().err.lower()
    assert not_a_dir.read_text(encoding="utf-8") == "occupied"


# ---- `muster verify`, `muster preflight`, and `muster provision` errors ---


def test_verify_refuses_disconnected_device_instead_of_reporting_api_zero(
    monkeypatch, capsys
):
    monkeypatch.setattr(cli, "Adb", lambda binary="adb": FakeAdb(state=None))

    rc = cli.main(["verify", "fake-serial"])

    assert rc == 2
    captured = capsys.readouterr()
    assert "API 0" not in captured.out
    assert "not connected" in captured.err
    assert "adb devices" in captured.err
    assert "--adb" in captured.err


def test_verify_refuses_unauthorized_device_with_authorization_guidance(
    monkeypatch, capsys
):
    monkeypatch.setattr(cli, "Adb", lambda binary="adb": FakeAdb(state="unauthorized"))

    rc = cli.main(["verify", "fake-serial"])

    assert rc == 2
    captured = capsys.readouterr()
    assert "API 0" not in captured.out
    assert "unauthorized" in captured.err
    assert "USB debugging" in captured.err


def test_verify_handles_missing_adb_binary_without_traceback(monkeypatch, capsys):
    def missing(args, **kwargs):
        raise FileNotFoundError(2, "No such file or directory", args[0])

    monkeypatch.setattr(provision.subprocess, "run", missing)

    rc = cli.main(["--adb", "missing-adb", "verify", "fake-serial"])

    assert rc == 2
    captured = capsys.readouterr()
    assert "not connected" in captured.err
    assert "--adb" in captured.err


def test_verify_reports_problems_with_next_step_guidance(monkeypatch, capsys):
    adb = PackageAdb(policy=OWNED_BY_OSS_MDM, package_dump=NO_SUCH_PACKAGE)
    monkeypatch.setattr(cli, "Adb", lambda binary="adb": adb)

    rc = cli.main(["verify", "fake-serial", "--package", "app.zippie.companion"])

    assert rc == 3
    captured = capsys.readouterr()
    assert "fake-serial: API 34" in captured.out
    assert "app.zippie.companion: NOT INSTALLED" in captured.out
    assert "muster preflight" in captured.err
    assert "muster provision" in captured.err
    assert "adb install" in captured.err


def test_verify_succeeds_for_connected_owned_device_with_installed_package(
    monkeypatch, capsys
):
    adb = PackageAdb(policy=OWNED_BY_MUSTER)
    monkeypatch.setattr(cli, "Adb", lambda binary="adb": adb)

    rc = cli.main(["verify", "fake-serial", "--package", "app.zippie.companion"])

    assert rc == 0
    captured = capsys.readouterr()
    assert "fake-serial: API 34" in captured.out
    assert "0.1.0-107-6f97848" in captured.out
    assert captured.err == ""


@pytest.mark.parametrize(
    "adb_kwargs,expected_verdict,expected_hint",
    [
        ({"state": None}, "not-connected", "adb devices"),
        ({"state": "unauthorized"}, "unauthorized", "debugging prompt"),
        ({"sdk": str(MIN_SDK - 1)}, "api-too-old", "Upgrade"),
        ({"accounts": WITH_ACCOUNT}, "has-accounts", "factory reset"),
    ],
)
def test_preflight_refusals_exit_two_with_guidance(
    monkeypatch, capsys, adb_kwargs, expected_verdict, expected_hint
):
    monkeypatch.setattr(cli, "Adb", lambda binary="adb": FakeAdb(**adb_kwargs))

    rc = cli.main(["preflight", "fake-serial"])

    assert rc == 2
    captured = capsys.readouterr()
    assert f"fake-serial: {expected_verdict}" in captured.out
    assert expected_hint in captured.err


def test_preflight_handles_missing_adb_binary_without_traceback(monkeypatch, capsys):
    def missing(args, **kwargs):
        raise FileNotFoundError(2, "No such file or directory", args[0])

    monkeypatch.setattr(provision.subprocess, "run", missing)

    rc = cli.main(["--adb", "missing-adb", "preflight", "fake-serial"])

    assert rc == 2
    captured = capsys.readouterr()
    assert "not-connected" in captured.out
    assert "adb devices" in captured.err


def test_provision_refuses_when_preflight_fails(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(cli, "Adb", lambda binary="adb": FakeAdb(accounts=WITH_ACCOUNT))
    apk = tmp_path / "agent.apk"
    apk.write_bytes(b"apk")

    rc = cli.main(["provision", "fake-serial", "--apk", str(apk)])

    assert rc == 2
    err = capsys.readouterr().err
    assert "refusing: has-accounts" in err
    assert "factory reset" in err


def test_provision_main_install_failure_exits_three_with_guidance(
    monkeypatch, tmp_path, capsys
):
    class InstallFails(RunAsAdb):
        def install(self, serial, apk_path):
            return 1, "Failure [INSTALL_FAILED_OLDER_SDK]\n"

    monkeypatch.setattr(cli, "Adb", lambda binary="adb": InstallFails())
    apk = tmp_path / "agent.apk"
    apk.write_bytes(b"apk")

    rc = cli.main(["provision", "fake-serial", "--apk", str(apk)])

    assert rc == 3
    err = capsys.readouterr().err
    assert "install failed:" in err
    assert "INSTALL_FAILED_OLDER_SDK" in err
    assert "adb devices" in err
    assert "minSdk" in err


def test_provision_ownership_failure_exits_three_with_guidance(
    monkeypatch, tmp_path, capsys
):
    class OwnershipFails(RunAsAdb):
        def shell(self, serial, command, timeout=60.0):
            if command.startswith("dpm set-device-owner"):
                self.shell_calls.append(command)
                return "java.lang.IllegalStateException: Not allowed\n"
            return super().shell(serial, command, timeout)

    monkeypatch.setattr(cli, "Adb", lambda binary="adb": OwnershipFails())
    apk = tmp_path / "agent.apk"
    apk.write_bytes(b"apk")

    rc = cli.main(["provision", "fake-serial", "--apk", str(apk)])

    assert rc == 3
    err = capsys.readouterr().err
    assert "dumpsys device_policy" in err
    assert "factory reset" in err


def test_provision_extra_install_failure_exits_three_with_guidance(
    monkeypatch, tmp_path, capsys
):
    class ExtraInstallFails(RunAsAdb):
        def install(self, serial, apk_path):
            if apk_path.endswith("extra.apk"):
                return 1, "Failure [INSTALL_FAILED_INVALID_APK]\n"
            return 0, "Success\n"

    monkeypatch.setattr(cli, "Adb", lambda binary="adb": ExtraInstallFails())
    apk = tmp_path / "agent.apk"
    extra = tmp_path / "extra.apk"
    apk.write_bytes(b"apk")
    extra.write_bytes(b"extra")

    rc = cli.main([
        "provision",
        "fake-serial",
        "--apk",
        str(apk),
        "--also-install",
        str(extra),
    ])

    assert rc == 3
    err = capsys.readouterr().err
    assert f"install of {extra} failed:" in err
    assert "adb install -r" in err


def test_provision_server_url_failure_includes_next_step_guidance(
    monkeypatch, tmp_path, capsys
):
    class Deaf(RunAsAdb):
        def write_as(self, serial, package, remote, data, timeout=300.0):
            return 0, ""

    monkeypatch.setattr(cli, "Adb", lambda binary="adb": Deaf())
    apk = tmp_path / "agent.apk"
    apk.write_bytes(b"apk")

    rc = cli.main([
        "provision",
        "fake-serial",
        "--apk",
        str(apk),
        "--server-url",
        "https://enroll.muster.example",
    ])

    assert rc == 3
    err = capsys.readouterr().err
    assert "the server URL did not land:" in err
    assert "Next:" in err
    assert "adb devices" in err
    assert "debuggable agent build" in err
    assert "enrollment screen" in err


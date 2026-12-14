"""What the agent's manifest must keep saying, whoever edits it next.

Separate from test_provision.py because the manifest is edited for reasons that
have nothing to do with provisioning - an icon, a label, a new activity - and
those are exactly the edits most likely to cost one of the properties below
without anybody connecting the two.
"""
from __future__ import annotations

import re

from pathlib import Path

MANIFEST = (
    Path(__file__).resolve().parents[2]
    / "agent/android/app/src/main/AndroidManifest.xml"
)


def test_the_permission_profile_is_exactly_six():
    """The Play Protect bet, expressed as a test.

    A QR-provisioned Pixel 6a cleared Google's approved-DPC heuristic on
    2026-08-19 with this profile and no others. `provisioning.py` says why that
    is thought to be the reason: reports describe the check behaving like a
    harmful-app heuristic rather than a strict list, and developers clearing it
    by dropping permissions that read as dangerous.

    Nobody can prove which permission would tip it back. That is the point - the
    cost of finding out is a wiped handset that fails with "App blocked to
    protect your device", so a new permission must be a decision somebody argues
    for, not a line that arrives with a feature.
    """
    manifest = MANIFEST.read_text()
    declared = {
        line.split('android:name="')[1].split('"')[0]
        for line in manifest.splitlines()
        if "<uses-permission" in line
    }
    assert declared == {
        "android.permission.RECEIVE_BOOT_COMPLETED",
        "android.permission.SET_WALLPAPER",
        "android.permission.INTERNET",
        # ARGUED FOR ON 2026-08-23, which is what this test asks of a fourth.
        #
        # WHY IT IS NEEDED. JobScheduler refuses a job carrying a connectivity
        # constraint from an app that does not hold this, and it THROWS rather
        # than returning false. `CheckInJob.scheduleCatchUp` sets
        # NETWORK_TYPE_ANY - waiting for a network IS that job's purpose - so
        # without this the catch-up cannot exist. It was written without the
        # permission and threw every time it ran, which on a JobService worker
        # meant a crash loop; a handset showed "Muster keeps stopping" to an
        # operator mid-enrolment.
        #
        # WHY NOT AVOID IT. There is no connectivity-aware recovery without it:
        # a ConnectivityManager callback needs the same permission. The only
        # alternative is deleting the catch-up entirely and letting a device
        # whose router just came back wait out the full quarter-hour interval -
        # which on a bonded uplink is a leg down for fifteen minutes because a
        # fetch failed once.
        #
        # WHY IT IS THOUGHT SAFE FOR THE PLAY PROTECT BET. It is
        # protectionLevel="normal": granted at install, never prompted, and it
        # reveals whether there is a network rather than anything about its
        # contents or the user. It is among the most commonly declared
        # permissions on Android, present in most apps that touch a socket, so a
        # heuristic that scored it as harmful would score most of the store.
        # That is a judgement, not a proof - the docstring above is right that
        # nobody can prove which permission tips it - and the next
        # QR provisioning run is where it gets tested.
        "android.permission.ACCESS_NETWORK_STATE",
        # ARGUED FOR ON 2026-11-05 (muster#195), the fifth and sixth.
        #
        # WHY THEY ARE NEEDED. A relay phone that forgets its network has no
        # way back without a person holding the enrollment QR. WifiSteward puts
        # the network back as Device Owner, and `WifiManager.addNetwork` needs
        # CHANGE_WIFI_STATE; Device Owner exempts the caller from the Android 10
        # deprecation, not from the permission. ACCESS_WIFI_STATE is what
        # `getCallerConfiguredNetworks` needs to ask whether the device still
        # holds the network.
        #
        # WHY NOT AVOID THEM. DevicePolicyManager has no call that adds a wifi
        # network, and a network suggestion needs CHANGE_WIFI_STATE too.
        # ACCESS_WIFI_STATE alone could be dropped by re-adding the network on
        # every check-in, which trades a read for a platform write every
        # quarter-hour.
        #
        # WHY THEY ARE THOUGHT SAFE FOR THE PLAY PROTECT BET. Both are
        # protectionLevel="normal", granted at install and never prompted, and
        # among the most commonly declared permissions on the platform. Neither
        # reveals location or scan results; that needs a location permission,
        # which stays out. A judgement, not a proof, as above: the next QR
        # provisioning run is where it gets tested.
        "android.permission.ACCESS_WIFI_STATE",
        "android.permission.CHANGE_WIFI_STATE",
    }, f"the agent's permission profile changed: {sorted(declared)}"

    # The fourth is on the receiver rather than the application, and it is what
    # stops any app on the device driving the components that own it.
    assert "android.permission.BIND_DEVICE_ADMIN" in manifest


def test_the_agent_can_see_other_apps_without_asking_for_a_permission():
    """The other half of the Play Protect bet, and the one that looks harmless.

    From targetSdk 30 an app cannot enumerate other packages, and being Device
    Owner does not exempt it - `AppsFilterBase.shouldFilterApplication` in AOSP
    has no device owner case at all. The two ways out are QUERY_ALL_PACKAGES,
    which is a fifth permission and would put the test above at risk, and a
    `<queries>` element, which is not a permission.

    Pinned because dropping the block breaks NOTHING VISIBLY. The build stays
    green, the APK installs, and `AppVisibilitySteward` comes up able to see only
    itself - so the allowlist reconciles a device of one application and hides
    nothing, on a handset nobody is holding.
    """
    manifest = MANIFEST.read_text()
    assert manifest.count("<queries>") == 1, "the queries block is the only route"
    block = manifest.split("<queries>", 1)[1].split("</queries>", 1)[0]

    for intent in (
        # The set the allowlist manages: anything with an icon.
        "android.intent.category.LAUNCHER",
        # The home screen and the setup wizard, which must never be hidden and
        # are recognized by what they answer rather than by what they are called.
        "android.intent.category.HOME",
        "android.intent.category.SETUP_WIZARD",
        # Settings, the last local way back into a device.
        "android.settings.SETTINGS",
    ):
        assert intent in block, f"{intent} is not in the queries block"

    # Scoped to what is DECLARED rather than to the whole file: the comment
    # above the block names QUERY_ALL_PACKAGES because rejecting it is the whole
    # reason the block is there, and a test that forbids the words makes the
    # reasoning unwritable.
    declared = "\n".join(
        line for line in manifest.splitlines() if "<uses-permission" in line
    )
    assert "QUERY_ALL_PACKAGES" not in declared, (
        "the permission route was taken after all, which puts the four-permission "
        "profile - and with it the Play Protect result - back in play"
    )


def test_the_provisioning_activities_stay_guarded():
    """Exported, because the system starts them; guarded, because everything
    else can see them too. Dropping the permission would leave the activities
    that decide provisioning mode reachable by any installed app."""
    manifest = MANIFEST.read_text()
    for action in (
        "android.app.action.GET_PROVISIONING_MODE",
        "android.app.action.ADMIN_POLICY_COMPLIANCE",
    ):
        assert action in manifest, f"{action} is not declared"
    # Receiver plus both provisioning activities.
    assert manifest.count("android.permission.BIND_DEVICE_ADMIN") >= 3


def test_res_font_holds_only_font_files():
    """`res/font/` accepts .xml, .ttf, .ttc and .otf AND NOTHING ELSE.

    A README beside the typefaces is the obvious, wrong instinct - it is where
    a reader would look for the license - and it fails the whole build at
    `mergeDebugResources` with "The file name must end with .xml, .ttf, .ttc or
    .otf". That is a resource-merger rule, so no unit test on this repo's
    Python side would ever have caught it; it cost a red CI run to find. The
    note and the OFL text live in `agent/android/fonts/` instead.
    """
    font_dir = MANIFEST.parent / "res/font"
    if not font_dir.is_dir():
        return
    allowed = {".xml", ".ttf", ".ttc", ".otf"}
    intruders = [
        f.name for f in sorted(font_dir.iterdir()) if f.suffix.lower() not in allowed
    ]
    assert not intruders, (
        f"res/font/ may only hold {sorted(allowed)}; found {intruders}. "
        "Android's resource merger fails the build on anything else - put "
        "notes and licenses in agent/android/fonts/ instead."
    )


def test_the_launcher_icon_is_declared():
    """An app with no icon gets a gray Android silhouette, which on a Device
    Owner is the only thing a person sees representing whatever owns their
    phone."""
    manifest = MANIFEST.read_text()
    assert 'android:icon="@mipmap/ic_launcher"' in manifest
    assert 'android:roundIcon="@mipmap/ic_launcher_round"' in manifest

    # THIS ASKED FOR `ic_launcher.png` IN EVERY BUCKET UNTIL 2026-09-02, and
    # that assertion had stopped meaning anything. A legacy launcher raster is
    # read only below API 26; this module is minSdk 29 (app/build.gradle.kts),
    # so every device it can install on resolves `@mipmap/ic_launcher` to the
    # adaptive XML and never opens the PNG. Keeping the check would have pinned
    # a file nothing reads while saying nothing about whether an icon actually
    # appears - so the rule is now the resolution path itself: every drawable
    # the adaptive icon names must exist at every density it claims.
    res = MANIFEST.parent / "res"
    densities = ("mdpi", "hdpi", "xhdpi", "xxhdpi", "xxxhdpi")

    for name in ("ic_launcher", "ic_launcher_round"):
        adaptive = res / f"mipmap-anydpi-v26/{name}.xml"
        assert adaptive.is_file(), f"{name} has no adaptive icon"
        body = adaptive.read_text()
        for layer in ("background", "foreground", "monochrome"):
            assert f"<{layer}" in body, f"{name} declares no {layer} layer"

        for ref in re.findall(r'@mipmap/([a-z_0-9]+)', body):
            for density in densities:
                got = res / f"mipmap-{density}/{ref}.png"
                assert got.is_file(), f"{name} -> {ref} missing at {density}"

        for ref in re.findall(r'@color/([a-z_0-9]+)', body):
            defined = any(
                ref in values.read_text() for values in res.glob("values/*.xml")
            )
            assert defined, f"{name} -> @color/{ref} is not defined"


def test_a_self_update_runs_the_plan_straight_away():
    """install-self ends the agent's own process, so something must start the
    plan on the new build. BOOT_COMPLETED will not come round until the next
    reboot and the interrupted periodic job was measured at over thirty minutes
    late, twice. MY_PACKAGE_REPLACED arrives the moment the update lands."""
    manifest = MANIFEST.read_text()
    receiver = manifest.split('android:name=".BootReceiver"', 1)[1].split("</receiver>", 1)[0]
    for action in (
        "android.intent.action.BOOT_COMPLETED",
        "android.intent.action.LOCKED_BOOT_COMPLETED",
        "android.intent.action.MY_PACKAGE_REPLACED",
    ):
        assert f'<action android:name="{action}" />' in receiver, action


def test_the_call_screening_service_is_declared_and_guarded():
    """`block-incoming` is enforced by a CallScreeningService, and the platform
    only lets an app take the call-screening role if it declares one.

    Dropping the declaration breaks nothing visibly: the build stays green and
    the role request is refused, so the status screen reports incoming calls
    as not blocked on a handset that still rings. Guarded by
    BIND_SCREENING_SERVICE, which only telecom holds, so no other app can bind
    it and ask it to reject a call. That is a protection on the component, not
    a `<uses-permission>`, so the four-permission profile above is unchanged.
    """
    manifest = MANIFEST.read_text()
    service = re.search(
        r'<service\s+android:name="\.IncomingCallScreen".*?</service>',
        manifest,
        re.DOTALL,
    )
    assert service, "IncomingCallScreen is not declared as a service"
    block = service.group(0)
    assert 'android:permission="android.permission.BIND_SCREENING_SERVICE"' in block
    assert '<action android:name="android.telecom.CallScreeningService" />' in block


def test_direct_boot_components_run_while_locked():
    """CheckInJob and InstallReport must run before first unlock so an
    unattended locked appliance keeps syncing policy and recording install
    verdicts after a reboot."""
    manifest = MANIFEST.read_text()
    check_in = re.search(
        r'<service\b[^>]*android:name="\.CheckInJob"[^>]*>',
        manifest,
        re.DOTALL,
    )
    assert check_in, "CheckInJob is not declared as a service"
    assert 'android:directBootAware="true"' in check_in.group(0)

    install_report = re.search(
        r'<receiver\b[^>]*android:name="\.InstallReport"[^>]*>',
        manifest,
        re.DOTALL,
    )
    assert install_report, "InstallReport is not declared as a receiver"
    assert 'android:directBootAware="true"' in install_report.group(0)
    assert 'android:exported="false"' in install_report.group(0)


def test_ci_reads_every_declared_permission_back_from_the_apk():
    """A permission dropped by a manifest merge builds green, so the workflow
    reads each one out of the packaged APK. A list shorter than the manifest
    leaves the missing ones unguarded.
    """
    declared = set(
        re.findall(r'<uses-permission\s+android:name="([^"]+)"', MANIFEST.read_text())
    )
    workflow = (
        MANIFEST.parents[5] / ".github/workflows/check.agent-android.yml"
    ).read_text()
    step = workflow.split("- name: Prove the permissions the agent needs are declared", 1)[1]
    wanted = step.split("for want in", 1)[1].split(" do", 1)[0]
    assert set(re.findall(r"android\.permission\.[A-Z_]+", wanted)) == declared

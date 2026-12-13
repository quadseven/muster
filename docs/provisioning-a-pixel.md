# Provisioning a Pixel, start to finish

Written 2026-08-18 for the first real run, when the cable was the only way in.
**Rewritten 2026-08-19**, the day a phone provisioned by QR instead. Follow one
route in order; every step here exists because skipping it costs a factory
reset.

Read [android-constraints.md](android-constraints.md) first if you have not.
For controller selection and recovery, see
[company-owned Android enrollment and recovery](company-owned-android.md).
The short version is that there are now two routes:

    Route A   QR, six taps, no cable       measured working once, 2026-08-19
    Route B   adb, one cable per device    older, slower, and the fallback

**Take A, keep B.** The gate Route A clears is a Play Protect heuristic that
said yes on one device on one day; if it says no, the phone in your hand has
already been wiped and Route B is how it gets provisioned anyway.

## What this gets you, and what it does not

**Does:** the phone leaves whatever MDM owns it, comes up owned by
`app.muster.agent`, keeps the stock Pixel launcher, and can have applications
sideloaded onto it that nothing will delete. That last part is the whole point -
a device provisioned this way is not enrolled in managed Google Play, so there
is no enterprise app set for Play to reconcile against.

**Also does, as of 2026-08-19:** reconciles user restrictions at boot from a
file on the device, and carries an enrollment screen that presents a CSR and a
pairing code and shows the key fingerprint to compare against the console.
`no_safe_boot` and `no_config_date_time` were read back in force off
<device-serial> the same day. `policy.md` is the vocabulary and the two names
that can strand a device.

**Also does, written 2026-08-19 and NOT measured on a handset:** hides every
application that is not in a `visible-apps` allowlist, so the stock launcher
stops being a consumer launcher. Settings, the launcher, the setup wizard and
muster itself are refused. Step B4c, and `policy.md` for the whole thing.

**Retired, muster#90:** `muster restrictions` and `muster wallpaper`. They used to
stage a file in `/data/local/tmp` and copy it into the agent's files directory,
which cannot work - that directory is `0700` and owned by the app's uid, not
world-traversable as the code assumed (measured on the same phone; #20 has the
evidence). The `run-as` rewrite that followed cannot work on the release-signed
agent either, and the control plane already delivers both. Restrictions and
wallpaper now reach a device only by fetch; steps B4a and B4b say how.

## Before you start, either route

The first tests used a debug-signed APK. The build can now produce a debug or
release APK. Check the signer against the approved release certificate before
provisioning a company handset. An update must use the installed agent's
signing key. Replacing a debug-signed Device Owner with the release-signed
agent requires a reset and reprovisioning in this procedure.

Have ready:

- the phone, and the ability to unenroll it from whatever owns it
- for Route A: browser OIDC administrator sign-in to the console
  ([administrator-sign-in.md](administrator-sign-in.md); `MUSTER_OIDC_*` and
  `MUSTER_ADMIN_SUBJECTS` must be configured), and the control plane reachable
  from wherever the phone will sit
- for Route B: a cable and the signer-verified APK from a successful
  `agent - android` build, published as `muster-agent-apk`
- any optional third-party APKs you want sideloaded alongside the Muster agent
  (not required for provisioning)

> **Reference household example (zippie):** If you are provisioning a phone as
> a relay node ("leg") for the maintainer's companion app (`zippie`), also have
> the `zippie` companion APK ready.

## 1. Free the device from its current owner

Both routes need the same wiped, unmanaged device, so this step is shared. If
the phone is currently managed by an MDM that blocks local factory resets (for
example via `userRestriction_no_factory_reset`, which hides the reset option in
**Settings**), trigger the wipe or unenroll command from that MDM's console
instead.

> **Reference household example (operator handsets):** In the maintainer's
> fleet, the new Pixel was managed by a commercial MDM with
> `userRestriction_no_factory_reset` set (unenrollable from its free-tier
> console), while the older Pixel was managed by an open-source MDM and carried
> live household traffic so it was left untouched during initial bring-up.

## Route A: the QR, no cable

### A1. Mint the provisioning QR

**From the console, which is where this belongs.** Sign in, open
**Provisioning**, and press *Show the QR*. It is drawn as large as the panel
allows, with a *Full screen* view for the moment somebody is holding a phone up
to the monitor, and what it commits to is printed beside it: the download URL,
the signing-certificate checksum and the server address the device will enroll
against. The console checks that checksum against `/agent.json` before it draws
anything, and refuses to draw a QR when they disagree - a QR whose checksum does
not describe the download is a phone that fails mid-setup, after it has already
been wiped.

Wi-Fi is opt-in there, behind a disclosure that says what it does: **the network
password goes into the QR in clear text**, and the QR goes on a screen. Leave it
closed and join a network by hand in the setup wizard if the room is not yours.

Administrator access is browser-only OIDC ([administrator-sign-in.md](administrator-sign-in.md)),
so there is no shell token or unauthenticated CLI command to mint a provisioning
QR: always mint it from a signed-in browser session in the console's
**Provisioning** panel. Wi-Fi credentials are never accepted in a query string
(a query string lands in access logs, proxies, and browser history), and a
pairing code minted into the QR never appears in a URL, response body, or log.

**Admin-only for two reasons.** This payload can carry the Wi-Fi password in
clear text, and by default it carries a self-vouched scanned pairing code.

What the QR carries, none of which anybody types on the phone:

    the admin component     app.muster.agent/.MusterDeviceAdminReceiver
    where to download       <base URL>/agent.apk
    a checksum              SHA-256 of the SIGNING CERTIFICATE, not the APK
    muster.server_url       the control plane's own base URL
    muster.pairing_code     a scanned pairing code, unless hands_free=false

**The code makes this QR perishable, and it expires in 10 minutes (600 seconds).**
Everything else in the payload is stable for the life of the signing key. That
600-second window covers the measured 332-second Pixel 6a provisioning run with
headroom while keeping physical exposure to minutes. Draw the QR when the phone
is in your hand, not before. The console counts the seconds down beside the image
and says plainly when it has run out. A device that scans an expired QR still
provisions - it just comes up waiting to be enrolled by hand, which is A4b below.

**Do not print a QR that carries a code.** Use the `hands_free=false` option in
the console for anything kept, printed or pasted into a runbook: the payload is
then stable and carries no pairing code, and the device is enrolled by hand
afterwards.

**Read CONTEXT.md on what the code in the QR costs.** On the scanned path,
minting the QR *is* the vouch: the code is 192 bits (not six digits) and
self-vouched, so there is no second console approval step. Somebody who
photographs this QR off your monitor within the 10-minute (600-second) window
can provision and enroll a device of their own against it, and you will not be
able to tell.

**The server address rides in the QR, and this is what makes Route A a route.**
It travels in the admin extras bundle, the agent's policy-compliance activity
reads it during setup and writes it into device-protected storage, and the
enrollment screen reads it from there afterwards. On <device-serial> that file
was written at 11:25, during provisioning, with no cable attached. There is no
adb step to give a device its server address.

The certificate checksum rather than the APK checksum is deliberate and is
`server/muster/provisioning.py`'s longest comment: the certificate one is stable
for the life of the signing key, so one printed QR keeps working across agent
releases.

### A2. Bring it to the welcome screen and stop there

Factory reset it (step 1 above), let it boot, and **do not start setup**. The
six-tap flow lives on the very first welcome screen; going past it, and
especially adding a Google account, means another reset.

### A3. Six taps, scan, walk away

Tap the same spot on the welcome screen six times. That opens a scanner. Scan
the QR from A1.

The device joins wifi if the QR carried it, downloads the agent from
`/agent.apk`, checks it against the certificate checksum, installs it, asks it
which provisioning mode to use, hands it the admin extras, and finishes setup
owned by muster.

**Watch it from the control plane, not from the phone.**
`custom.muster.agent.apk.served` and the `agent APK served` event are the only
signal a provisioning attempt began; the handset says nothing useful. If that
counter never moves while somebody is holding a wiped phone, the problem is the
QR, the network or DNS - not the agent. `observability.md` has the rest.

Two failures look similar and are not:

    "App blocked to protect your device"    Play Protect refused the DPC
                                            (Device Policy Controller)
    "Something went wrong / contact your    the agent failed to answer a
     IT admin", then a Reset button          provisioning intent

The first is the gate in `android-constraints.md`; fall back to Route B. The
second is ours, was fixed on 2026-08-19, and should not come back - a test
asserts the manifest declares both activities.

### A4. Automatic enrollment (self-vouched scanned QR)

Scanned QR pairing codes are **self-vouched** (`Shape.SCANNED.self_vouching`):
minting the QR from your authenticated browser session *is* the administrator's
vouch (`CONTEXT.md`). There is no second console approval step.

While setup is finishing, the agent presents its CSR with the scanned pairing
code from the QR. Because the code is self-vouched, the server issues the client
certificate immediately instead of queuing a pending request for manual console
vouching, and the agent collects its certificate on its first poll and finishes
setup enrolled in the kith.

The 10-minute (600-second) scanned pairing code window covers the measured
332-second Pixel 6a provisioning run with headroom. If the QR code expires
before the device presents itself, or if the QR was minted with
`hands_free=false`, the device still finishes provisioning and falls back to
manual enrollment in A4b below.

### A4b. Enroll it by hand, if it did not present itself

This is also the path for a device provisioned from a `hands_free=false` QR or
a scanned QR whose 10-minute (600-second) pairing code expired before the device
presented itself.
If a lapsed device retains its old certificate, the enrollment form can refuse.
See [Muster handset recovery](company-owned-android.md#recover-a-muster-handset).

Open the muster agent on the phone, mint a pairing code on the console, type the
six digits, and **vouch by comparing the key fingerprint on both screens**. The
fingerprint is the point of that screen; the pairing code only proves somebody
intended this enrollment to happen.

The agent already knows where to send it, because A1 put the address in the QR.

If a device will not enroll and you have adb on it, the two files provisioning
left behind are in the agent's device-protected files directory:

    pairing-code      the code out of the QR, deleted once used or refused
    enroll-request    the id of a request already lodged with muster

### A4c. Grant the battery exemption if app configuration uses wake

Once the wake target app is installed, exempt it from battery optimization
before relying on its `wake` directive to start a foreground service. Grant it
in Android's battery settings and verify the exemption is active. With wireless
adb available, the shell route is:

```sh
adb shell dumpsys deviceidle whitelist +<package>
```

Repeat for each wake target package. The provisioning QR cannot grant this
exemption, so a wake configuration requires this operator step after the scan.

### A5. Check it, later, over adb

On the Muster status screen, the Screen lock credential row shows whether
Android confirms a PIN, pattern, or password for the agent's user. If the
status is unknown or unconfirmed, check Android Settings. Verify the
automatic lock timeout separately. The observation stays on the handset.
[Android's secure lock screen API](https://developer.android.com/reference/android/app/KeyguardManager#isDeviceSecure())

Verification still goes over adb - wireless is fine, it does not need the cable
Route A avoided. Enable developer options and wireless debugging on the phone,
then:

```sh
cd server
uv run --group dev python -m muster.cli verify <serial> --package <app.package.name>
```

Omit `--package <app.package.name>` if you only want to verify the Muster agent
itself. This is a check and not a provisioning step. It reports the owner and
the version of each package **as the device reports them**, and exits non-zero
if the phone is not what it should be. Run it a week later, after a reboot,
after somebody else has touched it.

## Route B: the cable

Slower, and still the fallback. Steps 1 (above) then 2 through 6 here.

### B2. Bring it up WITHOUT signing in

This is the step that quietly ruins provisioning. `dpm set-device-owner` refuses
on a device that has any account on it, and completing setup wizard while signed
in is enough to do it.

- skip Wi-Fi if it offers to, or join but **do not add a Google account**
- skip restore, skip everything optional
- enable Developer options, then USB debugging
- plug in and accept the debugging prompt on the screen

### B3. Ask before you act

```sh
cd server
uv run --group dev python -m muster.cli preflight <serial>
```

It answers `ready`, or refuses and says why. The refusals are the point:
`has-accounts` means go back to step B2, `already-owned` means step 1 did not
finish, `unauthorized` means the prompt on the phone is still waiting.

Do not skip this and do not add a flag to skip it. The failure it prevents costs
another factory reset.

### B4. Provision

```sh
uv run --group dev python -m muster.cli provision <serial> \
    --apk /path/to/agent.apk \
    --server-url https://muster.example.invalid
```

If you also want to sideload and verify an optional companion app during the
same cable run, add `--also-install /path/to/extra-app.apk --package <app.package.name>`.

> **Reference household example (zippie):** To sideload and verify the
> maintainer's companion app at the same time, pass
> `--also-install /path/to/zippie-companion.apk --package app.zippie.companion`.

This preflights again, installs the agent, takes ownership, installs anything
named by `--also-install` while the cable is still attached, and then **reads the
device back** and asserts what it found. `dpm` prints failures on stdout, so its
output is not a verdict; the device's own policy state is.

Exit codes: `0` provisioned and verified, `2` refused before touching anything,
`3` tried and the device did not end up as expected.

The `--server-url` is written to the device rather than compiled in, because a
hostname baked into a Device Owner APK cannot change without a release and a
release there eventually costs a factory reset. Route A gets the same value out
of the QR instead; this flag is how a cable-provisioned device gets it. Omit it
until there is a server to point at; the agent then simply has nowhere to
enroll.

### B4a. Wallpaper, if you want one

Published through the control plane, not pushed over the cable:

```sh
uv run --group dev python -m muster.cli asset ~/some.png
```

That prints the image's SHA-256 digest and the policy stanza that names it.
Upload the bytes with `PUT /v1/assets/{name}` from an administrator session,
write the stanza into the `muster-policy` Secret as `kith.wallpaper` (the
`kith.` prefix scopes a policy to every enrolled device in the kith; use
`<key_id>.wallpaper` for one device), and the agent fetches the policy and the
image over `POST /v1/device/config` once it has enrolled. It applies the image
once, keyed on that digest.

The server URL goes into the agent's DEVICE-PROTECTED files directory -
`/data/user_de/0/...`, not the `/data/user/0/...` one - because the agent reads
it before first unlock. Pushing to the wrong one succeeds, leaves the file
genuinely on disk, and the agent never sees it.

**The server URL and the cable commands below are written through the app, with
`run-as`, and that has an expiry date on it.** The agent's directory is
`drwx------` owned by the app's uid, so `adb push` and a `cp` from
`/data/local/tmp` cannot reach it - measured on <device-serial>, 2026-08-19.
`run-as` can reach it, but only while the agent is debug-signed: after the
signing ceremony it refuses with `package not debuggable` and the file-push
commands stop working. They fail loudly rather than silently. Enrolled release
builds fetch policy and wallpaper assets over their own authenticated device
channel; the cable commands remain a debug-build bootstrap route.

`muster wallpaper` was retired in muster#90; running it exits 2 and names the
route above.

### B4b. Restrictions, if this is an appliance

Also published through the control plane: write the restrictions file into the
`muster-policy` Secret as `kith.restrictions` (the `kith.` prefix applies the
restrictions to every enrolled device in the kith; use `<key_id>.restrictions`
for one device), and the agent fetches it over `POST /v1/device/config` once it
has enrolled. `muster restrictions` was retired in #90; running it exits 2
and names that route.

One `DISALLOW_*` name per line. The agent reconciles at the next boot and names
anything it refuses in `adb logcat -s muster` - an unrecognized name is refused
rather than skipped, so a typo cannot leave a device unrestricted while a file
on it says otherwise.

Two names can strand a device and each needs `accept-stranding` spelled out on
the line. One of them, `DISALLOW_DEBUGGING_FEATURES`, would remove the adb
access that step B5 below depends on. `policy.md` has the full list and the
reasoning.

### B4c. Which applications stay on the launcher

For release builds, publish the allowlist through the control plane: write it
into the `muster-policy` Secret as `kith.visible-apps` (or `<key_id>.visible-apps`
or `<role>.visible-apps`), and the enrolled agent fetches it over
`POST /v1/device/config` at every boot and check-in (`policy.md`).

For **debug-only** builds (before release signing, while `run-as` is still
allowed on the debuggable APK), you can push the same file over the cable:

```sh
uv run --group dev python -m muster.cli visible-apps <serial> --file ./kitchen.visible-apps
```

On a release-signed build this cable command fails loudly (`package not
debuggable`), so use `POST /v1/device/config` above instead.

One package name per line, and everything else with an icon is hidden -
`setApplicationHidden`, so the package stays on the device and putting the name
back brings the icon back. A phone that has been through B4 alone still shows
Play Store, Gmail, Drive and Photos, which is not what an appliance is.

Settings, the launcher, the setup wizard and muster itself are never hidden
whatever the file says, and the agent names each one it kept in `adb logcat -s
muster` along with what hiding it would have cost. `policy.md` has the whole
thing, including why there is no `accept-stranding` equivalent here.

**Neither half is proven on hardware.** The reconcile has never run on a phone
and nobody has looked at a launcher, which is the only place it can be
confirmed - unlike B4b, where the restrictions themselves were read back in
force off a handset.

### B4d. Configuring an app on the device

For release builds, publish the managed configuration through the control plane:
write it into the `muster-policy` Secret at per-device (`<key_id>.app-config`)
or per-role (`<role>.app-config`) scope - `app-config` is never served under the
shared `kith` scope because it carries credentials - and the enrolled agent
fetches it over `POST /v1/device/config` at every boot and check-in (`policy.md`).

For **debug-only** builds (before release signing, while `run-as` is still
allowed on the debuggable APK), you can push the same file over the cable:

```sh
uv run --group dev python -m muster.cli app-config <serial> --file ./kitchen.appconfig
```

On a release-signed build this cable command fails loudly (`package not
debuggable`), so use `POST /v1/device/config` above instead.

This is what turns an installed app into a contributing one: it pushes the
credential a person would otherwise have to type into the phone, and grants the
runtime permissions the app needs.

    set       <app.package.name> serverHost     192.0.2.11
    set       <app.package.name> writeToken     <the write token>
    set-bool  <app.package.name> autoStart      true
    grant     <app.package.name> android.permission.POST_NOTIFICATIONS

> **Reference household example (zippie):** For the maintainer's `zippie`
> companion app, the keys look like:
>
>     set       app.zippie.companion homeHost       192.0.2.11
>     set       app.zippie.companion announceToken  <the write token>
>     set-bool  app.zippie.companion autoStartRelay true
>     grant     app.zippie.companion android.permission.POST_NOTIFICATIONS

`policy.md` has the format, the merge rule the receiving app imposes, and why a
blank value is refused rather than pushed.

**Required when `app-config` contains a `wake` directive:** follow step A4c
for each wake target package after installing it. The agent reports a concern
when `PowerManager.isIgnoringBatteryOptimizations` returns false. A Device
Owner cannot grant the exemption through a public policy API; the `grant`
directive cannot perform this step.

**The `grant` line above is for Android 13 or later.** `POST_NOTIFICATIONS` does
not exist below API 33, so on an older handset the agent reports it as not
granted at every boot, in a line that reads like a real failure.

**The file holds credentials.** Nothing prints it, and the device is not quoted
verbatim when a write fails - a pty answers a write by echoing the payload back.
Keep the file itself somewhere a repository is not.

**Unproven on hardware.** Written 2026-08-19 with no device attached. What
settles it is the configured app appearing where it is supposed to appear, not
this command exiting 0.

### B5. Charge cap

Not something any Device Owner can do - Android allowlists which secure settings
a DPC may write and charging optimization is not among them. It stays an adb
step, which is free here because the cable is still attached:

```sh
adb shell settings put secure charge_optimization_mode 1
```

On a Route A device this is the one thing that still needs somebody to go and
enable wireless debugging.

### B6. Check it again later

```sh
uv run --group dev python -m muster.cli verify <serial> --package <app.package.name>
```

Omit `--package <app.package.name>` if you only want to verify the Muster agent
itself. Run this whenever you want the truth about a device - a week later,
after a reboot, after somebody else has touched it. It reports the owner and the
version of each package as the DEVICE reports them, and exits non-zero if the
phone is not what it should be.

## Reaching a phone that is not on this network

If the phones live on a router's LAN that is not directly routable (a travel
router on a Tailscale-reachable network, for example), forward through it:

```sh
ssh -f -N -L 5556:<phone-lan-ip>:<wireless-debug-port> root@<router-tailnet-ip>
adb connect 127.0.0.1:5556
```

The serial is then `127.0.0.1:5556`. The port on the phone changes every time
wireless debugging is restarted, so read it off the phone rather than trusting
this file.

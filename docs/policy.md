# What muster makes a device do, and what it cannot

Written 2026-08-19. Policy here is three things a Device Owner controls:

- **user restrictions** - the `DISALLOW_*` surface, which is what the device
  itself may do. Deliberately not `setSecureSetting`, which Android has narrowed
  to a handful of keys across releases; restrictions are the part that has
  stayed.
- **managed application configuration** - what an app on the device is
  configured with, and which runtime permissions it holds. See
  [below](#configuring-an-app-on-the-device); it is the difference between
  owning a phone and managing one.
- **which applications a person can see and launch** - the allowlist at the end,
  under "Which applications the device shows".

Restrictions come first below, then app configuration, then the allowlist. How
any of it reaches a device is ["How policy reaches a
device"](#how-policy-reaches-a-device), near the end.

Read `android-constraints.md` first if you have not. It explains why this agent
is a Device Owner at all, by which of the two routes - QR since 2026-08-19, or
adb - and it is where the device-measured findings quoted below come from.

## Where the restrictions live

A plain text file in the agent's device-protected files directory, beside the
wallpaper and the server URL:

    /data/user_de/0/app.muster.agent/files/restrictions

One name per line, `#` starts a comment, blank lines ignored:

    # kitchen display - it is an appliance, not a phone
    DISALLOW_SET_WALLPAPER
    DISALLOW_UNINSTALL_APPS
    DISALLOW_SAFE_BOOT

It reaches the device from the control plane and nowhere else: put it in the
`muster-policy` Secret as `kith.restrictions` (every device) or
`<key_id>.restrictions` (one device), and the agent fetches it over
`POST /v1/device/config` with its own identity - see ["How policy reaches a
device"](#how-policy-reaches-a-device).

**There is no cable command for it any more.** `muster restrictions` wrote the
same file through `run-as`, which the release-signed agent refuses, and on an
enrolled device it was a second writer for the reconciler to fight. It was
retired in muster#90; running it now exits 2 with one line naming the route
above.

**It is a file and not a build for the same reason the wallpaper is.** This app
is Device Owner, so anything baked into the APK can only be changed by a
release, and a release eventually costs a factory reset when the signing key
moves.

## When it takes effect, and how to see what happened

At the next boot. The agent reconciles at `BOOT_COMPLETED` and
`LOCKED_BOOT_COMPLETED`, which is why the file lives in device-protected
storage - an appliance on a charger in a cupboard may not be unlocked for days.

Anything the agent will not act on is named in the log:

```sh
adb logcat -s muster
```

That is not a nicety. A restriction name that muster does not recognize is
**refused rather than skipped**, because a silently ignored line leaves a device
with no restriction and a config file on it that reads as though it has one.

## Erasing a device, and how long that takes

An administrator can tell a device to erase itself:

    POST /v1/kith/{key_id}/wipe   {"wipe": true}

**Order matters and the API enforces it.** Revoking a device stops muster
answering it at all, which also removes the channel a wipe would travel down.
So wipe is a separate state that is deliberately still served: mark the device
wipe-pending and let it collect the instruction; its acknowledgement revokes it.
A revocation queued after the erase cancels it, so the erase never arrives.
Queueing an erase on a device already revoked lifts the revocation first.
`DECISIONS.md` D29 has the full argument.

It is reversible - `{"wipe": false}` calls it off - because an administrator can
name the wrong `key_id` and the alternative to a way back is a factory reset
nobody intended. Calling it off restores the standing the device held before
the erase was queued. Queueing an erase on a revoked device lifts the revocation
so the instruction can travel; calling that erase off revokes the device again,
at its original time. Calling an erase off never readmits a device.

**HOW LONG IT TAKES, STATED HONESTLY, because the number is the whole value of
the feature:**

    powered, networked, awake     <= 15 minutes (the check-in floor)
    doze or a rare standby bucket hours
    no network                    until it returns - unbounded
    powered off                   until it boots - unbounded

**The worst case is unbounded**, which is the same sentence `CONTEXT.md` uses to
justify lapse. Read that before relying on this:

- Against a holder who is careless, or does not know the device is managed, and
  against decommissioning a device you have in your hand - this works, and
  fifteen minutes is genuinely fast.
- Against somebody competent it does nothing. They put the handset in airplane
  mode, or pull the SIM, before anybody acts, and the wipe never lands.

Reaching a device that has gone dark requires the device to enforce a deadline
on itself with no network, which is a different and considerably more dangerous
mechanism - a phone whose router breaks for long enough would erase itself.

## Rebooting a device, and what it is not for

An administrator can ask a device to restart itself, the same two-step shape
as wipe:

    POST /v1/kith/{key_id}/reboot   {"reboot": true}

It fills the gap between "do nothing" and "erase it" - a device that is stuck
without having crashed outright had no lever between those two before this.

**READ THIS BEFORE REACHING FOR IT, because getting the case wrong can make
things worse rather than better.** Reboot fixes a crash loop or corrupted
state. It does NOT obviously fix a foreground service Android killed for
being backgrounded - "the app went quiet" is usually that shape, not a crash
- and a phone with a lock screen may come back up unable to do anything that
needs an unlocked keyguard. `CheckInSchedulePolicy.kt`'s own history is a
phone that rebooted and could not announce itself again until someone
physically unlocked it - the console write token is deliberately not cached
before first unlock. Reaching for reboot on a service that merely went quiet
can turn a recoverable state into one that needs a physical tap anyway. Try
again, or wait for the fifteen-minute check-in to re-deliver configuration to
the live process, before rebooting.

**One deliberate difference from wipe: arming a reboot on a revoked device is
refused, not served.** `{"wipe": true}` clears `revoked_at` because wipe
supersedes revocation - erasing is the stronger action, so readmitting to
deliver it is correct (D29, above). A reboot is the opposite: far weaker than
revocation, and silently readmitting a device an administrator revoked on
purpose, just to reboot it, would be a dangerous surprise instead of a
convenience. `{"reboot": false}` (calling an undelivered instruction off) is
never refused this way - cancelling never touches `revoked_at` either
direction, so there is nothing to guard against.

## An absent restrictions file and an empty one mean different things

    no file        nothing has been configured; the device is left as it is
    empty file     no restrictions; anything muster set is withdrawn

Collapsing those two would make a first boot on an unconfigured device
indistinguishable from a deliberate instruction to unlock everything.

Reconciling goes **both ways**. A name deleted from the file comes off the
device at the next boot. Policy that only ever adds is a ratchet, and the only
way to undo a ratchet on a Device Owner is a factory reset.

## What muster manages

Only these are ever **cleared** by muster. A restriction set by something else is
left exactly as it is - muster is not necessarily the only admin that ever
touched this device, and a reconciler that withdraws what it does not recognize
is one that quietly undoes somebody else's decision.

| Name | What it is for |
|---|---|
| `DISALLOW_SET_WALLPAPER` | the appliance keeps the picture it was given |
| `DISALLOW_UNINSTALL_APPS` | zippie cannot be removed from Settings |
| `DISALLOW_APPS_CONTROL` | nor force-stopped, nor its data cleared |
| `DISALLOW_INSTALL_UNKNOWN_SOURCES` | nothing sideloads onto an appliance |
| `DISALLOW_SAFE_BOOT` | safe mode starts the device with admins disabled |
| `DISALLOW_ADD_USER` | a second user is a second place policy does not apply |
| `DISALLOW_CONFIG_DATE_TIME` | the clock is load-bearing; see below |
| `DISALLOW_OUTGOING_CALLS` | a data-only appliance does not dial out (muster#43) |
| `DISALLOW_SMS` | nor send or receive text (muster#43) |

**The clock one is not housekeeping.** The agent decides whether to renew its
certificate by comparing now against its own certificate's dates, and
`IdentityLifecycle` is tested against exactly the state a wrong clock produces.
A device whose time can be moved by hand can be talked out of renewing, or into
believing it has already lapsed.

## The ceiling on calls, texts and alerts

This was learned the expensive way: the operator asked for calls and voicemail
to stop on a data-only appliance, muster was the obvious lever to reach for,
and it was the wrong one.

**`DISALLOW_OUTGOING_CALLS` and `DISALLOW_SMS` stop origination, not
receipt.** A device carrying both can still be called, and voicemail still
gets recorded - AOSP has no user restriction that refuses an INCOMING call,
and voicemail is a service the CARRIER'S network provides, not anything
running on the handset. No restriction is a lever for either. Incoming calls
have one other route on the handset, the call screener behind `block-incoming`
in [the telephony file](#the-telephony-file); voicemail has none. Combining
`DISALLOW_OUTGOING_CALLS` in `restrictions` with `block-incoming` in
`telephony` is safe: outgoing-call blocking is the union of
`DISALLOW_OUTGOING_CALLS` and `block-outgoing`, so `no_outgoing_calls` stays
active whenever either file asks for it and is cleared only when neither file
does and any present sibling file is readable (if a sibling file exists on disk
but cannot be read, the steward fails closed and keeps the key active). What
actually stops voicemail, and the calls the screener is never shown, is one of:

- dropping voice from the line entirely at the carrier, for a data-only SIM
- deactivating conditional call forwarding on the handset itself (the
  `##004#` MMI code, or the carrier dial-in equivalent), which is what
  routes an unanswered call to voicemail in the first place

Both are outside muster's reach by design: the first is a carrier account
action, the second is a per-device dialer setting with no `DISALLOW_*`
equivalent muster could set even if it wanted to.

**`DISALLOW_CONFIG_CELL_BROADCASTS` is a trap for the same reason, in the
opposite direction.** It restricts CONFIGURING emergency alerts, not
alerts themselves - so setting it FREEZES whichever state they are
currently in, including ON, and removes the Settings toggle that would have
turned them off. It is useful only AFTER alerts have already been turned off
by hand on the device; set first, it locks them on rather than silencing
them.

## The wifi file (muster#195)

`<key_id>.wifi` names the network one device must be able to join, so a handset
that forgot it can rejoin at its next check-in without a person holding the
enrollment QR:

    ssid relay-net
    security WPA
    passphrase <the network passphrase>

`security` is `WPA` (the default), `WEP` or `NONE`, the same words the
provisioning QR carries, and `passphrase` is required unless it is `NONE`.

**Device scope only.** It holds a passphrase, so `kith.wifi` and `role-*.wifi`
are refused: never served, and a log line names the file (never its content).
A device file that does not parse is likewise not served, with a log line saying
why; the rest of that device's configuration is unaffected. This includes a file
that cannot be read, is not valid UTF-8, or exceeds the 1 MiB policy file limit.
Wifi is the one managed file where an unreadable file is treated as unparsable
rather than failing the whole config with a 503 (every other managed file
keeps that rule). Neither the log nor a metric ever carries the passphrase.

**On the device.** `WifiSteward` adds or updates the network as Device Owner
when the file is served, and changes nothing when the file is identical to the
one last applied and the device still holds the network. A device that forgot
the network gets it back at its next check-in. An absent file leaves every
network alone; muster never removes one. The configuration report names the
SSID and security type and never the passphrase. Whether a handset rejoins is
the live check on the issue.

## The private-dns file (muster#262)

`private-dns` names the DNS-over-TLS provider a device resolves through, with no
provider app on the handset. It holds one instruction:

    host dns.provider.example

or `off`. `#` starts a comment and blank lines are ignored.

**Any scope.** A hostname is not a credential, so `kith.private-dns`,
`role-<name>.private-dns` and `<key_id>.private-dns` are all served, and the
nearest one wins, as for telephony. The server does not parse it; the agent
owns the vocabulary.

**On the device.** `PrivateDnsSteward` runs right after wifi. With `host`, it
sets Private DNS to that provider hostname as Device Owner and adds
`DISALLOW_CONFIG_PRIVATE_DNS`, so the setting is locked in Settings. With `off`,
it hands Private DNS back to automatic and lifts the lock muster set. An absent
file, an empty one, or one the agent refuses changes nothing, the lock
included: a typo never turns DNS off. Each check-in compares with the mode and
host in force, so a setting changed on the device is put back.

**The host is checked first.** Android asks the host for DNS over TLS before it
switches. A host that does not answer leaves the setting as it was, and the
configuration report says `private DNS was not set - host not serving DNS over
TLS`. Otherwise the report names the mode, the host and whether it is locked.

## The telephony file

`telephony` is a managed file like `restrictions` and `visible-apps`, and it
is how muster switches telephony off on an appliance:

    /data/user_de/0/app.muster.agent/files/telephony

One instruction per line, `#` starts a comment, blank lines ignored:

    # kitchen display - it is an appliance, not a phone
    block-outgoing

Push it with:

```sh
uv run --group dev python -m muster cli telephony <serial> --file ./kitchen.telephony
```

Same route as the restrictions file, with the same expiry date on it: written
as the agent with `run-as`, which needs a debuggable package, so it ends at the
signing ceremony. An enrolled device fetches this file instead - see ["How
policy reaches a device"](#how-policy-reaches-a-device).

### What the two instructions mean

| Instruction | What it does | How it is enforced |
|---|---|---|
| `block-outgoing` | the device does not originate non-emergency calls | `UserManager.DISALLOW_OUTGOING_CALLS` (`no_outgoing_calls`), applied and read back from the platform at every boot |
| `block-incoming` | the device does not take incoming calls | Muster's call screener rejects each incoming call before it rings, while Muster holds the call-screening role (read back from the platform); voicemail stays an operator step at the carrier |

**Emergency calls are always allowed.** The platform bypasses
`DISALLOW_OUTGOING_CALLS` for emergency numbers, and nothing in this file
touches that. The two instructions are independent: a file can name one, both
or neither.

**`block-incoming` is a call screener, not a restriction.** AOSP has no user
restriction that refuses an INCOMING call. Muster declares a
`CallScreeningService`, and telecom asks the app holding the call-screening role
about every new call before it rings; while the file asks for `block-incoming`,
Muster rejects it and asks for no missed-call notification. No device-owner
call grants that role, so it takes one tap on the device: opening Muster while
the file asks for `block-incoming` raises the platform's "set as call screening
app" dialog. Allow it once, at enrollment.

What the screener cannot do, per AOSP `CallScreeningService`:

- Telecom does not show it calls from a withheld or unknown number, or from a
  number in the device's contacts. An appliance has no contacts; a withheld
  caller still rings, which the carrier step below covers.
- A third-party screener cannot keep a call out of the call log. The platform
  logs a rejected call as BLOCKED regardless.
- Voicemail is recorded by the carrier's network, not by anything on the
  handset, and a rejected call can still be diverted to it.

So the operator still sets voicemail at the carrier: drop voice from the line
for a data-only SIM, or deactivate call forwarding (`##002#` clears all
forwarding, `##004#` the conditional kind) so a rejected or unanswered call
does not route to voicemail. Dial the MMI code before `block-outgoing`
reaches the device: the dialer may refuse it once outgoing calls are
restricted.

### An absent file and an empty file mean different things

    no file        nothing has been configured; the device is left as it is
    empty file     no telephony restrictions; anything muster set is withdrawn

The same distinction as the restrictions file, and the same reason: a first
boot on an unconfigured device must not be indistinguishable from a deliberate
instruction to withdraw.

Reconciling goes **both ways**. Outgoing-call blocking is the union of
`block-outgoing` in `telephony` and `DISALLOW_OUTGOING_CALLS` in `restrictions`:
`no_outgoing_calls` stays active while either file requests it, and is cleared
at the next boot once neither file requests it and any present sibling file is
readable (if a sibling file exists on disk but cannot be read, the steward fails
closed and keeps the key active). Policy that only ever adds is a ratchet, and
the only way to undo a ratchet on a Device Owner is a factory reset.

### What the status screen shows

The status screen reports `Telephony in force` with what the platform confirms:
`no_outgoing_calls` when the restriction is active, and, when the telephony file
asks for `block-incoming`, one of two lines decided by asking `RoleManager`
whether Muster holds the call-screening role:

    block-incoming (call screening)                                       role held: incoming calls are rejected
    block-incoming NOT in force - Muster is not the call-screening app    role not held: the handset still rings

With nothing in force and nothing asked for, it says `none`. While the role is
not held, the telephony step's concern names it too:

    telephony: BLOCK_INCOMING requested but Muster is not the call-screening app - open Muster on the device and allow it

## Installing applications

muster hid the Play Store because an appliance has no business showing one, and
thereby took responsibility for updates it could not perform. Until muster#67
the only route from a built APK to a handset was a factory reset and a QR scan -
which also threw away the device's identity, its policy and its enrolment, to
change a file.

`install-apps` is a managed file that NAMES applications rather than carrying
them, the same shape as `wallpaper`:

    install app.zippie.companion zippie-0.1.0.apk sha256 3f2a... version 72

The bytes come from the asset store over the device's own identity and are
checked against that digest before anything is installed. **A line without a
digest is refused, not warned about.** An agent that installs whatever a server
hands it is a remote code execution primitive carrying a certificate.

`version` is the APK's `versionCode`, and it is what makes this idempotent
without hashing what is already installed: a device at or past that number does
nothing. Without it, every boot re-downloads twelve megabytes.

**A device already carrying a NEWER version is left alone.** Android refuses a
downgrade, so attempting one is a guaranteed failure reported at every boot -
and a newer version is also what a hand-installed build looks like.

**One refused line does not withhold the others**, which is deliberately the
opposite of `visible-apps`. Hiding is destructive and a typo there strips a
phone. Installing is additive, and withholding every install because one line is
wrong denies a device the software it needs in order to protect it from having
extra software.

### A failing install backs off, and a known signer mismatch is refused

An install that cannot succeed used to cost its whole download at every
check-in: a 19.5 MB APK signed by a different key was fetched four times in
eleven minutes, failing identically each time (muster#146). Two rules end that,
both keyed by the digest the line names - so publishing a fixed build starts
clean rather than waiting out the broken one's clock:

- **Backoff.** Bytes that downloaded and did not install are not fetched again
  for thirty minutes, doubling with each failure up to a day. The step reports
  `BACKING_OFF` with the time of the next attempt. A fetch that never reached
  muster is NOT backed off - nothing was downloaded, and a network that comes
  back should be used at once.
- **Refuse rather than retry.** When a download shows the bytes are signed by a
  key the installed copy will not accept, the agent remembers that signer. At
  every later check-in it compares it against the installed copy's signer
  BEFORE downloading, and refuses with a `WELDED` concern naming
  `INSTALL_FAILED_UPDATE_INCOMPATIBLE`. The comparison reads the fetched APK's
  whole signing lineage, so a v3 key rotation that Android accepts is not
  refused. A line carrying `replace-if-signer-differs` is exempt: it asked for
  the mismatch to be resolved, and is backed off instead.

muster has no uninstall verb, so a refusal is resolved by re-signing the build
with the installed key, adding `replace-if-signer-differs` (which deletes the
app's data), or wiping the device.

### What muster can keep current, and what it cannot

Hiding the Play Store made muster responsible for keeping a device's
applications current. It can do that for the applications it ships, and only
those (muster#162).

**Pushing a newer build of an application muster owns** is: publish the APK
into the asset store, then raise `version` (and the digest and asset name) on
its `install-apps` line. At its next check-in the device sees it is behind and
installs the new build silently as Device Owner, over its own identity, with
no cable and nobody holding it. muster's own agent updates the same way.

**Whether it worked is drift.** `GET /v1/kith/{key_id}` returns `drift` beside
`report`: every package the device's `install-apps` names (merged across
scopes exactly as it is served), the `versionCode` asked for, the one the
device last reported, and a `state`:

    current      installed at the version asked for
    ahead        installed newer; left alone, Android refuses a downgrade
    behind       installed older                                  (drift)
    absent       not installed                                    (drift)
    unreported   named now, not in the last report; policy moved on (drift)
    unreadable   no version muster can read from the line         (drift)

`drifted` counts the drift rows. `drift` is null for a device that never
reported, and `{"known": false, "reason": ...}` when muster cannot read the
device's policy - never an empty list, which would read as nothing behind.
A row that stays `behind` across check-ins is an install that did not take,
and the `install-apps` step's concerns in `report` say why.

**Play-managed applications are out of reach, and nothing here pretends
otherwise.** The expectation is `install-apps` and nothing else, so an
application muster did not ship is never drift: muster cannot update it, and a
row saying it is behind would promise something nothing here can do. A device
muster owns is not enrolled in managed Google Play (`provisioning-a-pixel.md`),
so there is no enterprise Play update queue to drive, and
muster neither reads nor drives one. Updating such an application means
taking it over: ship its APK through `install-apps`, signed by the key the
installed copy was signed with.

**The report names the managed packages, not everything installed.** The agent
can see only what its manifest's `queries` block lets it see (below); listing
every installed package needs `QUERY_ALL_PACKAGES`, a fifth permission, and
the four-permission profile is the only input to Play Protect's approved-DPC
heuristic this project controls. So "what is on that phone" is answered for
what muster manages, which is also the set it can act on.

### muster updates itself last, twice over

Committing muster's own install ends the process. So `install-apps` is the LAST
step in the boot plan, and muster is the LAST entry within it. A boot that
updates the agent has already applied the restrictions, the app configuration
and the app visibility; anything queued behind the agent would simply never run,
and the next boot would find the agent current and skip it all again.

Nothing after a commit is relied on. The next reconcile asks the platform what
version is installed, which is the answer that cannot go stale and cannot be
missed because a process died mid-way.

### The signing key is now load-bearing for the whole fleet

**An update requires the SAME signing key.** A different key is refused as
`INSTALL_FAILED_UPDATE_INCOMPATIBLE`, and a Device Owner cannot be uninstalled
without a factory reset - so a key change is a wipe of every enrolled device,
permanently, with no way back.

That makes the keystore the single most valuable thing in this project. See
`docs/signing-ceremony.md`; do the ceremony BEFORE enrolling devices you would
mind wiping, because every device enrolled before it is enrolled against a key
that is going to change.

## Roles: what a device is FOR

A role is chosen when a provisioning QR is minted, and it is the only moment
anything knows what a device will be - it has no identity yet, and policy is
keyed on one. So the role rides the pairing code, and the certificate that comes
back writes it into the kith.

Policy is then looked up MOST SPECIFIC FIRST, per file:

    <key_id>.restrictions        this device
    role-zippie.restrictions     every device with this role
    kith.restrictions            every device

**The fallback is per FILE, not per device.** A role says what is DIFFERENT
about a set of devices; making it restate the fleet's whole policy is how the
two drift, and the drift is silent because both files look maintained.

**A role MAY carry `app-config`. The kith may not.** That is the point of roles
and it is a deliberate security trade. `kith.app-config` is never served because
that file holds write tokens and the kith is every device in the estate. A role
is narrower and is exactly what "make it a zippie android so it does zippie
config" means: the zippie token reaches the zippie androids. It is still a
credential shared by every device carrying the role - a role is a statement that
those devices are interchangeable, and interchangeable devices share what they
run.

### Declared Zippie relay legs

A private policy directory may include `zippie-relays.json`, an array with one
object per enrolled relay. Each object names the `phone` and `router` by
their Muster device key IDs, a unique relay `name` on that router, the
`console_host` with port, and the `home_host`. Set `wifi_ssid` to the assigned router network and
provide a matching per-device `<key_id>.wifi` file. Keep the passphrase in
that private device file. Set `listen_port` to 51999
and `home_port` to 51902. Give each relay a distinct, randomly generated
`announce_token` of 32 to 128 letters, digits, underscores, or hyphens.

For a console with a private certificate, set `console_spki_sha256` to the
standard padded Base64 encoding of the 32-byte SHA-256 digest of its DER
SubjectPublicKeyInfo. Supply the same pin for every phone assigned to that
router. Rotate those declarations together when the console key changes.
The pin replaces the assigned phone's `consoleSpkiSha256` setting. Omit it
on every row for the router to retain existing device trust settings.
Use the phone's stable leg name, 2 to 32 lowercase letters, digits or
internal hyphens, so the router accepts its announcement.

The authenticated phone configuration carries the Wi-Fi profile and companion
settings. A missing or mismatched Wi-Fi profile leaves the relay binding
inactive until the matching device file is served. The
assigned router receives a roster of authorized announcement names, tokens,
and listen ports. Muster omits revoked or wipe-pending phones from the roster.
The router's existing datapath policy continues to carry the home bond key.

**A device never names its own role.** It is read from the kith on every fetch.
A device that could name one could ask for another role's credentials.

**An empty role never overwrites a set one.** Re-enrolling a handset against a
plain QR would otherwise strip it silently, and the symptom is a zippie android
that quietly stops being one. To CHANGE a role, mint a QR naming the new one.

**A role survives renewal**, because it is on the device rather than the
certificate. A device does not stop being a zippie android in ninety days.

Roles are `[a-z]([a-z0-9-]*[a-z0-9])?`, at most 31 characters. Narrow because a
role becomes half of a policy file name and therefore a Kubernetes Secret key;
a dot is refused outright, since the scope is split on the first one and
`role-a.b` would silently address a scope nobody wrote.

## The wallpaper, and the screens it goes on

`wallpaper` is a managed file like the others, and it is the only one that does
not carry what it describes. It NAMES an asset and the digest to expect:

```
image wall.png sha256 3f2a...
surfaces system lock
```

The bytes travel over their own route (`POST /v1/device/asset`) and are checked
against that digest before anything is applied. So a substituted image is caught
by a file the device fetched over its own identity, rather than trusted because
it arrived - and this estate has already had a CDN serve a handset a stale APK
for four hours while the endpoint describing it stayed current.

**A download that breaks goes on where it stopped (muster#416).** The device
keeps what came, asks at the next try for the rest from that byte with a new
proof, and checks the whole file against the digest. A file that fails the check
is thrown away and the next try starts at zero. This holds for `install-apps`
too. A kept part is removed when the policy no longer names its digest.

`surfaces` may name `system`, `lock`, or both, and defaults to both. Before
muster#41 the agent called the one-argument `setBitmap`, which sets `FLAG_SYSTEM`
alone - so a managed appliance carried its own background behind the apps and a
stock one on the screen anybody walking past actually sees.

**The record says which screens, not just which image.** A device that applied a
wallpaper before the policy gained a `surfaces lock` line would otherwise
believe it was done and never apply it.

**A screen the policy stops naming is reported, not cleared.** Clearing a
wallpaper is destructive and irreversible from the device's side - the image it
replaced is gone - and the trigger would be a word disappearing from a text
file, which is as easily a typo as an instruction. The device says so on its
status screen instead.

**Three ways this reports nothing happening**, all of which reach the status
screen and `logcat -s muster:E`:

| what it says | what it means |
| --- | --- |
| `SUBSTITUTED` | the bytes arrived and are not the bytes the policy named |
| `COULD_NOT_FETCH` | named an asset and could not get usable bytes for it |
| `REFUSED` | a line of the file could not be acted on - usually a typo |

## The two that can strand a device

These are real and occasionally wanted, and neither is reachable by a typo. Each
needs the word `accept-stranding` on the same line:

    DISALLOW_FACTORY_RESET accept-stranding

**`DISALLOW_FACTORY_RESET`** removes the last local way back into a device.
`android-constraints.md` records this measured on <device-serial>: a commercial
MDM set it, and the phone "cannot be freed from Settings" as a result. The
supported exit was the vendor's own remote wipe. **muster has no wipe command.**

**`DISALLOW_DEBUGGING_FEATURES`** turns off adb, and adb is the only route to the
80% charge cap - which no Device Owner can set by policy at any API level.
Setting this remotely closes the door from the inside: undoing it is itself a
change on a device nobody can reach any more.

Neither is in the managed table above, so muster will never withdraw one on its
own. Taking one back off is a decision to make in front of the device.

## Configuring an app on the device

Restrictions say what the device may do. This says what an app on it is
configured with, and it is the part that turns an installed application into a
contributing one.

Measured on <device-serial>, 2026-08-19:

    package:app.zippie.companion   installer=null
    ps: app.zippie.companion running
    dumpsys activity services app.zippie.companion: NOTHING

Installed, launched, and absent from the bond it exists to join - because
announcing itself needs a write token that only a human could type in. A Device
Owner can push that token as an **application restriction**, which the app reads
through `RestrictionsManager`. muster does that, and grants runtime permissions
the same way with `setPermissionGrantState`.

### Where it lives

A second plain text file beside the first:

    /data/user_de/0/app.muster.agent/files/app-config

Verb first, then the package, then the key, then the value:

    # a LAN-local relay leg
    set       app.zippie.companion homeHost       192.0.2.11
    set       app.zippie.companion announceToken  <the write token>
    set-bool  app.zippie.companion autoStartRelay true
    grant     app.zippie.companion android.permission.POST_NOTIFICATIONS

Push it with:

```sh
uv run --group dev python -m muster.cli app-config <serial> --file ./kitchen.appconfig
```

Same route as the restrictions file, with the same expiry date on it: written as
the agent with `run-as`, verified by the sha256 the device computes, and dead the
day the release-signed agent ships. Applied at the next boot.

### The format, and the two places it is deliberately awkward

**The package is on every line.** There is no section header. A mistyped
`[package]` header silently assigns every key beneath it to the wrong app, and
the key most likely to be under one is a write token. A wrong package on one
line is one wrong line.

**A `#` only starts a comment at the start of a line.** The restrictions file
strips trailing comments; this one must not, because a value here may be a
credential and truncating one at a `#` produces a device that authenticates with
something almost right - which looks like a server problem for as long as anyone
is willing to look.

Everything else is refused loudly and named by line number in the log:

```sh
adb logcat -s muster
```

`set-bool` exists because a boolean is the one type that is not guessable from
the text. Nothing else is inferred: a token of digits is a string, and an
inferred integer is a credential that silently does not apply.

### The merge rule belongs to the app, not to muster

The receiving app merges what it is given over what it has stored, by a rule
written down in its own source:

> a key **present and non-blank** overrides local storage; a key **absent or
> blank** leaves local storage alone. Managed configuration can add and change;
> it cannot silently subtract.

That is not a nicety. Android hands an app an empty Bundle in perfectly ordinary
situations - no policy set, a device that was never managed, a policy that
configures only some keys - so treating absent as "clear" would wipe a working
local configuration on every unmanaged phone.

The phone receives the selected file verbatim, with the app's own key names.
The router uses a separate device file and shares one value with the phone
through the [router console token](#router-console-token) rule below.

Three consequences follow, and they are all deliberate:

- **A blank value is refused**, not pushed. The app cannot tell blank from
  absent, so a blank line reads as "clear this" and does nothing at all. Delete
  the line instead.
- **A key deleted from the file leaves the bundle** at the next boot. The app
  then falls back to what it has stored, which is where the value it was given
  already lives. muster stops pushing a value; it does not reach in and blank
  one.
- **There is no way to blank an app's whole bundle** from this file. An app the
  file gives no values to is left exactly as it is - including one named only to
  grant it a permission. Otherwise `grant` would be a destructive line, and
  deleting one line would do more damage than deleting two. Correcting a wrong
  value means pushing the right one.

**This file is therefore NOT symmetric with the restrictions file, and do not
assume it is.** An empty restrictions file is a deliberate instruction to
withdraw everything; an empty app-config file is the same as no app-config file
at all. The difference is that withdrawing a restriction changes what a device
may do, and withdrawing a bundle changes nothing an app can observe - it just
falls back to what it has stored.

### Secrets

`announceToken` and `ddClientToken` are credentials. Other apps can use any key
for a credential, so every value gets the same protection.

- No value reaches a log, a refusal message, a metric or a `toString`. Refusals
  name the line number and, where muster can prove it is safe, the verb, the
  package and the key. Never the value.
- `muster app-config` never prints the file, and it tells `place_file` the
  payload is secret. That matters because an adb without shell protocol v2 runs
  the remote command under a pty, and **a pty answers a write by echoing the
  payload back** - which the command would otherwise quote as "the device said".
- On the server, `telemetry.event` drops `value` and `values` outright, on the
  same principle: a list of the key names we happen to know today rots the first
  time somebody adds a key; refusing the field a value would arrive in does not.

### Permissions

`grant <package> <permission>` sets `PERMISSION_GRANT_STATE_GRANTED`, which is
how a Device Owner gives an app a runtime permission with nobody touching the
phone. `POST_NOTIFICATIONS` is the one that prompted this: zippie's relay is
deliberately a foreground service, and a foreground service with no notification
permission is a relay that dies in a pocket.

**`POST_NOTIFICATIONS` only exists from Android 13 (API 33).** The agent's
`minSdk` is 29, and on anything below 33 that permission is not a runtime
permission at all: `setPermissionGrantState` returns false, and the agent
reports it as not taken **at every boot**, with an error line that looks exactly
like a real failure. Do not put that line in the file for a device older than
13. Nothing can check this from the laptop - the CLI deliberately does not know
the vocabulary - so it is a thing to know rather than a thing that is caught.

**muster grants; it does not revoke.** There is no platform answer to "did
muster set this grant state" - unlike user restrictions, where
`getUserRestrictions(admin)` says exactly what this admin set - so a reconciler
that reset a permission to `DEFAULT` would be resetting grants somebody else
made. Taking a permission back is a decision to make in front of the device.

### What is verified, and what is not

The agent reads the bundle back with `getApplicationRestrictions` after writing
it and logs any key that did not take, because `setApplicationRestrictions`
returns nothing and a bundle that never arrived looks exactly like one that did.
It checks a grant twice: the policy state muster set, and whether the app
actually holds the permission.

**None of that proves the app is reading it.** The bundle existing is muster's
half. The other half is the app appearing where it is supposed to appear - for
zippie, in the bond. Do not quote a green log as that.

## How policy reaches a device

Written 2026-08-19, for #46. Two routes, and only one of them survives the
signing ceremony.

### The device fetches it

An enrolled device asks muster for its own configuration at every boot and at
every fifteen-minute check-in, over the identity it already holds. No cable, no wireless debugging, no `run-as`, and
nothing that needs a debuggable build.

    device                                            muster
      |  POST /v1/auth/challenge                        |
      |<------------------------ nonce -----------------|
      |  sign the nonce with the keystore key           |
      |  POST /v1/device/config                         |
      |    { nonce, signature_b64, certificate_pem }    |
      |<--------- { revision, files: {...} } -----------|
      |  write the files, then reconcile as usual       |

**Authenticated by the certificate, not by a token.** `server/muster/proof.py`
explains why possession is proven at the application layer rather than with
mTLS: Cloudflare will not pass a client certificate through a Tunnel, so a
proof that depended on the transport would never reach the pod. A device token
would also be a credential that can be copied off a device, which is exactly
what the key in the Android Keystore cannot be.

**Diagnostics use the same channel.** After a check-in, the agent sends its
bounded step report to `POST /v1/device/diagnostics` with the same three proof
fields. `device_channel._proven_device` authenticates it and returns the
`key_id` used to file the report. The server removes credential-shaped values
in one telemetry sanitizer before writing the report as a structured log for
Datadog. The report
is limited to 16 lines and 4 KiB, and each proven device may send once per
minute. This is the check-in report, not raw logcat: raw logs can contain
configuration values and are not uploaded.

**So does the stored check-in report (muster#146).** After every step has run,
the agent also sends `POST /v1/device/report`: each step's name, outcome and
concerns, and the installed `versionCode` of every package `install-apps`
names (null where it is not installed). Unlike diagnostics it is KEPT - the
newest per device, in `kith_report` - and returned as `report` on
`GET /v1/kith/{key_id}`, so whether an install worked is answerable without
holding the phone. Each field is bounded, the whole report is capped at 16 KiB,
and one is accepted per device per minute. It is written synchronously and
answered 503 while the kith store is down rather than queued: a report is far
larger than the timestamps the backlog holds, and the device sends a fresher
one at its next check-in. One post per check-in rather than one per step, for
the same reason - and the only check-in that ends before posting is one where
muster installed itself, whose new version the next report carries.
The same route compares those versions against `install-apps` and returns
them as `drift` (muster#162, "What muster can keep current" above).

**It writes the same files this document already describes**, into the same
device-protected directory, so everything the stewards do - reconciling both
ways, refusing a name they do not know, reading the platform back, withholding a
hide on a file they cannot read in full - keeps working unchanged.

### Nothing in that exchange is Android-specific

Written 2026-08-29, when a second kind of device came to the same door.

Everything above this heading describes a handset, because a handset is what
existed. The *protocol* never assumed one, and it is worth saying so out loud
before somebody adds an assumption to a path that is now shared.

`POST /v1/auth/challenge` and `POST /v1/device/config` take and return plain
JSON. `device_channel._proven_device` is the one place a device is
authenticated and it knows nothing about platforms - it verifies an ECDSA-P256
signature against a certificate this CA issued. The Android Keystore is where *that* agent keeps its
key; it is not where the scheme lives.

The three things a second client actually needs, none of which is a code change
here:

- **A P-256 key and a CSR.** `openssl ecparam -name prime256v1 -genkey` and
  `openssl req -new` are enough. `ca.py` refuses anything that is not an ECDSA
  P-256 (`SECP256R1`) key with HTTP 422 - not only non-EC keys like RSA or
  Ed25519 (`libsodium`, `pynacl`), but also other EC curves such as P-384 or
  `secp192r1` - which is worth knowing before planning around a key type or
  library that is already installed.
- **A signature over the nonce's bytes with nothing appended.** `proof.verify`
  calls `public_key.verify(sig, nonce.encode(), ECDSA(SHA256))`. Every naive
  `echo "$nonce" | openssl dgst -sign` appends a newline, signs a different
  message, and gets `BAD_SIGNATURE` - which reads exactly like the wrong key and
  gets debugged as an enrollment problem.
- **A `User-Agent` that is not the language runtime's default.** Measured
  2026-08-29 from an OpenWrt router: `Python-urllib/3.9` is answered **403 by
  Cloudflare** before the request reaches this server, while the identical
  request with any other User-Agent is answered 201. muster's logs show nothing
  either way, because muster never saw it.

For the complete non-Android HTTP wire protocol (enrollment, polling,
challenge/verify, renewal, status codes, and copy-pasteable `openssl`/`curl`
examples), see [docs/device-protocol.md](device-protocol.md).

Not because it makes a client easy - because it is the reason `proof.py` exists.
A scheme that depended on the transport would have had to be reimplemented for
every kind of device; this one is the same three fields everywhere.

### A device may decline to implement withdrawal, and one does

`ConfigurationPolicy.kt` removes a managed file that a **successful** fetch did
not mention, and that is right for a handset: policy that only ever adds is a
ratchet, and the only way to undo a ratchet on a Device Owner is a factory reset.

It is not right for every device, and the first one to say so is a travel router
whose `app-config` carries the key to its only uplink. Obeying "withdraw" there
would make this control plane able to island a device **by omission** - one
mistyped Secret key, and the router cannot be reached to fix it. Its client
reports an absent `app-config` and changes nothing.

So the rule is not "the device deletes what muster stopped sending". It is:

> muster's answer is complete and authoritative, and a device may refuse to act
> on part of it in a direction it cannot recover from. What it may never do is
> act on a **partial** answer - and it cannot be handed one, because muster
> returns 503 rather than a shorter list.

The asymmetry is deliberate and it is the whole reason the 503 above exists. A
device that is wrong about "add" gets a wrong file; a device that is wrong about
"remove" gets no way back.

### Router console token

In the mounted `muster-policy` Secret, keep the write token in one place,
`role-zippie.app-config`, using a string assignment.

    set app.zippie.companion announceToken <write-token>

On each fetch, if the device's own `<key_id>.app-config` contains
`set zippie.datapath key.current <current-key>`, muster appends this line to
the served copy before computing the revision.

    set zippie.datapath console.token <write-token>

Only that string crosses scopes. A role file cannot opt devices into receiving
it. Phones using a device override still replace the whole role file, so let
phones that need the shared token inherit the role file. Rotate by editing
the role line once. Each device picks up the change on its next successful
fetch after the mount updates.

An absent role file or missing assignment leaves router policy unchanged.
A broken source or a blank, boolean, duplicate or multiline token
assignment causes a 503 for the router. Muster also refuses a handwritten
`console.token` in either device or role policy. The device keeps its cached
policy. Diagnostics never include the value.

Upgrade the router reader before enabling this server change. Older readers
refuse the entire key set on an unknown datapath key.

### Where the policy is kept

A flat directory, `MUSTER_POLICY_DIR`, mounted from the `muster-policy` Secret:

    kith.restrictions        every device in the kith
    kith.visible-apps
    kith.telephony
    <key_id>.restrictions    this device only, and it REPLACES the kith file
    <key_id>.visible-apps
    <key_id>.telephony
    <key_id>.app-config

`<key_id>` is the device's key id, the 64-character value the console shows and
the kith is keyed on. It is the same device before and after a renewal, which is
why policy is keyed on it rather than on a certificate serial.

Flat rather than nested because a Kubernetes Secret key may only contain
`[-._a-zA-Z0-9]`, so a nested layout would need every file enumerated under the
volume's `items:` and adding a device would be an edit to the deployment
manifest. The split is on the first dot, which is unambiguous: a key id is hex
and no managed file name contains one.

```sh
kubectl -n muster create secret generic muster-policy \
  --from-file=kith.restrictions=./kitchen.restrictions \
  --from-file=<key_id>.app-config=./kitchen.appconfig
```

**Letting a job publish builds.** `app-config` lives in the policy directory and
holds tokens, so a job that only raises a version should not be able to read or
write that directory. `MUSTER_INSTALL_DIR` names a second one for it, mounted from
an object of its own:

    <key_id>.install-apps    this device only; every other name is refused and logged

- Each line is `install <package> <asset> sha256 <hex> version <code>` and nothing
  more. There is no `replace-if-signer-differs` here, because it deletes data.
- `MUSTER_INSTALL_PACKAGES` lists the packages it may name.
- The file has the device's own scope: it wins over a role or kith line for the
  same package, and the device report lists that override as it always has.
- **A package named for one device in both directories is refused, even when the
  two lines are equal.** So are a line outside the rules above and an install
  directory that is configured and not there. That device gets a **503**, keeps
  its apps and every setting it has, and reports the reason under `drift` and
  `concerns`. Other devices are served. A wipe is still delivered.

To move a line from one directory to the other, never let one server see both. A
mounted object changes on each replica at its own time, so change what a new
replica mounts and roll the deployment, and leave the objects the old ones read
as they are until they are gone.

**What that job may read back.** To offer a build to one device at a time it has to
know what a device runs. `GET /v1/installs/reported` answers that for one package
and the devices you list, to a bearer token of its own, and nothing else:

    {"devices": {"<key_id>": {"version_code": 520, "reported_at": "2026-12-22T17:00:00+00:00"}}}

- Set `MUSTER_REPORTED_TOKEN` (from a secret, 32 characters or more),
  `MUSTER_REPORTED_PACKAGE` and `MUSTER_REPORTED_DEVICES`. Without all three the
  route does not exist, and a half that is set is named in the log.
- `version_code` is null when the package is not installed. A device that is not
  listed, not known or has not reported is not in the answer.
- `reported_at` is muster's clock. A device reports at its check-in, so the build
  it runs can be newer than the answer by one interval.

**`kith.app-config` is never read.** It is the file that holds credentials, and
a credential under the shared scope is a credential handed to every device in
the estate. muster refuses to serve it rather than serving it widely, because
serving it widely is silent.

**An empty policy directory is refused, not served.** `muster-policy` is an
optional volume, and Kubernetes mounts an optional secret that does not exist as
an *empty directory* - so a secret that was deleted, misnamed or never created
looks exactly like a policy nobody has written. Serving that as "you have no
policy" would tell every device in the estate to delete every file muster
manages, on its next boot, from one typo. muster answers **503** instead, and
`/readyz` reports the file count rather than a boolean, because "readable" is
true for both.

To say "assert nothing" deliberately, write an **empty** `kith.restrictions`.
That is the vocabulary the agent already speaks: an absent file leaves a device
alone, an empty one withdraws.

**A wallpaper is an operator asset.** Upload it to Muster with the authenticated
`PUT /v1/assets/{name}` endpoint, then name it and its SHA-256 digest in the
managed `wallpaper` policy. A managed device fetches it from Muster over its
proven identity; the travel router does not serve managed assets. See
[`what-is-deployed.md`](what-is-deployed.md#the-asset-store-and-how-to-put-something-in-it)
for upload and recovery instructions.

### What happens when muster is unreachable

Nothing. **The device keeps enforcing the last configuration that arrived**, and
there is no separate cache to go stale, because the files it fetched into are
the files the stewards read. That is CONTEXT.md's second rule - enrollment may
need the internet; operation must not - and a device that lost its policy
because a server went away would have broken it.

The same is true of every answer that is not a configuration: a refusal, a body
that will not parse, a captive portal's login page, a keystore that will not
sign. `ConfigurationClient` models each one separately and none of them can
produce an empty configuration, because an empty configuration is a real
instruction - it withdraws every file the device holds.

muster is careful on its side too. A configured file it cannot read - and a
policy source that is empty or absent - makes the whole answer a **503**, not a
shorter list. A half-answer is indistinguishable from an operator having deleted
a policy, and the device would take a restriction back off because a byte went
bad or a volume did not mount.

### What a fetch changes, and what it withdraws

    served, different from the file on the device   written
    served, identical                               left alone
    NOT served, present on the device               removed
    served under a name muster does not manage      refused, and logged

The removal line is what makes this a reconciler rather than a ratchet: without
it, policy could be added remotely and only ever withdrawn with a cable. It is
safe in the direction that matters, because the agent already treats an absent
file as "leave this device as it is" rather than as "strip it".

A name outside `ConfigurationPolicy.MANAGED` - `restrictions`, `visible-apps`,
`telephony`, `app-config`, `wallpaper`, `install-apps`, `wipe` and `reboot` - is refused by
the device, not just omitted by the server. Anything else would make this a remote
write into the agent's private storage, and the first file it would be pointed
at is `server-url` - the one that decides which control plane the device answers
to.

**Deleting a policy file rolls back enforcement for `restrictions`, `telephony`,
`private-dns`, and `visible-apps`, while leaving `app-config`, `wifi`, and
`wallpaper` alone.** When a successful fetch removes `restrictions`,
`telephony`, `private-dns`, or `visible-apps` from the device,
`ConfigurationSteward` records a local pending withdrawal marker in
device-protected storage. In the same check-in, the corresponding steward rolls
back what Muster enforced - clearing Muster-set managed restrictions (never
stranding keys), clearing `no_outgoing_calls`, returning Private DNS to
automatic mode and clearing `disallow_config_private_dns`, or unhiding hidden
launchable packages - and settles the marker quietly once platform read-back
confirms zero failures. If rollback fails, the marker stays pending so the next
check-in retries. Unconfigured devices that never held the file have no marker
and are left untouched. By contrast, deleting `<key_id>.app-config`, `wifi`, or
`wallpaper` still takes the file off the device and leaves existing device state
in place (for example, `AppConfigSteward` leaves the managed configuration
bundle and any `announceToken` in it untouched). There is no over-the-air way to
take a credential back out of an app's bundle today.

### `place_file` stays

`muster visible-apps` and `muster app-config` are still
how a device that has **not enrolled yet** is configured, and how anything is
done with a cable in hand. They are the bootstrap, not the mechanism, and they
still stop working the day the release-signed agent ships - `run-as` needs a
debuggable package. That is now a route ending rather than the route ending.

`muster restrictions` and `muster wallpaper` are not: they were retired in
muster#90, and restrictions and wallpaper reach a device only by fetch.

**A file placed by hand does not survive a successful fetch.** Those two
commands write two of the names the control plane manages, into the directory
a fetch writes to, so on an enrolled device the policy directory decides their
contents and a name muster does not serve is removed at the next fetch. That is
what a reconciler is for; it also means a cable-placed file is temporary unless
the same content is in the secret. muster refusing to answer at all leaves them alone.

### What is not proven

**None of this has run on a handset.** Written and tested on 2026-08-19 with no
device attached. The server half is covered end to end by
`server/tests/test_api.py` and `server/tests/test_policy.py`; the device's
decisions are covered by JVM unit tests. What no test here can see is the boot
receiver actually completing a network fetch inside its broadcast budget, the
keystore signing a nonce, or the files landing on a real filesystem. That they
land under the names the stewards read is guarded: each steward reads its file
through its policy's `FILE_NAME`, `ConfigurationPolicyTest` checks those are
exactly the names a fetch may write, and `test_cli.py` checks the cable writes
the same names. The first device to try it is the measurement.

**Policy reaches a device at its next check-in**, within about fifteen minutes
of the edit on a powered, networked device, with nobody touching it.
`CheckInJob` runs the same `BootPlan.STEPS` as boot, configuration included,
and is scheduled both when the device becomes managed and at every boot. A
device whose network is not yet up at `LOCKED_BOOT_COMPLETED` keeps its existing
configuration - correct, and the whole point - and a check-in whose fetch did
not reach muster asks to be woken when a network appears. That periodic path is
wired and guarded by `BootPlanTest`, and not yet measured on a handset (see
`state-of-play.md`).

**The response is not signed.** The proof authenticates the *device* to muster,
over a channel that survives Cloudflare (`proof.py`). Nothing authenticates
muster to the device beyond TLS, which Cloudflare terminates. The closed
vocabulary of file names bounds what a TLS-terminating intermediary could do -
it cannot write `server-url` - but it does not bound the contents, so such a
party could serve restrictions or an allowlist the operator did not write.
Signing the response with the CA key the device already holds is the answer and
is not built.

## What is not policy, and never will be

**The 80% charge cap.** Android allowlists which secure settings a Device Owner
may write and charging optimization is not among them. It stays an adb step:

```sh
adb -s <serial> shell settings put secure charge_optimization_mode 1
```

Wireless adb works, so it need not be a cable - but it will never come from the
QR, and it will never come from this file.

## Which applications the device shows

Written 2026-08-19, for #35. A muster-owned Pixel comes up with the whole
consumer launcher on it - Play Store, Gmail, Drive, Photos - on a device whose
entire purpose is to be a relay. This is the allowlist that takes them off.

**Hidden, not uninstalled.** The mechanism is
`DevicePolicyManager.setApplicationHidden`. The package stays on the device and
the same call with `false` puts the icon back. Removing a system app for a user
is a different and much less reversible act, and it is deliberately not what
this does.

A second plain text file, beside the restrictions:

    /data/user_de/0/app.muster.agent/files/visible-apps

One package name per line, `#` starts a comment, blank lines ignored:

    # kitchen display - it is an appliance, not a phone
    app.muster.agent
    com.android.settings
    app.zippie.companion

Push it with:

```sh
uv run --group dev python -m muster.cli visible-apps <serial> --file ./kitchen.visible-apps
```

Same route as the restrictions file, with the same expiry date on it: written
as the agent with `run-as`, which needs a debuggable package, so it ends at the
signing ceremony. An enrolled device fetches this file instead - see ["How
policy reaches a device"](#how-policy-reaches-a-device).

**Not measured on a handset.** Written and tested on a laptop on 2026-08-19.
Nothing here has been read off a phone's launcher, which is the only place this
can actually be confirmed.

### What is a candidate to be hidden, and what is not

Only packages that answer `ACTION_MAIN` + `CATEGORY_LAUNCHER` - that is, only
things with an icon a person can see and press. Everything else on the device
is not a candidate at all, whether or not the allowlist mentions it. That is a
deliberate safety property rather than a convenience: the setup wizard, SystemUI
and the permission controller carry no launcher icon, so they cannot be reached
by this even by a config file that tries.

### An absent file and an empty file mean different things

    no file        nothing has been configured; the launcher is left as it is
    empty file     an allowlist naming nothing; everything with an icon goes,
                   except what can never be hidden

The same distinction as the restrictions file, and the same reason: a first boot
on an unconfigured device must not be indistinguishable from a deliberate
instruction to strip it.

**A file of nothing but comments is an empty file, not an absent one.**
Commenting every line out is not how you turn this off - it reads as an
allowlist naming nothing, and strips the launcher. Deleting the file is how you
turn it off.

### A file muster cannot read in full hides nothing

**This is the difference between an allowlist and a list of restrictions, and it
is worth reading twice.** A restriction name muster does not recognize costs one
restriction that does not get set. A package name muster cannot read costs an
application that gets **hidden**, because an allowlist asks for a hide by
staying silent. So a file with any line the agent will not act on hides nothing
at all until the file reads clean. It still **unhides**: that direction gives
something back and cannot strand a phone, so a typo made while trying to
un-strand a device does not leave it stranded.

The route this closes is not hypothetical. The obvious way to build the file is

```sh
adb shell pm list packages > kitchen.visible-apps
```

and every line of that output begins `package:`, which is not a package name.
Read line by line, that file is an allowlist naming nothing.

The same withholding applies when **the device names no home screen at all**.
Every Android device has a home app, so an empty answer means the question was
not asked properly - package visibility filtering, or a `queries` element that
does not match what this handset declares - and it arrives as an absence, which
is the one thing nobody spots in a log. The agent says so instead:

    visible-apps: HIDING WITHHELD - ...
    visible-apps: would have hidden [...]

**Absent packages do not withhold hiding.** An allowlist is kith-wide, and a
package muster is supposed to deliver can be named before it arrives without
breaking visibility on devices that do not have it yet (muster#143). An absent
package (one with no launcher entry) is skipped as a no-op rather than
withholding the entire plan, while still being reported as a refusal on the
status screen so typos remain visible.

Reconciling goes **both ways**. A package deleted from the file is hidden at the
next boot; a package added back is unhidden. Policy that only hides is a
ratchet, and the reverse gear on a ratchet a Device Owner is holding is a
factory reset.

**Deleting `visible-apps` from the control plane unhides hidden apps.** When a
successful fetch removes `visible-apps`, `ConfigurationSteward` writes a pending
withdrawal marker and `AppVisibilitySteward` unhides every hidden launchable
package in the same check-in, verifies each package via `isApplicationHidden`
read-back, and then settles quietly so subsequent boots skip package scans. To
restore a single application while keeping the allowlist active, add its package
name back to `visible-apps`. What was hidden or unhidden, and when, is in the
log:

```sh
adb logcat -s muster
```

### What can never be hidden, whatever the file says

muster refuses these, and the refusal is logged with what hiding it would cost.
Unlike a stranding restriction there is **no word that unlocks one**. Two
reasons: an allowlist asks for a hide by staying silent, so there is no line to
write a magic word on; and the damage is worse in kind, because a device with
`DISALLOW_FACTORY_RESET` set still has Settings and still has adb, and a device
with no Settings icon has neither.

Found **by asking this device**, not by matching a table:

| Asked | What it finds |
|---|---|
| the agent's own package name | muster - the status screen is how anybody learns what the device thinks it is |
| `ACTION_MAIN` + `CATEGORY_HOME` | this device's launcher, whatever it is called |
| `android.settings.SETTINGS` | this device's Settings |
| `ACTION_MAIN` + `CATEGORY_SETUP_WIZARD` | this device's setup wizard, when it has not yet disabled itself |

Declared by name as well, because a resolve can come back empty and the setup
wizard disables itself once setup finishes: `com.android.settings`,
`com.android.systemui`, `com.android.shell`, `com.android.provision`,
`com.google.android.setupwizard`, `com.android.launcher3`,
`com.google.android.apps.nexuslauncher`, `com.android.permissioncontroller`,
`com.google.android.permissioncontroller`. The `com.android.*` names were read
out of the `package=` attribute of their own AOSP manifests on 2026-08-19; the
three `com.google.*` names are the Pixel builds of the same things and are
documented rather than measured. A name that is wrong here protects a package
that is not on the device, which costs nothing. A name that is missing costs a
handset.

**A package it hid is also a package it puts back.** A protected package found
hidden - by an older allowlist, or by somebody's `pm hide` - is unhidden at the
next boot. That is the only recovery an appliance in a cupboard is going to get.

**That recovery reaches exactly what muster can hide, and no further.** Only
things with a launcher icon are ever enumerated, so on a Pixel that is Settings
and muster itself. `pm hide com.google.android.apps.nexuslauncher` from a shell
is **not** walked back, because the launcher has no launcher entry of its own to
be found by. Written down because the first draft of this section claimed
otherwise, and a recovery somebody believes in and does not have is worse than
one they know they lack.

### It costs no new manifest permission

Enumerating other packages is filtered from targetSdk 30, and **being Device
Owner does not exempt an app from that**. Checked rather than assumed:
`AppsFilterBase.shouldFilterApplication` in AOSP, read 2026-08-19, exempts the
calling app itself, uids below `FIRST_APPLICATION_UID` and force-queryable
packages, and has no device owner, profile owner or device admin case anywhere
in it. Google's list of automatically visible packages does not mention a DPC
either.

The two ways out are `QUERY_ALL_PACKAGES`, which is a fifth permission, and a
`queries` element in the manifest, which is not a permission at all. muster
takes the second. `android-constraints.md` records why the fifth permission is
not free: the four-permission profile is the only input to Play Protect's
approved-DPC heuristic this project controls, and the way to find out what a
change to it did is a wiped handset.

The block is pinned by `server/tests/test_agent_manifest.py`, because dropping
it breaks nothing visibly - the build stays green, the APK installs, and the
agent comes up able to see only itself.

### Two package manager flags that are not optional

Both verified against AOSP on 2026-08-19, and both silent when wrong.

**`MATCH_UNINSTALLED_PACKAGES`.** A hidden package is not "available" to
`PackageManager`: `PackageUserStateUtils.isAvailable` returns false for
`installed && hidden` unless the flag is set. Without it, hiding an application
removes it from the very query that would find it again - so putting a package
back in the file would unhide nothing, and the reverse gear would be a factory
reset after all.

**`MATCH_DIRECT_BOOT_AWARE` and `MATCH_DIRECT_BOOT_UNAWARE`, together.**
`ComputerEngine.updateFlags` fills these in from the user's unlock state when
the caller expresses no opinion, and at `LOCKED_BOOT_COMPLETED` that means
direct-boot-aware components only. Almost nothing on a launcher is direct-boot
aware, so the query would come back nearly empty and the reconcile would do
nothing - on precisely the boot an appliance in a cupboard gets.

## Known gap

**Nothing reads either policy back off a device from the laptop.** The agent
verifies its own work on both - it re-reads the effective restrictions after
setting them, because `addUserRestriction` does not reject a key the platform
does not know, and it asks `isApplicationHidden` after every hide and unhide,
because the platform keeps a policy-exempt list an app cannot read. But `muster
verify` still reports only ownership and package versions.

Closing that means parsing `dumpsys device_policy` for restrictions, whose
format varies by release. It is deliberately not written blind: a parser nobody
has run against a real handset is a verifier that can report anything. The
allowlist side would be the per-user `hidden=` flag `dumpsys package` prints,
and it is unwritten for exactly the same reason.

**Nothing checks a config key against the app's own declaration either.** An app
declares which keys an MDM may set in its `res/xml/app_restrictions.xml`, and a
key spelled wrong is pushed, stored, and read by nobody - which looks exactly
like the feature not working. `RestrictionsManager.getManifestRestrictions` is
the route to closing it, as a warning rather than a refusal: zippie reads
`consoleUrl` and does not declare it, so refusing an undeclared key would break
a legitimate push on the first app this was built for.

**No handset has run the app-config half.** Written and tested on 2026-08-19
with no device attached. The parser, the plan and the refusals are covered by
JVM unit tests; the two platform calls are not, and cannot be without hardware.

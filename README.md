# muster

A device enrollment and identity plane for one household's endpoints.

Last checked against the code: 2026-12-12.

To muster is to assemble a company and take the roll. muster gives each phone,
router, laptop or IoT device a short-lived client certificate as its identity
and its membership. Start with [CONTEXT.md](CONTEXT.md) for the canonical
definitions of Muster's core nouns and verbs.

## What it does

1. A device generates its own key and presents a CSR with a short-lived
   pairing code.
2. An administrator **vouches** (authorizes that specific enrollment) for it,
   and muster issues the certificate. The device renews it when due.
3. Lapse and revoke are different acts: lapse is an identity that expires
   without renewal, while revoke is an administrator cutting a device off.
4. The pairing code is typed on the device, or carried in the provisioning QR.
   The two are not equally strong: [CONTEXT.md](CONTEXT.md) says how.

The six-tap QR flow provisioned a Pixel on 2026-08-19 with no cable, once; see
[docs/android-constraints.md](docs/android-constraints.md). muster exists
because mainstream MDM products and Android Management API refused the job, and
because of a decision in the maintainer's companion project
[zippie](https://github.com/quadseven/zippie):
[docs/why-it-exists.md](docs/why-it-exists.md).

## Quick start

```sh
git clone https://github.com/quadseven/muster.git
cd muster/server
uv run --group dev --python 3.12 python -m pytest -q
```

To boot the control plane locally and enroll a first test device end to end,
follow [docs/quickstart.md](docs/quickstart.md).

## How it works

Each enrolled device joins the **kith** (the set of devices Muster recognizes
and tracks in Postgres or memory).

```mermaid
flowchart LR
  Dev[Device agent] -->|CSR + pairing code| Enroll[enroll.py]
  Admin[Administrator] -->|sign in via OIDC| Console[console]
  Console -->|vouch or revoke| Enroll
  Enroll --> CA[Certificate authority]
  CA -->|short-lived client certificate| Dev
  Enroll --> Kith[(Kith store: Postgres or memory)]
```

Trust model and pairing shapes: [ARCHITECTURE.md](ARCHITECTURE.md). Reasons,
each with the failure behind it: [DECISIONS.md](DECISIONS.md).

## Run and test locally

For a complete local walkthrough (generating a local CA, configuring `.env`,
signing in, and enrolling a device), see
[docs/quickstart.md](docs/quickstart.md). When running locally on plain HTTP
(`http://127.0.0.1:8000`) without TLS termination, set
`MUSTER_COOKIE_SECURE=false` in `.env` so browser sign-in cookies work (leave
it `true` behind HTTPS in production).

From `server/`, with `.env` configured (or the settings below exported in the
environment):

```sh
uv run --env-file ../.env --python 3.12 uvicorn --factory muster.api:app_from_env --port 8000
```

It refuses to start and names what is missing.

`server tests` runs this (also used as the maintainer's Loom validation check
in `.loom/validation.conf`, not required for self-hosting):

```sh
cd server && uv run --group dev --python 3.12 python -m pytest -q
```

Agent tests: `agent/tools/jvm-tests.sh` needs a JDK and the Gradle cache.
In this repository's maintainer workflow, Loom runs
`agent/tools/jvm-lane-check.sh` to stage SHA-256-pinned Maven Central jars in
its scratch directory before running the same harness. Keep
`agent/tools/jvm-dependencies.lock` aligned with the Android Gradle dependency
versions when updating them.
`cd agent/android && ./gradlew --no-daemon testDebugUnitTest` needs an Android
SDK. In this repository's CI, the Gradle build runs on the maintainer's
self-hosted Mac runner (not required for self-hosting).

## Configuration

Settings come from the environment. The server refuses to start without these:

| Setting | What it does |
|---|---|
| `MUSTER_OIDC_ISSUER`, `_JWKS_URL`, `_AUTHORIZE_URL`, `_TOKEN_URL`, `_CLIENT_ID` | Administrator sign-in; see [docs/administrator-sign-in.md](docs/administrator-sign-in.md) |
| `MUSTER_ADMIN_SUBJECTS` | Comma-separated `sub` claims allowed to vouch |
| `MUSTER_CA_KEY`, `MUSTER_CA_CERT` | Paths to the CA key and certificate |
| `MUSTER_BASE_URL` | The address devices enroll against |
| `MUSTER_CRL_URL`, `MUSTER_OCSP_URL` | Plain http URLs stamped into every certificate |

Optional settings are in [docs/what-is-deployed.md](docs/what-is-deployed.md)
and [`.env.example`](.env.example). Without `MUSTER_DATABASE_URL` the kith is
held in memory. Not shipped: an OIDC provider, a CA key pair, a public
hostname, and an agent signing key.

For a standalone local CA without AWS SSM, generate `key.pem` and `cert.pem`
from `server/`:

```sh
uv run --python 3.12 python -m muster.cli init-ca --out-dir ./ca
```

For production deployments, store the CA in AWS SSM with
[`server/tools/bootstrap_ca.py`](server/tools/bootstrap_ca.py) or sign an
intermediate under an offline root following
[docs/offline-root-ceremony.md](docs/offline-root-ceremony.md).

## Status

Live for one household. The control plane runs as one replica on a Kubernetes
cluster, and `/readyz` on 2026-11-01 reported the Postgres kith, policy and
assets as ok. Open work: [goal issue](https://github.com/quadseven/muster/issues/124).

- Agent: Android only. Other devices use the same HTTPS protocol directly;
  see [docs/device-protocol.md](docs/device-protocol.md) and
  [docs/policy.md](docs/policy.md).
- Google Play: `app.muster.agent` is registered, per the operator. The public
  listing returned 404 on 2026-11-01, and no device installs from Play.
- Wipe: deployed, never exercised as of 2026-09-01. Unverified since.
- Retired: the shared bootstrap token. Sign-in is OIDC only.

## Contributing

Changes land through a pull request. In this repository's maintainer workflow,
`main` requires `server tests` and the `Grug - Chief` PR-check bot; the full
merge gate is in [AGENTS.md](AGENTS.md). This repository is public, so read
that file first.

## How it deploys

A merge deploys nothing today, to the server or to the site.

- Site: `deploy.site-pages.yml` deploys `site/` on each push to `main` that
  touches it, but its only run (2026-11-08) failed on the missing Pages
  deploy token, tracked in [#210](https://github.com/quadseven/muster/issues/210).
  Until the token is set, production holds whatever was last uploaded by
  hand with `wrangler pages deploy site`. In the maintainer's reference setup,
  the domain apex is a hand-made CNAME to that project, managed outside their
  Pulumi infrastructure stack.
- Server: a merge touching `server/**` publishes
  `ghcr.io/quadseven/muster-server:sha-<12>`, a private package. An operator
  repins the digest in the manifest in the private infrastructure repo and
  applies it: [docs/what-is-deployed.md](docs/what-is-deployed.md).
- Agent: a finished `agent - android` run on `main` rebuilds the image, which
  bakes in the APK. New devices fetch `/agent.apk` at provisioning. Enrolled
  devices update only when the `install-apps` policy names a newer APK in the
  **asset store** (the server's persistent directory for operator-uploaded
  wallpapers and APKs), not through Play.

## Layout

    server/muster/enroll.py         the trust decision: mint, present, vouch, issue
    server/muster/kith.py           what muster remembers, and why the store may fail
    server/muster/administrator.py  who the human is, and how they sign in
    server/muster/console.py        the console's session, and what gets recorded
    server/tests/                   pytest suite
    agent/android/                  the Android agent
    site/                           static splash page, no build step
    docs/                           constraints and runbooks

## Docs

- [CONTEXT.md](CONTEXT.md): the five nouns. Read first.
- [docs/quickstart.md](docs/quickstart.md): local CA setup, server boot, and
  enrolling a first test device.
- [docs/device-protocol.md](docs/device-protocol.md): non-Android device HTTP
  wire protocol for enrollment, proof of possession, and renewal.
- [docs/policy.md](docs/policy.md): policy scopes, configuration delivery, and
  non-Android client caveats.
- [docs/state-of-play.md](docs/state-of-play.md): dated live state.
- [docs/what-is-deployed.md](docs/what-is-deployed.md): how to recreate the
  deployment.
- [docs/provisioning-a-pixel.md](docs/provisioning-a-pixel.md),
  [docs/signing-ceremony.md](docs/signing-ceremony.md).
- [Company-owned Android enrollment and recovery](docs/company-owned-android.md).

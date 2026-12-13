# Self-hosted quickstart

This guide takes you from a fresh checkout to a running local `muster` control
plane and one enrolled test device.

Physical Android QR provisioning is covered separately in
[docs/provisioning-a-pixel.md](provisioning-a-pixel.md) and
[docs/company-owned-android.md](company-owned-android.md).

## Prerequisites

- Python 3.12 and `uv`.
- An OpenID Connect (OIDC) identity provider that supports the authorization
  code flow with PKCE. `muster` refuses to start without administrator sign-in
  configured; see [docs/administrator-sign-in.md](administrator-sign-in.md)
  for how to register an application client and read its discovery document.

Register this redirect URL on your OIDC application client for local testing:

```text
http://127.0.0.1:8000/auth/callback
```

## 1. Create a local CA

Generate a local CA private key (`key.pem`) and certificate (`cert.pem`) on
disk without AWS SSM:

```sh
cd server
uv run --python 3.12 python tools/local_ca.py --out-dir ../local-ca
```

`tools/local_ca.py` refuses to overwrite existing `key.pem` or `cert.pem` files
unless you pass `--force`, because replacing a CA orphans every device it has
issued to.

## 2. Configure the environment

Copy `.env.example` to `.env` at the repository root and set the 11 required
variables that `server/muster/api.py` enforces at startup, plus
`MUSTER_COOKIE_SECURE=false` for plain HTTP on localhost:

```sh
# 1-5. OIDC provider endpoints and client ID (from your provider's discovery document)
MUSTER_OIDC_ISSUER=https://identity.example.test/
MUSTER_OIDC_JWKS_URL=https://identity.example.test/.well-known/jwks.json
MUSTER_OIDC_AUTHORIZE_URL=https://identity.example.test/oauth2/authorize
MUSTER_OIDC_TOKEN_URL=https://identity.example.test/oauth2/token
MUSTER_OIDC_CLIENT_ID=YOUR_CLIENT_ID_HERE

# 6. Comma-separated OIDC `sub` claims allowed to administer muster (never empty)
MUSTER_ADMIN_SUBJECTS=YOUR_SUBJECT_CLAIM_HERE

# 7-8. Local CA key pair created in step 1
MUSTER_CA_KEY=/path/to/muster/local-ca/key.pem
MUSTER_CA_CERT=/path/to/muster/local-ca/cert.pem

# 9. Address the browser console and enrolling devices reach
MUSTER_BASE_URL=http://127.0.0.1:8000

# 10-11. Plain http URLs stamped into every issued certificate.
# Use hostnames distinct from MUSTER_BASE_URL: the CRL and OCSP handlers are
# mounted as Host routes ahead of the console.
MUSTER_CRL_URL=http://crl.muster.example/
MUSTER_OCSP_URL=http://ocsp.muster.example/

# Required for plain HTTP on 127.0.0.1 so browser sign-in cookies work without
# TLS termination. Leave true in production behind HTTPS.
MUSTER_COOKIE_SECURE=false
```

Notes on optional settings:

- If your OIDC client is confidential, also set `MUSTER_OIDC_CLIENT_SECRET`.
- Leave `MUSTER_DATABASE_URL` unset to keep the kith in memory for this
  walkthrough (records are cleared when the server stops).
- If you do not yet know your OIDC `sub` claim, put a placeholder value in
  `MUSTER_ADMIN_SUBJECTS` and sign in once: the refusal page prints the exact
  subject claim to add.

## 3. Start the server and check health

Load `.env` into your shell and start `uvicorn` from `server/`:

```sh
set -a
. ../.env
set +a
uv run --python 3.12 uvicorn --factory muster.api:app_from_env --host 127.0.0.1 --port 8000
```

In a second terminal, verify both health endpoints:

```sh
curl -fsS http://127.0.0.1:8000/livez
curl -fsS http://127.0.0.1:8000/readyz
```

`/livez` returns `{"status":"ok"}`. `/readyz` returns `status`, the CA PEM
prefix, and the current status of the `kith`, `policy`, and `assets` stores.

## 4. Sign in to the console

Open `http://127.0.0.1:8000/` in your browser and click **Sign in**:

1. The server sets a short-lived flow cookie on `/auth/signin` and redirects
   you to your OIDC provider.
2. After you authenticate, the provider redirects back to
   `http://127.0.0.1:8000/auth/callback`.
3. `muster` verifies the token, checks your `sub` against
   `MUSTER_ADMIN_SUBJECTS`, sets the session cookies, and returns you to `/`.

If the callback fails with a message that sign-in did not start in this
browser, confirm `MUSTER_COOKIE_SECURE=false` is set in the server environment
and that you opened `http://127.0.0.1:8000/` (matching `MUSTER_BASE_URL`).

## 5. Mint a pairing code

In the console's **Overview** section, under **Pairing code**, click
**Generate a code** (`POST /v1/enroll/codes`). Note the 6-digit single-use
code; it expires after a few minutes.

## 6. Submit a CSR and poll for the certificate

From `server/`, run `tools/enroll_device.py` with the pairing code and a device
name:

```sh
uv run --python 3.12 python tools/enroll_device.py \
  --server http://127.0.0.1:8000 \
  --code 123456 \
  --name test-device \
  --out-dir ../local-device
```

The script generates an EC P-256 key and CSR, posts to
`POST /v1/enroll/requests`, prints `request_id` and `fingerprint`, and polls
`GET /v1/enroll/requests/{request_id}/identity` until an administrator vouches
for it.

## 7. Vouch for the device

Back in the console's **Overview** section under **Waiting to be vouched for**:

1. Find the `test-device` request.
2. Compare the fingerprint shown in the console against the `fingerprint`
   printed by `tools/enroll_device.py`.
3. Complete the two-step vouch (`POST /v1/enroll/requests/{request_id}/vouch`).

## 8. Collect and inspect the certificate

On its next poll of `GET /v1/enroll/requests/{request_id}/identity`,
`tools/enroll_device.py` receives the issued certificate and saves:

- `local-device/cert.pem`: the short-lived client certificate
- `local-device/key.pem`: the device private key (`0600`)
- `local-device/ca.pem`: the CA certificate chain

Inspect the issued certificate:

```sh
openssl x509 -in ../local-device/cert.pem -noout -subject -issuer -dates
```

## 9. Verify the device in the kith

Open the **Devices** section in the console (backed by `GET /v1/kith`). Your
`test-device` appears in the kith with its certificate serial and validity
window.

## Next steps

- Provision a physical Android handset via QR:
  [docs/provisioning-a-pixel.md](provisioning-a-pixel.md) and
  [docs/company-owned-android.md](company-owned-android.md).
- Configure persistent Postgres storage and policies:
  [docs/what-is-deployed.md](what-is-deployed.md) and
  [docs/policy.md](policy.md).

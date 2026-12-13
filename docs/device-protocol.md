# Non-Android device HTTP wire protocol

The `muster` identity plane is platform-neutral. While the bundled agent targets
Android, any Linux host, macOS laptop, or router that can run `openssl` and make
HTTPS requests can enroll, prove possession of its certificate, and renew its
identity using the exact same HTTP endpoints.

`muster` does not use mutual TLS (mTLS), and interactive API docs (`/docs` and
`/redoc`) are intentionally disabled on the console origin. Instead, devices
authenticate at the application layer by signing a single-use server-issued
nonce with their enrolled ECDSA P-256 key.

## Common request conventions

Set these variables before running the examples below:

```sh
BASE_URL="https://enroll.muster.example"
UA="muster-device-client/1.0"
```

- **JSON encoding:** All `POST` endpoints expect `Content-Type: application/json`.
- **Non-default `User-Agent` header:** Always send an explicit, non-default
  `User-Agent` header (for example `-H "User-Agent: $UA"`). As documented in
  [docs/policy.md](policy.md), edge proxies and WAFs such as Cloudflare may
  reject default language-runtime user agents (such as `Python-urllib/3.9`) with
  HTTP `403` before the request ever reaches `muster`.
- **No caching:** Device channel endpoints return `Cache-Control: no-store` on
  both successful responses and error responses.

---

## 1. Generate a P-256 key and CSR

`muster`'s certificate authority (`server/muster/ca.py`) requires an **ECDSA
P-256 (`SECP256R1`)** key pair and a self-signed PEM-encoded PKCS 10 CSR.

- **RSA keys fail** with HTTP `422` at enroll (scanned codes) or at vouch (typed codes).
- **Ed25519 keys fail** with HTTP `422` at enroll (scanned codes) or at vouch (typed codes).
- **Other elliptic curves** (such as P-384, P-521, or `secp192r1`) **fail** with
  HTTP `422` at enroll (scanned codes) or at vouch (typed codes).

Generate a P-256 private key (`0600`) and CSR with `openssl`:

```sh
umask 077
openssl ecparam -name prime256v1 -genkey -noout -out device.key
openssl req -new -key device.key -subj "/CN=router-01" -out device.csr
```

`muster` ignores the CSR's subject, SANs, and extensions at issuance and builds
the certificate's Common Name from the `device_name` vouched by the
administrator. It verifies the CSR's self-signature and extracts only the P-256
public key.

Compute the key fingerprint locally from your own private key before presenting
the CSR, so you can compare it against the administrator console during vouching
rather than trusting the fingerprint echoed back over the network:

```sh
openssl pkey -in device.key -pubout -outform DER \
  | openssl dgst -sha256 -hex \
  | awk '{h=toupper($NF); printf "%s %s %s %s\n", substr(h,1,4), substr(h,5,4), substr(h,9,4), substr(h,13,4)}'
```

---

## 2. Submit an enrollment request

An administrator first mints a short-lived 6-digit pairing code in the console.
The device then presents the code, its PEM-encoded CSR, and a device name.

### `POST /v1/enroll/requests`

**Request body (JSON):**

| Field | Type | Required | Description |
|---|---|---|---|
| `code` | string | Yes | Single-use pairing code minted by an administrator |
| `csr_pem` | string | Yes | PEM-encoded PKCS 10 CSR with an ECDSA P-256 (`SECP256R1`) public key |
| `device_name` | string | Yes | Device Common Name (1-64 characters, no control characters) |

**Success response (`HTTP 202 Accepted`):**

```json
{
  "request_id": "abc123...",
  "fingerprint": "A1B2 C3D4 E5F6 7890"
}
```

| Field | Description |
|---|---|
| `request_id` | Opaque URL-safe identifier used to poll for the issued certificate |
| `fingerprint` | Server-computed SHA-256 SPKI fingerprint (retained for backward compatibility; compare your locally computed fingerprint against the console) |

**Example (`curl`):**

```sh
CODE="123456"
DEVICE_NAME="router-01"

ENROLL_BODY=$(python3 -c '
import json, pathlib, sys
print(json.dumps({
    "code": sys.argv[1],
    "csr_pem": pathlib.Path(sys.argv[2]).read_text(),
    "device_name": sys.argv[3],
}))
' "$CODE" device.csr "$DEVICE_NAME")

ENROLL_RESP=$(curl -fsS -X POST "$BASE_URL/v1/enroll/requests" \
  -H "User-Agent: $UA" \
  -H "Content-Type: application/json" \
  -d "$ENROLL_BODY")

REQUEST_ID=$(python3 -c 'import json, sys; print(json.loads(sys.argv[1])["request_id"])' "$ENROLL_RESP")
echo "request_id=$REQUEST_ID"
```

**Error responses:**

| HTTP status | Meaning | Client action |
|---|---|---|
| `400` | Invalid `device_name` (empty, >64 chars, or control characters) or unreadable/malformed PEM CSR | Fix the name or CSR and retry |
| `403` | Unknown pairing code (`no-such-code`) | Ask an administrator for a valid code |
| `409` | Pairing code already used (`code-used`) | Mint a fresh pairing code |
| `410` | Pairing code expired (`code-expired`) | Mint a fresh pairing code |
| `422` | JSON schema validation failure, or (on self-vouched scanned codes) unsignable CSR such as invalid self-signature, RSA/Ed25519 key, or non-P-256 EC curve | Fix request fields or regenerate a P-256 (`SECP256R1`) CSR. For typed codes, an unsignable CSR fails with `422` when the administrator vouches |
| `429` | Too many failed attempts (`too-many-attempts`) | Back off and wait before retrying |
| `503` | Enrollment store unreachable | Retry later; do not start a new enrollment |

---

## 3. Poll for the issued certificate

After an administrator compares the fingerprint and vouches for the request in
the console, the device collects its certificate once from the identity
endpoint.

### `GET /v1/enroll/requests/{request_id}/identity`

**Responses:**

| HTTP status | Body / meaning | Client action |
|---|---|---|
| `202 Accepted` | `{"status": "waiting for an administrator to vouch"}` or `{"status": "vouched; the certificate is being issued"}` | Keep polling with backoff |
| `200 OK` | JSON payload containing `certificate_pem`, `ca_pem`, `not_after`, `renew_after` | Save the certificate and CA bundle; collection is one-shot (a subsequent poll returns `404`) |
| `404 Not Found` | Unknown `request_id`, declined/expired request, or certificate already collected | Stop polling; start a new enrollment if no certificate was saved |
| `503 Service Unavailable` | Enrollment or kith store unreachable | **Retry; do not start a new enrollment.** The certificate may already be signed and waiting |

**`HTTP 200 OK` response fields:**

```json
{
  "certificate_pem": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n",
  "ca_pem": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n",
  "not_after": "2027-03-12T00:00:00+00:00",
  "renew_after": "2027-01-11T00:00:00+00:00"
}
```

| Field | Description |
|---|---|
| `certificate_pem` | Issued X.509 client certificate in PEM format |
| `ca_pem` | Issuing CA certificate in PEM format |
| `not_after` | ISO-8601 UTC expiry timestamp of the certificate |
| `renew_after` | ISO-8601 UTC timestamp when the device should begin renewing (at one-third of certificate lifetime) |

**Example (`curl`):**

```sh
while true; do
  HTTP_CODE=$(curl -sS -o identity.json -w "%{http_code}" \
    -H "User-Agent: $UA" \
    "$BASE_URL/v1/enroll/requests/$REQUEST_ID/identity")
  case "$HTTP_CODE" in
    200)
      python3 -c '
import json, pathlib
data = json.loads(pathlib.Path("identity.json").read_text())
pathlib.Path("device.crt").write_text(data["certificate_pem"])
pathlib.Path("ca.crt").write_text(data["ca_pem"])
print("not_after:", data["not_after"])
print("renew_after:", data["renew_after"])
'
      rm -f identity.json
      break
      ;;
    202)
      sleep 3
      ;;
    503)
      echo "Store temporarily unreachable; retrying..." >&2
      sleep 5
      ;;
    *)
      echo "Enrollment ended with HTTP $HTTP_CODE:" >&2
      cat identity.json >&2
      exit 1
      ;;
  esac
done
```

---

## 4. Prove possession of the enrolled key

Every authenticated device route uses the same two-step challenge/response proof
verified by `server/muster/proof.py` and `server/muster/device_channel.py`:

1. Fetch a fresh single-use nonce from `POST /v1/auth/challenge`.
2. Sign the **raw UTF-8 bytes of `nonce` with no trailing newline** using
   ECDSA-SHA256 (ASN.1 DER signature, standard base64-encoded), and submit
   `nonce`, `signature_b64`, and `certificate_pem`.

### Step 4a: Request a challenge (`POST /v1/auth/challenge`)

No request body or authentication is required.

**Success response (`HTTP 201 Created`):**

```json
{
  "nonce": "urlsafe-random-token...",
  "ttl_s": 120.0
}
```

| Field | Description |
|---|---|
| `nonce` | Single-use 256-bit URL-safe random challenge string (consumed on both success and failure) |
| `ttl_s` | Challenge lifetime in seconds (default `120.0`) |

Returns `HTTP 503` if the challenge store is unreachable or proofs are not
configured.

### Step 4b: Sign the nonce (no trailing newline)

`server/muster/proof.py` verifies `nonce.encode()` directly with
`ec.ECDSA(hashes.SHA256())`. Use `printf '%s'` so no trailing newline is
appended:

```sh
CHALLENGE_RESP=$(curl -fsS -X POST "$BASE_URL/v1/auth/challenge" \
  -H "User-Agent: $UA")

NONCE=$(python3 -c 'import json, sys; print(json.loads(sys.argv[1])["nonce"])' "$CHALLENGE_RESP")

SIG_B64=$(printf '%s' "$NONCE" \
  | openssl dgst -sha256 -sign device.key \
  | openssl base64 -A)
```

> **Pitfall:** Never run `echo "$NONCE" | openssl dgst -sha256 -sign ...`.
> `echo` appends a `\n` byte, which signs a different message and fails with
> `HTTP 401` (`bad-signature`). Always use `printf '%s' "$NONCE"`, and pass `-A`
> to `openssl base64` so the base64 output has no embedded newlines.

### Step 4c: Verify possession (`POST /v1/auth/verify`)

**Request body (JSON):**

| Field | Type | Required | Description |
|---|---|---|---|
| `nonce` | string | Yes | Nonce returned by `POST /v1/auth/challenge` |
| `signature_b64` | string | Yes | Standard base64-encoded ASN.1 DER ECDSA-SHA256 signature over raw UTF-8 `nonce` bytes |
| `certificate_pem` | string | Yes | Enrolled client certificate in PEM format |

**Success response (`HTTP 200 OK`):**

```json
{
  "verdict": "ok"
}
```

| Field | Description |
|---|---|
| `verdict` | Proof verification result (`"ok"` when the nonce, signature, certificate, and standing all pass) |

**Example (`curl`):**

```sh
VERIFY_BODY=$(python3 -c '
import json, pathlib, sys
print(json.dumps({
    "nonce": sys.argv[1],
    "signature_b64": sys.argv[2],
    "certificate_pem": pathlib.Path(sys.argv[3]).read_text(),
}))
' "$NONCE" "$SIG_B64" device.crt)

curl -fsS -X POST "$BASE_URL/v1/auth/verify" \
  -H "User-Agent: $UA" \
  -H "Content-Type: application/json" \
  -d "$VERIFY_BODY"
```

**Error responses (shared across all authenticated device routes):**

| HTTP status | `detail` / meaning | Client action |
|---|---|---|
| `400` | Invalid base64 signature, non-UTF-8 certificate, or unknown/already-used nonce (`no-such-nonce`) | Fetch a new challenge and fix encoding |
| `401` | Signature failed verification (`bad-signature`) or certificate was not issued by this CA (`cert-not-ours`) | Verify no trailing newline was signed (`printf '%s'`), check key/cert pair, or re-enroll |
| `403` | Device is revoked or wipe-pending | Stop using this identity; administrator action required |
| `408` | Nonce expired (`nonce-expired`) | Fetch a new challenge and sign promptly |
| `409` | Certificate expired (`cert-expired`) | Identity has lapsed; enroll again with a new pairing code |
| `422` | Missing or wrong-type JSON fields | Fix request payload |
| `503` | Challenge store or kith store unreachable | Retry later with a fresh challenge |

---

## 5. Renew a certificate

Once the device reaches `renew_after` (or when an administrator arms a short
renewal), it can obtain a fresh certificate without a pairing code or human
vouch by proving possession of its current enrolled key.

Renewal keeps the **same P-256 key pair**. Presenting a CSR for a different
public key is rejected with `HTTP 403` (a new key is a new device and requires a
new pairing code and vouch).

### `POST /v1/enroll/renew`

**Request body (JSON):**

| Field | Type | Required | Description |
|---|---|---|---|
| `nonce` | string | Yes | Fresh single-use nonce from `POST /v1/auth/challenge` |
| `signature_b64` | string | Yes | Base64 ECDSA-SHA256 signature over raw UTF-8 `nonce` bytes (no trailing newline) |
| `certificate_pem` | string | Yes | Current unexpired client certificate in PEM format |
| `csr_pem` | string | Yes | PEM-encoded PKCS 10 CSR signed by the **same** P-256 private key |
| `trigger` | string | No | Optional telemetry label (`"check-in"`, `"catch-up"`, `"boot"`, or `"sync"`; other values are logged as `"other"`) |

**Success response (`HTTP 201 Created`):**

Returns the same fields as enrollment collection:

```json
{
  "certificate_pem": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n",
  "ca_pem": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n",
  "not_after": "2027-06-10T00:00:00+00:00",
  "renew_after": "2027-04-11T00:00:00+00:00"
}
```

**Example (`curl`):**

```sh
CHALLENGE_RESP=$(curl -fsS -X POST "$BASE_URL/v1/auth/challenge" \
  -H "User-Agent: $UA")
NONCE=$(python3 -c 'import json, sys; print(json.loads(sys.argv[1])["nonce"])' "$CHALLENGE_RESP")
SIG_B64=$(printf '%s' "$NONCE" \
  | openssl dgst -sha256 -sign device.key \
  | openssl base64 -A)

RENEW_BODY=$(python3 -c '
import json, pathlib, sys
print(json.dumps({
    "nonce": sys.argv[1],
    "signature_b64": sys.argv[2],
    "certificate_pem": pathlib.Path(sys.argv[3]).read_text(),
    "csr_pem": pathlib.Path(sys.argv[4]).read_text(),
    "trigger": "check-in",
}))
' "$NONCE" "$SIG_B64" device.crt device.csr)

RENEW_RESP=$(curl -fsS -X POST "$BASE_URL/v1/enroll/renew" \
  -H "User-Agent: $UA" \
  -H "Content-Type: application/json" \
  -d "$RENEW_BODY")

python3 -c '
import json, pathlib, sys
data = json.loads(sys.argv[1])
pathlib.Path("device.crt").write_text(data["certificate_pem"])
pathlib.Path("ca.crt").write_text(data["ca_pem"])
print("renewed; not_after:", data["not_after"], "renew_after:", data["renew_after"])
' "$RENEW_RESP"
```

**Additional renewal error responses (beyond the proof errors in Section 4):**

| HTTP status | Meaning | Client action |
|---|---|---|
| `400` | Missing or unreadable `csr_pem` | Send a valid PEM-encoded PKCS 10 CSR |
| `403` | Device is not in the kith, or CSR carries a different public key | Re-sign the CSR with the enrolled key, or enroll as a new device with a pairing code |
| `409` | Certificate expired (`certificate expired; enroll again with a pairing code`), too early (before `renew_after`), or a certificate was already issued within the last hour | Re-enroll if expired; wait until the returned timestamp if too early or recently issued |
| `422` | Unsignable CSR (bad self-signature, non-EC key, or non-P-256 curve) or presented certificate has no Common Name | Regenerate a valid P-256 CSR from the enrolled key |
| `503` | Kith or short-renewal store unreachable | Retry later with a fresh challenge |

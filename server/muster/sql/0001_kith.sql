-- The kith, written down. Applied by an operator with `psql -f` when the
-- database is created, and re-applied by muster itself whenever it opens a
-- connection. It is the same file both times, so what shipped and what was run
-- by hand cannot disagree about what the tables are.
--
-- SAFE TO RUN FROM THE SERVER, and this paragraph is the argument rather than a
-- habit. The three reasons not to migrate from a serving process are concurrent
-- replicas racing, a rolling deploy where two versions disagree about the
-- schema, and a destructive statement running unattended. None apply here:
-- muster is replicas: 1 with strategy Recreate (the Deployment manifest in the
-- operator's ops repository, not in this one; read live 2026-09-02).
--
-- THIS FILE SAID "there is not an ALTER or a DROP in this file. The first
-- change that needs one is the point at which this needs a real migration
-- story." That change arrived (muster#70, roles), so here is the story.
--
-- There is now exactly ONE ALTER, at the bottom, and it is additive and
-- idempotent: `ADD COLUMN IF NOT EXISTS ... NOT NULL DEFAULT ''`. It cannot
-- lose a row, cannot rewrite one, and running it twice is a no-op - so it
-- breaks none of the three reasons above. Postgres 11+ adds a defaulted column
-- without rewriting the table, so it does not lock anything for long either.
--
-- WHAT WOULD NOT BE SAFE, so the line is somewhere rather than nowhere: a DROP
-- of anything, a column whose default has to be computed from existing rows, a
-- type change, or a NOT NULL added to a column that already holds nulls. The
-- first of those is the point at which this needs a real migration tool, and
-- adding one here would be the wrong place to find out.

-- ONE ROW PER KEY, NOT PER CERTIFICATE, and that is the point of this table.
-- Renewal issues a NEW certificate to the SAME device: the device keeps the
-- private key it generated in its own hardware and asks for a fresh certificate
-- over it. A table keyed on the certificate would therefore grow a second, a
-- third, a fourth "device" every renewal cycle, and the device list would
-- quietly become a certificate list wearing the wrong noun.
--
-- The key is the identity because the key is what an administrator vouched for
-- (CONTEXT.md: "A vouch is made against a KEY FINGERPRINT"). It follows that a
-- device presenting a NEW key is a NEW device and has to be vouched for again.
-- That is not a limitation to work around; it is the same rule read backwards.
CREATE TABLE IF NOT EXISTS kith_device (
    -- The full SHA-256 of the SubjectPublicKeyInfo DER, lowercase hex. The FULL
    -- digest, not the 16-character form on the screens: that one is truncated
    -- on purpose so a human can compare it by eye, and 64 bits is a fine thing
    -- to read aloud and a poor thing to key a table on.
    key_id      text PRIMARY KEY,
    -- The same digest in the grouped form the console and the device show, so
    -- an operator searching for what they read off a phone finds the row.
    fingerprint text NOT NULL,
    -- From the VOUCH, never from the CSR. See ca.py: nothing in a CSR is
    -- trusted except the public key.
    name        text NOT NULL,
    first_seen  timestamptz NOT NULL,
    last_seen   timestamptz NOT NULL
);

-- Every certificate muster has ever signed for a device, renewals included.
-- This is the history the device row deliberately does not carry.
CREATE TABLE IF NOT EXISTS kith_certificate (
    -- TEXT, not bigint. x509.random_serial_number() returns up to 159 bits and
    -- bigint holds 63, so the wrong type here is not a rare overflow, it is
    -- every row. Uppercase hex, which is what `openssl x509 -serial` prints and
    -- what docs/state-of-play.md quotes off a handset.
    serial          text PRIMARY KEY,
    key_id          text NOT NULL REFERENCES kith_device (key_id) ON DELETE CASCADE,
    -- Which enrollment request this was issued against, so a device that was
    -- vouched for and then lost its pod before collecting can still collect.
    request_id      text NOT NULL,
    not_before      timestamptz NOT NULL,
    not_after       timestamptz NOT NULL,
    issued_at       timestamptz NOT NULL,
    -- NULL until the device has picked it up. Not a secret in either state: a
    -- certificate is public, and the private key it belongs to never left the
    -- device that generated it.
    collected_at    timestamptz,
    certificate_pem text NOT NULL
);

CREATE INDEX IF NOT EXISTS kith_certificate_key_id_idx
    ON kith_certificate (key_id);

-- Collection looks a certificate up by request id, on the path a freshly wiped
-- phone is polling. Without this it is a sequential scan.
CREATE INDEX IF NOT EXISTS kith_certificate_request_id_idx
    ON kith_certificate (request_id);

-- Covers roll(), member(), latest_issued(), and history() per key without
-- sorting or heap-fetching not_after. Kept alongside kith_certificate_key_id_idx
-- because this file runs from the server and never issues a DROP.
CREATE INDEX IF NOT EXISTS kith_certificate_key_id_issued_at_serial_idx
    ON kith_certificate (key_id, issued_at DESC, serial DESC)
    INCLUDE (not_after);

-- What a device is FOR, chosen when its pairing code was minted (muster#70).
--
-- Policy is looked up device, then role, then kith, so this column is what lets
-- one edit reach every zippie android and no other handset. Empty is the
-- ordinary case and means "the kith's policy and nothing else".
--
-- ADDED RATHER THAN DECLARED ABOVE because rows already exist in this table on
-- a live muster, and a CREATE TABLE IF NOT EXISTS does not revisit them. See
-- the header for why this particular ALTER is safe to run from the server.
--
-- DEFAULT '' AND NOT NULL, so nothing downstream has to distinguish "no role"
-- from "role unknown". Those would be the same thing here and having two
-- spellings of it is how a `WHERE role = ''` quietly misses half the fleet.
ALTER TABLE kith_device
    ADD COLUMN IF NOT EXISTS role text NOT NULL DEFAULT '';

-- WHEN AN ADMINISTRATOR SAID THIS DEVICE IS NO LONGER OURS. NULL is the
-- ordinary case and means "still ours".
--
-- THIS ROW IS WHAT MUSTER CHECKS; THE CRL IS DERIVED FROM IT. Until muster#23
-- this comment said "this is not a CRL, deliberately", because muster was the
-- only issuer and the only verifier and every device request already goes
-- through `_proven_device`, which is one function with this table behind it.
-- That half is still true and is why muster's own routes never read the CRL.
-- What changed is that a third party may now ask: `revocation.py` builds a CRL
-- and OCSP answers FROM this column, joined through the certificate serial, so
-- there is still exactly one place revocation is recorded and the artifacts
-- can never disagree with it by more than their freshness window (D28).
--
-- NULLABLE RATHER THAN NOT NULL DEFAULT, unlike `role` above. A timestamp has
-- no honest zero value: `'epoch'` would mean "revoked in 1970" to every query
-- that did not know better, and the whole point of a nullable column is that
-- "never" and "at some time" are different shapes. It also keeps the ALTER
-- trivially safe - a nullable column with no default touches no existing row.
--
-- WHAT REVOKING DOES NOT DO, so nobody discovers it during an incident: it
-- stops muster answering this device. It cannot reach into a device that has
-- already cached a credential. A stolen router keeps the datapath key it holds
-- until the FAR END rotates, which is why revocation is only half of the
-- action and `docs/` pairs it with a rotation.
ALTER TABLE kith_device
    ADD COLUMN IF NOT EXISTS revoked_at timestamptz;

-- WHEN AN ADMINISTRATOR ASKED FOR THIS DEVICE TO BE ERASED. NULL means no
-- wipe is waiting.
--
-- THIS IS THE STATE THAT MUST COME BEFORE `revoked_at` (muster#15).
-- `_proven_device` refuses a revoked key before serving anything, so a wipe
-- that was recorded as a revocation would remove the only channel the wipe
-- instruction could travel down. Wipe-pending therefore clears `revoked_at`
-- when it is set; only the device's own acknowledgement moves it back to
-- `revoked_at`. Calling the erase off also restores a revocation it lifted.
--
-- NULLABLE for the same reason `revoked_at` is: a timestamp has no honest
-- zero value, and "never asked" and "asked at this time" must be different
-- shapes.
ALTER TABLE kith_device
    ADD COLUMN IF NOT EXISTS wipe_pending_at timestamptz;

-- THE REVOCATION AN ERASE LIFTED, kept so calling the erase off can restore it.
-- NULL means the erase lifted nothing. Never read by a route: `revoked_at`
-- remains the one column that refuses a device.
ALTER TABLE kith_device
    ADD COLUMN IF NOT EXISTS revoked_before_wipe_at timestamptz;

-- The CRL's query (`unexpired_revocations`, `WHERE d.revoked_at IS NOT NULL`)
-- may use this. The roll does NOT filter on `revoked_at`: it lists every
-- device, revoked ones included, so an older comment here describing a roll
-- filter was wrong (muster#230). Kept rather than dropped, because this file
-- runs from the server and a DROP is the line drawn at the top.
CREATE INDEX IF NOT EXISTS kith_device_revoked_at_idx
    ON kith_device (revoked_at);

-- NO QUERY NEEDS THIS TODAY (muster#230). It was added for a console listing
-- of devices waiting to erase themselves, and the one statement that names
-- `wipe_pending_at` in a WHERE also matches `key_id`, the primary key. It is
-- kept, not dropped, for the same reason as the index above:
-- the cost is one small index, and a DROP from the server is the change this
-- file says needs a real migration tool.
CREATE INDEX IF NOT EXISTS kith_device_wipe_pending_at_idx
    ON kith_device (wipe_pending_at);

-- WHAT AN ADMINISTRATOR CALLS THIS DEVICE, when `name` alone does not tell two
-- of them apart (muster#29: three devices all vouched for as "Pixel 6a", one
-- wipe confirmation dialog for all three). NULL means no override; the console
-- falls back to `name`.
--
-- A SEPARATE COLUMN RATHER THAN OVERWRITING `name`, and this is the whole
-- reason it exists apart from `name` at all: `record_issuance`'s upsert makes
-- `name` follow the NEWER record on every write, renewal included, because
-- that is correct for a device-reported field - a device that changes what it
-- calls itself should show the new value. Renewal happens with nobody
-- watching (#13, #22), so a rename WRITTEN INTO `name` would be silently
-- reverted at the device's next check-in, weeks or months later, by a write
-- the operator never sees. `name` keeps meaning "what the device says about
-- itself"; this column is untouched by `record_issuance` and only an
-- administrator ever writes it.
--
-- NULLABLE for the same reason `revoked_at` is: an empty string and "no
-- override" would be the same value read two ways, and a rename that clears
-- back to the device's own name needs a real way to say so.
ALTER TABLE kith_device
    ADD COLUMN IF NOT EXISTS admin_name text;

-- WHEN AN ADMINISTRATOR ASKED FOR THIS DEVICE TO REBOOT (muster#58). NULL
-- means no reboot is waiting. NULLABLE for the same reason `revoked_at` and
-- `wipe_pending_at` are: a timestamp has no honest zero value.
--
-- DELIBERATELY INDEPENDENT OF `revoked_at` AND `wipe_pending_at`, and this is
-- the one place this column's design departs from wipe's. Setting wipe-pending
-- clears `revoked_at` because wipe supersedes revocation - muster#15 made that
-- readmission correct on purpose, since an erase is the stronger action. A
-- reboot is a much weaker, purely diagnostic action, and silently readmitting
-- a device an administrator revoked on purpose just to reboot it would be a
-- dangerous surprise rather than a convenience. So the API refuses to set this
-- column on a currently-revoked device instead of clearing `revoked_at` for
-- it - see `set_device_reboot` in api.py.
ALTER TABLE kith_device
    ADD COLUMN IF NOT EXISTS reboot_requested_at timestamptz;

-- HOW OFTEN THE DEVICE SAYS IT CHECKS IN, in seconds (muster#77). NULL until
-- the device reports it on a configuration fetch. The console reads it to judge
-- whether a device is inside its own cycle: the Android agent reconciles every
-- fifteen minutes and the travel router hourly, so one page-wide constant was
-- wrong for one of them. Reported by the device and never set by an operator,
-- so it cannot drift from the schedule the device actually keeps.
ALTER TABLE kith_device
    ADD COLUMN IF NOT EXISTS check_in_interval_s integer;

-- WHAT THE DEVICE SAYS IT DID AT ITS LAST CHECK-IN (muster#146). One row per
-- device, replaced by each newer report: the question this answers is "is it
-- working NOW", and a history would make every reader sort it to find out.
--
-- Until this existed the only answer was the device's own status screen, which
-- needs somebody holding the phone, or an inference from repeated asset
-- downloads in the server log. `steps` is every BootPlan step with its outcome
-- and concerns; `packages` is the versionCode of each managed application as
-- the platform reported it after the install attempts, null where it is not
-- installed.
--
-- A NEW TABLE RATHER THAN COLUMNS ON kith_device, so the roll query and its
-- positional row reader are untouched, and so a report - device-reported and
-- arriving every fifteen minutes - never shares a row lock with an operator's
-- revoke.
CREATE TABLE IF NOT EXISTS kith_report (
    key_id          text PRIMARY KEY REFERENCES kith_device (key_id) ON DELETE CASCADE,
    received_at     timestamptz NOT NULL,
    steps           jsonb NOT NULL,
    packages        jsonb NOT NULL,
    security_patch  text,
    build_id        text,
    pending_update  jsonb
);

ALTER TABLE kith_report
    ADD COLUMN IF NOT EXISTS security_patch text,
    ADD COLUMN IF NOT EXISTS build_id text,
    ADD COLUMN IF NOT EXISTS pending_update jsonb;

-- THE SHORT-LIVED HALF OF THE ENROLLMENT CEREMONY, IN THE SAME DATABASE
-- (muster#243, "shared state first, then the number").
--
-- Until now pairing codes, pending requests and the certificate held for
-- collection lived in process memory, which is why only one replica could
-- serve one ceremony. These two tables are the same store the kith uses, so
-- any replica can serve any step of one ceremony. They are in this file,
-- created if absent and never altered destructively, for the reason the
-- header above gives: creating them from the server cannot lose a row.
--
-- Times are epoch seconds as DOUBLE PRECISION rather than TIMESTAMPTZ: the
-- enrollment clock is a float (time.time()), and the expiry rule compares
-- against it directly. A timestamp column would carry the same value
-- rounded through a timezone conversion; the float is the one comparison
-- muster already makes.

-- Which pairing codes exist, and what has happened to each. A code is
-- single use: `used` is set by the first presentation that claims it, in
-- the same transaction that checks it was claimable (#243: one check-and-
-- spend that every replica shares, not one per process). `attempts` is the
-- typed-code guessing budget; scanned codes are never charged it.
CREATE TABLE IF NOT EXISTS ceremony_code (
    code        text PRIMARY KEY,
    created_at  double precision NOT NULL,
    ttl_s       double precision NOT NULL,
    used        boolean NOT NULL DEFAULT false,
    attempts    integer NOT NULL DEFAULT 0,
    shape       text NOT NULL,
    role        text NOT NULL DEFAULT ''
);

-- An outstanding proof challenge (muster#274): a nonce muster issued and no
-- device has answered yet. Here rather than in process memory so a nonce
-- issued by one replica can be answered on another. Answering it is one
-- DELETE ... RETURNING, so a nonce is spent exactly once across replicas.
-- Rows live for the nonce TTL (two minutes) and are swept by one DELETE on
-- the expiry expression, which the index below serves.
CREATE TABLE IF NOT EXISTS proof_challenge (
    nonce      text PRIMARY KEY,
    issued_at  double precision NOT NULL,
    ttl_s      double precision NOT NULL
);
CREATE INDEX IF NOT EXISTS proof_challenge_expiry
    ON proof_challenge ((issued_at + ttl_s));

-- A one-shot short renewal an administrator armed for one device (muster#22),
-- here rather than in process memory so the arm, the device's check-in and
-- its renewal can each land on any replica (muster#292). One row per key_id: a
-- renewal marks it taken before signing, then deletes it, or clears `taken`
-- if signing failed. `token` names one request, so a put-back never revives
-- a request that was cancelled or re-armed meanwhile.
CREATE TABLE IF NOT EXISTS short_renewal (
    key_id      text PRIMARY KEY,
    lifetime_s  double precision NOT NULL,
    armed_at    timestamptz NOT NULL,
    token       text NOT NULL,
    taken       boolean NOT NULL DEFAULT false
);

-- A device that presented a typed code and is waiting for a vouch. The CSR
-- and its public key are held here - never the private key, which never
-- left the device (CONTEXT.md). A scanned presentation is never stored:
-- minting its code was the vouch, so there is nothing pending to wait for.
CREATE TABLE IF NOT EXISTS ceremony_pending (
    request_id      text PRIMARY KEY,
    csr_der         bytea NOT NULL,
    public_key_der  bytea NOT NULL,
    device_name     text NOT NULL,
    presented_at    double precision NOT NULL,
    shape           text NOT NULL,
    role            text NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS ceremony_pending_presented_at ON ceremony_pending (presented_at);

-- Bounded cross-replica signing lease on a vouched pending request. NULL means
-- waiting for an administrator to vouch; a timestamp ahead of `now` means one
-- replica has claimed the request and is signing its certificate, so peer
-- replicas keep answering HTTP 202 on collect while list_pending and decline
-- hide it. Additive and nullable, touching no existing rows.
ALTER TABLE ceremony_pending
    ADD COLUMN IF NOT EXISTS issuing_until double precision;

-- CROSS-REPLICA ADMINISTRATOR REFRESH COORDINATION (muster#250).
--
-- Two replicas receiving concurrent requests with the same expired session and
-- rotating refresh token must not both spend the refresh token at the identity
-- provider. Keyed on the SHA-256 hex digest of the presented refresh token so
-- no plaintext refresh token ever reaches the database. `sealed_result` is
-- Fernet-encrypted with the deployment's shared flow key (`MUSTER_OIDC_FLOW_KEY`)
-- so the database never holds plaintext session or refresh tokens either.
CREATE TABLE IF NOT EXISTS admin_renewal (
    token_hash    text PRIMARY KEY,
    owner         text NOT NULL,
    leased_until  double precision NOT NULL,
    completed_at  double precision,
    sealed_result text
);

-- WHEN AN ADMINISTRATOR FORGOT THIS DEVICE (muster#370). NULL means it is on
-- the roster. Set only on a revoked row, once, by `record_forgotten`.
--
-- A TOMBSTONE, NOT A DELETE, and the reason is the schema above: a DELETE would
-- cascade to kith_certificate and drop the revoked serials from the CRL, and a
-- presented certificate with no row is written back by proof (muster#166),
-- which would make a forgotten device active again. The roster filters on this
-- column; proof, the CRL and OCSP keep reading the row, and `revoked_at` stays
-- set, so the key stays refused. Renewal does not touch it (not in the upsert).
ALTER TABLE kith_device
    ADD COLUMN IF NOT EXISTS forgotten_at timestamptz;

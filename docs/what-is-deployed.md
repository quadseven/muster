# What is actually deployed, and how to recreate it

Written 2026-08-19, the day the control plane first went up. Everything here was
applied by hand while standing it up; this file is what stops that being the only
record. **If it is not in here it is not reproducible**, and a cluster is not a
backup.

## The live state

**The deployment manifest itself is not in this repo.** It carries real,
identifying infrastructure IDs - a Cloudflare tunnel, a Cognito pool, the
operator's own admin identity - that have no business in an open-source repo.
It lives in a private operations repository, unmodified, comments and all;
this doc describes the shape rather than the exact bytes.

`muster.example` below stands in for whatever zone an operator actually runs
this on. It is RFC 2606 documentation space and will never resolve - substitute
your own hostname, and set `MUSTER_BASE_URL` to it (the server refuses to start
without it, deliberately: see `docs/administrator-sign-in.md`).

    zone        muster.example                   Cloudflare, active
    hostname    enroll.muster.example            CNAME -> cfargotunnel, proxied
    tunnel      a Cloudflare Tunnel, routing enroll.muster.example to the cluster
    route       enroll.muster.example            -> http://muster.muster.svc.cluster.local:80
    namespace   muster
    workload    Deployment muster, replicas 1    ghcr.io/quadseven/muster-server
                THE DIGEST LIVES IN THE MANIFEST AND NOWHERE ELSE.
                It was written out here too once and drifted within a day: a
                repin of the manifest left this line holding the old value,
                so the file whose job is to say what is running was wrong
                about the one field that identifies it. A value copied
                into prose is a value that will disagree with the thing
                that ships - which is why this doc no longer states it.
    service     muster                           :80 -> :8000
    CA          SSM /infra/muster/ca/            CN=<ca-subject>, expires 2036-08-16
    secrets     muster-ca, muster-sign-in, ghcr, muster-db
    kith store  Postgres, CloudNativePG on the LAN (active)
                postgres-rw.databases.svc.cluster.local:5432, database muster
                Live and reported ok on /readyz. Without MUSTER_DATABASE_URL,
                muster falls back to an in-memory kith, says so at boot and
                on /readyz, and keeps issuing. Step 6 below recreates it.

## Device certificate trust chain

The trust decision recorded in [DECISIONS.md](../DECISIONS.md#d31-one-household-trust-root-with-muster-as-an-intermediate) is an offline household root with the device CA below it. `MUSTER_CA_CERT` is an ordered PEM bundle: the signing intermediate first, followed by its parents through the root. `MUSTER_CA_KEY` must match the first certificate. The server validates the chain before it issues identities; enrollment and renewal responses carry the public chain. A single self-signed certificate remains supported until a deployment completes the cutover.

This describes supported code, not the live deployment. This change does not sign a certificate, replace a live secret, or re-enroll devices. Before cutover, record the active device count from the live store and plan to re-enroll those devices, because existing leaves were issued by the previous CA.

## The splash page's infrastructure, applied by hand and unmanaged

`site/` ships a static page, and `site/README.md` says "Cloudflare Pages,
serving this directory as the site root" and stops there.

> **Reference household deployment (Pulumi and splash page):** Three real pieces
> of infrastructure stand behind that sentence in the maintainer's estate and
> none of them is managed by Pulumi:
>
>     Pages project    <pages-project>                 created by hand via the CF API
>     apex CNAME       muster.example                  -> <pages-project>.pages.dev, proxied
>     custom domain    muster.example attached to the Pages project, set by hand
>
> **Deliberately outside Pulumi, and this is worth stating plainly rather than
> discovering by absence.** The muster control plane's own tunnel routes
> (`enroll`, `crl`, `ocsp` on this same zone) WERE once exactly this kind of
> by-hand gap - added at the Cloudflare edge on 2026-09-01/02 while Pulumi's
> `tunnel_public_ingress` still declared only one unrelated route, which meant
> the next `pulumi up` on that path would have deleted all three and taken the
> control plane's public face down with them. That landmine was real and is now
> DEFUSED: the 2026-09-03 infrastructure stack change absorbed all three into
> `tunnel_public_ingress`, and they are IaC-managed today.
>
> **The apex CNAME and the Pages project were never part of that absorption,
> and the maintainer's Pulumi config says so directly** (`pulumi/cloudflare/
> Pulumi.prod.yaml`, the comment beside the `muster` zone entry): the apex is a
> hand-made CNAME to the Pages project's own `pages.dev` address, and "stays
> outside this stack" in that comment's own words. So the risk here is the
> opposite shape from the tunnel landmine - not "an unrelated apply deletes
> this," since it was never in the applied config to begin with, but "a future
> migration absorbs the tunnel routes, is declared complete, and nobody notices
> the splash page was never covered." Check the 2026-09-03 infrastructure stack
> record before touching anything on this zone; it names exactly which three
> hostnames ARE IaC-managed now, which is precisely the list this splash page's
> own apex is not on.
>
> Moving the Pages project and the apex CNAME into Pulumi is a real option, and
> this stack already manages at least one other vendor-hosted static site's apex
> that way - but it is a decision an operator makes, not something to infer from
> this doc existing.

## The order it has to be done in

**1. The CA, once and only once.**

Generate a standalone CA key pair once (or sign an intermediate under an offline
root following [docs/offline-root-ceremony.md](offline-root-ceremony.md)) and
store the key and certificate in your secret manager outside the cluster:

```sh
cd server && uv run --python 3.12 python -m muster.cli init-ca --out-dir ./ca
```

Never overwrite a live CA. A second CA over the top of a live one does not fail
- it silently orphans every device the first one ever issued to, and they only
find out when their certificate expires.

> **Reference household deployment (SSM):** The maintainer generates and stores
> the CA in AWS SSM (Systems Manager Parameter Store) at `/infra/muster/ca/`
> using `cd server && uv run --group dev --with boto3 python tools/bootstrap_ca.py`,
> which refuses to run if `/infra/muster/ca/private_key` already exists.

**2. Secrets into the cluster.** Create the `muster` namespace and load the CA
key pair (`muster-ca`) from your secret manager. Administrator sign-in
(`muster-sign-in`, `docs/administrator-sign-in.md`) is no longer optional - the
shared bootstrap token that used to stand in for it before that secret existed
has been removed, so `app_from_env` refuses to start without it:

```sh
kubectl create namespace muster
kubectl -n muster create secret generic muster-ca \
  --from-file=ca.key=./ca/key.pem \
  --from-file=ca.crt=./ca/cert.pem
```

Create `muster-sign-in` using `--from-literal` as shown in
`docs/administrator-sign-in.md` so no value picks up a trailing newline.

> **Reference household deployment (SSM):** The maintainer pulls the CA from AWS
> SSM into `muster-ca` rather than from local files:
>
> ```sh
> KEY=$(aws ssm get-parameter --name /infra/muster/ca/private_key --with-decryption --query Parameter.Value --output text)
> CERT=$(aws ssm get-parameter --name /infra/muster/ca/certificate --with-decryption --query Parameter.Value --output text)
> kubectl -n muster create secret generic muster-ca --from-literal=ca.key="$KEY" --from-literal=ca.crt="$CERT"
> unset KEY CERT
> ```

**3. The image pull secret.** The Git repository is public, while its GHCR
container image package (`ghcr.io/quadseven/muster-server`) is private, so a
cluster pulling that image needs the `ghcr` pull secret (if you build and push
your own image to your own registry, configure credentials for your registry
instead, or omit this step for a public image). For GHCR, the token needs
`read:packages`:

```sh
kubectl -n muster create secret docker-registry ghcr \
  --docker-server=ghcr.io --docker-username=<your-user> --docker-password="<your-token>"
```

**4. The workload.**

```sh
kubectl apply -f <your-deployment-manifest.yaml>
```

See `.env.example` and `docs/administrator-sign-in.md` for what the four
secrets above (`muster-ca`, `muster-sign-in`, `ghcr`, `muster-db`) need to
contain - the manifest itself is intentionally not checked into this repo
(see "The live state" above).

**5. The public route.**

Point your ingress, reverse proxy, or tunnel at
`enroll.muster.example -> http://muster.muster.svc.cluster.local:80`, then add
the DNS record for it. Route your plain-HTTP `crl` and `ocsp` hostnames to the
same Service if you publish revocation endpoints.

> **Reference household deployment (Cloudflare Tunnel and NextDNS):** The
> maintainer fronts the cluster with a Cloudflare Tunnel and runs NextDNS on
> the household network. On that network, a newly registered domain must be
> allowlisted in NextDNS or it resolves to `0.0.0.0` from every house device
> (see "Things that cost time on the first run" below).

**6. The kith store.** Active in production; everything above works without
this in memory, and what Postgres buys is muster remembering the devices it
has issued to across a restart. These steps work against any Postgres cluster
reachable from your Kubernetes pods.

**Repin the image digest in your deployment manifest FIRST.** An old digest
names a build from before the kith existed, and the manifest is pinned by
digest precisely so it cannot quietly deploy code it does not describe.
Applying it without repinning sets `MUSTER_DATABASE_URL` on an image that has
never heard of it: nothing breaks, and nothing is recorded either, with
`/readyz` carrying no `kith` field at all to say so. The digest comes from
the run summary of `build - server image` on main: the "Multi-arch index"
line, not a per-arch `-amd64` or `-arm64` tag.

Before repinning, confirm the digest lists both worker architectures. A digest
that carries only one runs until a restart schedules the pod onto the other and
it dies with `exec format error`:

```sh
docker buildx imagetools inspect ghcr.io/<owner>/muster-server@sha256:<digest> \
  | grep -E 'Platform: +linux/(amd64|arm64)$'
# Expect two lines: linux/amd64 and linux/arm64. Anything else: do not promote.
```

muster gets its OWN database rather than a schema inside an existing one. That
is not tidiness: a different service once shared one database and one migration
chain with a second app, and running the migration from the second app wedged
that database for two days. A separate database makes that class of failure
impossible rather than unlikely, and muster's whole schema is two tables.

```sh
# a) Create a dedicated role and database on your Postgres primary.
psql "$POSTGRES_ADMIN_URL" -c "CREATE ROLE muster LOGIN PASSWORD '<generated>'"
psql "$POSTGRES_ADMIN_URL" -c "CREATE DATABASE muster OWNER muster"

# b) Apply the schema. The SAME file the server applies on every reconnect, so
#    what was run by hand and what ships cannot disagree about the tables.
DSN='postgresql://muster:<generated>@<postgres-host>:5432/muster'
psql "$DSN" < server/muster/sql/0001_kith.sql

# c) Store the DSN in your secret manager outside the cluster, then create the
#    Kubernetes Secret with --from-literal (NOT --from-file, to avoid trailing
#    newlines).
kubectl -n muster create secret generic muster-db --from-literal=MUSTER_DATABASE_URL="$DSN"
unset DSN

# d) Restart, and CHECK. The pod picks the store up at boot and nowhere else.
kubectl -n muster rollout restart deployment/muster
kubectl -n muster exec deploy/muster -- wget -qO- localhost:8000/readyz
#   {"status":"ok", ..., "kith":{"records":"postgres","state":"ok","deferred":0}}
#   "records":"memory" means the Secret is not being read. The env var is
#   optional in the manifest on purpose, so this is the check that replaces the
#   crash you would otherwise get.
```

> **Reference household deployment (CloudNativePG, tailnet, SSM):** The
> maintainer runs these commands against their CloudNativePG cluster
> (`kubectl -n databases exec -it postgres-1 -- psql ...`, service
> `postgres-rw.databases.svc.cluster.local:5432`) from a machine on their
> tailnet, and stores the DSN in AWS SSM at `/infra/muster/database-url` before
> copying it into the `muster-db` Secret.

The role needs CREATE on its own database, because the server re-applies
`0001_kith.sql` every time it opens a connection. That is deliberate: a store
that came back empty - a restored volume, a recreated cluster, a database
nobody ran the SQL against - otherwise leaves the pod perfectly healthy with
every write going to a backlog that will never drain. The file is create-only
and has no ALTER and no DROP in it, and muster is `replicas: 1` with `Recreate`,
so there is no second pod to race and no rolling deploy where two versions
disagree. **The first change that needs an ALTER is the point at which this
needs a real migration story**, and doing it by re-applying a create-only file
will not stretch to one.

## The asset store, and how to put something in it

The control plane stores operator files (wallpapers and APKs) on its persistent
asset volume. An operator uploads from any network that can reach Muster; the
device fetches by name over its own proven identity. The router's `/www` is not
an asset source for Muster-managed devices and must not serve their files.

The pod root filesystem remains read-only. Only the dedicated persistent asset
volume is writable by the application, mounted at the path configured by
`MUSTER_ASSET_DIR`. Keep the volume on durable storage and include it in the
cluster's normal backup plan. The application replaces files atomically and
serves no more than 32 MiB per asset.

```sh
# Upload bytes using the authenticated administrator session. `-b` supplies
# the session cookie obtained from the signed-in console; do not put it in a
# shared shell history or paste it into a public issue.
curl --fail-with-body -X PUT \
  -b 'muster_session=<administrator-session-cookie>' \
  --data-binary @./wall.png \
  https://<muster-host>/v1/assets/wall.png

# Compute the stanza and digest for the managed policy.
uv run --group dev python -m muster.cli asset ./wall.png

# Confirm the mounted store sees the upload.
kubectl -n muster exec deploy/muster -- wget -qO- 127.0.0.1:8000/readyz
#   "assets":{"directory":"/etc/muster/assets","readable":true,"assets":1}
```

The upload endpoint requires an administrator session, accepts a raw body,
refuses invalid names and files over 32 MiB, and returns the SHA-256 digest of
the exact bytes stored. The device fetch endpoint returns those bytes with
`X-Muster-Digest` and `Cache-Control: no-store`; the device independently checks
the digest from its policy before applying the file.

### Asset-store recovery

If `/readyz` reports `readable: false`, or device fetches return 503, restore
the asset volume before editing policy. Check the volume mount and storage
backend, restore the latest backup to the same `MUSTER_ASSET_DIR`, and verify
that `/readyz` reports it readable with the expected asset count. Re-upload any
missing file through `PUT /v1/assets/{name}` from an administrator session, then
compare the upload digest with the policy stanza. A missing store is a 503 and a
missing name is a 404; neither response authorizes removing managed files.

When moving off the legacy router, copy each referenced asset into Muster's
asset store, upload it, update policy with the returned digest, and verify a
managed device fetched it successfully. Then remove the asset files and HTTP
serving configuration from the router. Muster-managed devices must use only
Muster's authenticated asset endpoint.

`readable` now means muster can ACTUALLY read the share, not that a path was
configured. On a Secret volume those were the same thing; on a share that can
stop answering they are not.

**THREE THINGS THIS STORAGE DOES**, all of which the code accounts for:

- **Unavailability BLOCKS rather than erroring.** A measured 90-second drop hung
  a plain `ls` for 106 seconds and then returned success. Every touch in
  `assets.py` bounds every storage operation by `STORAGE_TIMEOUT_S`, because
  an unbounded read is a request thread muster never gets back - and enough of
  those stop enrollment, not just wallpapers.
- **The SMB CSI driver only runs on nodes that can reach the share.** The
  deployment carries a `nodeSelector` restricting muster to those nodes.
  Without it muster is schedulable somewhere it cannot start, and a pod stuck
  in `ContainerCreating` does not reschedule itself back.
- **A health check must touch STORAGE, not a socket.** A wedged share keeps the
  listener accepting while nothing behind it can read, so `/readyz` reports what
  it actually got from the share - within the bound, so it answers rather than
  hanging and getting the pod killed for it.

**CONFIRMED ON A REAL STALL, 2026-09-12 07:45:41Z-07:47:48Z** (muster#47). The
diagnosis behind `STORAGE_TIMEOUT_S = 2.0` (#42, revision 45) was written from
the SHAPE of the access log on two earlier outages, never from a caught stall -
118 in-pod samples had found nothing slower than 5ms, and the alternative
(node CPU contention) was still live. This one settles it: the share stalled
for real, 22 separate times inside two minutes, muster's `reachable()` logged
`asset store did not answer` on every one of them - the telemetry #42 added
for exactly this - and every `/readyz` request in the same two minutes still
answered 200. Pod restart count: 0 across the whole 8-day window this was
checked against. The bound worked under the exact condition it was sized for;
the failure mode of the two prior outages did not recur.

An asset the store cannot answer for is a **503**, never a 404. The agent
removes a file absent from a SUCCESSFUL answer, so a 404 would tell a device its
wallpaper had been withdrawn.

## Things that cost time on the first run

> **Reference household deployment (NextDNS):** **A new domain is dead on this
> network until it is allowlisted.** The NextDNS profile has `ddns` and
> `typosquatting` on, and a freshly registered domain on a cheap TLD trips one
> of them. It answers `0.0.0.0`, and the failure presents as "couldn't connect"
> rather than as anything mentioning DNS. Every device on the house network,
> including the phones muster is for, gets the same answer.
>
> ```sh
> curl -X POST -H "X-Api-Key: $KEY" -H 'Content-Type: application/json' \
>   "https://api.nextdns.io/profiles/$CFG/allowlist" -d '{"id":"muster.example","active":true}'
> ```
>
> macOS then holds the old answer in its own resolver cache for a while after
> the allowlist lands, which reads as the fix not having worked.

**A trailing newline in the admin token locks the console out completely.**
This one was live and cost real time. `print()` appends a newline,
`--from-file=/dev/stdin` stores it, so the server expected `"<token>\n"` while
the console trims what is typed. The correct token returned 401 forever, with
nothing on the login screen to suggest why. The server now `.strip()`s the
configured token, so the trap cannot come back, but the command above is fixed
too - a fix in one place only is a fix that the next person's copy-paste undoes.

**A new image can need a new env var, and the pod is right to refuse.** The
deploy that first served the agent endpoints crashed on `MUSTER_BASE_URL is not
set`. That is the guardrail, not a bug: the provisioning QR carries the address
a device enrolls against, and deriving it from the request `Host` would let anyone
who can set a header point a freshly wiped phone at their own server. The manifest
now states it. Worth knowing because `replicas: 1` means the old pod is gone
before the new one is ready, so this shape of failure is a short outage rather
than a blocked rollout.

**muster#17 added two more variables of that shape.** `MUSTER_CRL_URL` and
`MUSTER_OCSP_URL` are both required: the pod refuses to start without them,
and it refuses to start unless both are plain `http://` URLs with a hostname.
Not https: a verifier fetching a CRL over TLS would need the CRL host's own
certificate verified first, so the standards and every verifier that follows
these URIs use http, and the artifact is trusted because the issuer signs it.
(Until 2026-09-01 the check demanded https; setting the live env to http
against that build crashed the pod for 2m37s. The check is now the other way.)
Each is stamped into every certificate muster issues - the CRL distribution
point and the OCSP entry of the authority information access extension - and
each hostname is the one the matching public endpoint answers on. The refusal
exists because the failure it prevents is a silent one: nothing inside muster
ever follows either URL, so a default would ship unreachable example URIs in
every certificate and serve the endpoints on a hostname no request arrives
with, and nothing would disagree until a relying party did.

**The CA volume needs an fsGroup.** A secret volume is owned by root and the
container runs as 10001, so `defaultMode: 0400` gives `PermissionError` on
`ca.key` and a CrashLoopBackOff. `fsGroup: 10001` plus `0440` is what makes it
readable. The pod crashing there is correct behaviour, not a bug: `Authority.load`
refuses to invent a CA it cannot read.

**`gh auth refresh` fails after a username change.** `hosts.yml` caches the old
name, the browser returns the new one, and gh refuses the mismatch rather than
swapping credentials. Renaming the `user` and `users` keys in
`~/.config/gh/hosts.yml` fixes it and keeps the existing token.

## How the agent APK reaches the pod

Baked into the server image, not mounted beside it.

    check.agent-android.yml   builds the APK on an Android-SDK runner, uploads
                              artifact (kept 14 days); on a push to main it also
                              stores it on the `agent-apk` release, which never
                              expires
    build.server-image.yml    downloads the newest successful one from main,
                              or the stored release copy once that artifact
                              has expired, and COPYs it in at
                              /app/agent/muster-agent.apk
    deployment                MUSTER_AGENT_APK points at that path

> **Reference household deployment (mac mini):** In this repository's CI,
> `check.agent-android.yml` builds the release-signed APK on the maintainer's
> self-hosted mac mini runner where the Android signing key lives.

The reason it is baked rather than mounted: `/agent.apk` serves bytes and
`/agent.json` advertises the SHA-256 of the certificate those bytes are signed
with, and the two must describe the same file. A separately mounted APK can
drift from the image advertising it, and Android reports that mismatch only as
a generic "can't set up device" - on a phone that has already been wiped.

Two gates make a bad image impossible to publish rather than unlikely:

- The Dockerfile `COPY` fails the build if no APK was downloaded, so an image
  is never published whose provisioning QR points at a 404.
- A build step reads the signing certificate out of the APK **inside the built
  image** and prints the checksum to the run summary. An APK that is unsigned,
  or signed only with v2/v3, fails here rather than on the handset.

A `workflow_run` trigger rebuilds the image when the agent workflow succeeds on
main; without it a new agent would be built and never served.

## What happens when the kith store is unreachable

**muster keeps issuing and keeps renewing.** This is the deliberate answer, it is
in `server/muster/kith.py` and it is tested; it is not a hope about how Postgres
behaves.

The reason is that the two failures are not comparable. A device's membership of
the kith IS its certificate - there is no enable flag (`CONTEXT.md`) - so nothing
in the database is ever consulted to decide whether to sign. If it were:

    store down, issuance continues   a device list missing some rows, filled in
                                     when the store answers again
    store down, issuance stops       every device whose certificate expires
                                     during the outage LAPSES

and lapse is not a retry. A lapsed device cannot renew its way back; it enrolls
again from a fresh pairing code with a human holding it, and for a Device Owner
phone that means a factory reset. A stale device list is a worse graph. A lapsed
fleet is a day of work per handset.

So, concretely, while Postgres is away:

- **Writes are deferred, never refused.** Issuance, "last seen" and "collected"
  go into a bounded in-memory backlog and are replayed when the store answers.
  A background thread retries every 60s, because muster is quiet by design and
  waiting for the next request could be weeks.
- **Reads return 503, never an empty list.** `GET /v1/kith` says the store is
  unreachable. An empty list reads exactly like a fleet that has vanished, and
  sends whoever is looking after phones instead of after a database.
- **`GET /v1/kith/unrecorded` still answers**, from the pod's memory: every
  certificate signed and not yet written, by device, `deferred` while it is in
  the backlog and `dropped` once it fell off it. The roll carries the same list
  as `unrecorded` once the store is back, so a device the outage cost is named
  beside the devices it did not (muster#166).
- **`/readyz` stays 200** and reports the store as a field. Going unready would
  have Kubernetes pull the pod out of the Service, which stops enrollment and
  renewal for everything - the outage this design survives, arrived at through
  the health check instead of through the code.
  THAT HAPPENED ANYWAY, ONCE, BY TIMEOUT RATHER THAN BY VERDICT (2026-09-02
  05:40:13Z to 05:41:14Z, 61s). The ops-repo manifest set no `timeoutSeconds`
  on either probe, so both ran on Kubernetes' one-second default; at 05:40:00Z four cron jobs started on the pod's node,
  `/readyz` (a few filesystem touches through a thread pool) took longer than
  a second eight probes running, and the pod left the Service with no
  restart, no error, and `/livez` passing throughout. Nothing was refused
  that the logs can see - the next handset check-in was 05:41:29Z - but
  with `Recreate` and one replica that minute was an enrollment outage. The
  fix is the probe timeout in the manifest, which is Infra's; it landed as
  Deployment revision 44 at 05:49Z the same morning (readiness and liveness
  `timeoutSeconds: 5`, same image, http env), applied from the ops repo. The
  probe was right and the timeout was wrong: `/readyz` does real work, which
  is what makes it worth having, and making it cheaper to fit a one-second
  default would be walking toward a probe that can never fail. The 25m CPU
  request is the other half of the cause and was deliberately not bundled -
  on one replica with `Recreate`, a reschedule is its own outage.
- **Collection answers 503, not 404.** The agent treats 404 as "gone, stop
  polling" and anything unrecognized as retryable, so a 404 caused by a database
  would tell a device to abandon a certificate muster really did sign.
- **The store is left alone for 30s after a failure**, so requests during an
  outage do not each pay a connect timeout. "It does not fail" is not enough; it
  must not block either, or a control plane that is merely very slow gets
  debugged as though it were down.

**What is genuinely lost.** A deferred write lives in one pod's memory. If the
store is unreachable AND the pod restarts before it recovers, those rows are gone
- the devices keep working, because their certificates are their membership, but
muster will not list them again until they next prove possession, which every
device does at boot and at every check-in: a proof carrying a certificate this CA
signed and the kith does not hold writes the row from the certificate, with its
real serial and dates (#166). The **role** (the optional policy-scope label
assigned to a device; see [CONTEXT.md](../CONTEXT.md#the-nouns)) is not in the
certificate, so a device recorded that way has none until an administrator sets
it. The backlog
holds 512 entries and drops the oldest beyond that, counting
`custom.muster.kith.write.dropped` when it does; an unbounded one would turn a
store outage into an OOM kill, which would stop issuance by the back door.

Metrics worth a monitor: `custom.muster.kith.store.unreachable`,
`custom.muster.kith.write.dropped`, and the `deferred` count on `/readyz`.

## Why replicas: 1, and what it would take to change

**Shared state is in place; the number is still one.** The kith, the enrollment
ceremony (muster#243), proof challenges (muster#274), administrator session
renewal (muster#250) and armed short renewals (muster#292) all live in the shared
store, so any replica can serve any step. D36 in `DECISIONS.md` has the detail
and names what stays per process: the `state.issued` collection cache, which is
a cache in front of the store, and the per-device diagnostic and report rate
limits. Raising the replica count and changing the rollout strategy remain the
deployment manifest's decision, and `MUSTER_MULTI_REPLICA` is the switch that
makes the process refuse to start without the shared configuration it needs.

## What is NOT done yet

- **Edge mTLS.** Cloudflare has not been given the CA, so nothing validates
  client certificates at the edge. `/v1/enroll/*` must stay open regardless - a
  device enrolling has no certificate to present - but everything else should
  require one.
- **Access on the console.** Administrator sign-in (Cognito) is the only way
  in - the shared bootstrap token was removed. It needs an application client
  in the estate's identity provider and a `muster-sign-in` secret, both of
  which are a human's job - `docs/administrator-sign-in.md` says exactly what.
  `app_from_env` refuses to start without it. Like everything else here, none
  of it is in Pulumi yet.
- **The revocation hostnames ARE at the edge, by hand (2026-09-01 22:01Z).**
  Until that moment this bullet said "the tunnel still routes only
  `enroll.muster.example`" and warned that the extensions in issued
  certificates pointed somewhere unreachable. Now the tunnel's remotely
  managed ingress (configuration version 12) routes `crl.*` and `ocsp.*` to
  the same Service as `enroll.*`, two proxied CNAMEs exist in the zone, and
  the Deployment (revision 43, since 22:32Z; revision 39 first set them, over
  https, which was wrong) sets `MUSTER_CRL_URL` and `MUSTER_OCSP_URL` to
  those hostnames over plain http. What is still true: certificates issued BEFORE that moment
  carry no distribution point and gain one at renewal, at the pace devices
  choose. As noted above, Pulumi absorbed the `enroll`, `crl`, and `ocsp`
  tunnel routes into `tunnel_public_ingress` on 2026-09-03, so those three
  tunnel routes are now IaC-managed rather than at risk of removal on apply.
- **Outside the tunnel routes, the rest is not in Pulumi.** Pulumi manages
  the `enroll`, `crl`, and `ocsp` tunnel routes in `tunnel_public_ingress`,
  while the splash page (Pages project and apex CNAME) stays unmanaged and the
  remaining cluster and identity pieces above were applied by hand. This file
  is the interim record for those hand-applied pieces, not the destination.

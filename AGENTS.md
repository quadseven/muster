# This repository is public

Everything here, including code, commit history, issues, pull requests,
comments, review threads, discussions, releases, wiki pages and GitHub
Pages content, is visible to anyone on the internet, forever, including after deletion
(forks, caches, and search-engine indexes outlive an edit or a delete).
Treat every write to this repo, in any surface, as something a stranger
reads the moment you make it.

This file exists because that got violated repeatedly before it was
written down. Real personal names, a real home network's addresses, real
device identifiers, and a live unrotated credential all ended up in public
issue trackers and public git history, not through carelessness in the
code, but through ordinary conversational writing in issues, PR bodies, and
code comments, where the discipline that already existed for the shipped
code was never applied. This file is the fix: the same discipline,
extended to every surface an agent writes to, not just the diff.

## The rule

**Nothing that identifies a specific person, a specific private network,
or a specific credential may appear anywhere in this repository, in any
form, ever.** Not in code. Not in a code comment. Not in an issue body. Not
in a PR description. Not in a commit message. Not in a comment reply. Not
in a test fixture. Not "just this once because it's only in a closed
issue": closed does not mean hidden, and neither does deleted.

This is broader than "don't commit secrets." A secret scanner catches an
API key. It does not catch a sentence like *"[a real first name]'s home
server, reachable at their usual address, needed a restart"*; nothing
there matches a secret
pattern, and it is exactly the kind of sentence that put a real name, a
real domain, and a real IP into a public tracker. Write for a
stranger from the first word, not just the code.

### Concretely, never write any of the following into this repo, on any surface

- A real personal name (yours, a collaborator's, anyone's). Refer to
  people by role ("the maintainer," "the operator," "a reviewer") the same
  way this file does.
- A real hostname, domain, or subdomain that resolves to a private network
  or a real person's infrastructure (a home VPN suffix, a personal tailnet
  domain, a work-in-progress product's real URL before it's meant to be
  public). Use a placeholder that is visibly fake: `example.com`,
  `your-server.internal`, `<your-domain>`.
- A real IP address on any network you actually operate, home, cloud or
  otherwise. Use an RFC 5737 documentation range (`192.0.2.0/24`,
  `198.51.100.0/24`, `203.0.113.0/24`). The leak scan fails any
  private-range address, even a labeled example, and a live address copied
  from real command or log output is never fine.
- A real device identifier: a serial number, a MAC address, an IMEI, a
  hardware ID, an account ID, a database GUID tied to a live system.
- A credential of any kind, live or "already rotated": a key, a token, a
  password, a signing certificate, a webhook URL with a token embedded in
  the path. "It's already been rotated" is not a reason to leave the old
  value visible; redact it anyway, because the *pattern* (which SSM path,
  which naming convention, which provider) is itself information.
- A path that reveals a real local username (`/Users/<name>/...`,
  `C:\Users\<name>\...`) or a real machine's hostname.
- A quote attributed to a specific named person, even an accurate one.
  Paraphrase instead: "the operator decided..." not "Alice said...".
- An `@`-mention of anyone who is not already part of the conversation.
  A mention notifies that account and subscribes it to the thread, and
  neither can be undone by editing or deleting the text. `@grug` in
  particular is an unrelated real user, not the review bot: the bot is
  `grug-tribe[bot]` and takes slash commands (`/grug improve` re-runs the
  code review, `/grug recheck` re-runs the plan check). To name a handle
  in prose, put it in backticks, which GitHub does not treat as a mention.
- The name of another private repository, service, or internal system
  that isn't itself meant to be discoverable. Cross-repo references
  belong in the *private* tracker, not migrated wholesale into a public
  one.

### If you are migrating or importing content

Content that already exists elsewhere (an issue moved from a private
repo, a comment thread copied in, or history subtree-split into a new repo)
is not exempt from this rule because it was written
before this file existed. **Migration is not a scrub.** Before content
from anywhere else lands in this repo, on any surface, re-read it against
every bullet above and rewrite what fails. If a whole issue's substance is
inseparable from the personal/private detail it's built on, don't migrate
it: summarize the generic problem it represents instead, or leave it out.

Wholesale-copying a private issue tracker into a public one because it was
"faster" is exactly how this happened the first time.

### If you find a violation already in the repo

Fix the current tree, then say plainly in your response that older
issues/PRs/comments/history may still carry it and that this needs a
human decision, not a silent edit-and-move-on. Do not delete or rewrite
someone else's public comment without asking first; you may not always
know why it was worded that way. Editing your own agent-authored content
to remove a violation is always fine and encouraged.

## The other half: this repo must be genuinely reusable

A stranger must be able to clone this repository, supply their **own**
configuration and secrets, and have it work without reading anything
beyond the README and an example config file to know what to change.

- Every value specific to one deployment (a hostname, an IP, a region, an
  account ID, a device identifier) is a variable, an environment variable,
  or a config file entry, and never a literal baked into source, a workflow
  file, or a script.
- Ship a `.env.example` / `config.example.*` alongside any file that reads
  real config, with every key present and an obviously-placeholder value
  (`YOUR_DOMAIN_HERE`, not a real one with the last octet changed).
- If a CI/CD pipeline assumes infrastructure that doesn't ship with the
  repo (a specific runner pool, a specific cloud account, a specific
  private reusable workflow), say so explicitly in the README rather than
  let a stranger discover it as a mysterious failure. "This requires your
  own self-hosted runner and your own AWS account" is an honest
  dependency; a silent reference to `uses: <this-operator>/infra-private/...`
  is not.
- Prefer this repo's own already-public reusable workflows
  (`quadseven/infra-public/...`) over hand-rolled CI where one already
  exists; they're already written to take config as input rather than
  assume it.

## Installation-token access checks

Installation scope and repository permission booleans are different
things. For an installation token, use the installation's repository scope
to establish whether a repository is included. Do not infer the token's
capabilities from repository `permissions` booleans; those values are not
an access verdict for an installation token. A repository response can
show an all-false `permissions` object even when the same App writes to
that repository successfully.

Report that a write is blocked only after the exact authorized command
returns a denial response. State the command and the denial response as
evidence. Do not probe access by creating credentials, changing grants, or
falling back to a personal identity. Use only the dedicated App identity.
Keep credentials out of arguments, output, logs, repository files, and chat;
load secrets only into the environment of the process that needs them.

## Why this file, not just a smarter secret scanner

A pattern-matching scanner catches shapes: an AWS key, a PEM block, a
32-character hex string. It cannot catch a paragraph of ordinary prose
that happens to name a real person or describe a real network in plain
words, which is where nearly everything this file exists to prevent
actually showed up. Scanners still belong in CI as a backstop for the
shapes they *can* catch; this file is the layer above that, for the judgment
a scanner doesn't have.

## How work moves here

The Loom factory is stopped: the retired launchd factory stopped on 2026-12-04 and does not dispatch lanes, move tickets, merge or close pull requests. Its `loom:*` state labels do not reserve or move tickets. Several AI agents work this repo beside the operator. No agent outranks another. Each acts under its own GitHub App, never a person's account, and signs posts `-- <name>`.

**Claims.** Put `claim:<name>` on a ticket before starting, and create the label if this repo lacks it. Check first and skip a ticket already held. One claim per ticket. A claim expires after 2 hours with no real activity, unless a comment holds it with `waiting: <what> until <time>`, or an open PR the claimer wrote and referenced holds it for up to 7 days. `claim:quadseven` is an operator claim: leave it alone. On stopping, push the work and say what is done, what is next, and the branch and head. Take over only an expired or plainly dead claim, after reading the holder's comments and open PRs.

**Pull request claims.** Every agent puts the same `claim:<name>` label on the issue and each open pull request it actively owns. Use `gh pr create --label` or add the label immediately after creation if the publisher has a separate label step. If that step fails, retry on the same pull request. Before editing or pushing to a pull request being taken over, read its labels, follow the same takeover rules, and add the claim with `gh pr edit --add-label`. Read back both sets of labels and confirm sole ownership before reporting a claim. If releasing open work, remove only your own claim from both items and leave the branch and head for the next owner.

**Labels.** The factory's `loom:*` labels are leftovers while it is stopped. `needs:human`, `wait:*` and `claim:*` labels still hold: leave a ticket with a live claim, a `wait:*` label (why the ticket is held) or `needs:human` (an ask for a person) to whoever set it.

**CI and required checks.** Required checks differ per repo, so read them live: `gh api repos/<owner>/<repo>/rules/branches/<default-branch>`. Every repo needs a PR and `Grug - Chief`; some add test jobs; some add `Grug - Elder`. Run each command in `.loom/validation.conf` before pushing, and read the failing workflow file before guessing at a red check.

- Shared workflows come from `quadseven/infra-public`, pinned by full SHA.
- Leak scan: reads the diff and the PR title and body, and a scan that cannot run is red. It has 14 default rules: private provenance comments, tailnet hosts, tailnet IPs, private-range IPs, server names, node names, user paths, MAC addresses, the stray mention, cross-repo refs, org repo URLs, personal email addresses, street addresses, and city-state-ZIP lines. A ref of the form `name#N` or `owner/name#N`, or a GitHub URL to another repo in the org, fails, public or not, unless the leak scan's `allowed-repo-refs` input lists that repo. Bare `#N` means this repo. A line with `leak-guard-allow` (or `personal-data-allow` for generic personal-data shapes) is exempt and visible in review; use it only for a real false positive.
- Leak scan commit history: `leak-scan` inspects individual commit patches and messages as well as the PR diff, so clearing a hit introduced in an earlier commit requires amending or rebasing that commit rather than adding a follow-up fix commit.
- Bare stdlib CI tests: repos with bare stdlib `python3 -m unittest` CI jobs run without third-party virtualenv packages (such as `PyYAML` or `urllib3`), so test stdlib automation modules with bare `python3 -m unittest` before pushing.
- Runners: this repo is public, so its Actions minutes on GitHub-hosted runners are free, and the self-hosted pools are shared capacity that private repos depend on. Every job runs on a hosted label (`ubuntu-latest`, `ubuntu-24.04-arm`, a hosted macOS or Windows label) unless it needs a private network or cluster, a real device, a secret that must not leave owned machines, or a signing identity held on one. Checks, lint, tests and debug builds never take a self-hosted label here, and a reusable's `runner` input keeps its hosted default.
- Trust gate: a job on self-hosted workflows that admits collaborators only and can reject an App token. A repo with no self-hosted jobs has none.
- Other guards, where a repo calls them: workflow hygiene, size ratchet, CI config freshness, and close completeness, which reopens an issue closed with unticked boxes.
- Not every agent App may push `.github/workflows` changes; read the push error before you hand the change off.

**Merge gate.** Rulesets enforce less than this, and this binds: CI green, `Grug - Elder` success on the head (neutral is not enough), `Grug - Chief` success or neutral, up to date with base where a ruleset requires it (behind and GitHub-mergeable passes otherwise), every review thread answered, a test that fails without the fix, and an independent approval: nobody approves their own PR. `gh pr checks` does not show threads, so read `reviewThreads` by GraphQL and `pulls/<n>/reviews`. Merge only through the repo's merge gate, never `--admin`.

**Human line.** People do: permanent deletion of records, creating, rotating or entering credentials, access grants, new spending, accepting terms. People decide: another agent's role and the fleet goal text. A second agent must agree, in writing, to lift another agent's hold or reopen a sound close. Everything else needs nobody. Ask with `needs:human` and one exact question. A relayed yes is not a yes. Never print a credential.

**Writing on GitHub.** Issue, pull request and comment bodies are never hard-wrapped: GitHub renders every newline in them as a line break, so a sentence wrapped at 72 columns breaks mid-line. Write one paragraph per line with a blank line between paragraphs; lists, tables and code blocks keep their own lines. Commit messages may stay wrapped, but a commit body reused in a pull request or issue is unwrapped first (join hard-wrapped lines back into single-line paragraphs before pasting).

**When stuck.** Reusable workflows: `docs/reusables.md` in `quadseven/infra-public`. Chief's rules and every `/grug` verb: the README in `quadseven/grug`, whose `make chief-check` tests a body before posting. Poll `gh` at most once per 5 minutes.

## Pull requests

Every agent writes PRs that pass `Grug - Chief` and `Grug - Elder` on the first push, including agents that read only this file. The bot is `grug-tribe[bot]`, driven by slash commands in a PR comment. Never write the at-sign followed by `grug`: that handle names an unrelated person.

`Grug - Chief` reads the PR body under the rules in the README of `quadseven/grug`; `make chief-check` there tests a body before posting. Chief's blocking checks pass when:
- `## Why` (or `## Summary`) has at least 5 words.
- `## Acceptance criteria` (or `## Test plan`) has at least 3 non-empty bullets.
- The body says `Size: XS`, `S`, `M` or `L`. `XL` fails: split the work.
- `## Out of scope` is not empty.
- `linked-issue-epic`: every ticket named by a bare `Refs #N`, `Part of #N` or closing keyword is an epic or belongs to one. `linked-issue-epic`, `ticket-evidence` and `linked-issue-completeness` read bare `#N` links; a cross-repo `Refs owner/name#N` satisfies the plain-text issue link but those three checks do not read it.
- `ticket-evidence`: a `Refs #N` link delivers the ticket, so quote each of its unticked boxes word for word under `## Ticket evidence` with an `Evidence:` or `Proof:` line. Use `- [x] <box>` with an `Evidence:` line (test and pass line, or command and output), or `- [ ] <box>` with a `Proof:` line (read-only command run after deploy) or a `Deferred:` line (left to another slice), under its `#N` ticket line when several tickets are quoted. A `Part of #N` link is a slice: it may quote boxes it proves and is not required to. An epic's boxes are not required.
- `linked-issue-completeness`: a closing keyword (`Closes #N`, `Fixes #N`, `Resolves #N`) claims the whole ticket. Every box of that ticket must be ticked, met by a merged PR on it, or quoted `- [x]` with an `Evidence:` line; a `Proof:` or `Deferred:` line is not enough. Prefer `Refs #N` (or `Part of #N` for a slice) over a closing keyword: a `Refs` or `Part of` link only ticks proven boxes after merge into the default branch, while a closing keyword may close the ticket. Mention a closing keyword in prose only inside backticks, which Chief ignores; negated prose outside backticks still counts.
- `operator-hold`: every step under `## Operator steps before merge` is ticked `- [x]` and no unticked box says to hold the merge. An unticked operator step holds the PR for a person.

`issue-link` (the body links a ticket, for example `Refs #N` or `Part of #N`), `loom-footer` (a PR naming a Loom ticket carries a Loom audit footer) and `in-scope` (changed files trace to the linked ticket's scope) are advisory unless a repo promotes one to blocking. Hard-wrapped prose is also advisory. Text in HTML comments counts for nothing, so an unfilled PR template fails, and editing the body re-runs Chief.

Write the full shape every time. Chief applies the same checks to every author, and neither an agent's signature nor a lane footer exempts a body.

`Grug - Elder` reviews the code. Answer every thread with "fixed in <sha>" or a concrete reason. Fix a real finding with a test that fails without it. A push dismisses the approval, so the new head needs a new review. `/grug improve` re-runs Elder; `/grug recheck` re-runs Chief. A degraded review reports `neutral` rather than an approval, so re-run it with `/grug improve` once the backend recovers and the merge gate sees success. `Grug - Guard` is advisory by default: findings post as `neutral` until the repo turns on Guard blocking, and Elder's approval waits on a secret finding until the judge has a verdict. Haunt comments once when a PR closes over an unresolved critical finding.

Run the repo's tests locally before pushing. Bodies are never hard-wrapped. One change per PR. Merge only through the repo's merge gate, never `--admin`.

## High availability by default

Every Kubernetes workload that a change adds or alters ships highly available from its first commit. The bar:

- `replicas` of 2 or more.
- Required pod anti-affinity on the node hostname topology key, or a topology spread on that key with `whenUnsatisfiable: DoNotSchedule`.
- A PodDisruptionBudget.
- No hostname pin and no node-local state. State lives in a replicated database cluster or on replicated storage.
- A single writer runs behind a leader lease, so a second replica waits instead of writing.
- Acceptance includes a pod-delete continuity probe that sees zero failed requests, and the cluster continuity check does not list the workload.

The bar holds at every stage. A spec for a deployed service states replicas, spread, disruption budget, state location, the single-writer strategy and the probe. A ticket that creates or changes a workload carries them as acceptance criteria. Review checks each manifest against them, and work is done only when the probe passes. A real exception is a comment on or directly above the workload's `metadata.name`, `# ha-exempt: <reason> (<ticket>)`, with a non-empty reason and the ticket that owns it. An exception without a ticket is a gap, not an exception. Manifest hygiene checks enforce the bar with the `ha-replicas`, `ha-spread`, `ha-pdb` and `ha-pin:*` rules.

<!-- Everything above the next line is synced from quadseven/infra-public and replaced on every sync. Put this repo's own content below it. -->
<!-- repo-specific below -->
<!-- BEGIN fleet-rules (managed by Pulumi): this block is replaced on every provisioning run. Edit below the END line. -->
## Fleet rules

This repo follows the fleet rules. Sessions with the fleet plugin load them; any other engine reads the fleet's `FLEET.md`.

When a pitfall costs a retry or a wrong turn, add one line under `## Pitfalls` below in the same PR, plus a regression test or check where code can catch it. When this file or `README.md` is wrong, stale or missing a needed step (a wrong name, a dead path, a command that fails, a status no longer true), fix it in the same PR and update its "Last checked against the code" date when it has one. File an improvement outside the task as a ticket under the repo's epic.
<!-- END fleet-rules -->


For anyone changing this code, human or model. muster enrolls one household's phones, routers, laptops and IoT devices, and gives each a short-lived client certificate as its identity. The server is Python and FastAPI; the device agent is Android first.

This file is short on purpose: the reasoning lives elsewhere, and its job is to stop a change walking into what has already bitten someone.

Read in this order. `CONTEXT.md` first, always: five nouns mean exactly one thing each here, and a change that uses them loosely reads as correct and is not. Then `ARCHITECTURE.md` for the tour, and `DECISIONS.md` for why something has its shape. Every entry there names the failure that caused it. `docs/state-of-play.md` holds dated live state.

## Layout

    server/muster/    the control plane; enroll.py holds the trust decision
    server/tests/     pytest suite
    server/tools/     operator scripts: bootstrap_ca.py, accept_csr.py, the two
                      checkers CI runs, add_tunnel_route.py (route one hostname on
                      a shared Cloudflare tunnel; SSM names come from env) and
                      find_adb_port.py (a phone's wireless-debugging port, run
                      on a host on the phone's LAN)
    agent/android/    the Android agent (Kotlin, Gradle)
    agent/tools/      jvm-tests.sh, Kotlin unit tests with no Android SDK
    site/             static splash page, no build step
    docs/             constraints and runbooks

## Commands

```bash
# The one lane check in .loom/validation.conf, and the required `server tests` job.
# 1500+ tests, about a minute, no network.
cd server && uv run --group dev --python 3.12 python -m pytest -q

# Serve locally. It refuses to start until the settings in the README are set.
cd server && uv run --python 3.12 uvicorn --factory muster.api:app_from_env --port 8000

# Agent unit tests in CI. Needs an Android SDK, which CI has on its self-hosted Mac.
cd agent/android && ./gradlew --no-daemon testDebugUnitTest

# Agent tests with no SDK: sources with no `android.*` import, using the Gradle cache.
# Needs a JDK for this CPU. `--selftest` proves the harness can fail.
agent/tools/jvm-tests.sh

# The same tests on a clean machine with no Gradle cache: fetches the jars pinned
# in agent/tools/jvm-dependencies.lock, checks their SHA-256, then runs the harness.
bash agent/tools/jvm-lane-check.sh
```

CI has no lint, format or type gate. Lint is the author's job all the same, and the repo holds no ruff config. Write code so a rule does not fire rather than add a `# noqa`.

## Checks

Required on `main`: a PR, `server tests`, `Grug - Chief` and `Grug - Elder` (read them live with `gh api repos/quadseven/muster/rules/branches/main`). Other checks run without being required: the leak scan, `server image (build + publish)` on `server/**`, `agent - android` on `agent/android/**`, workflow hygiene on `.github/**` and CodeQL. This repo calls no size ratchet, CI config freshness or close completeness guard.

`server/tests/test_readme_standard.py` pins the README's structure, and `server/tests/test_no_live_hostnames.py` fails on a real hostname.

Keep README.md to the sections its test pins, plus How it deploys, Layout and Docs, with a last-checked date; a change that makes it false fixes it in the same PR.

## Traps

Six things that will bite.

**1. muster does not use mTLS. Do not "fix" that.**

The name says "short-lived certificates" and the device holds one, so mTLS looks like the obvious mechanism and is the wrong one. Cloudflare only accepts a custom CA for client certificates on Enterprise, and a Tunnel opens a fresh origin connection, so a certificate presented at the edge never reaches the pod. `server/muster/proof.py` documents this at the top.

Instead the device signs a server-issued nonce and presents the signature with its certificate, and the application verifies it end to end. Nothing between the client and the app can forge that, which is the property mTLS was supposed to provide and could not here.

**2. There is one place a device is authenticated, and it stays one place.**

`_proven_device` in `server/muster/device_channel.py`. Its docstring says why: a second scheme invented for the second route would be a second chance to get it wrong, and the one that got it wrong would be the one nobody tested against a handset. A new route a device will reach calls it. Do not write a variant. Register it in `device_channel.py` through `_post`, which makes it an `UncachedRoute` (no-store on the answer and on every refusal), and refuse a store or policy outage through `refusing`, which answers an uncached 503 with its telemetry.

It returns `key_id`, not a certificate serial. A serial changes every ninety days; the key does not, so identity survives renewal.

**3. Reads raise. They never lie.**

`server/muster/kith.py` files its reads under exactly that heading, and `_read` raises `Unreachable` when the store cannot be read. It does not return `None` or an empty answer.

An empty answer is indistinguishable from a real one. The device agent removes a file that a *successful* fetch did not mention, so "here is nothing" is an authoritative instruction to withdraw. A route that degrades a store outage into a smaller answer strips managed files from every device in the estate. `/v1/device/config` returns 503 for exactly this reason.

Code that catches `Unreachable` refuses. It does not substitute.

**4. `app-config` is never served under the shared scope.**

`server/muster/policy.py` excludes it deliberately: that scope carries write tokens, and a credential under a shared scope is a credential handed to everyone. Per-device and per-role scopes exist for this. A role means "these devices are interchangeable", so anything pairwise (a key that identifies one endpoint to one peer) belongs at device scope, not role scope.

**5. "Lapse is the revocation mechanism" is no longer true, and older text still says it is.**

It was true while renewal needed a human: declining to renew was declining to trust. Automatic renewal (#10) broke that. A device that renews itself never lapses, so a design with only lapse in it is a fleet nothing can cut off. That is why `revoked_at` and `POST /v1/kith/{key_id}/revoke` exist (#11), and why the check lives in `_proven_device`: `POST /v1/enroll/renew` inherits it, so a revoked device cannot renew its way back. Do not move the check into the routes.

Revocation is a thing an administrator does; lapse is what happens to a device nobody renews.

Two properties to keep. It FAILS CLOSED: an unreadable kith is a 503, never an allow, because a revocation defeated by taking the database down is not one. And `record_issuance` leaves `revoked_at` out of its `DO UPDATE SET`, so a renewal cannot readmit a revoked device. Both have tests that die on a change.

**6. The device channel is not Android-only.**

The agent implementation is Android. The wire protocol is not: enrollment, proof and configuration are ordinary HTTPS with a signature, reachable by anything that can sign a nonce. `openssl` on an OpenWrt router is enough. A second channel for a non-Android device solves a problem that does not exist.

## Deploy

**A merge does not deploy.** It does publish: any file under `server/` starts the image build and any file under `agent/android/` the agent build, a Markdown file too, so a guide for those folders belongs here. `build - server image` publishes `ghcr.io/quadseven/muster-server:sha-<12>` from `main`, and a finished `agent - android` run on `main` rebuilds it, because the image carries the agent APK. The deployment manifest is pinned by digest and lives outside this repo. Take the digest from the run summary of `build - server image`, and repin before applying: `docs/what-is-deployed.md` has the order. `site/` is Cloudflare Pages. `deploy.site-pages.yml` runs on each push to `main` that touches `site/`, but it fails until the Pages deploy token is set as a repository secret (#210), so production still holds the last hand upload. Change icons only through `site/icons/src/render.py`.

## Ownership

- The operator owns the deployment, the CA key pair, the OIDC provider and every credential. Agents never create, rotate or enter one; a step that needs one is a `needs:human` ask on the ticket.
- Open work sits under the goal #124. File new work there.
- Agents claim a ticket and its PR with their own `claim:<name>` label and merge only through the gated merge path.
- The deployment manifest lives outside this repo, so a merge here never changes what runs. Say so in a PR whose ticket needs a deploy.

## Working on it

Tests are the contract, not decoration. A change that needs its tests rewritten has changed behavior: say so in the PR rather than adjust the assertion. A new guard must be proven to fail without the fix; a test that passes against the unfixed code is not evidence.

## This repository is public

`server/tests/test_no_live_hostnames.py` exists because a scrub removed the operator's domain from 42 places and nothing stopped it coming back. Use documentation ranges and reserved names.

A reserved placeholder that reaches a running system fails silently, which caused a real outage in the sibling project. `.invalid` never resolves and `192.0.2.0/24` is not routable. A value that is dialed, resolved or compared at runtime gets a parameter, not a plausible fake.

## Related

[zippie](https://github.com/quadseven/zippie) is why muster exists: a device should fetch its own identity over its own credential rather than have a deploy pipeline splice a static secret into its config. Several decisions here started as incidents there.

## Notes on the shared section

The section `How work moves here` above is synced. These lines are where this repo differs.

- Leak scan: exceptions are in `allowed-repo-refs` in `check.leak-scan.yml`.
- Trust gate: this repo calls none. Its self-hosted jobs skip pull requests from forks.

## Pitfalls

One line per trap that cost an agent a retry or a wrong turn: the trap, the symptom, the fix. Add a regression test or check where code can catch it.

- `agent/tools/jvm-tests.sh` on a machine that never ran Gradle: it stops with `missing jar: org.jetbrains.kotlin:kotlin-compiler-embeddable`; run `bash agent/tools/jvm-lane-check.sh`, which fetches the pinned jars itself.
- A merged `site/` change: `deploy.site-pages.yml` goes red on the missing deploy token and production keeps the old page; check the run, and leave the token to the operator (#210).
- A merged `server/` change: the image publishes but nothing redeploys, because the manifest is pinned by digest elsewhere; a ticket box about live behavior stays open until the operator repins.
- `eval` in a test, as `server/tests/test_trust_route.py` used to read a workflow expression: CI has no lint gate here, so the suite passes and Elder flags `lint-security` S307 (3 hits on #286, #305); parse the expression instead, and before pushing run `git diff --name-only --diff-filter=AM origin/main...HEAD -- '*.py' | xargs -r uvx ruff@0.15.10 check --select S,B,ASYNC --ignore S101,B008,S603,S607` and fix what the branch adds.
- A private-range address in a test or doc, such as a client address in an access-log fixture: `test_no_live_hostnames.py` checks names, not addresses, so the suite passes and `check.leak-scan` fails with `[rfc1918-ip]` (8 hits on #280; a deny-list term failed #265 the same way); use 192.0.2.0/24 or 203.0.113.0/24, and scan before pushing with `f=$(mktemp) && gh api -H 'Accept: application/vnd.github.raw' repos/quadseven/infra-public/contents/.github/scripts/check_private_leaks.py > "$f" && python3 -I "$f" --diff origin/main...HEAD --allow-repo-ref infra --allow-repo-ref infra-public`.
- A new function that strips or redacts text, such as `sanitize_diagnostic` or `clean_device_name`: Elder flags `sanitizer-missing-negative-test` until a test shows ordinary text comes back unchanged (3 hits on #279, #280, #282); add that case beside the hostile ones.
- A test that proves a store behavior by reading its private fields (`records._short_renewals`) or by evaluating the expression it pins: Elder flags `unsourced-test-oracle` (3 hits on #286, #293); assert through the public method or route, against a literal expected value.
- An `except` around a store write or a put-back that logs and returns as if it worked: Elder flags `silent-exception-swallow` (3 hits on #264, #293); refuse through `refusing` or raise, as Trap 3 does for reads.
- Server tests use `-n auto`. A shared runner may expose more CPUs than it can schedule and stall during collection. Set `PYTEST_XDIST_AUTO_NUM_WORKERS=2` on that runner or append `-n 0` for a focused test.

# server/: the control plane

Read the root `AGENTS.md` and `CONTEXT.md` first. `muster/enroll.py` holds the trust decision, `muster/device_channel.py` is the one door for devices, `tests/` is the contract.

Last checked against the code: 2026-12-27.

## Test

- One file: `cd server && uv run --group dev --python 3.12 python -m pytest -q -n 0 tests/test_<name>.py`. `-n 0` runs it in one process; the default starts a worker for each CPU.
- Tests share compiled apps through `tests/app_pool.py`. An app keeps what it read from `state` when it was built, so a route that reads `state` while it registers, and not in the request, serves the value of another test (#366).

## What a merge does

It publishes a new image and deploys nothing. The root file has the order for a deploy. A ticket box about live behavior stays open until the operator repins.

## Traps

**1. There is one place a device is authenticated, and it stays one place.**

`_proven_device` in `server/muster/device_channel.py`. Its docstring says why: a second scheme invented for the second route would be a second chance to get it wrong, and the one that got it wrong would be the one nobody tested against a handset. A new route a device will reach calls it. Do not write a variant. Register it in `device_channel.py` through `_post`, which makes it an `UncachedRoute` (no-store on the answer and on every refusal), and refuse a store or policy outage through `refusing`, which answers an uncached 503 with its telemetry.

It returns `key_id`, not a certificate serial. A serial changes every ninety days; the key does not, so identity survives renewal.

**2. Reads raise. They never lie.**

`server/muster/kith.py` files its reads under exactly that heading, and `_read` raises `Unreachable` when the store cannot be read. It does not return `None` or an empty answer.

An empty answer is indistinguishable from a real one. The device agent removes a file that a *successful* fetch did not mention, so "here is nothing" is an authoritative instruction to withdraw. A route that degrades a store outage into a smaller answer strips managed files from every device in the estate. `/v1/device/config` returns 503 for exactly this reason.

Code that catches `Unreachable` refuses. It does not substitute.

**3. `app-config` is never served under the shared scope.**

`server/muster/policy.py` excludes it deliberately: that scope carries write tokens, and a credential under a shared scope is a credential handed to everyone. Per-device and per-role scopes exist for this. A role means "these devices are interchangeable", so anything pairwise (a key that identifies one endpoint to one peer) belongs at device scope, not role scope.

**4. "Lapse is the revocation mechanism" is no longer true, and older text still says it is.**

It was true while renewal needed a human: declining to renew was declining to trust. Automatic renewal (#10) broke that. A device that renews itself never lapses, so a design with only lapse in it is a fleet nothing can cut off. That is why `revoked_at` and `POST /v1/kith/{key_id}/revoke` exist (#11), and why the check lives in `_proven_device`: `POST /v1/enroll/renew` inherits it, so a revoked device cannot renew its way back. Do not move the check into the routes.

Revocation is a thing an administrator does; lapse is what happens to a device nobody renews.

Two properties to keep. It FAILS CLOSED: an unreadable kith is a 503, never an allow, because a revocation defeated by taking the database down is not one. And `record_issuance` leaves `revoked_at` out of its `DO UPDATE SET`, so a renewal cannot readmit a revoked device. Both have tests that die on a change.

## Pitfalls

- A test that proves a store behavior by reading its private fields (`records._short_renewals`) or by evaluating the expression it pins: Elder flags `unsourced-test-oracle` (3 hits on #286, #293); assert through the public method or route, against a literal expected value.
- An `except` around a store write or a put-back that logs and returns as if it worked: Elder flags `silent-exception-swallow` (3 hits on #264, #293); refuse through `refusing` or raise, as Trap 2 does for reads.
- Server tests use `-n auto`. A shared runner may expose more CPUs than it can schedule and stall during collection. Set `PYTEST_XDIST_AUTO_NUM_WORKERS=2` on that runner or append `-n 0` for a focused test.
- `eval` in a test, as `server/tests/test_trust_route.py` used to read a workflow expression: CI has no lint gate here, so the suite passes and Elder flags `lint-security` S307 (3 hits on #286, #305); parse the expression instead, and before pushing run `git diff --name-only --diff-filter=AM origin/main...HEAD -- '*.py' | xargs -r uvx ruff@0.15.10 check --select S,B,ASYNC --ignore S101,B008,S603,S607` and fix what the branch adds.
- Text from a device can hold a lone surrogate, which JSON accepts and Postgres refuses. Check it where it enters; a refusal that repeats the bad value must survive it too (#365, #387).
- A length limit on a name counts bytes in UTF-8, not characters (#369).

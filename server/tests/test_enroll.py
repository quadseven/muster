"""The enrollment exchange, and every way it says no.

These tests are the reason the state machine is separate from HTTP: each rule
here is about time or about a wrong answer, and both are miserable to exercise
through a web framework. The clock is injected, so every expiry rule is a
one-line move rather than a sleep.

The one to read first is `test_a_racer_who_guesses_the_code_still_needs_a_vouch`.
It is the attack the design exists to survive, and it is the reason `vouch()`
takes a fingerprint at all.

Then read `test_a_scanned_code_is_not_guessable_because_nothing_compares_it`,
which is the same attack against a device nobody is holding. There is no second
screen there, so the vouch cannot catch the racer - and the answer is that the
racer cannot reach the queue at all.
"""
from __future__ import annotations

import pytest

from muster.enroll import (
    CODE_RETENTION_S,
    DEFAULT_CODE_TTL_S,
    DEFAULT_SCANNED_CODE_TTL_S,
    MAX_ATTEMPTS,
    MAX_CODE_LENGTH,
    MAX_CODE_TTL_S,
    PENDING_TTL_S,
    Enrollment,
    Outcome,
    Refused,
    Shape,
    clean_device_name,
    fingerprint,
)

CSR = b"-----BEGIN CERTIFICATE REQUEST-----fake"
PUB = b"\x30\x59\x30\x13device-public-key"
OTHER_PUB = b"\x30\x59\x30\x13somebody-elses-key"


class Clock:
    def __init__(self) -> None:
        self.t = 1000.0

    def __call__(self) -> float:
        return self.t

    def advance(self, s: float) -> None:
        self.t += s


@pytest.fixture()
def enroll():
    return Enrollment(clock=Clock())


def _present(e, code, pub=PUB, name="pixel-6a"):
    return e.present(code, CSR, pub, name)


# ---- the happy path ------------------------------------------------------


def test_a_vouched_device_is_issued(enroll):
    code = enroll.mint()
    pending = _present(enroll, code)
    vouched = enroll.vouch(pending.request_id, pending.fingerprint)
    assert vouched.csr_der == CSR
    assert vouched.device_name == "pixel-6a"


def test_the_fingerprint_is_readable_aloud(enroll):
    """It exists to be compared BY EYE between a console and a phone. An
    unbroken 64-char hex run is the shape people skim instead of checking."""
    fp = fingerprint(PUB)
    assert fp.count(" ") == 3 and len(fp) == 19
    assert fp == fp.upper()


def test_the_same_key_always_fingerprints_the_same(enroll):
    assert fingerprint(PUB) == fingerprint(PUB)
    assert fingerprint(PUB) != fingerprint(OTHER_PUB)


# ---- THE attack ----------------------------------------------------------


def test_a_racer_who_guesses_the_code_still_needs_a_vouch(enroll):
    """The case the whole design is shaped around.

    Six digits is guessable. Assume the attacker wins the race and presents
    THEIR key against the administrator's freshly minted code. The
    administrator is holding their own phone, reading their own fingerprint off
    it. Vouching must fail, because the pending request carries a fingerprint
    that is not the one in their hand.
    """
    code = enroll.mint()
    attacker = _present(enroll, code, pub=OTHER_PUB, name="not-your-phone")

    honest_fingerprint_on_my_phone = fingerprint(PUB)
    with pytest.raises(Refused) as caught:
        enroll.vouch(attacker.request_id, honest_fingerprint_on_my_phone)
    assert caught.value.outcome is Outcome.FINGERPRINT_MISMATCH


def test_vouching_cannot_be_done_on_the_request_id_alone(enroll):
    """A vouch that took only an id would confirm "an enrollment is pending",
    which is exactly what the racer arranged. The signature requires the
    fingerprint, so this is a type-level guarantee rather than a habit."""
    import inspect

    params = inspect.signature(Enrollment.vouch).parameters
    assert "seen_fingerprint" in params
    assert params["seen_fingerprint"].default is inspect.Parameter.empty


def test_a_fingerprint_typed_with_odd_spacing_still_vouches(enroll):
    """The operator is typing or eyeballing this, not pasting it. Being strict
    about whitespace would train them to copy-paste, which defeats the point of
    comparing it by eye in the first place."""
    code = enroll.mint()
    pending = _present(enroll, code)
    messy = "  " + pending.fingerprint.replace(" ", "").lower() + "  "
    assert enroll.vouch(pending.request_id, messy).csr_der == CSR


# ---- the four ways a code is refused -------------------------------------


def test_an_unknown_code_is_refused(enroll):
    minted = enroll.mint()
    wrong = f"{(int(minted) + 1) % 10 ** 6:06d}"
    with pytest.raises(Refused) as caught:
        _present(enroll, wrong)
    assert caught.value.outcome is Outcome.NO_SUCH_CODE


def test_a_code_is_single_use(enroll):
    code = enroll.mint()
    _present(enroll, code)
    with pytest.raises(Refused) as caught:
        _present(enroll, code)
    assert caught.value.outcome is Outcome.CODE_USED


def test_a_code_expires(enroll):
    code = enroll.mint(ttl_s=300.0)
    enroll.clock.advance(300.0)
    with pytest.raises(Refused) as caught:
        _present(enroll, code)
    assert caught.value.outcome is Outcome.CODE_EXPIRED


def test_a_code_still_works_just_before_it_expires(enroll):
    code = enroll.mint(ttl_s=300.0)
    enroll.clock.advance(299.0)
    assert _present(enroll, code).device_name == "pixel-6a"


def test_guessing_burns_the_window(enroll):
    """MAX_ATTEMPTS is what turns "seconds to brute force" into "you get a
    handful of tries and then you are racing a human who has to re-mint"."""
    code = enroll.mint()
    for _ in range(MAX_ATTEMPTS):
        with pytest.raises(Refused):
            _present(enroll, "999999" if code != "999999" else "111111")
    with pytest.raises(Refused) as caught:
        _present(enroll, code)
    assert caught.value.outcome is Outcome.TOO_MANY_ATTEMPTS


def test_a_wrong_guess_does_not_burn_an_already_used_code(enroll):
    """Charging used codes would be pointless bookkeeping, and it would make
    CODE_USED report TOO_MANY_ATTEMPTS after enough noise - a confusing answer
    to "why did my enrollment fail"."""
    code = enroll.mint()
    _present(enroll, code)
    for _ in range(MAX_ATTEMPTS + 3):
        with pytest.raises(Refused):
            _present(enroll, "000001")
    with pytest.raises(Refused) as caught:
        _present(enroll, code)
    assert caught.value.outcome is Outcome.CODE_USED


# ---- vouching on nothing -------------------------------------------------


def test_vouching_for_an_unknown_request_is_refused(enroll):
    with pytest.raises(Refused) as caught:
        enroll.vouch("no-such-request", fingerprint(PUB))
    assert caught.value.outcome is Outcome.NOT_PENDING


def test_a_request_can_only_be_vouched_once(enroll):
    code = enroll.mint()
    pending = _present(enroll, code)
    enroll.vouch(pending.request_id, pending.fingerprint)
    with pytest.raises(Refused) as caught:
        enroll.vouch(pending.request_id, pending.fingerprint)
    assert caught.value.outcome is Outcome.NOT_PENDING


# ---- housekeeping --------------------------------------------------------


def test_sweep_drops_only_codes_past_retention(enroll):
    """muster#103 changed this test's contract on purpose: a used code used to
    drop on the first sweep, which is exactly what lost the CODE_USED refusal.
    Now a used code stays reportable through retention, and only a code past
    TTL + retention goes."""
    live = enroll.mint(ttl_s=300.0)
    spent = enroll.mint()
    _present(enroll, spent)
    enroll.clock.advance(10.0)

    assert enroll.sweep() == 0, "the used code is still evidence inside retention"
    assert live in enroll.codes
    assert spent in enroll.codes
    assert enroll.store.find_code(live) is not None
    assert enroll.store.find_code(spent) is not None

    enroll.clock.advance(DEFAULT_CODE_TTL_S + CODE_RETENTION_S)
    assert enroll.sweep() == 2
    assert enroll.codes == {}
    assert enroll.store.list_codes() == []


def test_sweep_keeps_a_used_code_reportable_through_retention(enroll):
    """muster#103: a replay inside the retention window must still be CODE_USED,
    not NO_SUCH_CODE. Sweeping a code the moment it dies loses the refusal
    muster#48 was asked to preserve: telling a stale QR from a replay apart."""
    spent = enroll.mint()
    _present(enroll, spent)
    enroll.clock.advance(DEFAULT_CODE_TTL_S + 10.0)  # past the TTL, inside retention

    assert enroll.sweep() == 0, "a used code inside retention is still evidence"
    with pytest.raises(Refused) as caught:
        _present(enroll, spent)
    assert caught.value.outcome is Outcome.CODE_USED


def test_an_unused_expired_code_stays_reportable_through_retention(enroll):
    """muster#103: the same for CODE_EXPIRED - the honest answer until retention
    ends, after which the code is gone and NO_SUCH_CODE is honest."""
    code = enroll.mint(ttl_s=300.0)
    enroll.clock.advance(301.0)

    assert enroll.sweep() == 0
    with pytest.raises(Refused) as caught:
        _present(enroll, code)
    assert caught.value.outcome is Outcome.CODE_EXPIRED


@pytest.mark.parametrize("shape", [Shape.TYPED, Shape.SCANNED])
def test_a_dead_code_is_kept_for_four_of_its_own_lifetimes(enroll, shape):
    """CODE_RETENTION_S claims to be a multiple of a code's TTL so the two
    windows stay in proportion when the TTL moves.

    That was one TTL when the claim was written. muster#154 gave codes two and
    left the constant tracking the typed one only, so the claim stopped holding
    for the shape that lives longest: a scanned code kept two of its lives
    rather than four, and a scanned window longer than the retention constant
    would have kept it less than one.

    What the window buys goes with it - past retention a stale QR and a replayed
    code are both answered NO_SUCH_CODE, which is the one answer that helps
    nobody.
    """
    code = enroll.mint(shape=shape)
    ttl = enroll.store.find_code(code).ttl_s
    enroll.clock.advance(ttl + 4 * ttl - 1.0)  # dead, inside four of its lives

    assert enroll.sweep() == 0, "a code inside retention is still evidence"
    with pytest.raises(Refused) as caught:
        _present(enroll, code)
    assert caught.value.outcome is Outcome.CODE_EXPIRED


def test_sweep_drops_codes_only_after_retention(enroll):
    """muster#103: past TTL + retention the code is gone for good, and a replay
    is NO_SUCH_CODE - expiry is the honest answer once the window has passed."""
    spent = enroll.mint()
    _present(enroll, spent)
    enroll.clock.advance(DEFAULT_CODE_TTL_S + CODE_RETENTION_S + 1.0)

    assert enroll.sweep() == 1
    with pytest.raises(Refused) as caught:
        _present(enroll, spent)
    assert caught.value.outcome is Outcome.NO_SUCH_CODE


# ---- the code nobody types -----------------------------------------------


def test_a_scanned_code_is_not_guessable_because_nothing_compares_it(enroll):
    """THE attack again, against a device nobody is holding.

    On the typed path a racer who guesses the six digits reaches the pending
    queue and is caught at the vouch, by a fingerprint the administrator is
    reading off the phone in their hand. Provisioning from a QR takes that hand
    away, so the catch is gone - and the answer is not to trust the code more,
    it is to make the guess impossible.

    192 bits from `secrets.token_urlsafe`. This asserts the width rather than
    the exact alphabet, because the width is the security property and the
    alphabet is an encoding choice.
    """
    code = enroll.mint(shape=Shape.SCANNED)
    assert not code.isdigit(), "six digits is the shape a human types, not a QR"
    assert len(code) >= 32, f"a code nobody types must not be short: {len(code)}"

    # Distinct every time, and from a CSPRNG. Two mints colliding would mean a
    # device provisioned from one QR could claim another's place in the queue.
    assert len({enroll.mint(shape=Shape.SCANNED) for _ in range(50)}) == 50


def test_a_scanned_code_is_single_use_like_any_other(enroll):
    """The QR is on a monitor for minutes and can be photographed. Spending the
    code on the first device that uses it is what bounds that to one device."""
    code = enroll.mint(shape=Shape.SCANNED)
    _present(enroll, code)
    with pytest.raises(Refused) as caught:
        _present(enroll, code, pub=OTHER_PUB)
    assert caught.value.outcome is Outcome.CODE_USED
    assert caught.value.shape is Shape.SCANNED


def test_a_scanned_code_expires_on_the_same_clock_as_a_typed_one(enroll):
    """A provisioning run has to survive download, install and the setup wizard
    inside this window, which is a real argument for a longer one - and it is
    refused. A code in a QR is a code on a screen in a room, and the window is
    the only thing bounding how long that screen is worth photographing."""
    code = enroll.mint(ttl_s=300.0, shape=Shape.SCANNED)
    enroll.clock.advance(300.0)
    with pytest.raises(Refused) as caught:
        _present(enroll, code)
    assert caught.value.outcome is Outcome.CODE_EXPIRED
    assert caught.value.shape is Shape.SCANNED


def test_stale_and_replayed_stay_two_different_answers(enroll):
    """Both are "that QR is no good" and they call for opposite responses. A
    stale one means mint another; a replayed one means a second device used the
    code, which is the answer that deserves somebody looking."""
    stale = enroll.mint(ttl_s=300.0, shape=Shape.SCANNED)
    spent = enroll.mint(ttl_s=300.0, shape=Shape.SCANNED)
    _present(enroll, spent)
    enroll.clock.advance(300.0)

    with pytest.raises(Refused) as first:
        _present(enroll, stale)
    with pytest.raises(Refused) as second:
        _present(enroll, spent)
    assert first.value.outcome is Outcome.CODE_EXPIRED
    assert second.value.outcome is Outcome.CODE_USED
    assert first.value.outcome is not second.value.outcome


def test_guessing_at_six_digits_cannot_burn_the_code_in_a_QR(enroll):
    """A DENIAL OF SERVICE ON A WIPED PHONE, in five requests, from anywhere.

    The attempt budget is charged against every live code so that MAX_ATTEMPTS
    bounds a guessing run at all. Left unqualified it also charges the scanned
    code sitting in a QR, so anyone who can POST five wrong six-digit codes
    kills a provisioning run already in flight - and the handset comes up wiped,
    owned by muster, and unable to enroll with nobody there to retry it.

    A 192-bit code is not what the budget was protecting, so it does not pay it.
    """
    scanned = enroll.mint(shape=Shape.SCANNED)
    typed = enroll.mint(shape=Shape.TYPED)

    for _ in range(MAX_ATTEMPTS * 3):
        with pytest.raises(Refused):
            _present(enroll, "000001")

    with pytest.raises(Refused) as burned:
        _present(enroll, typed)
    assert burned.value.outcome is Outcome.TOO_MANY_ATTEMPTS, (
        "the typed budget must still be spent, or guessing is unbounded"
    )
    assert _present(enroll, scanned).device_name == "pixel-6a"


def test_a_scanned_request_carries_its_shape_to_the_console(enroll):
    """The console has to be able to say which kind of vouch it is asking for.
    On a scanned request there is no second copy of the fingerprint anywhere, so
    drawing it identically to a typed one teaches a check that is theatre."""
    typed = _present(enroll, enroll.mint(shape=Shape.TYPED))
    scanned = _present(enroll, enroll.mint(shape=Shape.SCANNED), pub=OTHER_PUB)
    assert typed.shape is Shape.TYPED
    assert scanned.shape is Shape.SCANNED


def test_minting_a_scanned_code_is_the_vouch(enroll):
    """THE DECISION THIS MODULE DEFERRED, now made and pinned here.

    This test used to assert the opposite - that a scanned request still had to
    be vouched for - and the reversal is the point rather than a relaxation. A
    scanned code is minted by an authenticated administrator asking for exactly
    one device to be enrolled; that request IS the authorization. The second
    click added nothing, because on a scanned request the administrator reads
    the fingerprint off the same console page they are clicking on and so
    compares a value against itself.

    What still stands behind it is unchanged: 192 bits, single use, short lived.
    """
    code = enroll.mint(shape=Shape.SCANNED)
    pending = _present(enroll, code)
    assert pending.self_vouched
    # NOTHING PENDING, because nothing is. A row here is a console asking an
    # administrator to approve what they already approved - and clicking it is
    # what enrolled a second device.
    assert pending.request_id not in enroll.pending
    assert not enroll.is_pending(pending.request_id)


def test_a_scanned_code_survives_a_measured_pixel_provisioning_run(enroll):
    """muster#149: A Pixel 6a real provisioning run from factory reset to presenting
    the QR takes 332s. The scanned code default TTL (600s) must comfortably survive
    this without racing a timer or expiring at 300s."""
    code = enroll.mint(shape=Shape.SCANNED)
    enroll.clock.advance(332.0)
    pending = _present(enroll, code)
    assert pending.self_vouched
    assert pending.device_name == "pixel-6a"


def test_scanned_code_default_ttl_is_longer_than_typed(enroll):
    """Typed codes remain at 300s because a human types them in hand. Scanned
    codes default to 600s to cover the measured 332s provisioning run with headroom."""
    typed_code = enroll.mint(shape=Shape.TYPED)
    scanned_code = enroll.mint(shape=Shape.SCANNED)
    assert enroll.codes[typed_code].ttl_s == DEFAULT_CODE_TTL_S == 300.0
    assert enroll.codes[scanned_code].ttl_s == DEFAULT_SCANNED_CODE_TTL_S == 600.0
    assert enroll.store.find_code(typed_code).ttl_s == DEFAULT_CODE_TTL_S == 300.0
    assert (
        enroll.store.find_code(scanned_code).ttl_s
        == DEFAULT_SCANNED_CODE_TTL_S
        == 600.0
    )


def test_scanned_code_expires_after_its_own_ttl(enroll):
    """The scanned window is 600s, not infinite. It bounds physical exposure of the
    QR on a screen to minutes, not hours."""
    code = enroll.mint(shape=Shape.SCANNED)
    enroll.clock.advance(DEFAULT_SCANNED_CODE_TTL_S)
    with pytest.raises(Refused) as caught:
        _present(enroll, code)
    assert caught.value.outcome is Outcome.CODE_EXPIRED
    assert caught.value.shape is Shape.SCANNED



def test_a_typed_device_still_has_to_be_vouched_for(enroll):
    """The conservative half, and it is untouched.

    Six digits is guessable BY DESIGN - the length is a usability number - so
    here the fingerprint really is a second copy, read off a handset somebody is
    holding. Everything the scanned path argues is false for this one.
    """
    code = enroll.mint(shape=Shape.TYPED)
    pending = _present(enroll, code)
    assert not pending.self_vouched
    assert pending.request_id in enroll.pending
    assert enroll.is_pending(pending.request_id)
    with pytest.raises(Refused) as caught:
        enroll.vouch(pending.request_id, fingerprint(OTHER_PUB))
    assert caught.value.outcome is Outcome.FINGERPRINT_MISMATCH
    assert enroll.vouch(pending.request_id, pending.fingerprint).csr_der == CSR


def test_a_scanned_request_cannot_be_vouched_a_second_time(enroll):
    """The duplicate-vouch bug, as a test.

    An operator watched a QR-provisioned phone enrol, then found a row still
    waiting in the console and clicked it - which minted a SECOND identity for
    one handset. There is now no row to click, and asking for one by id is
    refused rather than quietly issuing again.
    """
    pending = _present(enroll, enroll.mint(shape=Shape.SCANNED))
    with pytest.raises(Refused) as caught:
        enroll.vouch(pending.request_id, pending.fingerprint)
    assert caught.value.outcome is Outcome.NOT_PENDING


def test_a_code_muster_never_minted_names_no_shape(enroll):
    """`unknown`, not a guess. Classifying a refusal by the FORM of what was
    sent would let an attacker choose which bucket their traffic lands in, and
    "the QR path is failing" would then be answered from attacker input."""
    enroll.mint(shape=Shape.SCANNED)
    with pytest.raises(Refused) as caught:
        _present(enroll, "000000")
    assert caught.value.outcome is Outcome.NO_SUCH_CODE
    assert caught.value.shape is None


def test_a_non_ascii_code_is_a_wrong_guess_and_not_a_crash(enroll):
    """`hmac.compare_digest` raises TypeError on strings it cannot compare
    byte-for-byte, and this argument arrives straight off an unauthenticated
    endpoint - so without the guard one accented character answers 500 and puts
    a traceback in the log of the process holding the CA."""
    enroll.mint()
    with pytest.raises(Refused) as caught:
        # Escaped rather than pasted: this repository is ASCII, and a test whose
        # point is a non-ASCII byte is the one place that is easiest to get
        # wrong invisibly.
        _present(enroll, "12345\u00e9")
    assert caught.value.outcome is Outcome.NO_SUCH_CODE


def test_a_non_ascii_fingerprint_is_a_mismatch_and_not_a_crash(enroll):
    """The administrator's half of the same trap (muster#302). The fingerprint
    is typed or read off a handset, so one look-alike letter or typographic
    dash is an ordinary mistake. `hmac.compare_digest` raised TypeError on it,
    which answered 500 and was never counted as the mismatch it is. The request
    stays pending, so the right fingerprint still vouches."""
    pending = _present(enroll, enroll.mint())
    for typed in (
        pending.fingerprint[:-1] + "\u00c9",
        pending.fingerprint.replace(" ", "\u2013"),
        pending.fingerprint[:-1] + "\ud800",
    ):
        with pytest.raises(Refused) as caught:
            enroll.vouch(pending.request_id, typed)
        assert caught.value.outcome is Outcome.FINGERPRINT_MISMATCH
    assert enroll.vouch(pending.request_id, pending.fingerprint).csr_der == CSR


def test_an_absurdly_long_code_is_refused_before_anything_is_compared(
    enroll, monkeypatch
):
    """The comparison loop costs one pass per live code, and `code` arrives in a
    JSON body from the open internet. Without a ceiling, one POST carrying a
    megabyte buys an attacker that work for free, over and over - and the loop
    only stays cheap because the lifespan sweeps dead codes (muster#103).

    COUNTING THE COMPARISONS IS THE WHOLE TEST. The outcome is NO_SUCH_CODE
    either way - a long string matches nothing - so asserting the refusal would
    pass with the ceiling deleted and prove nothing at all. What the guard buys
    is that the expensive thing never runs, so that is what is measured. The
    store claim is counted too: the oversized code must not reach the store,
    and a code of the permitted length must reach it.
    """
    import muster.enroll as module  # noqa: PLC0415

    compared = []
    real = module.hmac.compare_digest
    monkeypatch.setattr(
        module.hmac,
        "compare_digest",
        lambda a, b: compared.append(1) or real(a, b),
    )

    claimed = []
    real_claim = enroll.store.claim_code

    def counting_claim(code, now):
        claimed.append(code)
        return real_claim(code, now)

    monkeypatch.setattr(enroll.store, "claim_code", counting_claim)

    live = enroll.mint()
    with pytest.raises(Refused) as caught:
        _present(enroll, "x" * (MAX_CODE_LENGTH + 1))
    assert caught.value.outcome is Outcome.NO_SUCH_CODE
    assert claimed == [], "the oversized code reached the store"
    assert compared == [], "the oversized code was compared against every live code"

    # A code of the permitted length still reaches the claim, or the ceiling
    # would be turning legitimate traffic away rather than junk.
    with pytest.raises(Refused):
        _present(enroll, "x" * MAX_CODE_LENGTH)
    assert claimed, "nothing at all is being claimed any more"
    assert compared, "nothing at all is being compared any more"

    # Both are still wrong guesses, so both still cost the window an attempt - a
    # refusal that was free would be a way to probe without paying for it.
    assert enroll.codes[live].attempts == 2
    assert enroll.store.find_code(live).attempts == 2


def test_sweep_racing_requests_does_not_tear_the_table(enroll, monkeypatch):
    """Elder's review on PR #117: the sweeper thread deletes from `codes` while
    request threads mint, look up and charge attempts against it. An unguarded
    delete (or store) landing mid-iteration tears the dict (RuntimeError).

    The race only bites when the iteration is long, so the table is
    pre-populated with 2,000 codes that stay in it: a one-hour TTL on a clock
    that never moves keeps them sweep-INELIGIBLE, so every sweep walks a large
    dict. Retention is set to zero so the codes the minter threads add (TTL
    zero) ARE eligible the moment they exist: that makes each sweep delete from
    the table while minters store into it, which is the collision the lock
    prevents. Without the lock this raises RuntimeError under contention."""
    import threading

    import muster.enroll as module  # noqa: PLC0415

    monkeypatch.setattr(module, "CODE_RETENTION_S", 0.0)
    for _ in range(2_000):
        enroll.mint(ttl_s=3600.0)  # live long past the test; never sweep-eligible
    start = threading.Barrier(8)
    iterations = 200
    errors = []

    def sweep_hammer():
        try:
            start.wait(timeout=5.0)
            for _ in range(iterations):
                enroll.sweep()
        except Exception as e:  # any exception at all fails the test
            errors.append(e)

    def mint_hammer():
        try:
            start.wait(timeout=5.0)
            for _ in range(iterations):
                enroll.mint(ttl_s=0.0)
        except Exception as e:  # any exception at all fails the test
            errors.append(e)

    threads = [threading.Thread(target=sweep_hammer) for _ in range(4)]
    threads += [threading.Thread(target=mint_hammer) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=10.0)

    assert not errors, f"the race tore the table: {errors!r}"
    assert all(not t.is_alive() for t in threads)


def test_overlapping_presentations_cannot_spend_one_code_twice(
    enroll, monkeypatch
):
    """"Spent by the first device to use it" has to hold when two
    presentations overlap, because on the scanned path a second Pending is a
    second certificate issued with nobody asked (CONTEXT.md).

    The check that a code is unspent and the write that spends it used to sit
    either side of the lock, so presentations landing in that gap each saw the
    code fresh. The gap is widened here to make the race deterministic: the
    expiry check inside the critical section parks every thread on a barrier,
    so without the fix all four arrive there together, all pass, and all four
    are issued. With the fix the first thread holds the lock while the barrier
    times out (which it swallows and carries on), and the others then find the
    code spent."""
    import threading

    from muster import enroll as module  # noqa: PLC0415

    presenters = 4
    start = threading.Barrier(presenters, timeout=5.0)
    barrier = threading.Barrier(presenters, timeout=0.05)
    real_expired_at = module.PairingCode.expired_at

    def expired_at_at_the_barrier(self, now):
        try:
            barrier.wait()
        except threading.BrokenBarrierError:
            pass
        return real_expired_at(self, now)

    monkeypatch.setattr(module.PairingCode, "expired_at", expired_at_at_the_barrier)

    code = enroll.mint(shape=Shape.SCANNED)
    outcomes = []

    def present():
        start.wait()
        try:
            outcomes.append(("issued", _present(enroll, code).request_id))
        except Refused as refused:
            outcomes.append(("refused", refused.outcome))

    threads = [threading.Thread(target=present) for _ in range(presenters)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=10.0)

    issued = [o for o in outcomes if o[0] == "issued"]
    refused = [o for o in outcomes if o[0] == "refused"]
    assert len(issued) == 1, f"one code was spent {len(issued)} times: {outcomes!r}"
    assert len(refused) == presenters - 1
    assert all(o[1] is Outcome.CODE_USED for o in refused)


def test_two_administrators_vouching_at_once_get_a_refusal_not_a_crash(enroll):
    """`vouch` reads the request, compares the fingerprint, and only then claims
    a signing lease. A second vouch that lands between the read and the claim
    must be refused as NOT_PENDING, the answer it would have got a moment later
    - not a missing row that becomes a 500 on the console."""
    code = enroll.mint()
    pending = _present(enroll, code)
    # The other administrator's vouch wins between this one's read and its claim.
    real_claim = enroll.store.claim_pending

    def claim_then_lose_the_race(request_id, now, lease_s):
        real_claim(request_id, now, lease_s)
        return real_claim(request_id, now, lease_s)

    enroll.store.claim_pending = claim_then_lose_the_race
    with pytest.raises(Refused) as caught:
        enroll.vouch(pending.request_id, pending.fingerprint)
    assert caught.value.outcome is Outcome.NOT_PENDING


def test_a_failing_sweep_does_not_end_the_sweeper(enroll, monkeypatch):
    """Review on #117: an exception escaping `sweep()` would unwind the loop and
    kill the daemon thread silently, leaving `codes` unbounded again. One bad
    pass is logged and the next one still runs."""
    import threading

    import muster.enroll as module  # noqa: PLC0415

    calls = []
    logged = []
    enough_calls = threading.Event()

    def flaky():
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError("boom")
        if len(calls) >= 3:
            enough_calls.set()
        return 0

    class RecordingLog:
        def error(self, message, extra=None):
            logged.append((message, extra))

    monkeypatch.setattr(enroll, "sweep", flaky)
    monkeypatch.setattr(module, "log", RecordingLog())
    enroll.start_sweeping(interval_s=0.001)
    try:
        enough_calls.wait(timeout=5.0)
    finally:
        enroll.stop_sweeping()

    assert len(calls) >= 3, "the sweeper stopped after the first failure"
    assert logged and logged[0][0] == "enrollment sweep failed"
    assert logged[0][1]["fields"]["error_type"] == "RuntimeError"


def test_sweeping_does_not_disturb_pending_requests(enroll):
    """A device that has presented is waiting on a HUMAN, who may be asleep.
    Expiring the pairing code must not expire the request it created."""
    code = enroll.mint(ttl_s=300.0)
    pending = _present(enroll, code)
    enroll.clock.advance(10_000.0)
    enroll.sweep()
    assert enroll.vouch(pending.request_id, pending.fingerprint).csr_der == CSR


def test_pending_request_expires_after_ttl(enroll):
    code = enroll.mint(ttl_s=300.0)
    pending = _present(enroll, code)
    enroll.clock.advance(PENDING_TTL_S)

    assert not enroll.is_pending(pending.request_id)
    assert enroll.list_pending() == []
    with pytest.raises(Refused) as raised:
        enroll.vouch(pending.request_id, pending.fingerprint)
    assert raised.value.outcome is Outcome.NOT_PENDING
    assert pending.request_id not in enroll.pending


def test_sweep_deletes_expired_pending_requests(enroll):
    first_code = enroll.mint(ttl_s=300.0)
    expired = _present(enroll, first_code)
    enroll.clock.advance(10_000.0)
    enroll.sweep()

    second_code = enroll.mint(ttl_s=300.0)
    fresh = _present(enroll, second_code)
    enroll.clock.advance(PENDING_TTL_S - 10_000.0)

    # First pending request is now at PENDING_TTL_S; second is still live.
    removed = enroll.sweep()
    assert removed == 2  # second_code (past retention) + expired pending
    assert expired.request_id not in enroll.pending
    assert fresh.request_id in enroll.pending
    assert enroll.is_pending(fresh.request_id)


def test_decline_removes_pending_request(enroll):
    code = enroll.mint(ttl_s=300.0)
    pending = _present(enroll, code)

    declined = enroll.decline(pending.request_id)
    assert declined.request_id == pending.request_id
    assert not enroll.is_pending(pending.request_id)
    assert enroll.list_pending() == []

    with pytest.raises(Refused) as vouch_err:
        enroll.vouch(pending.request_id, pending.fingerprint)
    assert vouch_err.value.outcome is Outcome.NOT_PENDING

    with pytest.raises(Refused) as decline_err:
        enroll.decline(pending.request_id)
    assert decline_err.value.outcome is Outcome.NOT_PENDING


def test_decline_refuses_expired_pending_request(enroll):
    code = enroll.mint(ttl_s=300.0)
    pending = _present(enroll, code)
    enroll.clock.advance(PENDING_TTL_S)

    with pytest.raises(Refused) as raised:
        enroll.decline(pending.request_id)
    assert raised.value.outcome is Outcome.NOT_PENDING
    assert pending.request_id not in enroll.pending


# ---- roles (muster#70) ---------------------------------------------------
#
# "make it a zippie android so it does zippie config". A role is chosen when the
# QR is minted - the one moment an administrator is deciding what a device is
# for - and has to survive all the way to issuance, because the device's key_id
# does not exist until then and policy is keyed on it.


def test_a_code_can_carry_a_role(enroll):
    code = enroll.mint(shape=Shape.SCANNED, role="zippie")
    assert _present(enroll, code).role == "zippie"


def test_no_role_is_the_ordinary_case(enroll):
    """A device with no role gets the kith's policy and nothing else. Empty
    rather than None so every consumer can compare strings."""
    assert _present(enroll, enroll.mint(shape=Shape.SCANNED)).role == ""


def test_a_role_survives_the_typed_path_too(enroll):
    """Nothing about a role is specific to scanning - it is what the device is
    for, not how it enrolled."""
    code = enroll.mint(shape=Shape.TYPED, role="kiosk")
    pending = _present(enroll, code)
    assert pending.role == "kiosk"
    assert enroll.vouch(pending.request_id, pending.fingerprint).role == "kiosk"


@pytest.mark.parametrize(
    "role",
    [
        "has space", "UPPER", "trailing-", "-leading", "has.dot",
        "has/slash", "a" * 32, "1starts-with-digit", "has_underscore",
    ],
)
def test_a_role_that_could_not_be_a_policy_scope_is_refused(enroll, role):
    """THE REASON THE CHARSET IS THIS NARROW. A role becomes half of a policy
    file name (`role-zippie.app-config`), and that name is a Kubernetes Secret
    key - which may hold only `[-._a-zA-Z0-9]`. A DOT is worse than illegal: the
    scope is split on the first one, so `has.dot` would silently address a
    different scope than the operator wrote.
    """
    with pytest.raises(ValueError):
        enroll.mint(shape=Shape.SCANNED, role=role)


def test_a_role_that_looks_like_a_key_id_is_refused(enroll):
    """64 hex characters is what a key_id is. A role that could be mistaken for
    one would let a QR address another device's policy scope."""
    with pytest.raises(ValueError):
        enroll.mint(shape=Shape.SCANNED, role="a" * 64)


@pytest.mark.parametrize(
    "ttl_s",
    [float("nan"), float("inf"), float("-inf"), -1.0, MAX_CODE_TTL_S + 1, 1e308],
)
def test_a_ttl_that_is_not_a_window_of_minutes_is_refused(enroll, ttl_s):
    """A NaN or infinite TTL is never expired and never swept: both checks
    compare against it, and every comparison with NaN is false (muster#272).
    Refused at mint, so no such record is ever stored."""
    with pytest.raises(ValueError):
        enroll.mint(ttl_s=ttl_s)
    assert enroll.codes == {}


def test_a_nan_ttl_would_outlive_the_sweep():
    """Why the refusal above is not decoration: the record it keeps out of the
    store is one that neither expiry nor the sweep can ever remove."""
    from muster.enroll import PairingCode  # noqa: PLC0415

    record = PairingCode(code="123456", created_at=0.0, ttl_s=float("nan"))
    assert not record.expired_at(1e12)
    assert not 1e12 - record.created_at >= record.ttl_s + CODE_RETENTION_S


def test_the_ttl_bounds_themselves_mint(enroll):
    born_dead = enroll.mint(ttl_s=0.0)
    longest = enroll.mint(ttl_s=MAX_CODE_TTL_S)
    assert enroll.codes[born_dead].ttl_s == 0.0
    assert enroll.codes[longest].ttl_s == MAX_CODE_TTL_S


# ---- the ceremony across two replicas sharing one store ------------------
#
# Muster runs one replica today, but every step of the ceremony must already
# work when the steps land on different replicas ("shared state first, then
# the number", ARCHITECTURE.md). These tests hold two Enrollment instances
# over one shared store and run one ceremony across them: mint on A, present
# on B, vouch on A. The certificate collection half lives in the kith and is
# exercised across two app instances in test_api.py.


def _shared_pair():
    """Two Enrollment instances on one store, on one clock."""
    from muster.kith import MemoryRecords  # noqa: PLC0415

    store = MemoryRecords()
    clock = Clock()
    return (
        Enrollment(clock=clock, store=store),
        Enrollment(clock=clock, store=store),
        clock,
        store,
    )


def test_one_ceremony_runs_across_two_instances_on_one_store():
    """Mint on A, present on B, vouch on A: while A holds the signing lease, B
    still sees `is_pending` as True (so collect returns 202), `list_pending`
    and `decline` exclude it, and `complete_pending` clears it."""
    enroll_a, enroll_b, _clock, _store = _shared_pair()

    code = enroll_a.mint()
    pending = _present(enroll_b, code)
    assert enroll_b.is_pending(pending.request_id)
    assert enroll_a.is_pending(pending.request_id)

    vouched = enroll_a.vouch(pending.request_id, pending.fingerprint)
    assert vouched.csr_der == CSR
    assert vouched.device_name == "pixel-6a"
    assert enroll_b.is_pending(pending.request_id)
    assert enroll_b.list_pending() == []
    with pytest.raises(Refused) as declined:
        enroll_b.decline(pending.request_id)
    assert declined.value.outcome is Outcome.NOT_PENDING

    enroll_a.complete_pending(pending.request_id)
    assert not enroll_b.is_pending(pending.request_id)


def test_expired_signing_lease_can_be_reclaimed_or_swept():
    """If a signing replica crashes before calling complete_pending, the
    bounded lease expires so another vouch can reclaim it or sweep can drop it."""
    from muster.enroll import SIGNING_LEASE_S

    enroll_a, enroll_b, clock, _store = _shared_pair()
    code = enroll_a.mint()
    pending = _present(enroll_b, code)

    enroll_a.vouch(pending.request_id, pending.fingerprint)
    with pytest.raises(Refused) as active:
        enroll_b.vouch(pending.request_id, pending.fingerprint)
    assert active.value.outcome is Outcome.NOT_PENDING

    # Once the lease expires, a peer replica can reclaim and vouch again.
    clock.advance(SIGNING_LEASE_S)
    assert [p.request_id for p in enroll_b.list_pending()] == [pending.request_id]
    reclaimed = enroll_b.vouch(pending.request_id, pending.fingerprint)
    assert reclaimed.request_id == pending.request_id

    # And past PENDING_TTL_S, sweep removes it even if never completed.
    clock.advance(PENDING_TTL_S)
    assert enroll_b.sweep() >= 1
    assert not enroll_b.is_pending(pending.request_id)


def test_validate_role_accepts_valid_and_rejects_invalid():
    from muster.enroll import validate_role

    for good in ("", "zippie", "a", "kiosk-1", "a" * 31):
        validate_role(good)

    for bad in ("Zippie", "has.dot", "1start", "trailing-", "a" * 32):
        with pytest.raises(ValueError):
            validate_role(bad)


def test_expiry_holds_when_present_lands_on_another_instance():
    """Minted on A, presented on B after the TTL: B refuses it as expired,
    not as a code it has never seen."""
    enroll_a, enroll_b, clock, _store = _shared_pair()

    code = enroll_a.mint(ttl_s=300.0)
    clock.advance(300.0)

    with pytest.raises(Refused) as caught:
        _present(enroll_b, code)
    assert caught.value.outcome is Outcome.CODE_EXPIRED


def test_the_attempt_limit_holds_when_guesses_land_on_another_instance():
    """Wrong guesses on B burn the budget of the code A minted: the correct
    guess presented back on A is refused once the budget is spent."""
    enroll_a, enroll_b, _clock, _store = _shared_pair()

    code = enroll_a.mint()
    wrong = "999999" if code != "999999" else "111111"
    for _ in range(MAX_ATTEMPTS):
        with pytest.raises(Refused):
            _present(enroll_b, wrong)

    with pytest.raises(Refused) as caught:
        _present(enroll_a, code)
    assert caught.value.outcome is Outcome.TOO_MANY_ATTEMPTS


def test_a_spent_code_is_spent_for_the_other_instance_too():
    """Single use is a property of the store, not of the process: presented
    on B, the same code is CODE_USED on A."""
    enroll_a, enroll_b, _clock, _store = _shared_pair()

    code = enroll_a.mint()
    _present(enroll_b, code)
    with pytest.raises(Refused) as caught:
        _present(enroll_a, code)
    assert caught.value.outcome is Outcome.CODE_USED


def test_two_instances_sweeping_delete_each_dead_code_once():
    """Both instances sweep the same store. A dead code is deleted by one
    pass, and the other's reports zero rather than a double count."""
    enroll_a, enroll_b, clock, _store = _shared_pair()

    enroll_a.mint(ttl_s=300.0)
    enroll_b.mint(ttl_s=300.0)
    clock.advance(DEFAULT_CODE_TTL_S + CODE_RETENTION_S + 1.0)

    assert enroll_a.sweep() == 2
    assert enroll_b.sweep() == 0


def test_an_unreachable_store_refuses_rather_than_minting_locally():
    """A replica that cannot reach the shared store must not mint a code only
    it knows: the other replica could never see it, and the ceremony would
    fail one request later anyway, less honestly."""
    from muster.enroll import CeremonyUnreachable  # noqa: PLC0415

    class Down:
        def put_code(self, record):
            raise OSError("connection refused")

    down = Enrollment(clock=Clock(), store=Down())
    with pytest.raises(CeremonyUnreachable):
        down.mint()


# muster#275: the door check refuses every control character (Cc: C0, DEL and
# C1) and every surrogate code point (Cs), not only C0 and DEL.
@pytest.mark.parametrize(
    "bad, why",
    [
        ("Pixel\ud8006a", "a lone surrogate, which UTF-8 cannot encode"),
        ("Pixel\udfff", "a lone low surrogate"),
        ("Pixel\x856a", "U+0085 NEXT LINE, a C1 control"),
        ("Pixel\x9b31m", "U+009B, the 8-bit control sequence introducer"),
        ("Pixel\x80", "U+0080, the first C1 control"),
        ("Pixel\x9f", "U+009F, the last C1 control"),
        ("Pixel\x7f", "DEL"),
        ("Pixel\x1b", "ESC, a C0 control"),
    ],
)
def test_a_control_or_surrogate_in_a_device_name_is_refused(bad, why):
    with pytest.raises(ValueError):
        clean_device_name(bad)


@pytest.mark.parametrize(
    "good",
    ["Pixel 6a", "Zo\u00eb's phone", "\u6211\u7684\u624b\u673a", "Telefon \u0161\u010d", "Kid's tablet \U0001F680", "\u00a0Pixel"],
)
def test_ordinary_names_in_any_script_are_still_accepted(good):
    assert clean_device_name(good) == good.strip()


@pytest.mark.parametrize(
    "name",
    ["a | b", "<b>Pixel</b>", "Pixel; DROP", "50% off & more", "back\\slash", "Zoë", "tab-free  two spaces"],
)
def test_a_name_with_no_edge_whitespace_comes_back_exactly(name):
    # The check refuses; it never rewrites. Punctuation and markup-looking text
    # are a device's own words and are returned unchanged (muster#275 review).
    assert clean_device_name(name) == name


@pytest.mark.parametrize(
    "name",
    [
        "a" * 64,
        "é" * 32,
        "😀" * 16,
        "Pixel 6a",
    ],
)
def test_device_name_up_to_64_utf8_bytes_is_accepted_unchanged(name):
    assert clean_device_name(name) == name


@pytest.mark.parametrize(
    "bad",
    [
        "a" * 65,
        "é" * 33,
        "😀" * 17,
    ],
)
def test_device_name_over_64_utf8_bytes_is_refused(bad):
    with pytest.raises(ValueError, match="64 UTF-8 bytes"):
        clean_device_name(bad)


@pytest.mark.parametrize(
    "bad",
    [
        "Pixel\ud8006a",
        "é" * 33 + "\ud800",
    ],
)
def test_lone_surrogate_raises_explicit_surrogate_error_before_utf8_length_check(bad):
    with pytest.raises(ValueError, match="lone surrogate"):
        clean_device_name(bad)

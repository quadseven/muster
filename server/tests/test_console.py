"""The console: signing in, signing out, what is recorded, and what may run.

The whole point of this file is the things that are true when nobody is
watching - that the record of a vouch names a person, that the page cannot load
anything from anywhere else, and that a stack of middleware in the wrong order
is caught at startup rather than discovered when somebody needs the log.
"""
from __future__ import annotations

import asyncio
import datetime as dt
import json
import logging
import re
import shutil
import subprocess
import urllib.parse

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from muster import console, telemetry
from muster.administrator import Provider
from muster.api import State, create_app
from muster.ca import Authority
from muster.enroll import Enrollment, Shape
from tests.conftest import (
    ADMIN_SUBJECT,
    AUTHORIZE_URL,
    CLIENT_ID,
    ISSUER,
    JWKS_URL,
    STRANGER_SUBJECT,
    TOKEN_URL,
)
from tests.test_provisioning import _fake_apk

def build_state(provider, **overrides) -> State:
    settings = {
        "enrollment": Enrollment(clock=lambda: 1000.0),
        "authority": Authority.create(
            "muster test CA",
            clock=lambda: dt.datetime(2026, 8, 18, tzinfo=dt.timezone.utc),
        ),
        "sign_in": provider.sign_in(),
        # TestClient talks http, and a browser does not store a Secure cookie
        # from an http origin - so the tests that follow a session turn it off
        # and one test below asserts it is on by default.
        "cookie_secure": False,
        "base_url": "https://muster.example.test",
        "telemetry": telemetry.Telemetry(record=True),
    }
    settings.update(overrides)
    return State(**settings)


@pytest.fixture()
def state(provider):
    return build_state(provider)


@pytest.fixture()
def client(state):
    return TestClient(create_app(state))


def sign_in_with(client, provider) -> None:
    """Walk the whole flow the way a browser would, and leave it signed in."""
    started = client.get("/auth/signin", follow_redirects=False)
    assert started.status_code == 303
    code, flow = provider.redeem(started.headers["location"])
    landed = client.get(
        f"/auth/callback?code={code}&state={urllib.parse.quote(flow)}",
        follow_redirects=False,
    )
    assert landed.status_code == 303, landed.text
    assert landed.headers["location"] == "/"


# ---- signing in -----------------------------------------------------------


def test_an_administrator_signs_in_and_can_vouch(client, provider):
    """The acceptance criterion, end to end: no token typed anywhere."""
    assert client.get("/v1/enroll/requests").status_code == 401

    sign_in_with(client, provider)

    session = client.get("/v1/session").json()
    assert session["signed_in"] is True
    assert session["subject"] == ADMIN_SUBJECT
    assert client.get("/v1/enroll/requests").status_code == 200


def test_the_browser_is_sent_to_the_provider_and_nowhere_else(client, provider):
    started = client.get("/auth/signin", follow_redirects=False)
    assert started.headers["location"].startswith(AUTHORIZE_URL)


def test_a_session_can_be_ended(client, provider):
    sign_in_with(client, provider)
    assert client.get("/v1/enroll/requests").status_code == 200

    client.post("/auth/signout")

    assert client.get("/v1/session").json()["signed_in"] is False
    assert client.get("/v1/enroll/requests").status_code == 401


def test_signing_out_says_where_to_end_it_at_the_provider_too(provider):
    """Otherwise signing out here leaves a session there that signs the next
    person straight back in with one click and no password."""
    state = build_state(
        provider,
        sign_in=provider.sign_in(
            provider=Provider(
                issuer=ISSUER,
                jwks_url=JWKS_URL,
                authorize_url=AUTHORIZE_URL,
                token_url=TOKEN_URL,
                client_id=CLIENT_ID,
                end_session_url="https://identity.example.test/logout",
            )
        ),
    )
    client = TestClient(create_app(state))
    sign_in_with(client, provider)

    onward = client.post("/auth/signout").json()["next"]
    assert onward.startswith("https://identity.example.test/logout?")


def test_a_providers_error_is_shown_escaped_exactly_once(client, provider):
    """The `error` parameter is the provider's words on muster's page. It is
    escaped where the page is built, not by whichever caller remembered to -
    and once, so the operator reads the provider's text and not entities."""
    started = client.get("/auth/signin", follow_redirects=False)
    _, flow = provider.redeem(started.headers["location"])

    landed = client.get(
        f"/auth/callback?error={urllib.parse.quote('<b>access_denied</b> & more')}"
        f"&state={urllib.parse.quote(flow)}",
        follow_redirects=False,
    )

    assert landed.status_code == 403
    assert "<b>access_denied</b>" not in landed.text
    assert "&lt;b&gt;access_denied&lt;/b&gt; &amp; more" in landed.text
    assert "&amp;lt;" not in landed.text, "escaped twice"
    assert "MUSTER_BASE_URL" in landed.text
    assert "retry sign-in" in landed.text


def test_callback_refusal_page_scrubs_provider_transport_errors(provider):
    def refuse(request):
        raise httpx.ConnectError("internal-idp.invalid:8443 connection refused")

    state = build_state(
        provider,
        sign_in=provider.sign_in(transport=httpx.MockTransport(refuse)),
    )
    client = TestClient(create_app(state))
    started = client.get("/auth/signin", follow_redirects=False)
    code, flow = provider.redeem(started.headers["location"])

    landed = client.get(
        f"/auth/callback?code={code}&state={urllib.parse.quote(flow)}",
        follow_redirects=False,
    )

    assert landed.status_code == 403
    assert "internal-idp.invalid" not in landed.text
    assert "connection refused" not in landed.text
    assert "MUSTER_OIDC_TOKEN_URL" in landed.text
    assert "retry" in landed.text.lower()


def test_a_callback_in_a_browser_that_did_not_start_it_is_refused(client, provider):
    """Login CSRF, which the `state` parameter alone does not stop.

    A returned state alone proves only that SOME browser started a sign-in
    here. An attacker starts one, takes the
    state, and hands the operator a link carrying an authorization code for
    their own account - and the operator is signed in as somebody else without
    noticing, on the console that vouches for devices. The flow cookie is what
    makes the two the same browser.
    """
    started = client.get("/auth/signin", follow_redirects=False)
    code, flow = provider.redeem(started.headers["location"])
    client.cookies.delete(console.FLOW_COOKIE, path="/auth")

    landed = client.get(
        f"/auth/callback?code={code}&state={flow}", follow_redirects=False
    )

    assert landed.status_code == 403
    assert "did not start in this browser" in landed.text
    # And the code was never spent: the exchange is refused before it happens.
    assert provider.token_requests == []


def test_a_browser_holding_a_stale_cookie_can_still_sign_in(client, provider):
    """The bug this was written against, found by actually signing in.

    A cookie left over from a server that has been restarted cannot be verified,
    so the middleware clears it - correctly. But it saw the request as it
    ARRIVED, and on the callback the handler has just set a good session on the
    way out. Clearing over the top of that deletes the session the browser was
    just given, and the symptom is a sign-in button that appears to do nothing,
    forever, with nothing in the log.
    """
    client.cookies.set(console.SESSION_COOKIE, "left-over-from-a-previous-run")

    started = client.get("/auth/signin", follow_redirects=False)
    code, flow = provider.redeem(started.headers["location"])
    landed = client.get(
        f"/auth/callback?code={code}&state={flow}", follow_redirects=False
    )

    assert landed.status_code == 303
    attached = landed.headers.get_list("set-cookie")
    session = [v for v in attached if v.startswith(console.SESSION_COOKIE)]
    assert len(session) == 1, attached
    assert "Max-Age=0" not in session[0]
    assert client.get("/v1/session").json()["signed_in"] is True


def test_the_session_cookie_is_out_of_reach_of_any_script(client, provider):
    """A cookie a script can read is the shared token in a different shirt."""
    started = client.get("/auth/signin", follow_redirects=False)
    code, flow = provider.redeem(started.headers["location"])
    landed = client.get(
        f"/auth/callback?code={code}&state={flow}", follow_redirects=False
    )

    attached = landed.headers.get_list("set-cookie")
    session = [value for value in attached if value.startswith(console.SESSION_COOKIE)]
    assert session, attached
    assert "HttpOnly" in session[0]
    assert "SameSite=lax" in session[0].replace("samesite", "SameSite")


def test_the_session_cookie_is_marked_secure_unless_told_otherwise(provider):
    state = build_state(provider, cookie_secure=True)
    client = TestClient(create_app(state))
    started = client.get("/auth/signin", follow_redirects=False)
    code, flow = provider.redeem(started.headers["location"])
    landed = client.get(
        f"/auth/callback?code={code}&state={flow}", follow_redirects=False
    )
    assert "Secure" in landed.headers.get_list("set-cookie")[0]


def test_somebody_else_in_the_estate_is_told_why_they_cannot_come_in(
    client, provider
):
    """The pool is shared. Having an account is not being an administrator, and
    a refusal that says nothing sends the operator to read server logs."""
    provider.subject = STRANGER_SUBJECT
    started = client.get("/auth/signin", follow_redirects=False)
    code, flow = provider.redeem(started.headers["location"])

    refused = client.get(
        f"/auth/callback?code={code}&state={flow}", follow_redirects=False
    )

    assert refused.status_code == 403
    assert STRANGER_SUBJECT in refused.text
    assert "MUSTER_ADMIN_SUBJECTS" in refused.text
    assert "Back to Muster" in refused.text
    assert client.get("/v1/session").json()["signed_in"] is False


def test_a_session_is_renewed_in_place_rather_than_interrupting_a_vouch(
    client, provider, state
):
    """An hour-old console must not bounce the operator to the provider in the
    middle of comparing a fingerprint."""
    client.cookies.set(console.SESSION_COOKIE, provider.id_token(expires_in=-60))
    client.cookies.set(console.RENEWAL_COOKIE, "renewal-token")

    response = client.get("/v1/enroll/requests")

    assert response.status_code == 200
    assert any(
        value.startswith(console.SESSION_COOKIE)
        for value in response.headers.get_list("set-cookie")
    )
    assert "custom.muster.auth.session.renewed:1|c" in state.telemetry.sent


def test_requests_racing_to_renew_spend_the_token_once(provider):
    """A refresh token presented twice is a replay, and it is answered as one.

    Every request from a browser with an expired session tries to renew, and the
    console has several in flight at any moment - a poll, a page load, a section
    change. Without a single flight they all post the SAME refresh token: a
    provider that rotates accepts the first and refuses the rest, so five of six
    responses would clear the cookie and the operator would be signed out. On a
    provider with reuse detection it revokes the whole family.

    TestClient cannot express this - it is serial - so this drives the app
    directly with six coroutines in flight at once.
    """
    state = build_state(provider)
    app = create_app(state)
    session = provider.id_token(expires_in=-60)

    async def race():
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://muster.test"
        ) as client:
            client.cookies.set(console.SESSION_COOKIE, session)
            client.cookies.set(console.RENEWAL_COOKIE, "renewal-token")
            return await asyncio.gather(
                *(client.get("/v1/session") for _ in range(6))
            )

    answers = asyncio.run(race())

    assert [a.json()["signed_in"] for a in answers] == [True] * 6
    assert len(provider.token_requests) == 1, provider.token_requests


def test_a_provider_having_a_bad_morning_does_not_sign_anybody_out(provider):
    """Clearing the cookie here would be the worst possible response: the
    operator is signed out, and cannot sign back in either, because the thing
    that is down is the thing they would sign in at."""

    def unreachable(request):
        raise httpx.ConnectError("no route to host")

    state = build_state(
        provider, sign_in=provider.sign_in(transport=httpx.MockTransport(unreachable))
    )
    client = TestClient(create_app(state))
    client.cookies.set(console.SESSION_COOKIE, provider.id_token())

    response = client.get("/v1/enroll/requests")

    assert response.status_code == 401
    assert not response.headers.get_list("set-cookie")
    assert client.cookies.get(console.SESSION_COOKIE)


def test_a_session_that_cannot_be_verified_is_cleared(client, state):
    """Otherwise a cookie left over from a reconfigured provider wedges the
    console for good, and the only symptom is a button that does nothing."""
    client.cookies.set(console.SESSION_COOKIE, "not-a-token")

    response = client.get("/v1/session")

    assert response.json()["signed_in"] is False
    assert any(
        value.startswith(console.SESSION_COOKIE) and "Max-Age=0" in value
        for value in response.headers.get_list("set-cookie")
    ), response.headers.get_list("set-cookie")
    assert any(
        line.startswith("custom.muster.auth.session.refused:1|c|#reason:")
        for line in state.telemetry.sent
    )


def test_a_server_with_no_sign_in_configured_says_so_rather_than_pretending(
    provider,
):
    state = build_state(provider, sign_in=None)
    client = TestClient(create_app(state))

    assert client.get("/v1/session").json()["sign_in_configured"] is False
    assert client.get("/auth/signin").status_code == 503
    assert client.get("/v1/enroll/requests").status_code == 401


# ---- what gets written down -----------------------------------------------


def test_an_administrative_action_records_which_identity_performed_it(
    client, provider, state, caplog
):
    caplog.set_level(logging.INFO, logger="muster")
    sign_in_with(client, provider)

    client.post("/v1/enroll/codes", json={})

    recorded = [r for r in caplog.records if r.message == "administrative action"]
    assert recorded, [r.message for r in caplog.records]
    assert recorded[-1].fields["actor"] == ADMIN_SUBJECT
    assert recorded[-1].fields["route"] == "/v1/enroll/codes"
    assert "custom.muster.admin.action:1|c|#principal:administrator,outcome:accepted" in (
        state.telemetry.sent
    )


def test_the_record_of_a_vouch_never_carries_the_request_id(
    client, provider, caplog
):
    """The request id is a bearer secret - it is all a device needs to collect
    a certificate - so the raw path must never reach the log stream, which is
    the one place a secret cannot be deleted from afterwards."""
    caplog.set_level(logging.INFO, logger="muster")
    sign_in_with(client, provider)

    client.post(
        "/v1/enroll/requests/a-request-id-that-is-a-secret/vouch",
        json={"fingerprint": "whatever"},
    )

    recorded = [r for r in caplog.records if r.message == "administrative action"]
    assert recorded[-1].fields["route"] == "/v1/enroll/requests/{request_id}/vouch"
    assert "a-request-id-that-is-a-secret" not in str(recorded[-1].fields)


def test_reading_the_pending_list_is_not_recorded_as_an_action(
    client, provider, caplog
):
    """The console polls this every two seconds. A record per poll buries the
    one line that matters under a thousand that do not."""
    caplog.set_level(logging.INFO, logger="muster")
    sign_in_with(client, provider)
    caplog.clear()

    client.get("/v1/enroll/requests")

    assert not [r for r in caplog.records if r.message == "administrative action"]


def test_a_device_enrolling_is_not_an_administrative_action(client, caplog):
    caplog.set_level(logging.INFO, logger="muster")

    client.post(
        "/v1/enroll/requests",
        json={"code": "000000", "csr_pem": "nonsense", "device_name": "pixel-6a"},
    )

    assert not [r for r in caplog.records if r.message == "administrative action"]


def test_get_provision_qr_svg_is_read_only_with_embedding_headers(provider, tmp_path):
    """GET /v1/provision/qr.svg stays read-only, sets embedding protection
    headers, and refuses hands_free=true or role parameters."""
    apk, _cert = _fake_apk(tmp_path / "agent.apk")
    state = build_state(provider, agent_apk=str(apk))
    client = TestClient(create_app(state))
    sign_in_with(client, provider)

    plain = client.get("/v1/provision/qr.svg")
    assert plain.status_code == 200
    assert plain.headers.get("cache-control") == "no-store"
    assert plain.headers.get("cross-origin-resource-policy") == "same-origin"
    assert plain.headers.get("content-security-policy") == "frame-ancestors 'none'"
    assert state.enrollment.store.list_codes() == []

    explicit = client.get("/v1/provision/qr.svg?hands_free=false")
    assert explicit.status_code == 200
    assert state.enrollment.store.list_codes() == []

    for query in (
        "/v1/provision/qr.svg?hands_free=true",
        "/v1/provision/qr.svg?role=zippie",
    ):
        refused = client.get(query)
        assert refused.status_code == 400, query
        assert "POST /v1/provision/qr" in refused.json()["detail"], query
    assert state.enrollment.store.list_codes() == []


def test_post_provision_qr_enforces_csrf_and_audits_minted_code(
    provider, tmp_path, caplog
):
    """POST /v1/provision/qr rejects cross-site and same-site fetches with 403,
    and on same-origin mints one scanned code while logging the admin actor."""
    apk, _cert = _fake_apk(tmp_path / "agent.apk")
    state = build_state(provider, agent_apk=str(apk))
    client = TestClient(create_app(state))
    sign_in_with(client, provider)
    caplog.set_level(logging.INFO, logger="muster")
    caplog.clear()

    for fetch_site in ("cross-site", "same-site"):
        refused = client.post(
            "/v1/provision/qr",
            json={},
            headers={"Sec-Fetch-Site": fetch_site},
        )
        assert refused.status_code == 403, fetch_site
    assert state.enrollment.store.list_codes() == []

    minted = client.post(
        "/v1/provision/qr",
        json={},
        headers={"Sec-Fetch-Site": "same-origin"},
    )
    assert minted.status_code == 200
    codes = state.enrollment.store.list_codes()
    assert len(codes) == 1
    assert codes[0].shape is Shape.SCANNED

    recorded = [r for r in caplog.records if r.message == "administrative action"]
    assert recorded, [r.message for r in caplog.records]
    assert recorded[-1].fields["actor"] == ADMIN_SUBJECT
    assert recorded[-1].fields["route"] == "/v1/provision/qr"


# ---- the order that makes the record worth having --------------------------


def test_the_middleware_order_is_asserted_at_composition_time(state):
    """Not documented and hoped for. A reorder has to fail loudly at startup,
    because its only other symptom is a log that says anonymous forever."""
    wrong = FastAPI()
    wrong.add_middleware(console.AdministratorMiddleware, state=state)
    wrong.add_middleware(console.ActionRecordMiddleware, state=state)

    with pytest.raises(RuntimeError) as complaint:
        console.assert_middleware_order(wrong)
    assert "anonymous" in str(complaint.value)


def test_recording_before_identity_would_record_nobody(
    client, state, provider, caplog
):
    """The failure the assertion above prevents, demonstrated rather than
    asserted about. With the stack upside down the request is still served, the
    vouch still happens, and nothing is written down at all."""
    sign_in_with(client, provider)
    session_cookie = client.cookies[console.SESSION_COOKIE]

    caplog.set_level(logging.INFO, logger="muster")
    upside_down = FastAPI()
    upside_down.add_middleware(console.AdministratorMiddleware, state=state)
    upside_down.add_middleware(console.ActionRecordMiddleware, state=state)

    @upside_down.post("/v1/enroll/codes")
    def mint():
        return {"code": "123456"}

    upside_down_client = TestClient(upside_down)
    upside_down_client.cookies.set(console.SESSION_COOKIE, session_cookie)
    assert upside_down_client.post("/v1/enroll/codes", json={}).status_code == 200

    assert not [r for r in caplog.records if r.message == "administrative action"]


# ---- what the page may load ------------------------------------------------


def test_the_console_permits_no_script_it_did_not_ship_with(client):
    """docs/observability.md records why: this is the page the administrator's
    credential is handled on, on the service that holds the CA. A promise in a
    document is not a control, so the header enumerates what may run."""
    response = client.get("/")
    policy = response.headers["content-security-policy"]

    assert "default-src 'none'" in policy
    assert "unsafe-inline" not in policy
    assert "unsafe-eval" not in policy
    # Nothing from anywhere else, by any route a script could take.
    assert "connect-src 'self'" in policy
    assert "frame-ancestors 'none'" in policy
    assert "https://" not in policy


def test_only_the_page_muster_served_may_run(client):
    """The nonce is the mechanism: an injected <script> without it does not run,
    and it cannot be guessed because it changes every response."""
    first = client.get("/")
    second = client.get("/")

    nonce = re.search(r"script-src 'nonce-([^']+)'", first.headers["content-security-policy"])
    assert nonce is not None
    assert f'<script nonce="{nonce.group(1)}">' in first.text
    assert first.headers["content-security-policy"] != (
        second.headers["content-security-policy"]
    )


def test_no_script_on_the_console_touches_the_way_in(client):
    """What muster#40 deleted, stated as the rule rather than as the symptom.

    A session lives in an HttpOnly cookie the browser attaches on its own; no
    script on the page can read it, and none should be able to name a header
    or a credential to attach by hand.

    THE WIFI PASSWORD IS NOT THAT, and the distinction is worth stating rather
    than leaving to whoever reads this next. The script does read that field:
    it is the payload of a QR the operator is deliberately putting on their own
    screen, it is a credential for a network and not for muster, and no amount
    of it grants anything here. The console says so in the clear beside the
    field.
    """
    body = client.get("/").text
    assert "MUSTER_ADMIN_TOKEN" not in body
    assert "Authorization" not in body, "the page is attaching a credential by hand"


def test_the_provisioning_qr_is_reachable_from_the_page(client):
    """muster#47's complaint, as a test: the endpoint existed, worked, was
    admin-only, and was in no console anywhere. The QR that provisioned the
    first handset was generated from a terminal, which is not a thing an
    operator can be asked to do while holding a wiped phone.

    An endpoint nothing links to is an endpoint nobody has.
    """
    body = client.get("/").text

    assert "/v1/provision/qr" in body, "the console cannot show a provisioning QR"
    assert 'data-section="provision"' in body, "there is no way to get to it"
    # The three things a QR commits to that a person can check. Named on the
    # page, because a QR is opaque and the checksum is the field that decides
    # whether a wiped phone provisions or resets itself.
    for fact in ("Download URL", "Signing certificate", "Server address"):
        assert fact in body, f"the QR does not say what it commits to: {fact}"
    # And the check that it describes what is published right now.
    assert "/agent.json" in body


def test_provisioning_page_names_battery_exemption_for_wake_config(client):
    body = client.get("/").text
    assert "app-config contains a wake directive for this device" in body
    assert "battery optimization exemption" in body
    assert "before wake can start a foreground service" in body


def test_the_console_draws_no_qr_that_nothing_can_read(client):
    """The pairing QR had no consumer: the agent declares no CAMERA permission,
    contains no scanner, and EnrollActivity has only MAIN/LAUNCHER. Drawing it
    taught an operator to expect a scan that could never happen."""
    body = client.get("/").text

    # The pairing QR's path, and nothing else on the page, starts this way:
    # minting posts to /v1/enroll/codes with no trailing slash.
    assert "/v1/enroll/codes/" not in body, "the console is drawing the pairing QR again"
    assert "Pairing QR" not in body


def test_the_page_asks_a_different_question_of_a_scanned_request(client):
    """THE CHECK THAT CANNOT BE MADE MUST NOT BE ASKED FOR.

    The vouch dialog told every operator to "read the fingerprint on the
    device's own screen". On a request that presented from a provisioning QR
    there is no device screen and no second copy of that fingerprint anywhere -
    the whole point is that nobody is holding the phone. Asking anyway leaves an
    operator two moves, and both are bad: cancel a device that is theirs, or
    click through and learn that the words above the button mean nothing.

    So the page carries BOTH questions and picks on `shape`, which the pending
    list reports. See CONTEXT.md for what a scanned vouch actually confirms.
    """
    body = client.get("/").text

    # THE CALL SITE, NOT THE DEFINITION. Wording written for both shapes and
    # then never selected between is the failure this whole repository keeps
    # finding: it reads correct, the page renders, and every operator is asked
    # the same wrong question. So this asserts the lookup is BY SHAPE.
    assert "CONFIRM[request.shape]" in body, (
        "the confirm dialog picks its words without looking at the shape, so "
        "one of the two requests is being asked a question it cannot answer"
    )
    assert "confirm-lede" in body and "confirm-question" in body, (
        "the dialog's words are fixed in the markup, so nothing can swap them"
    )
    # Both shapes the server can report have wording written for them.
    for shape in ("typed:", "scanned:"):
        assert shape in body, f"no wording for a {shape} request"
    # And the scanned wording does NOT ask for a comparison that cannot be made.
    scanned = body.split("scanned: {", 1)[1].split("},", 1)[0]
    assert "no second copy" in scanned
    assert "device's own screen" not in scanned, (
        "the scanned wording still points at a screen nobody is looking at"
    )


def test_a_pending_row_says_which_kind_of_vouch_it_is_asking_for(client):
    """Before the operator opens anything. Two rows drawn identically is the
    console telling them a fingerprint with no second copy is one they
    compared - and the row is where they decide which to open first."""
    body = client.get("/").text

    assert "SHAPES[request.shape]" in body, (
        "the pending row does not draw the shape, so both look the same"
    )
    assert "typed: 'typed on the device'" in body
    assert "scanned: 'scanned from a QR'" in body


def test_the_page_counts_down_the_qr_it_is_showing(client):
    """A QR carrying a pairing code stops working while it is on the monitor.

    Everything else the QR commits to is stable for the life of the signing key.
    The code dies in minutes, and a QR scanned after that provisions a phone
    that then cannot enroll - with nothing on the handset explaining why, which
    is the worst place for this to be discovered.
    """
    body = client.get("/").text

    # CALLED, not merely written. A countdown function nobody invokes leaves the
    # panel exactly as it was before this existed - a QR with no expiry on it -
    # while every assertion about the function's contents still passes.
    assert "describePairing(facts, qr.pairing)" in body, (
        "the countdown is defined and never drawn"
    )
    assert "setInterval" in body, "a static number is wrong the moment it is drawn"
    assert "clearInterval" in body, "the countdown outlives the QR it describes"
    assert "Draw a new one" in body, "it says time is up without saying what to do"


def test_the_pairing_code_is_never_rendered_as_text_beside_its_own_qr(client):
    """The page prints every key in the admin extras bundle generically, which
    is right for values an operator checks and wrong for one they hold. The
    server pops the code out before answering; this asserts the page is not
    quietly putting it back, because a credential printed beside the image that
    already carries it is a second place it can be read from."""
    body = client.get("/").text

    assert "muster.pairing_code" not in body, (
        "the console names the pairing code key, which is how it would come to "
        "be rendered"
    )


def test_wifi_credentials_are_opt_in_and_said_out_loud(client):
    """The endpoint's docstring already says this payload can carry a network
    password in clear text. The console has to say it where somebody is about
    to do it, not in a docstring they will never open."""
    body = client.get("/").text

    assert "<details id=\"wifi\"" in body, "wifi is not opt-in"
    assert "clear text" in body
    assert "photograph" in body, "it does not say what putting it on a screen means"


def test_the_console_shows_no_number_that_is_always_wrong(client):
    """docs/brand.md: muster has no concept of a device being online, so an
    Offline count would report a healthy estate as broken. It manages Android,
    and it collects no posture. These are the things most likely to be added by
    accident, because they are the easiest to draw."""
    body = client.get("/").text
    visible = re.sub(r"<!--.*?-->", "", body, flags=re.S)
    for invention in ("Offline", "Online", "iOS", "macOS", "Windows", "Compliance"):
        assert invention not in visible, f"the console invented {invention}"


def test_the_devices_section_can_queue_and_cancel_a_named_wipe(client):
    """The destructive device action belongs on the device row, not in a
    terminal, and every confirmation has to identify the device it will erase.

    Which controls a row shows is the server's call (muster#217): each button
    is drawn from the roll's `offered` list, and `standing.offered` holds the
    revoke control back while an erase is pending, because revoking overrules
    the erase (D29).

    WHAT THIS PROVES, AND WHAT IT DOES NOT. These are string assertions over
    the served page. They prove the controls, the confirmation's device-name
    element and the ordering guard were SHIPPED - which is worth having, since
    the previous state of this file was a console with no wipe affordance at
    all. They do NOT execute any of it: no test here clicks the button, opens
    the dialog, or observes that `wipe.disabled` is actually set for a revoked
    device, because nothing in this suite runs the page's JavaScript.

    So this is the console equivalent of the note in `WipeSteward`: the plan is
    tested, the act is not. A browser is what settles it, and until somebody
    drives one this remains written rather than measured.
    """
    body = client.get("/").text

    assert "refreshDevices" in body
    assert "/v1/kith/" in body and "/wipe" in body
    assert "Queue erase" in body
    assert "Call off erase" in body
    assert "Erase queued - waiting for check-in" in body
    assert "['call_off_wipe', 'Call off erase'], ['wipe', 'Queue erase']" in body
    assert "Do not revoke it first" in body
    assert "device-action-name" in body


def test_the_device_buttons_are_drawn_from_what_the_roll_offers(client):
    """The console no longer re-derives standing rules from timestamps
    (muster#217). It reads `device.offered` and maps each verb to its dialog,
    so the console and the server cannot rule differently. String assertions,
    with the caveat the wipe test above gives."""
    body = client.get("/").text

    assert "new Set(device.offered || [])" in body
    assert "function verbButton(" in body
    for verb, action in (
        ("reboot", "reboot"),
        ("call_off_reboot", "cancel-reboot"),
        ("wipe", "wipe"),
        ("call_off_wipe", "cancel-wipe"),
        ("revoke", "revoke"),
        ("readmit", "readmit"),
    ):
        assert f"{verb}: '{action}'," in body
    # The old local rules are gone: no button decides from a timestamp.
    for rule in (
        "wipe.disabled = Boolean(device.revoked_at)",
        "revoke.disabled = Boolean(device.wipe_pending_at)",
        "reboot.disabled = !device.reboot_requested_at",
    ):
        assert rule not in body
    # The page no longer claims the server cannot erase a revoked device.
    assert "does not queue an erase on a revoked device" not in body
    assert "cannot queue an erase on a revoked device" not in body


def test_the_console_does_not_contradict_what_the_server_does_with_an_erase(client):
    """The server lifts a revocation to deliver an erase (D29), and calling the
    erase off restores it (#214). String assertions, with the caveat above."""
    body = client.get("/").text

    assert "cannot receive an erase instruction" not in body
    assert "leaves this device active" not in body
    assert "revoked if it was revoked before the erase" in body


def test_a_device_can_be_armed_for_one_short_renewal_from_the_console(client):
    """The served page offers the one-shot renewal and explains its scope."""
    body = client.get("/").text

    assert "Arm short renewal" in body
    assert "/short-renewal" in body
    assert "Later renewals use the normal lifetime." in body


def test_a_revoked_device_can_be_readmitted_from_the_same_row(client):
    """Revocation is reversible by design (muster#11, D27), and the console was
    the one place where it was not: a revoked row showed a disabled button
    reading "Revoked" with no way back. The API accepted `revoked: false` the
    whole time, so the undo was a terminal command - and a person who has just
    revoked the wrong device is not the person you want reaching for one.

    The same caveat as the wipe test above applies word for word: these are
    string assertions over the served page, nothing here runs the JavaScript,
    and a browser is what turns this from shipped into measured.
    """
    body = client.get("/").text

    assert "['readmit', 'Readmit'], ['revoke', 'Revoke']" in body
    assert "readmit: {" in body
    assert "body: { revoked: false }" in body
    assert "Readmit device" in body
    # The old dead-end control is gone: a revoked row is never a disabled
    # button with nothing behind it.
    assert "? 'Revoked' : 'Revoke'" not in body
    # The ordering guard from D29 now lives in `standing.offered`, which
    # offers neither direction while an erase is pending; the console only
    # explains the disabled slot.
    assert "before revoking" in body


def test_the_product_is_capitalized_wherever_a_person_reads_it(client):
    """The Android agent already has this guard (#32). The console is the other
    surface a person reads, and it was the one still saying it in lower case."""
    body = client.get("/").text
    visible = re.sub(
        r"<!--.*?-->|<style.*?</style>|<script.*?</script>", "", body, flags=re.S
    )
    # THE VERB IS EXCLUDED, and the exclusion is the interesting part. "To
    # muster is to assemble a company and take the roll" is the sentence
    # CONTEXT.md and the README both open with, and capitalizing it there would
    # be wrong in the same way capitalizing a hostname would be. The Android
    # guard excludes URLs for exactly this reason.
    visible = visible.replace("To muster is to assemble a company", "")
    assert "Muster" in visible
    assert "muster" not in visible, "lower-case muster is on screen"


# ---- roles in the console (muster#70) ------------------------------------


def _console_html() -> str:
    from muster.console import _CONSOLE_HTML

    return _CONSOLE_HTML


def test_the_console_offers_a_role_when_minting_a_qr():
    """muster#70's first criterion, which is otherwise a claim about markup
    nobody checked. The field has to exist, and the request has to carry it -
    an input that is never read is the same as no input."""
    html = _console_html()
    assert 'id="qr-role"' in html, "no role field on the provisioning form"
    assert "role: $('qr-role').value.trim()" in html, "the field is never sent"


def test_the_console_shows_the_role_beside_the_qr():
    """muster#70's second criterion. The role is the one thing on that panel an
    operator can actually check before scanning - everything else is opaque or
    stable - and getting it wrong is a phone that comes up the wrong kind of
    device with nothing on it saying so."""
    html = _console_html()
    assert "pairing.role" in html, "the role is never drawn beside the QR"
    # And it says something when there is none, rather than showing a blank row
    # that reads like a bug.
    assert "kith policy and nothing else" in html


def test_the_console_never_prints_a_pairing_code_beside_its_own_qr():
    """Unchanged by roles and re-asserted here because the role sits in the same
    dict: the code is a value an operator HOLDS, the role is one they CHECK, and
    adding the second must not have loosened the first."""
    html = _console_html()
    assert "pairing.code" not in html


def test_the_bar_is_two_rows_on_a_phone():
    """On a narrow screen the sections are one slidable row under the wordmark.

    Before this the bar was a single flex row that wrapped, and on a phone the
    five section buttons folded into a column beside the wordmark; the Devices
    heading started a full screen down. The rule that makes the nav take its
    own row is the one pinned here.
    """
    body = _console_html()
    phone = body[body.index("@media (max-width: 46rem)"):]
    assert "nav { order: 3; flex: 1 0 100%;" in phone
    assert ".bar { flex-wrap: wrap;" in phone


def test_each_device_row_says_when_it_last_checked_in():
    """The first question an operator asks of a device list. `last_seen` has
    been in the kith payload all along; the row shows relative time inline and
    exposes the exact time in the keyboard-operable Details disclosure, marking
    the check-in cycle without calling any device offline (docs/brand.md)."""
    html = _console_html()
    assert "'Checked in ' + sinceText(device.last_seen)" in html
    assert "entries.push(['Last check-in', exactTime(device.last_seen)]);" in html
    assert "checked.title =" not in html
    assert "const seconds = device.check_in_interval_s;" in html, (
        "the window must come from what the device reported"
    )
    assert "CHECK_IN_WINDOW_MIN" not in html, "a page-wide constant is back"


def test_device_staleness_uses_configured_period_multiplier():
    html = _console_html()
    assert "device.check_in_stale_after_periods" in html
    assert "device.last_seen" in html and "stale" in html


def test_the_console_shows_out_of_date_when_patch_level_trails_fleet_newest():
    """A device whose patch level is behind the newest in the fleet is marked out of date (muster#191)."""
    html = _console_html()
    assert "fleetNewestPatch" in html
    assert "out of date" in html.lower()
    assert "patch < newest" in html or "patch < newestPatch" in html


# ---- accessible names for dialogs, inputs, and row actions ----------------


def test_every_console_dialog_has_an_accessible_name_and_description():
    """Each <dialog> exposes a non-empty name and description to assistive technology."""
    html = _console_html()
    assert (
        '<dialog id="confirm" aria-labelledby="confirm-question" '
        'aria-describedby="confirm-lede">'
    ) in html
    assert (
        '<dialog id="device-action" aria-labelledby="device-action-question" '
        'aria-describedby="device-action-lede">'
    ) in html
    assert (
        '<dialog id="stage" aria-label="Full-screen provisioning QR code" '
        'aria-describedby="stage-checksum">'
    ) in html
    for element_id in (
        "confirm-question",
        "confirm-lede",
        "device-action-question",
        "device-action-lede",
        "stage-checksum",
    ):
        assert f'id="{element_id}"' in html


def test_device_action_input_has_a_visible_label_toggled_with_the_field():
    """The rename input carries an explicit <label for=...> toggled alongside the field."""
    html = _console_html()
    label_tag = (
        '<label class="field breath" id="device-action-input-label" '
        'for="device-action-input" hidden>Console name</label>'
    )
    input_id = 'id="device-action-input"'
    assert label_tag in html
    assert html.index(label_tag) < html.index(input_id)
    assert "inputLabel: 'Console name'" in html
    assert "const inputLabel = $('device-action-input-label');" in html
    assert "inputLabel.hidden = !hasInput;" in html
    assert "input.hidden = !hasInput;" in html
    assert "inputLabel.textContent = words.inputLabel || '';" in html


def test_row_action_buttons_use_device_scoped_accessible_names():
    """Repeated row buttons keep concise visible labels while exposing device-scoped aria-labels."""
    html = _console_html()
    assert "function actionButton(label, targetName, className, onClick)" in html
    assert "button.textContent = label;" in html
    assert (
        "button.setAttribute('aria-label', targetName ? label + ' ' + targetName : label);"
        in html
    )
    assert "actionButton(\n        'Vouch...', request.device_name, 'action'" in html
    assert "actionButton('Rename', name, 'action'" in html
    assert "actionButton('Arm short renewal', name, 'action'" in html
    verb_fn = html.split("function verbButton(", 1)[1].split("function deviceStatus(", 1)[0]
    assert verb_fn.count("actionButton(") == 2
    assert "button.setAttribute('aria-disabled', 'true');" in verb_fn
    assert "button.setAttribute('aria-describedby', reasonEl.id);" in verb_fn
    assert "button.disabled = true;" not in verb_fn
    assert "button.title =" not in verb_fn


# ---- keyed in-place reconciliation for polled lists -----------------------


def test_polled_lists_reconcile_keyed_rows_in_place():
    """Both polled lists reuse keyed rows in place instead of calling replaceChildren()."""
    html = _console_html()
    assert "function reconcileList(target, items, { getKey, createRow, updateRow, emptyMessage })" in html
    assert "if (row === cursor)" in html
    assert "target.insertBefore(row, cursor);" in html
    refresh_fn = html.split("async function refresh()", 1)[1].split("async function refreshDevices()", 1)[0]
    devices_fn = html.split("async function refreshDevices()", 1)[1].split("function fleetNewestPatch(", 1)[0]
    assert "reconcileList($('pending'), pending," in refresh_fn
    assert "getKey: (request) => request.request_id," in refresh_fn
    assert "replaceChildren" not in refresh_fn
    assert "reconcileList($('devices'), devices," in devices_fn
    assert "getKey: (device) => device.key_id," in devices_fn
    assert "replaceChildren" not in devices_fn
    show_msg_fn = html.split("function showListMessage(target, text)", 1)[1].split("function firstEnabledControl(", 1)[0]
    assert "existing[0].textContent === text" in show_msg_fn


def test_in_place_row_updates_keep_button_names_state_and_payloads_current():
    """Reused buttons read the latest row payload and keep aria-label, aria-disabled, and aria-describedby synced."""
    html = _console_html()
    assert "function syncActionButton(button, label, targetName)" in html
    assert "function syncVerbButton(button, row, offered)" in html
    assert "openConfirm(row._item)" in html
    assert "openDeviceAction(row._item, 'rename')" in html
    assert "openDeviceAction(row._item, 'short-renewal')" in html
    assert "const verb = event.currentTarget._verb;" in html
    sync_verb_fn = html.split("function syncVerbButton(", 1)[1].split("function verbButton(", 1)[0]
    assert "syncActionButton(button," in sync_verb_fn
    assert "button.setAttribute('aria-disabled', 'true');" in sync_verb_fn
    assert "button.setAttribute('aria-describedby', button._reasonEl.id);" in sync_verb_fn
    assert "button.removeAttribute('aria-disabled');" in sync_verb_fn
    assert "button.removeAttribute('aria-describedby');" in sync_verb_fn


def test_focus_fallback_handles_removed_rows_and_disabled_controls():
    """Removing a focused row or disabling a focused button moves focus predictably."""
    html = _console_html()
    reconcile_fn = html.split("function reconcileList(", 1)[1].split("function createPendingRow(", 1)[0]
    assert "target.contains(active) && !active.disabled" in reconcile_fn
    assert "focusFallback(target, focusedRow, focusedRowIndex, focusedControlIndex);" in reconcile_fn
    fallback_fn = html.split("function focusFallback(", 1)[1].split("function reconcileList(", 1)[0]
    assert "focus({ preventScroll: true })" in fallback_fn
    assert "target.tabIndex = -1;" in fallback_fn


# ---- live regions, inline alert banner, and accessible metadata -----------


def test_console_has_shared_status_announcer_and_inline_alert_banner():
    """Status updates use a polite live region and refusals use a dismissible alert banner without window.alert()."""
    html = _console_html()
    assert (
        '<div id="status-announcer" class="sr-only" role="status" '
        'aria-live="polite" aria-atomic="true"></div>'
    ) in html
    assert (
        '<div class="panel alert-banner" id="alert-banner" '
        'role="alert" aria-live="assertive" hidden>'
    ) in html
    assert 'id="alert-banner-dismiss"' in html
    assert "function announceStatus(text)" in html
    assert "function showAlert(text)" in html
    assert "function clearAlert()" in html
    assert "announceStatus('Pairing code generated: ' + data.code);" in html
    assert "showAlert('That vouch was refused: '" in html
    assert "showAlert('That action was refused: '" in html
    assert not re.search(r"\b(?:window\.)?alert\(", html)
    show_fn = html.split("function show(name)", 1)[1].split("$('nav').onclick", 1)[0]
    assert "clearAlert();" in show_fn


def test_qr_countdown_stays_silent_and_alerts_once_on_expiry():
    """Per-second countdown ticks stay out of live regions; draw and expiry transitions announce once."""
    html = _console_html()
    pairing_fn = html.split("function describePairing(", 1)[1].split("function fact(", 1)[0]
    assert "announceStatus(" in pairing_fn
    assert "showAlert('Provisioning QR pairing code expired." in pairing_fn
    assert "aria-live" not in pairing_fn


def test_device_fetch_errors_announce_once_per_distinct_error():
    """Device list fetch failures render in a role=alert element and deduplicate across 2-second polls."""
    html = _console_html()
    assert "let lastDevicesError = '';" in html
    devices_fn = html.split("async function refreshDevices()", 1)[1].split("function fleetNewestPatch(", 1)[0]
    assert "if (error.message !== lastDevicesError)" in devices_fn
    assert "showListAlert($('devices'), error.message);" in devices_fn
    assert "lastDevicesError = '';" in devices_fn
    alert_fn = html.split("function showListAlert(target, text)", 1)[1].split("function firstEnabledControl(", 1)[0]
    assert "alertNode.setAttribute('role', 'alert');" in alert_fn


def test_device_rows_expose_metadata_in_native_details_without_hover_titles():
    """All device metadata lives in a keyboard-operable <details> disclosure whose open state survives polling."""
    html = _console_html()
    assert "const expandedDeviceDetails = new Set();" in html
    assert "detailsEl.addEventListener('toggle'" in html
    assert "const shouldBeOpen = expandedDeviceDetails.has(String(device.key_id));" in html
    details_fn = html.split("function syncDeviceDetails(", 1)[1].split("function updateDeviceRow(", 1)[0]
    for label in (
        "Check-in status",
        "Device-reported name",
        "Last check-in",
        "Build ID",
        "Certificates",
        "Enrolled",
    ):
        assert f"'{label}'" in details_fn
    # No hover-only metadata title assignments remain anywhere in the script.
    script = html.split("<script ", 1)[1]
    assert ".title =" not in script
    assert ".title !==" not in script
    assert "getAttribute('title')" not in script
    assert "removeAttribute('title')" not in script
    # Unavailable verb buttons guard activation against aria-disabled.
    verb_fn = html.split("function verbButton(", 1)[1].split("function deviceStatus(", 1)[0]
    assert "event.currentTarget.getAttribute('aria-disabled') === 'true'" in verb_fn


# ---- cross-origin requests (muster#227) -----------------------------------


def test_a_sibling_site_cannot_mint_a_code_with_the_operators_cookie(client, provider):
    """SameSite=Lax is per site: a sibling host's POST still carries the cookie.

    The browser labels that POST `Sec-Fetch-Site: same-site`. It, and a
    cross-site one, are refused before anything runs.
    """
    sign_in_with(client, provider)
    for site in ("same-site", "cross-site"):
        refused = client.post(
            "/v1/enroll/codes",
            content=b"a=1",
            headers={
                "Sec-Fetch-Site": site,
                "Content-Type": "application/x-www-form-urlencoded",
            },
        )
        assert refused.status_code == 403, site
        assert "another origin" in refused.text
        detail = refused.json()["detail"]
        assert "MUSTER_BASE_URL" in detail
        assert "configured origin" in detail


def test_the_consoles_own_page_still_mints_a_code(client, provider):
    sign_in_with(client, provider)
    minted = client.post(
        "/v1/enroll/codes",
        json={},
        headers={"Sec-Fetch-Site": "same-origin", "Origin": "https://muster.example.test"},
    )
    assert minted.status_code == 201, minted.text


def test_an_older_browser_is_judged_by_its_origin(client, provider):
    sign_in_with(client, provider)
    refused = client.post(
        "/v1/enroll/codes", json={}, headers={"Origin": "https://sibling.example.test"}
    )
    assert refused.status_code == 403
    allowed = client.post(
        "/v1/enroll/codes", json={}, headers={"Origin": "https://muster.example.test"}
    )
    assert allowed.status_code == 201, allowed.text


def test_a_cross_site_form_cannot_sign_the_operator_out(client, provider):
    sign_in_with(client, provider)
    refused = client.post("/auth/signout", headers={"Sec-Fetch-Site": "cross-site"})
    assert refused.status_code == 403
    assert "set-cookie" not in refused.headers
    assert client.get("/v1/enroll/requests").status_code == 200


def test_a_request_with_no_browser_headers_is_not_judged(client, provider):
    """The device agent and the CLI send neither header and carry no cookie."""
    sign_in_with(client, provider)
    assert client.post("/v1/enroll/codes", json={}).status_code == 201


def test_reading_is_never_refused_for_its_origin(client, provider):
    sign_in_with(client, provider)
    read = client.get("/v1/enroll/requests", headers={"Sec-Fetch-Site": "cross-site"})
    assert read.status_code == 200


# ---- non-text contrast for interactive controls (WCAG 1.4.11 / 2.4.7) -----


def _extract_console_style() -> str:
    html = _console_html()
    match = re.search(
        r'<style\s+nonce="__CSP_NONCE__">(.*?)</style>',
        html,
        flags=re.S,
    )
    assert match is not None, "expected single nonced <style> block in console.html"
    return re.sub(r"/\*.*?\*/", "", match.group(1), flags=re.S)


def _parse_css_rules(css: str) -> list[tuple[list[str], dict[str, str]]]:
    """Parse top-level CSS rules into (selectors, declarations) pairs."""
    rules: list[tuple[list[str], dict[str, str]]] = []
    i = 0
    n = len(css)
    while i < n:
        while i < n and css[i].isspace():
            i += 1
        if i >= n:
            break
        brace = css.find("{", i)
        if brace == -1:
            break
        prelude = css[i:brace].strip()
        depth = 1
        j = brace + 1
        while j < n and depth > 0:
            if css[j] == "{":
                depth += 1
            elif css[j] == "}":
                depth -= 1
            j += 1
        body = css[brace + 1 : j - 1]
        i = j
        if prelude.startswith("@"):
            continue
        selectors = [
            " ".join(sel.split()) for sel in prelude.split(",") if sel.strip()
        ]
        decls: dict[str, str] = {}
        for part in body.split(";"):
            if ":" not in part:
                continue
            prop, val = part.split(":", 1)
            decls[prop.strip()] = " ".join(val.split())
        rules.append((selectors, decls))
    return rules


def _resolve_var(value: str, tokens: dict[str, str], seen: set[str] | None = None) -> str:
    """Resolve CSS var(--token) references recursively to a concrete value."""
    seen = seen or set()
    match = re.fullmatch(r"var\(\s*(--[a-zA-Z0-9-]+)\s*\)", value.strip())
    if not match:
        return value.strip()
    name = match.group(1)
    assert name not in seen, f"cyclic CSS custom property: {name}"
    assert name in tokens, f"undefined CSS custom property: {name}"
    return _resolve_var(tokens[name], tokens, seen | {name})


def _extract_color(decl_value: str, tokens: dict[str, str]) -> str:
    """Extract and resolve a hex color from a CSS color or shorthand declaration."""
    for token in decl_value.split():
        resolved = _resolve_var(token, tokens)
        if re.fullmatch(r"#[0-9a-fA-F]{3}|#[0-9a-fA-F]{6}", resolved):
            return resolved.upper()
    raise AssertionError(f"no resolvable hex color in {decl_value!r}")


def _relative_luminance(hex_color: str) -> float:
    h = hex_color.lstrip("#")
    if len(h) == 3:
        h = "".join(c * 2 for c in h)
    channels = []
    for idx in (0, 2, 4):
        srgb = int(h[idx : idx + 2], 16) / 255.0
        if srgb <= 0.04045:
            channels.append(srgb / 12.92)
        else:
            channels.append(((srgb + 0.055) / 1.055) ** 2.4)
    return 0.2126 * channels[0] + 0.7152 * channels[1] + 0.0722 * channels[2]


def _contrast_ratio(color_a: str, color_b: str) -> float:
    l1 = _relative_luminance(color_a)
    l2 = _relative_luminance(color_b)
    lighter, darker = max(l1, l2), min(l1, l2)
    return (lighter + 0.05) / (darker + 0.05)


def _declarations_for(
    rules: list[tuple[list[str], dict[str, str]]], selector: str
) -> dict[str, str]:
    merged: dict[str, str] = {}
    for selectors, decls in rules:
        if selector in selectors:
            merged.update(decls)
    return merged


def test_interactive_tokens_alias_brand_palette_without_new_hex_colors():
    """Semantic interactive tokens in :root must alias existing Charcoal/Stone brand tokens."""
    css = _extract_console_style()
    rules = _parse_css_rules(css)
    root = _declarations_for(rules, ":root")

    brand_hexes = {
        "--charcoal": "#1D1F23",
        "--amber": "#FFB703",
        "--warm-white": "#FAF7F2",
        "--mist": "#E9ECEF",
        "--stone": "#6B7280",
        "--panel": "#FFFFFF",
    }
    for name, expected_hex in brand_hexes.items():
        assert root.get(name, "").upper() == expected_hex

    # Zero new hex colors in :root: every hex value declared in :root belongs to brand_hexes.
    hex_tokens = {
        k: v.upper()
        for k, v in root.items()
        if k.startswith("--") and re.fullmatch(r"#[0-9a-fA-F]{3}|#[0-9a-fA-F]{6}", v)
    }
    assert hex_tokens == brand_hexes

    assert root.get("--control-border") == "var(--stone)"
    assert root.get("--control-border-hover") == "var(--charcoal)"
    assert root.get("--focus-ring") == "var(--charcoal)"


def _console_css_and_tokens() -> tuple[
    list[tuple[list[str], dict[str, str]]], dict[str, str]
]:
    rules = _parse_css_rules(_extract_console_style())
    tokens = {
        k: v for k, v in _declarations_for(rules, ":root").items() if k.startswith("--")
    }
    return rules, tokens


def _assert_min_contrast(
    foreground: str, backgrounds: tuple[str, ...], minimum: float = 3.0
) -> None:
    for bg in backgrounds:
        assert _contrast_ratio(foreground, bg) >= minimum


def test_interactive_control_borders_meet_wcag_non_text_contrast():
    """Form input and secondary action borders (resting and hover) must achieve >= 3.0:1."""
    rules, tokens = _console_css_and_tokens()
    surfaces = (
        _resolve_var("var(--panel)", tokens).upper(),
        _resolve_var("var(--warm-white)", tokens).upper(),
    )

    for selector, prop in (
        (".field-input", "border"),
        (".field-input:hover", "border-color"),
        (".action", "border"),
        (".action:hover", "border-color"),
    ):
        decls = _declarations_for(rules, selector)
        color = _extract_color(decls.get(prop, decls.get("border", "")), tokens)
        _assert_min_contrast(color, surfaces)

    # Disabled aria-disabled actions must not darken to hover border or revert to --mist.
    action_disabled_hover = _declarations_for(
        rules, '.action[aria-disabled="true"]:hover'
    )
    assert action_disabled_hover.get("border-color") == "var(--control-border)"


def test_interactive_controls_share_high_contrast_focus_visible_outline():
    """Interactive controls must share a 2px :focus-visible outline meeting >= 3.0:1 contrast."""
    rules, tokens = _console_css_and_tokens()
    surfaces = (
        _resolve_var("var(--panel)", tokens).upper(),
        _resolve_var("var(--warm-white)", tokens).upper(),
    )

    assert not _declarations_for(rules, ".field-input:focus"), (
        "legacy .field-input:focus rule should be replaced by shared :focus-visible"
    )
    for selector in (
        ".field-input:focus-visible",
        ".action:focus-visible",
        "nav button:focus-visible",
        "details summary:focus-visible",
    ):
        decls = _declarations_for(rules, selector)
        outline = decls.get("outline", "")
        assert "2px" in outline, f"{selector} must declare a 2px outline"
        ring_color = _extract_color(outline, tokens)
        _assert_min_contrast(ring_color, surfaces)
        assert decls.get("outline-offset") == "2px", (
            f"{selector} must declare outline-offset: 2px"
        )


def test_active_nav_indicator_meets_wcag_non_text_contrast():
    """Active nav indicator must pair a 2px bottom bar and a 1.5px ring on the amber dot."""
    rules, tokens = _console_css_and_tokens()
    panel_bg = _resolve_var("var(--panel)", tokens).upper()
    amber = _resolve_var("var(--amber)", tokens).upper()

    active_nav = _declarations_for(rules, 'nav button[aria-current="page"]')
    bottom_bar = active_nav.get("border-bottom", "")
    assert "2px" in bottom_bar, "active nav tab must carry a 2px bottom indicator bar"
    _assert_min_contrast(_extract_color(bottom_bar, tokens), (panel_bg,))

    active_dot = _declarations_for(rules, 'nav button[aria-current="page"]::before')
    assert _extract_color(active_dot.get("background", ""), tokens) == amber
    dot_border = active_dot.get("border", "")
    assert "1.5px" in dot_border, "active nav dot must carry a 1.5px ring"
    _assert_min_contrast(_extract_color(dot_border, tokens), (amber, panel_bg))


# ---- page language and heading hierarchy (WCAG 3.1.1 / 1.3.1) -------------


def _heading_levels(fragment: str) -> list[int]:
    return [int(level) for level in re.findall(r"<h([1-6])\b", fragment, flags=re.I)]


def test_console_and_refusal_pages_declare_english_language(client, provider):
    """Both the console document and 403 refusal responses declare <html lang="en">."""
    home = client.get("/")
    assert home.status_code == 200
    assert '<html lang="en">' in home.text
    assert "</html>" in home.text

    started = client.get("/auth/signin", follow_redirects=False)
    _, flow = provider.redeem(started.headers["location"])
    refused = client.get(
        f"/auth/callback?error=access_denied&state={urllib.parse.quote(flow)}",
        follow_redirects=False,
    )
    assert refused.status_code == 403
    assert '<html lang="en">' in refused.text
    assert "</html>" in refused.text


def test_authenticated_sections_have_h1_and_no_skipped_heading_levels(client):
    """Every authenticated section starts with <h1> and never skips a heading level."""
    body = client.get("/").text
    sections = re.findall(
        r'<section\s+id="(section-[^"]+)"[^>]*>(.*?)</section>',
        body,
        flags=re.S,
    )
    section_ids = [section_id for section_id, _ in sections]
    assert section_ids == [
        "section-overview",
        "section-provision",
        "section-devices",
        "section-policies",
        "section-settings",
    ]
    for section_id, fragment in sections:
        levels = _heading_levels(fragment)
        assert levels and levels[0] == 1, f"{section_id} must start with <h1>"
        assert levels.count(1) == 1, f"{section_id} must have a single <h1>"
        assert all(
            nxt <= cur + 1 for cur, nxt in zip(levels, levels[1:], strict=False)
        ), f"{section_id} skips heading levels: {levels}"

    assert '<h2 id="confirm-question">' in body
    assert '<h2 id="device-action-question">' in body
    assert not re.search(r"<h3\b", body, flags=re.I)


def test_console_heading_styles_and_alert_dismiss_focus_match_promoted_levels():
    """Visual typography tokens and alert-banner dismiss focus match the promoted headings."""
    rules, _ = _console_css_and_tokens()
    assert _declarations_for(rules, "h1").get("font-size") == "var(--h1)"
    assert _declarations_for(rules, ".lede h1").get("font-size") == "var(--h2)"
    assert _declarations_for(rules, ".panel h2").get("font-size") == "var(--h3)"
    assert _declarations_for(rules, "dialog h2").get("font-size") == "var(--h3)"
    assert _declarations_for(rules, ".panel > h2 + p").get("margin-top") == ".35rem"
    assert not _declarations_for(rules, ".panel > h3 + p")

    html = _console_html()
    dismiss_fn = html.split("$('alert-banner-dismiss').onclick", 1)[1].split(
        "async function api(", 1
    )[0]
    assert "document.querySelector('#section-' + section + ' h1')" in dismiss_fn
    assert "' h2'" not in dismiss_fn


# ---- error handling across actions, polls, QR, and agent status -----------


def test_refusal_detail_formats_strings_validation_arrays_and_non_json():
    """refusalDetail handles string detail, FastAPI 422 arrays, and non-JSON fallbacks."""
    html = _console_html()
    format_fn = html.split("function formatValidationDetail(", 1)[1].split(
        "async function refusalDetail(", 1
    )[0]
    refusal_fn = html.split("async function refusalDetail(", 1)[1].split(
        "async function describeAgent(", 1
    )[0]

    assert "Array.isArray(item.loc)" in format_fn
    assert "part !== 'body'" in format_fn
    assert "parts.join('; ')" in format_fn
    assert "typeof body.detail === 'string'" in refusal_fn
    assert "Array.isArray(body.detail)" in refusal_fn
    assert "formatValidationDetail(body.detail)" in refusal_fn
    assert "Retry in a moment, or check the server logs if it persists." in refusal_fn


def test_modal_confirm_handlers_guard_errors_close_dialogs_and_suppress_signed_out():
    """Approve and device-action handlers use try/catch/finally, inline banners, and 401 suppression."""
    html = _console_html()
    approve_fn = html.split("$('approve').onclick = async () => {", 1)[1].split(
        "let deviceAction = null;", 1
    )[0]
    device_fn = html.split("$('device-action-confirm').onclick = async () => {", 1)[1].split(
        "// ---- the provisioning QR", 1
    )[0]

    for fn_body, dialog_id, state_reset in (
        (approve_fn, "$('confirm').close();", "pendingRequest = null;"),
        (device_fn, "$('device-action').close();", "deviceAction = null;"),
    ):
        assert "try {" in fn_body
        assert "} catch (error) {" in fn_body
        assert "} finally {" in fn_body
        assert "error && error.message === 'signed out'" in fn_body
        assert "Check your connection and try again." in fn_body
        assert "refusalDetail(response)" in fn_body
        finally_block = fn_body.split("} finally {", 1)[1]
        assert dialog_id in finally_block
        assert state_reset in finally_block


def test_mint_handler_preserves_code_on_error_and_suppresses_signed_out():
    """Minting guards network and 503 failures inline without clearing #code."""
    html = _console_html()
    mint_fn = html.split("$('mint').onclick = async () => {", 1)[1].split(
        "function setText(", 1
    )[0]

    assert "try {" in mint_fn
    assert "if (!response.ok)" in mint_fn
    assert "showAlert('Could not generate a pairing code: ' + (await refusalDetail(response)));" in mint_fn
    assert "} catch (error) {" in mint_fn
    assert "error && error.message === 'signed out'" in mint_fn
    assert "Could not generate a pairing code. Check your connection and try again." in mint_fn
    assert mint_fn.index("if (!response.ok)") < mint_fn.index("$('code').textContent = data.code;")


def test_pending_poll_checks_response_ok_and_reports_errors_inline():
    """refresh() handles 503 and network errors with a deduplicated role=alert retry notice."""
    html = _console_html()
    assert "let lastPendingError = '';" in html
    stop_fn = html.split("function stopPolling()", 1)[1].split(
        "function startDevicePolling()", 1
    )[0]
    assert "lastPendingError = '';" in stop_fn

    report_fn = html.split("function reportPendingError(", 1)[1].split(
        "async function refresh()", 1
    )[0]
    assert "if (message !== lastPendingError)" in report_fn
    assert "showListAlert($('pending'), message);" in report_fn

    refresh_fn = html.split("async function refresh()", 1)[1].split(
        "async function refreshDevices()", 1
    )[0]
    assert "if (!response.ok)" in refresh_fn
    assert "refusalDetail(response)" in refresh_fn
    assert "Retrying automatically." in refresh_fn
    assert "error && error.message === 'signed out'" in refresh_fn
    assert "Could not reach Muster to load pending requests." in refresh_fn
    assert "lastPendingError = '';" in refresh_fn


def test_provisioning_qr_catch_ignores_signed_out_and_hides_raw_error_message():
    """showProvisioningQr() suppresses 401 signed-out errors and gives plain retry guidance."""
    html = _console_html()
    qr_fn = html.split("async function showProvisioningQr()", 1)[1].split(
        "function drawQr(", 1
    )[0]
    catch_block = qr_fn.split("} catch (error) {", 1)[1].split("} finally {", 1)[0]

    assert "error && error.message === 'signed out'" in catch_block
    assert "Could not reach Muster to draw the QR. Check your connection and try again." in catch_block
    assert "'The request did not complete: ' + error.message" not in catch_block


def test_describe_agent_distinguishes_503_from_500_and_network_errors():
    """describeAgent() shows absent-APK text only on 503, refusalDetail on 500, and retry guidance on network failure."""
    html = _console_html()
    agent_fn = html.split("async function describeAgent()", 1)[1].split("load();", 1)[0]

    assert "if (response.status === 503)" in agent_fn
    assert "target.textContent = 'None published on this server';" in agent_fn
    assert "const detail = await refusalDetail(response);" in agent_fn
    assert "target.textContent = 'Unavailable: ' + detail;" in agent_fn
    assert "Check your connection and reopen Settings to retry." in agent_fn


# ---- chained setTimeout polling and cancellation ---------------------------


def _extract_console_script() -> str:
    html = _console_html()
    match = re.search(
        r'<script\s+nonce="__CSP_NONCE__">(.*?)</script>',
        html,
        flags=re.S,
    )
    assert match is not None, "expected single nonced <script> block in console.html"
    return match.group(1)


def _assert_poller_uses_chained_timers(script: str) -> None:
    poller_fn = script.split("function createPoller(", 1)[1].split(
        "const pendingPoller =", 1
    )[0]
    assert "setTimeout(" in poller_fn
    assert "clearTimeout(" in poller_fn
    assert "new AbortController()" in poller_fn
    assert "controller.abort()" in poller_fn
    assert "document.visibilityState !== 'visible'" in poller_fn
    assert "setInterval" not in poller_fn


def _assert_poller_wiring_and_visibility(script: str) -> None:
    start_pending = script.split("function startPolling()", 1)[1].split(
        "function stopPolling()", 1
    )[0]
    start_devices = script.split("function startDevicePolling()", 1)[1].split(
        "function stopDevicePolling()", 1
    )[0]
    assert "pendingPoller.start();" in start_pending
    assert "setInterval" not in start_pending
    assert "devicePoller.start();" in start_devices
    assert "setInterval" not in start_devices

    assert "document.addEventListener('visibilitychange'" in script
    assert "pendingPoller.onVisibilityChange();" in script
    assert "devicePoller.onVisibilityChange();" in script


def _assert_refresh_and_manual_triggers_wired(script: str) -> None:
    refresh_fn = script.split("async function refresh()", 1)[1].split(
        "async function refreshDevices()", 1
    )[0]
    devices_fn = script.split("async function refreshDevices()", 1)[1].split(
        "function fleetNewestPatch(", 1
    )[0]
    for fn_body, path in (
        (refresh_fn, "'/v1/enroll/requests'"),
        (devices_fn, "'/v1/kith'"),
    ):
        assert f"api({path}, {{ signal: run.signal }})" in fn_body
        assert "isAbortError(error) || !run.isCurrent()" in fn_body
        assert "run.finish();" in fn_body

    approve_fn = script.split("$('approve').onclick = async () => {", 1)[1].split(
        "let deviceAction = null;", 1
    )[0]
    device_fn = script.split("$('device-action-confirm').onclick = async () => {", 1)[
        1
    ].split("// ---- the provisioning QR", 1)[0]
    assert "pendingPoller.refreshNow();" in approve_fn
    assert "devicePoller.refreshNow();" in device_fn


def test_console_polling_uses_chained_timers_abort_and_visibility():
    """Overview and devices pollers use chained setTimeout + AbortController; pairingTimer keeps setInterval."""
    script = _extract_console_script()
    assert script.count("setInterval(") == 1, "only pairingTimer may use setInterval"
    assert "pairingTimer = setInterval(tick, 1000);" in script

    _assert_poller_uses_chained_timers(script)
    _assert_poller_wiring_and_visibility(script)
    _assert_refresh_and_manual_triggers_wired(script)


_POLLING_HARNESS_JS = r"""
const fs = require('fs');
const vm = require('vm');
const assert = require('assert');

const scriptSource = fs.readFileSync(0, 'utf8');

class FakeNode {
  constructor(tag, id = '') {
    this.tagName = tag.toUpperCase();
    this.id = id;
    this.hidden = false;
    this.disabled = false;
    this.open = false;
    this.className = '';
    this.textContent = '';
    this.value = '';
    this.dataset = {};
    this.attrs = new Map();
    this.children = [];
    this.parentNode = null;
    this.onclick = null;
    this.listeners = new Map();
    this.tabIndex = 0;
  }
  get firstElementChild() { return this.children[0] || null; }
  get nextElementSibling() {
    if (!this.parentNode) return null;
    const idx = this.parentNode.children.indexOf(this);
    return idx >= 0 && idx + 1 < this.parentNode.children.length
      ? this.parentNode.children[idx + 1] : null;
  }
  get childNodes() { return this.children; }
  setAttribute(k, v) { this.attrs.set(k, String(v)); }
  getAttribute(k) { return this.attrs.has(k) ? this.attrs.get(k) : null; }
  removeAttribute(k) { this.attrs.delete(k); }
  append(...nodes) {
    for (const n of nodes) {
      if (n.parentNode) n.remove();
      n.parentNode = this;
      this.children.push(n);
    }
  }
  prepend(...nodes) {
    for (let i = nodes.length - 1; i >= 0; i--) {
      const n = nodes[i];
      if (n.parentNode) n.remove();
      n.parentNode = this;
      this.children.unshift(n);
    }
  }
  insertBefore(node, ref) {
    if (node.parentNode) node.remove();
    node.parentNode = this;
    const idx = ref ? this.children.indexOf(ref) : -1;
    if (idx === -1) this.children.push(node);
    else this.children.splice(idx, 0, node);
  }
  remove() {
    if (!this.parentNode) return;
    const idx = this.parentNode.children.indexOf(this);
    if (idx !== -1) this.parentNode.children.splice(idx, 1);
    this.parentNode = null;
  }
  replaceChildren(...nodes) {
    for (const c of this.children) c.parentNode = null;
    this.children = [];
    this.append(...nodes);
  }
  contains(other) {
    let cur = other;
    while (cur) {
      if (cur === this) return true;
      cur = cur.parentNode;
    }
    return false;
  }
  querySelectorAll() { return []; }
  querySelector() { return null; }
  closest() { return null; }
  addEventListener(type, fn) {
    if (!this.listeners.has(type)) this.listeners.set(type, []);
    this.listeners.get(type).push(fn);
  }
  showModal() { this.open = true; }
  close() { this.open = false; }
  focus() {}
}

let now = 0;
let nextTimerId = 1;
const timers = new Map();

function fakeSetTimeout(fn, delay) {
  const id = nextTimerId++;
  timers.set(id, { id, fn, at: now + Math.max(0, delay || 0) });
  return id;
}

function fakeClearTimeout(id) {
  timers.delete(id);
}

async function flushMicrotasks() {
  for (let i = 0; i < 12; i++) {
    await Promise.resolve();
  }
}

async function advanceBy(ms) {
  const target = now + ms;
  await flushMicrotasks();
  while (true) {
    let earliest = null;
    for (const t of timers.values()) {
      if (t.at <= target && (!earliest || t.at < earliest.at || (t.at === earliest.at && t.id < earliest.id))) {
        earliest = t;
      }
    }
    if (!earliest) break;
    timers.delete(earliest.id);
    now = earliest.at;
    earliest.fn();
    await flushMicrotasks();
  }
  now = target;
  await flushMicrotasks();
}

const elements = new Map();
function getEl(id) {
  if (!elements.has(id)) elements.set(id, new FakeNode('div', id));
  return elements.get(id);
}

const docListeners = new Map();
const documentObj = {
  visibilityState: 'visible',
  activeElement: null,
  getElementById: getEl,
  createElement: (tag) => new FakeNode(tag),
  querySelectorAll: () => [],
  querySelector: () => null,
  addEventListener(type, fn) {
    if (!docListeners.has(type)) docListeners.set(type, []);
    docListeners.get(type).push(fn);
  },
  dispatchVisibility(state) {
    this.visibilityState = state;
    for (const fn of docListeners.get('visibilitychange') || []) fn();
  },
};

const stats = {
  '/v1/enroll/requests': { inFlight: 0, maxInFlight: 0, starts: [], aborted: 0 },
  '/v1/kith': { inFlight: 0, maxInFlight: 0, starts: [], aborted: 0 },
};

let sessionSignedIn = true;
let pollDelayMs = 2500;
let pendingPayload = [];
let devicesPayload = [];
let nextPendingStatus = 200;
let ignoreNextAbort = false;
let staleResolver = null;

function makeResponse(status, body) {
  return {
    status,
    ok: status >= 200 && status < 300,
    async json() { return body; },
  };
}

function fakeFetch(path, options = {}) {
  if (path === '/v1/session') {
    return Promise.resolve(makeResponse(200, {
      signed_in: sessionSignedIn,
      sign_in_configured: true,
      email: 'admin@example.test',
      subject: 'admin-sub',
      kind: 'oidc',
    }));
  }
  if (path.endsWith('/vouch') || path.endsWith('/revoke')) {
    return Promise.resolve(makeResponse(200, { ok: true }));
  }
  const bucket = stats[path];
  assert(bucket, 'unexpected fetch path: ' + path);
  bucket.inFlight += 1;
  if (bucket.inFlight > bucket.maxInFlight) bucket.maxInFlight = bucket.inFlight;
  bucket.starts.push(now);

  const ignoreAbort = ignoreNextAbort && path === '/v1/enroll/requests';
  if (ignoreAbort) ignoreNextAbort = false;

  return new Promise((resolve, reject) => {
    let settled = false;
    const finish = (cb) => {
      if (settled) return;
      settled = true;
      bucket.inFlight -= 1;
      cb();
    };
    const onAbort = () => {
      bucket.aborted += 1;
      if (ignoreAbort) return;
      fakeClearTimeout(tid);
      const err = new Error('aborted');
      err.name = 'AbortError';
      finish(() => reject(err));
    };
    if (options.signal) {
      if (options.signal.aborted) {
        onAbort();
        return;
      }
      options.signal.addEventListener('abort', onAbort, { once: true });
    }
    const complete = (overridePayload) => {
      if (options.signal) options.signal.removeEventListener('abort', onAbort);
      if (path === '/v1/enroll/requests') {
        const status = nextPendingStatus;
        nextPendingStatus = 200;
        const payload = overridePayload !== undefined ? overridePayload : pendingPayload;
        finish(() => resolve(makeResponse(status, { pending: payload })));
      } else {
        finish(() => resolve(makeResponse(200, { devices: devicesPayload })));
      }
    };
    let tid = null;
    if (ignoreAbort) {
      staleResolver = complete;
    } else {
      tid = fakeSetTimeout(() => complete(), pollDelayMs);
    }
  });
}

const sandbox = {
  document: documentObj,
  window: { location: { origin: 'https://muster.example.test', href: '' } },
  fetch: fakeFetch,
  AbortController,
  setTimeout: fakeSetTimeout,
  clearTimeout: fakeClearTimeout,
  setInterval: () => { throw new Error('polling must not call setInterval'); },
  clearInterval: () => {},
  requestAnimationFrame: (fn) => fn(),
  URL: { createObjectURL: () => 'blob:fake', revokeObjectURL: () => {} },
  Blob,
  Date,
  Math,
  Set,
  Map,
  Array,
  Object,
  Error,
  String,
  Boolean,
  encodeURIComponent,
  JSON,
  Promise,
};

vm.runInNewContext(scriptSource, sandbox);

(async () => {
  await flushMicrotasks();

  // 1. 2500ms slow responses on overview (/v1/enroll/requests) never overlap.
  await advanceBy(10000);
  const overviewStats = { ...stats['/v1/enroll/requests'], starts: [...stats['/v1/enroll/requests'].starts] };
  assert.strictEqual(overviewStats.maxInFlight, 1, 'overview requests overlapped');
  assert.deepStrictEqual(overviewStats.starts, [0, 4500, 9000], 'expected 2500ms response + 2000ms gap');

  // 2. Switch to devices: aborts in-flight overview poll, runs 2500ms slow /v1/kith with maxInFlight === 1.
  sandbox.show('devices');
  await flushMicrotasks();
  assert.strictEqual(stats['/v1/enroll/requests'].aborted, 1, 'switching to devices must abort in-flight overview poll');
  assert.strictEqual(getEl('pending').children.some((c) => c.getAttribute('role') === 'alert'), false);
  await advanceBy(10000);
  const devicesStats = { ...stats['/v1/kith'], starts: [...stats['/v1/kith'].starts] };
  assert.strictEqual(devicesStats.maxInFlight, 1, 'devices requests overlapped');
  assert.deepStrictEqual(devicesStats.starts, [10000, 14500, 19000]);

  // 3. Visibility pause/resume: hide while waiting for next tick, advance 10s (no polls), then show -> immediate poll.
  await advanceBy(1500); // t=21500: previous 19000+2500 request just completed at 21500, timer armed for 23500
  const startsBeforeHide = stats['/v1/kith'].starts.length;
  documentObj.dispatchVisibility('hidden');
  await advanceBy(10000);
  assert.strictEqual(stats['/v1/kith'].starts.length, startsBeforeHide, 'polled while tab hidden');
  documentObj.dispatchVisibility('visible');
  await flushMicrotasks();
  assert.strictEqual(stats['/v1/kith'].starts.length, startsBeforeHide + 1, 'did not refresh on visibilitychange');
  assert.strictEqual(stats['/v1/kith'].maxInFlight, 1);

  // 4. Post-action device refresh aborts in-flight /v1/kith poll, fetches immediately, and resets the 2000ms timer.
  const kithStartsBeforeAction = stats['/v1/kith'].starts.length;
  const kithAbortsBeforeAction = stats['/v1/kith'].aborted;
  sandbox.openDeviceAction({ key_id: 'dev-1', name: 'Phone', fingerprint: 'AA:BB' }, 'revoke');
  await getEl('device-action-confirm').onclick();
  await flushMicrotasks();
  assert.strictEqual(stats['/v1/kith'].aborted, kithAbortsBeforeAction + 1, 'post-action did not abort in-flight /v1/kith');
  assert.strictEqual(stats['/v1/kith'].starts.length, kithStartsBeforeAction + 1, 'post-action did not fetch /v1/kith immediately');
  assert.strictEqual(stats['/v1/kith'].maxInFlight, 1);

  // 5. Rapid section switch (devices -> overview -> devices -> overview) aborts superseded polls without error alerts.
  sandbox.show('overview');
  await flushMicrotasks();
  sandbox.show('devices');
  await flushMicrotasks();
  sandbox.show('overview');
  await flushMicrotasks();
  assert.strictEqual(getEl('devices').children.some((c) => c.getAttribute('role') === 'alert'), false);
  assert.strictEqual(getEl('pending').children.some((c) => c.getAttribute('role') === 'alert'), false);

  // 6. Post-vouch manual refresh + late out-of-order response from superseded poll cannot overwrite newer DOM.
  assert.strictEqual(stats['/v1/enroll/requests'].maxInFlight, 1, 'overview requests overlapped before stale test');
  pollDelayMs = 500;
  await advanceBy(3000); // settle overview poll
  ignoreNextAbort = true;
  await advanceBy(2000); // start slow overview poll that ignores abort
  assert(staleResolver !== null, 'expected stale resolver');
  pendingPayload = [{ request_id: 'req-new', device_name: 'NewPhone', fingerprint: 'CC:DD', shape: 'typed' }];
  sandbox.openConfirm(pendingPayload[0]);
  await getEl('approve').onclick();
  await advanceBy(500); // newer post-vouch refresh settles and renders req-new
  assert.strictEqual(getEl('pending').children.length, 1);
  assert.strictEqual(getEl('pending').children[0].dataset.key, 'req-new');
  // Now resolve the stale superseded poll with an older payload; sequence guard must drop it.
  staleResolver([{ request_id: 'req-stale', device_name: 'OldPhone', fingerprint: '11:22', shape: 'typed' }]);
  await flushMicrotasks();
  assert.strictEqual(getEl('pending').children.length, 1);
  assert.strictEqual(getEl('pending').children[0].dataset.key, 'req-new', 'stale response overwrote newer DOM');

  // 7. 401 sign-out during in-flight poll stops polling cleanly with no error alert.
  sessionSignedIn = false;
  nextPendingStatus = 401;
  await advanceBy(3000);
  const startsAfterSignout = stats['/v1/enroll/requests'].starts.length;
  await advanceBy(10000);
  assert.strictEqual(stats['/v1/enroll/requests'].starts.length, startsAfterSignout, 'continued polling after 401 sign-out');
  assert.strictEqual(getEl('pending').children.some((c) => c.getAttribute('role') === 'alert'), false);

  console.log(JSON.stringify({
    ok: true,
    overviewMaxInFlight: overviewStats.maxInFlight,
    devicesMaxInFlight: devicesStats.maxInFlight,
  }));
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
"""


def test_console_polling_never_overlaps_under_2500ms_slow_responses():
    """Verify live console.html JS keeps max concurrency at 1 under 2500ms responses, visibility changes, and aborts."""
    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not installed in this environment")
    script = _extract_console_script()
    result = subprocess.run(
        [node, "-e", _POLLING_HARNESS_JS],
        input=script,
        text=True,
        capture_output=True,
        check=False,
        # The timer and concurrency assertions are in the harness. Leave
        # process-start and scheduling headroom on a shared runner.
        timeout=45,
    )
    assert result.returncode == 0, (
        f"polling harness failed:\nstdout:\n{result.stdout}\nstderr:\n{result.stderr}"
    )
    summary = json.loads(result.stdout.strip().splitlines()[-1])
    assert summary["ok"] is True
    assert summary["overviewMaxInFlight"] == 1
    assert summary["devicesMaxInFlight"] == 1


# ---- OIDC boundary error normalization ------------------------------------


def _assert_session_cookies_cleared(response) -> None:
    headers = response.headers.get_list("set-cookie")
    assert any(
        h.startswith(f"{console.SESSION_COOKIE}=") and "Max-Age=0" in h
        for h in headers
    ), headers
    assert any(
        h.startswith(f"{console.RENEWAL_COOKIE}=") and "Max-Age=0" in h
        for h in headers
    ), headers


def _raw_token_body_transport(provider, raw_body: bytes) -> httpx.MockTransport:
    def handle(request: httpx.Request) -> httpx.Response:
        if str(request.url).startswith(TOKEN_URL):
            return httpx.Response(
                200,
                content=raw_body,
                headers={"content-type": "application/json"},
            )
        return provider.handler(request)

    return httpx.MockTransport(handle)


def test_callback_with_non_ascii_state_returns_403_and_clears_cookies(
    client, state, provider
):
    started = client.get("/auth/signin", follow_redirects=False)
    assert started.status_code == 303

    refused = client.get(
        "/auth/callback?code=an-authorization-code&state=%C3%A9",
        follow_redirects=False,
    )

    assert refused.status_code == 403
    _assert_session_cookies_cleared(refused)
    assert any(
        h.startswith(f"{console.FLOW_COOKIE}=") and "Max-Age=0" in h
        for h in refused.headers.get_list("set-cookie")
    )
    assert "custom.muster.auth.signin.refused:1|c|#reason:no-such-flow" in (
        state.telemetry.sent
    )


@pytest.mark.parametrize(
    "payload",
    [
        {"state": "s", "nonce": "n"},
        {"state": "s", "verifier": "v"},
        ["not", "an", "object"],
    ],
)
def test_callback_with_malformed_sealed_flow_cookie_returns_403(provider, payload):
    from cryptography.fernet import Fernet

    seal = Fernet(Fernet.generate_key())
    state = build_state(
        provider,
        sign_in=provider.sign_in(clock=lambda: 1000.0, flow_seal=seal),
    )
    client = TestClient(create_app(state))
    sealed = seal.encrypt_at_time(json.dumps(payload).encode("utf-8"), 1000).decode()
    client.cookies.set(console.FLOW_COOKIE, sealed, path="/auth")

    refused = client.get(
        "/auth/callback?code=an-authorization-code&state=s",
        follow_redirects=False,
    )

    assert refused.status_code == 403
    _assert_session_cookies_cleared(refused)
    assert "custom.muster.auth.signin.refused:1|c|#reason:no-such-flow" in (
        state.telemetry.sent
    )


@pytest.mark.parametrize("raw_body", [b"[]", b"null", b"123"])
def test_non_object_token_response_refuses_callback_and_degrades_renewal(
    provider, raw_body
):
    state = build_state(
        provider,
        sign_in=provider.sign_in(
            transport=_raw_token_body_transport(provider, raw_body)
        ),
    )
    client = TestClient(create_app(state))
    started = client.get("/auth/signin", follow_redirects=False)
    code, flow = provider.redeem(started.headers["location"])

    refused = client.get(
        f"/auth/callback?code={code}&state={urllib.parse.quote(flow)}",
        follow_redirects=False,
    )
    assert refused.status_code == 403
    assert "custom.muster.auth.signin.refused:1|c|#reason:malformed-token" in (
        state.telemetry.sent
    )

    client.cookies.set(console.SESSION_COOKIE, provider.id_token(expires_in=-60))
    client.cookies.set(console.RENEWAL_COOKIE, "renewal-handle")
    session = client.get("/v1/session")
    assert session.status_code == 200
    assert session.json()["signed_in"] is False
    _assert_session_cookies_cleared(session)
    assert "custom.muster.auth.session.refused:1|c|#reason:malformed-token" in (
        state.telemetry.sent
    )


@pytest.mark.parametrize(
    "bad_refresh",
    ["val\r\nSet-Cookie: evil=1", "val\u2603snowman"],
)
def test_unsafe_refresh_token_refuses_callback_and_degrades_renewal(
    client, state, provider, bad_refresh
):
    provider.refresh_token = bad_refresh
    started = client.get("/auth/signin", follow_redirects=False)
    code, flow = provider.redeem(started.headers["location"])

    refused = client.get(
        f"/auth/callback?code={code}&state={urllib.parse.quote(flow)}",
        follow_redirects=False,
    )
    assert refused.status_code == 403
    assert bad_refresh not in refused.text
    assert "custom.muster.auth.signin.refused:1|c|#reason:malformed-token" in (
        state.telemetry.sent
    )

    client.cookies.set(console.SESSION_COOKIE, provider.id_token(expires_in=-60))
    client.cookies.set(console.RENEWAL_COOKIE, "renewal-handle")
    session = client.get("/v1/session")
    assert session.status_code == 200
    assert session.json()["signed_in"] is False
    _assert_session_cookies_cleared(session)
    assert "custom.muster.auth.session.refused:1|c|#reason:malformed-token" in (
        state.telemetry.sent
    )


@pytest.mark.parametrize("bad_kid", [[1], {"a": 1}])
def test_jwks_unhashable_kid_does_not_500_session_or_renewal(provider, bad_kid):
    valid_entry = provider.jwks()["keys"][0]
    provider.jwks = lambda: {"keys": [{"kty": "RSA", "kid": bad_kid}, valid_entry]}
    state = build_state(provider)
    client = TestClient(create_app(state))

    client.cookies.set(console.SESSION_COOKIE, provider.id_token())
    active = client.get("/v1/session")
    assert active.status_code == 200
    assert active.json()["signed_in"] is True

    client.cookies.set(console.SESSION_COOKIE, provider.id_token(expires_in=-60))
    client.cookies.set(console.RENEWAL_COOKIE, "renewal-handle")
    renewed = client.get("/v1/session")
    assert renewed.status_code == 200
    assert renewed.json()["signed_in"] is True


@pytest.mark.parametrize(
    "bad_value",
    ["val\r\nSet-Cookie: evil=1", "val\u2603snowman"],
)
def test_set_session_cookies_refuses_unsafe_values_without_mutating_response(bad_value):
    from fastapi.responses import Response

    from muster.administrator import Outcome, Refused, Tokens

    response = Response()
    with pytest.raises(Refused) as refused:
        console.set_session_cookies(
            response,
            Tokens(session="valid-session-value", renewal=bad_value),
            secure=False,
        )
    assert refused.value.outcome is Outcome.MALFORMED
    assert response.headers.getlist("set-cookie") == []







def test_a_revoked_device_can_be_forgotten_from_the_same_row(client):
    """Forgetting (muster#370) takes a revoked device off the Recognized devices
    roster for good. It sits in the row beside Revoke and Readmit, offered only
    for a revoked device, and it asks first. The confirmation says what is kept:
    the key stays refused and the certificates stay on the revocation list.

    String assertions over the served page, as the readmit test above: nothing
    here runs the JavaScript.
    """
    body = client.get("/").text

    assert "const forgetBtn = verbButton(device, offered, 'action danger', [" in body
    assert "['forget', 'Forget']" in body
    assert "forget: {" in body
    assert "Forget this device?" in body
    assert "Forget device" in body
    assert "stays refused" in body
    assert "path: (device) => '/v1/kith/' + encodeURIComponent(device.key_id) + '/forget'" in body
    assert "Only a revoked device can be forgotten" in body
    assert "[rebootBtn, wipeBtn, revokeBtn, forgetBtn]" in body

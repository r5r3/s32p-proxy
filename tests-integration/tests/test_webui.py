"""`s32p-webui`: the portal in front of `admind`.

Phase 1 of the web UI design is a login and the session behind it, so that is
what these check — through the real thing, over TLS, with a browser's own
mechanics: cookies, a CSRF token, and the headers §8 asks for.

They run at the `login` level, which needs no OpenBao: the portal signs its
login relay only where a directory exists to hold the service credential, and
the signature is descriptive on that route (design §4.1).
"""

from __future__ import annotations

import pytest
import requests

from s32p_test.stack import Stack


@pytest.fixture(scope="module")
def stack(tmp_path_factory):
    with Stack(root=tmp_path_factory.mktemp("portal") / "stack", level="login") as stack:
        yield stack


def browser(stack: Stack) -> requests.Session:
    """A session that verifies the stack's CA, as a browser would verify a
    site's — and that keeps cookies, because that is the whole subject."""
    session = requests.Session()
    session.verify = str(stack.ca)
    return session


def csrf_of(session: requests.Session) -> dict[str, str]:
    return {"x-csrf-token": session.cookies.get("s32p_csrf", "")}


def url(stack: Stack, path: str) -> str:
    assert stack.webui_proc is not None
    return stack.webui_proc.base_url + path


def test_a_person_signs_in_through_the_portal_and_out_again(stack):
    session = browser(stack)

    # The SPA asks who it is talking to before it shows the form, and that is
    # where a browser with no CSRF token is given one.
    anonymous = session.get(url(stack, "/api/session"))
    assert anonymous.status_code == 401
    assert anonymous.json()["error"] == "invalid_credentials"
    assert session.cookies.get("s32p_csrf"), "the login form needs a token to echo"

    signed_in = session.post(
        url(stack, "/api/login"),
        json={"username": stack.me.pw_name, "password": stack.password},
        headers=csrf_of(session),
    )
    assert signed_in.status_code == 200, signed_in.text
    assert signed_in.json()["username"] == stack.me.pw_name

    # The cookie the browser now holds says nothing and cannot be read by the
    # page: the portal token stays in the backend (§3.3).
    cookie = next(c for c in session.cookies if c.name == "s32p_session")
    assert cookie.secure and cookie.has_nonstandard_attr("HttpOnly")
    assert "Strict" in signed_in.headers["set-cookie"]
    assert stack.password not in signed_in.text

    who = session.get(url(stack, "/api/session"))
    assert who.status_code == 200 and who.json()["username"] == stack.me.pw_name

    out = session.post(url(stack, "/api/logout"), headers=csrf_of(session))
    assert out.status_code == 204
    assert session.cookies.get("s32p_session") is None, "the browser is left holding nothing"
    assert session.get(url(stack, "/api/session")).status_code == 401


def test_the_identifier_a_browser_arrives_with_is_never_the_one_it_leaves_with(stack):
    """Session fixation (§8): an identifier planted before the login must not
    become an authenticated one."""
    session = browser(stack)
    session.get(url(stack, "/api/session"))
    planted = "planted" + "0" * 57
    session.cookies.set("s32p_session", planted, domain="127.0.0.1")

    signed_in = session.post(
        url(stack, "/api/login"),
        json={"username": stack.me.pw_name, "password": stack.password},
        headers=csrf_of(session),
    )
    assert signed_in.status_code == 200, signed_in.text
    assert session.cookies.get("s32p_session") != planted

    # And the planted one resolves to nothing, in a browser that kept it.
    other = browser(stack)
    other.cookies.set("s32p_session", planted, domain="127.0.0.1")
    assert other.get(url(stack, "/api/session")).status_code == 401

    session.post(url(stack, "/api/logout"), headers=csrf_of(session))


def test_a_login_without_the_csrf_token_is_refused_before_it_is_read(stack):
    """A form posted from another origin can make a browser send its cookies;
    it cannot read one to echo it in a header."""
    session = browser(stack)
    session.get(url(stack, "/api/session"))

    forged = session.post(
        url(stack, "/api/login"),
        json={"username": stack.me.pw_name, "password": stack.password},
    )
    assert forged.status_code == 400
    assert forged.json()["error"] == "malformed_request"
    assert session.cookies.get("s32p_session") is None


def test_a_wrong_password_is_one_answer_and_leaves_no_session(stack):
    session = browser(stack)
    session.get(url(stack, "/api/session"))

    refused = session.post(
        url(stack, "/api/login"),
        json={"username": stack.me.pw_name, "password": "not the password"},
        headers=csrf_of(session),
    )
    assert refused.status_code == 401
    assert refused.json()["error"] == "invalid_credentials"
    assert session.cookies.get("s32p_session") is None

    unknown = session.post(
        url(stack, "/api/login"),
        json={"username": "nobody-here", "password": "whatever"},
        headers=csrf_of(session),
    )
    assert unknown.status_code == 401
    assert unknown.json() == refused.json(), "an unknown user and a wrong password read alike"


def test_every_answer_carries_the_headers_section_8_asks_for(stack):
    session = browser(stack)
    page = session.get(url(stack, "/"))

    policy = page.headers["content-security-policy"]
    assert "default-src 'none'" in policy
    assert "frame-ancestors 'none'" in policy
    assert "unsafe-inline" not in policy
    assert page.headers["x-content-type-options"] == "nosniff"
    assert page.headers["referrer-policy"] == "no-referrer"
    assert "max-age=" in page.headers["strict-transport-security"]


def test_a_bookmarked_page_is_the_spa_and_an_unknown_api_route_is_not(stack):
    session = browser(stack)

    # The router lives in the browser, so `/not-entitled` is the SPA's document
    # and not a 404 — a bookmark has to open.
    page = session.get(url(stack, "/not-entitled"))
    assert page.headers["content-type"].startswith("text/html")
    assert page.status_code in (200, 503)  # 503 when this build has no frontend

    missing = session.get(url(stack, "/api/nothing"))
    assert missing.status_code == 404
    assert missing.json()["error"] == "not_found"

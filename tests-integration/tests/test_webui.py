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

from s32p_test.paths import REPO_ROOT
from s32p_test.stack import Stack

#: A theme that is obviously nobody's, kept with the crate's other test
#: fixtures. A real site theme is never in this repository (design §6.2).
FIXTURE_THEME = REPO_ROOT / "crates" / "s32p-webui" / "tests" / "fixtures" / "theme"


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


#: `__Host-` is a rule the browser enforces on whoever sets a cookie: `Secure`,
#: `Path=/`, no `Domain`. It is what stops a neighbouring host under the same
#: domain planting either of these (design §8).
SESSION_COOKIE = "__Host-s32p_session"
CSRF_COOKIE = "__Host-s32p_csrf"


def csrf_of(session: requests.Session) -> dict[str, str]:
    return {"x-csrf-token": session.cookies.get(CSRF_COOKIE, "")}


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
    assert session.cookies.get(CSRF_COOKIE), "the login form needs a token to echo"

    signed_in = session.post(
        url(stack, "/api/login"),
        json={"username": stack.me.pw_name, "password": stack.password},
        headers=csrf_of(session),
    )
    assert signed_in.status_code == 200, signed_in.text
    assert signed_in.json()["username"] == stack.me.pw_name

    # The cookie the browser now holds says nothing and cannot be read by the
    # page: the portal token stays in the backend (§3.3).
    cookie = next(c for c in session.cookies if c.name == SESSION_COOKIE)
    assert cookie.secure and cookie.has_nonstandard_attr("HttpOnly")
    assert "Strict" in signed_in.headers["set-cookie"]
    assert stack.password not in signed_in.text

    who = session.get(url(stack, "/api/session"))
    assert who.status_code == 200 and who.json()["username"] == stack.me.pw_name

    out = session.post(url(stack, "/api/logout"), headers=csrf_of(session))
    assert out.status_code == 204
    assert session.cookies.get(SESSION_COOKIE) is None, "the browser is left holding nothing"
    assert session.get(url(stack, "/api/session")).status_code == 401


def test_signing_in_again_after_signing_out_needs_no_reload(stack):
    """The form somebody sees after signing out is the same page it was before,
    with the same cookies — the SPA does not reload on a sign-out.

    So the sign-out has to leave a CSRF token behind. Clearing it along with
    the session left the form nothing to echo, and the login that followed was
    refused as malformed on a correct password.
    """
    session = browser(stack)
    session.get(url(stack, "/api/session"))
    credentials = {"username": stack.me.pw_name, "password": stack.password}

    first = session.post(url(stack, "/api/login"), json=credentials, headers=csrf_of(session))
    assert first.status_code == 200, first.text

    out = session.post(url(stack, "/api/logout"), headers=csrf_of(session))
    assert out.status_code == 204
    assert session.cookies.get(SESSION_COOKIE) is None, "the session is over"
    assert session.cookies.get(CSRF_COOKIE), "and the next form has something to echo"

    again = session.post(url(stack, "/api/login"), json=credentials, headers=csrf_of(session))
    assert again.status_code == 200, again.text

    session.post(url(stack, "/api/logout"), headers=csrf_of(session))


def test_the_identifier_a_browser_arrives_with_is_never_the_one_it_leaves_with(stack):
    """Session fixation (§8): an identifier planted before the login must not
    become an authenticated one."""
    session = browser(stack)
    session.get(url(stack, "/api/session"))
    planted = "planted" + "0" * 57
    session.cookies.set(SESSION_COOKIE, planted, domain="127.0.0.1")

    signed_in = session.post(
        url(stack, "/api/login"),
        json={"username": stack.me.pw_name, "password": stack.password},
        headers=csrf_of(session),
    )
    assert signed_in.status_code == 200, signed_in.text
    assert session.cookies.get(SESSION_COOKIE) != planted

    # And the planted one resolves to nothing, in a browser that kept it.
    other = browser(stack)
    other.cookies.set(SESSION_COOKIE, planted, domain="127.0.0.1")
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
    assert session.cookies.get(SESSION_COOKIE) is None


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
    assert session.cookies.get(SESSION_COOKIE) is None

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
    # The portal speaks for its own host, not for its neighbours on the domain.
    assert "includeSubDomains" not in page.headers["strict-transport-security"]

    # Isolation: nothing that opened the portal can reach into it, and nothing
    # it serves is a subresource of another site. §3.5's show-once secret is
    # the page these exist for.
    assert page.headers["cross-origin-opener-policy"] == "same-origin"
    assert page.headers["cross-origin-resource-policy"] == "same-origin"
    assert "camera=()" in page.headers["permissions-policy"]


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


@pytest.fixture(scope="module")
def themed(tmp_path_factory):
    """A portal serving a site theme, as a deployment with `theme.dir` does."""
    with Stack(
        root=tmp_path_factory.mktemp("themed") / "stack",
        level="login",
        theme_dir=FIXTURE_THEME,
    ) as stack:
        yield stack


def test_a_site_theme_overrides_file_by_file_and_the_rest_falls_back(themed):
    session = browser(themed)

    css = session.get(url(themed, "/theme/theme.css"))
    assert css.status_code == 200
    assert css.headers["content-type"].startswith("text/css")
    assert "#ff00ff" in css.text, "the site's own stylesheet"
    assert css.headers["content-security-policy"] == "sandbox"

    # The fixture has a logo and no favicon: one is the site's, the other the
    # built-in one. That is the whole of "a theme is a patch, not a fork".
    assert "EXAMPLE" in session.get(url(themed, "/theme/logo.svg")).text
    favicon = session.get(url(themed, "/theme/favicon.svg"))
    assert favicon.status_code == 200 and "EXAMPLE" not in favicon.text


def test_the_theme_directory_serves_nothing_it_should_not(themed):
    session = browser(themed)
    for path in (
        "/theme/..%2F..%2Fetc%2Fpasswd",  # out of the directory
        "/theme/theme.toml",              # configuration, read at startup
        "/theme/index.html",              # would be same-origin with the session
        "/theme/notes.txt",
    ):
        answer = session.get(url(themed, path))
        assert answer.status_code == 404, f"{path} answered {answer.status_code}"


def test_the_site_speaks_for_itself_in_both_languages(themed):
    strings = browser(themed).get(url(themed, "/api/site")).json()

    assert strings["de"]["product_name"] == "Example Object Store"
    assert strings["en"]["product_name"] == "Example Object Store", "language-neutral"
    assert "Gruppenleitung" in strings["de"]["entitlement_hint"]
    assert "group leader" in strings["en"]["entitlement_hint"]
    assert strings["en"]["support_url"] == "mailto:storage@example.org"


def test_without_a_theme_the_built_in_one_is_served(stack):
    """The public default is a complete theme, not a placeholder — it is what
    every deployment that configures nothing gets."""
    session = browser(stack)
    for path, kind in (("/theme/theme.css", "text/css"), ("/theme/logo.svg", "image/svg+xml")):
        answer = session.get(url(stack, path))
        assert answer.status_code == 200, path
        assert answer.headers["content-type"].startswith(kind)

    # And no site has spoken, so the SPA falls back to its own catalogues.
    assert browser(stack).get(url(stack, "/api/site")).json() == {"de": {}, "en": {}}


def test_the_site_stylesheet_is_the_last_one_in_the_document(stack):
    """A theme that loads before the bundle's tokens overrides nothing: the
    order in the document is the mechanism (design §6.2)."""
    page = stack.frontend_is_built and browser(stack).get(url(stack, "/")).text
    if not page:
        pytest.skip("this build carries no frontend")
    assert "/assets/" in page, "the built document links the bundle's stylesheet"
    assert page.index("/theme/theme.css") > page.rindex("/assets/")


@pytest.fixture(scope="module")
def throttled(tmp_path_factory):
    """A portal whose per-source ceiling is low enough to reach in a test.

    The default is thirty logins a minute, which is a minute of waiting to
    prove one `Retry-After`; three is the same rule with the numbers made
    small.
    """
    with Stack(
        root=tmp_path_factory.mktemp("throttled") / "stack",
        level="login",
        webui_config={"login": {"edge_rate_limit": {"per_source": {"per_minute": 3}}}},
    ) as stack:
        yield stack


def test_a_source_over_its_ceiling_is_refused_with_a_retry_after(throttled):
    """The per-source half of the edge limit (design §9): about the sender and
    not about any account, so it refuses rather than delays — and says for how
    long."""
    session = browser(throttled)
    session.get(url(throttled, "/api/session"))
    credentials = {"username": throttled.me.pw_name, "password": throttled.password}

    def attempt():
        return session.post(
            url(throttled, "/api/login"), json=credentials, headers=csrf_of(session)
        )

    for n in range(3):
        assert attempt().status_code == 200, f"attempt {n + 1} is inside the ceiling"

    # The fourth carries the same correct password and is still refused, which
    # is what makes this the edge limit and not `admind`'s answer.
    refused = attempt()
    assert refused.status_code == 429
    assert refused.json()["error"] == "too_many_attempts"
    assert 1 <= int(refused.headers["retry-after"]) <= 60

"""`s32p-webui`: the portal in front of `admind`.

Phase 1 of the web UI design is a login and the session behind it, so that is
what these check — through the real thing, over TLS, with a browser's own
mechanics: cookies, a CSRF token, and the headers §8 asks for.

They run at the `login` level, which needs no OpenBao: the portal signs its
login relay only where a directory exists to hold the service credential, and
the signature is descriptive on that route (design §4.1).
"""

from __future__ import annotations

import grp
import os
import re

import pytest
import requests

from s32p_test.directory import Bucket, Grant
from s32p_test.paths import REPO_ROOT
from s32p_test.stack import COLLEAGUE_UID, Stack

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
    for path in ["/not-entitled", "/keys/someone-ci/secret"]:
        page = session.get(url(stack, path))
        assert page.headers["content-type"].startswith("text/html"), path
        assert page.status_code in (200, 503), path  # 503 with no frontend built
        # The address of the "secret issued" view carries an access key ID and
        # never a secret (§7.4), so it is a perfectly ordinary address — what it
        # shows after a reload is the page's business, not this service's.
        assert "secret" not in page.text or "/assets/" in page.text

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
    strings = browser(themed).get(url(themed, "/api/site")).json()["strings"]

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
    answered = browser(stack).get(url(stack, "/api/site")).json()
    assert answered["strings"] == {"de": {}, "en": {}}
    # This route answers the site's strings and nothing else. Where S3 clients
    # point used to be here, as this service's own configuration; it is the
    # proxy's, and it moved to `GET /api/s3` — which needs a session, as this
    # one deliberately does not (§7.8, §12 Q13).
    assert set(answered) == {"strings"}, answered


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


@pytest.fixture(scope="module")
def portal(tmp_path_factory):
    """The portal over a real directory, which is what a key needs: creating
    one writes to it. Phase 1 was developed at the `login` level, which has
    none — phase 2 is the first that cannot be."""
    with Stack(root=tmp_path_factory.mktemp("portal-keys") / "stack", level="directory") as stack:
        yield stack


def _signed_in(stack: Stack) -> requests.Session:
    session = browser(stack)
    session.get(url(stack, "/api/session"))
    signed_in = session.post(
        url(stack, "/api/login"),
        json={"username": stack.me.pw_name, "password": stack.password},
        headers=csrf_of(session),
    )
    assert signed_in.status_code == 200, signed_in.text
    return session


def _key_names(session: requests.Session, stack: Stack) -> list[str]:
    listed = session.get(url(stack, "/api/keys"))
    assert listed.status_code == 200, listed.text
    return [k["access_key"] for k in listed.json()["keys"]]


@pytest.mark.requires_openbao
def test_a_key_is_created_listed_rotated_scoped_and_deleted_through_the_portal(portal):
    """The whole of §3.6 through the browser's own API: the session names the
    portal token, the token signs the call, and the password comes with every
    act that issues a secret."""
    session = _signed_in(portal)
    name = f"{portal.me.pw_name}-web"
    body = {"suffix": "web", "password": portal.password}

    listed = session.get(url(portal, "/api/keys"))
    assert listed.status_code == 200, listed.text
    assert listed.headers["cache-control"] == "no-store"
    assert listed.json()["max_keys"] >= 1
    assert name not in [k["access_key"] for k in listed.json()["keys"]]
    assert "secret_key" not in listed.text, "a listing never carries one"

    created = session.post(url(portal, "/api/keys"), json=body, headers=csrf_of(session))
    assert created.status_code == 201, created.text
    secret = created.json()["secret_key"]
    assert secret and created.json()["access_key"] == name
    # The one response in the product that carries a secret, and it says so.
    assert created.headers["cache-control"] == "no-store"
    assert portal.password not in created.text

    assert name in _key_names(session, portal)

    rotated = session.post(
        url(portal, f"/api/keys/{name}/rotate"),
        json={"password": portal.password},
        headers=csrf_of(session),
    )
    assert rotated.status_code == 200, rotated.text
    assert rotated.json()["secret_key"] not in ("", secret), "a rotation is a new secret"
    assert rotated.headers["cache-control"] == "no-store"

    # Narrowing a key you hold carries no password: it gains you nothing.
    buckets = session.get(url(portal, "/api/keys")).json()["keys"]
    assert [k for k in buckets if k["access_key"] == name][0].get("scope") is None

    narrowed = session.put(
        url(portal, f"/api/keys/{name}/scope"),
        json={"bucket_ids": []},
        headers=csrf_of(session),
    )
    assert narrowed.status_code == 200, narrowed.text
    assert narrowed.json()["scope"] == []

    # Widening it again does (design note 2026-12-09).
    widened = session.put(
        url(portal, f"/api/keys/{name}/scope"),
        json={"bucket_ids": None, "password": portal.password},
        headers=csrf_of(session),
    )
    assert widened.status_code == 200, widened.text
    assert "scope" not in widened.json()

    # Deleting only takes reach away: no password.
    deleted = session.delete(
        url(portal, f"/api/keys/{name}"),
        headers=csrf_of(session),
    )
    assert deleted.status_code == 204, deleted.text
    assert name not in _key_names(session, portal)


@pytest.mark.requires_openbao
def test_what_the_key_routes_refuse_before_they_relay_anything(portal):
    """Each of these is this service's own answer, reached without asking
    `admind` — which is why none of them costs a password attempt there."""
    session = _signed_in(portal)
    before = _key_names(session, portal)

    # No CSRF header: a form from another origin can send the cookies and not
    # this.
    forged = session.post(
        url(portal, "/api/keys"),
        json={"suffix": "forged", "password": portal.password},
    )
    assert forged.status_code == 400 and forged.json()["error"] == "malformed_request"

    # A name that could not be a key. `paths::credential` substitutes it into
    # the path, so this is the one that must never be relayed.
    for spelling in ["..%2Fbuckets", "a%2Fb"]:
        aimed = session.delete(
            url(portal, f"/api/keys/{spelling}"),
            json={"password": portal.password},
            headers=csrf_of(session),
        )
        assert aimed.status_code in (404, 405), f"{spelling}: {aimed.status_code} {aimed.text}"

    # An empty password is an anonymous bind at the far end.
    empty = session.post(
        url(portal, "/api/keys"),
        json={"suffix": "empty", "password": ""},
        headers=csrf_of(session),
    )
    assert empty.status_code == 403 and empty.json()["error"] == "invalid_password"

    # And a wrong one is `admind`'s answer, relayed by its code.
    wrong = session.post(
        url(portal, "/api/keys"),
        json={"suffix": "wrong", "password": "not the password"},
        headers=csrf_of(session),
    )
    assert wrong.status_code == 403, wrong.text
    assert wrong.json()["error"] == "invalid_password"

    assert _key_names(session, portal) == before, "nothing was created by any of that"


@pytest.mark.requires_openbao
def test_a_browser_that_is_not_signed_in_reaches_no_key(portal):
    anonymous = browser(portal)
    for method, path in [("get", "/api/keys"), ("post", "/api/keys")]:
        answer = getattr(anonymous, method)(url(portal, path), json={"password": "x"})
        assert answer.status_code == 401, f"{method} {path}: {answer.text}"
        assert answer.json()["error"] == "invalid_credentials"


@pytest.mark.requires_openbao
def test_the_portal_lists_the_buckets_a_scope_is_chosen_from(portal):
    """`/api/buckets` arrives in phase 2 for one reason: a key is confined to
    bucket *ids*, and nobody chooses from a list of ids (§3.6)."""
    session = _signed_in(portal)

    listed = session.get(url(portal, "/api/buckets"))
    assert listed.status_code == 200, listed.text
    assert listed.headers["cache-control"] == "no-store"
    body = listed.json()
    assert isinstance(body["buckets"], list) and isinstance(body["conflicts"], list)
    # The dev stack seeds something on every page, so there is a name to show.
    assert any(bucket["name"] for bucket in body["buckets"]), body

    # And a shadowed bucket, which *My buckets* renders as "needs a name"
    # (§7.3). The page joins `kept_by` against the buckets in the same
    # response — the contract that makes it a local join and not a second
    # request — so a conflict naming a bucket that is not there would be a
    # sentence with a hole in it.
    assert body["conflicts"], "the dev stack seeds one, and the page renders it"
    ids = {bucket["bucket_id"] for bucket in body["buckets"]}
    for conflict in body["conflicts"]:
        assert conflict["kept_by"] in ids, conflict

    anonymous = browser(portal)
    refused = anonymous.get(url(portal, "/api/buckets"))
    assert refused.status_code == 401 and refused.json()["error"] == "invalid_credentials"


@pytest.mark.requires_openbao
def test_a_key_is_confined_to_a_bucket_and_given_everything_back(portal):
    """Narrowing a key you already hold carries no password — it gains you
    nothing — and widening it again does, because that is more reach for a
    credential that may already be out of your hands."""
    session = _signed_in(portal)
    name = f"{portal.me.pw_name}-scoped"
    created = session.post(
        url(portal, "/api/keys"),
        json={"suffix": "scoped", "password": portal.password},
        headers=csrf_of(session),
    )
    assert created.status_code == 201, created.text

    try:
        first = session.get(url(portal, "/api/buckets")).json()["buckets"][0]["bucket_id"]

        narrowed = session.put(
            url(portal, f"/api/keys/{name}/scope"),
            json={"bucket_ids": [first]},
            headers=csrf_of(session),
        )
        assert narrowed.status_code == 200, narrowed.text
        assert narrowed.json()["scope"] == [first]

        # A body that forgot the field must not unscope the key.
        forgot = session.put(
            url(portal, f"/api/keys/{name}/scope"), json={}, headers=csrf_of(session)
        )
        assert forgot.status_code == 400, forgot.text
        listed = session.get(url(portal, "/api/keys")).json()["keys"]
        assert [k for k in listed if k["access_key"] == name][0]["scope"] == [first]

        # Creating the key took the password and opened this session's window
        # (design note 2026-12-09); locked, a widening wants it again.
        session.delete(url(portal, "/api/confirmation"), headers=csrf_of(session))
        bare = session.put(
            url(portal, f"/api/keys/{name}/scope"),
            json={"bucket_ids": None},
            headers=csrf_of(session),
        )
        assert bare.status_code == 403 and bare.json()["error"] == "password_required"
        empty = session.put(
            url(portal, f"/api/keys/{name}/scope"),
            json={"bucket_ids": None, "password": ""},
            headers=csrf_of(session),
        )
        assert empty.status_code == 403 and empty.json()["error"] == "invalid_password"

        widened = session.put(
            url(portal, f"/api/keys/{name}/scope"),
            json={"bucket_ids": None, "password": portal.password},
            headers=csrf_of(session),
        )
        assert widened.status_code == 200 and "scope" not in widened.json()
    finally:
        session.delete(url(portal, f"/api/keys/{name}"), headers=csrf_of(session))


@pytest.mark.requires_openbao
def test_the_portal_answers_where_this_person_may_browse(portal):
    """The roots alone, which `admind` answers from the directory without
    asking a proxy anything — so this works at a level that runs none."""
    session = _signed_in(portal)

    looked = session.get(url(portal, "/api/browse"))
    assert looked.status_code == 200, looked.text
    assert looked.headers["cache-control"] == "no-store"
    roots = looked.json()["roots"]
    by_name = {root["name"]: root for root in roots}
    assert "dev-browse" in by_name, roots
    assert by_name["dev-browse"]["grant"] == "browse_register", "the dev stack grants registering"
    # Why each is theirs at all, which the page says on every root (§12 Q3).
    # `dev-browse` is granted to them by uid; `dev-shared` to the login group,
    # which is how a root open to everybody is written — there is no "everyone"
    # principal, so this is the translation `admind` makes and the portal
    # relays. A third appears where the host gives the runner a second group.
    assert by_name["dev-browse"]["via"] == {"kind": "you"}, roots
    assert by_name["dev-shared"]["via"] == {"kind": "everyone"}, roots
    if portal.browse_group is not None:
        assert by_name["dev-group"]["via"] == {
            "kind": "group",
            "name": portal.browse_group,
        }, roots
    # Nothing was asked for, so nothing is listed.
    assert "listing" not in looked.json()

    # A parameter this route does not have is refused here, before anything is
    # signed and sent.
    unknown = session.get(url(portal, "/api/browse?depth=3"))
    assert unknown.status_code == 400, unknown.text
    assert unknown.json()["error"] == "malformed_request"

    # And the query reaches `admind` as a query: a root it knows gets as far as
    # asking a proxy — which this level does not run — while one it does not
    # know is refused by name. That difference is the whole of the evidence
    # that the parameters survived the relay and the signature, since SigV4
    # signs the query string and a separator written where a value belongs
    # would be a signature `admind` will not verify.
    known = session.get(url(portal, "/api/browse?root=dev-browse&path=projects"))
    assert known.status_code == 503, known.text
    assert known.json()["error"] == "browse_unavailable"

    for missing in ["?root=nope", "?path=%2Fnowhere"]:
        answer = session.get(url(portal, f"/api/browse{missing}"))
        assert answer.status_code == 404, f"{missing}: {answer.text}"
        assert answer.json()["error"] == "not_found"

    anonymous = browser(portal)
    refused = anonymous.get(url(portal, "/api/browse"))
    assert refused.status_code == 401 and refused.json()["error"] == "invalid_credentials"


@pytest.mark.requires_openbao
def test_a_password_typed_in_the_portal_stands_in_for_a_while_and_can_be_locked(portal):
    """Design note 2026-12-09: a login the portal relayed, under its service
    credential, opens a short window whenever the password checks out. Within
    it a widening needs no password; locking it, or a secret being issued,
    is the exception that always asks."""
    session = _signed_in(portal)
    state = session.get(url(portal, "/api/confirmation"))
    assert state.status_code == 200, state.text
    assert state.json()["window_secs"] > 0, "a portal login can have one"
    assert "confirmed_until_epoch_secs" not in state.json(), "closed until a password"

    name = f"{portal.me.pw_name}-window"
    created = session.post(
        url(portal, "/api/keys"),
        json={"suffix": "window", "password": portal.password},
        headers=csrf_of(session),
    )
    assert created.status_code == 201, created.text
    try:
        assert "confirmed_until_epoch_secs" in session.get(url(portal, "/api/confirmation")).json()
        scope = url(portal, f"/api/keys/{name}/scope")
        narrowed = session.put(scope, json={"bucket_ids": []}, headers=csrf_of(session))
        assert narrowed.status_code == 200, narrowed.text

        # Within the window: wider without the password.
        widened = session.put(scope, json={"bucket_ids": None}, headers=csrf_of(session))
        assert widened.status_code == 200, widened.text

        # A secret is never issued on the window's word.
        rotated = session.post(
            url(portal, f"/api/keys/{name}/rotate"), json={}, headers=csrf_of(session)
        )
        assert rotated.status_code == 400, rotated.text

        # Locked: it asks again.
        locked = session.delete(url(portal, "/api/confirmation"), headers=csrf_of(session))
        assert locked.status_code == 200 and "confirmed_until_epoch_secs" not in locked.json()
        session.put(scope, json={"bucket_ids": []}, headers=csrf_of(session))
        again = session.put(scope, json={"bucket_ids": None}, headers=csrf_of(session))
        assert again.status_code == 403 and again.json()["error"] == "password_required"
    finally:
        session.delete(url(portal, f"/api/keys/{name}"), headers=csrf_of(session))


@pytest.mark.requires_openbao
def test_what_registering_refuses_before_it_relays_anything(portal):
    """Registration needs the proxy to prove the directory is the caller's, and
    this stack runs none — so what is checked here is what the portal itself
    refuses, which is the part that must not depend on a proxy being up."""
    session = _signed_in(portal)
    body = {"data_path": str(portal.root / "browse" / "archive"), "name": "archive"}

    forged = session.post(url(portal, "/api/buckets"), json=body)
    assert forged.status_code == 400 and forged.json()["error"] == "malformed_request"

    # No password any more (design note 2026-12-09): a body that still carries
    # one is not a registration request.
    stale = session.post(
        url(portal, "/api/buckets"),
        json={**body, "password": portal.password},
        headers=csrf_of(session),
    )
    assert stale.status_code == 400 and stale.json()["error"] == "malformed_request"

    anonymous = browser(portal)
    out = anonymous.post(url(portal, "/api/buckets"), json=body)
    assert out.status_code == 401 and out.json()["error"] == "invalid_credentials"


#: What a group name has to be to stand as an ACL principal, and so as the
#: recipient of a share. Real systems have groups this excludes — "domain
#: users", with a space, is one — and the contract refuses them by charset,
#: because a recipient goes into a signed URL path.
GROUP_NAME = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$")


def _a_group_other_than(required: str) -> str:
    """A real group of the running user that `admind` will share with."""
    for gid in os.getgroups():
        try:
            name = grp.getgrgid(gid).gr_name
        except KeyError:
            continue
        # Not the one that gates logging in: `admind` refuses it outright,
        # because sharing with everyone who may log in is not a share.
        if name != required and GROUP_NAME.match(name):
            return name
    pytest.skip("the runner is in no group a share could be made to")


@pytest.mark.requires_openbao
def test_a_bucket_is_shared_and_the_share_withdrawn_through_the_portal(portal):
    """§7.2 through the browser's own API: the name check before the password,
    the share, and the withdrawal — which carries no password, because taking
    access away is not something to hold somebody's password over."""
    session = _signed_in(portal)
    mine = "bkt-data"

    # A group this system really has, and not the one that gates logging in:
    # `admind` resolves a recipient, and it refuses the `required_group`
    # outright — sharing with everyone who may log in is not a share.
    to = f"group:{_a_group_other_than(portal.required_group)}"

    # The check changes nothing and asks for nothing: it is what makes a name
    # conflict visible before anybody types a password.
    checked = session.get(url(portal, f"/api/buckets/{mine}/shares/check"), params={"to": to})
    assert checked.status_code == 200, checked.text
    assert checked.json()["name"], checked.text

    shared = session.post(
        url(portal, f"/api/buckets/{mine}/shares"),
        json={"to": to, "access": "read_only", "password": portal.password},
        headers=csrf_of(session),
    )
    assert shared.status_code == 200, shared.text
    assert shared.json()["share"]["to"] == to
    assert shared.json()["visible_within_secs"] >= 0

    listed = session.get(url(portal, f"/api/buckets/{mine}/shares"))
    assert listed.status_code == 200, listed.text
    [entry] = [share for share in listed.json()["shares"] if share["to"] == to]
    # No name was chosen, so the group default applies — and it is the
    # **owner's** name, not the group's (companion §4.3): the group is how a
    # member comes to see it, which the portal already says in words; the owner
    # is what the name would not otherwise carry.
    assert entry["share_as"] == f"{portal.me.pw_name.lower()}-data", entry

    gone = session.delete(url(portal, f"/api/buckets/{mine}/shares/{to}"), headers=csrf_of(session))
    assert gone.status_code == 200, gone.text
    assert gone.json()["to"] == to
    listed = session.get(url(portal, f"/api/buckets/{mine}/shares"))
    assert to not in [entry["to"] for entry in listed.json()["shares"]]


@pytest.mark.requires_openbao
def test_what_the_share_routes_refuse_before_they_relay_anything(portal):
    """A bucket id and a recipient both go into a **signed path** that is built
    by substitution, not by escaping — so a value that is not one path segment
    must never get that far."""
    session = _signed_in(portal)

    for aimed in ["..", "..%2Fcredentials", "a%2Fb"]:
        answer = session.get(url(portal, f"/api/buckets/{aimed}/shares"))
        assert answer.status_code in (404, 405), f"{aimed}: {answer.status_code} {answer.text}"

    # A recipient that is not one: the same answer as a grant that is not there,
    # so nothing here says which recipients exist.
    for aimed in ["nonsense", "user%3Aa%2Fb", "user%3Aa%3Fx%3D1"]:
        answer = session.delete(
            url(portal, f"/api/buckets/bkt-data/shares/{aimed}"), headers=csrf_of(session)
        )
        assert answer.status_code in (404, 405), f"{aimed}: {answer.status_code} {answer.text}"

    # Sharing carries a password; an empty one never leaves the building.
    empty = session.post(
        url(portal, "/api/buckets/bkt-data/shares"),
        json={"to": "user:someone", "access": "read_only", "password": ""},
        headers=csrf_of(session),
    )
    assert empty.status_code == 403 and empty.json()["error"] == "invalid_password"

    forged = session.post(
        url(portal, "/api/buckets/bkt-data/shares"),
        json={"to": "user:someone", "access": "read_only", "password": portal.password},
    )
    assert forged.status_code == 400 and forged.json()["error"] == "malformed_request"


@pytest.mark.requires_openbao
def test_a_shadowed_bucket_is_given_a_name_and_the_name_taken_back(portal):
    """§7.3's rename, which is an alias: no password, because it changes what
    one person sees and reaches nobody else."""
    session = _signed_in(portal)
    hidden = "bkt-conflict"

    named = session.put(
        url(portal, f"/api/aliases/{hidden}"),
        json={"name": "their-data"},
        headers=csrf_of(session),
    )
    assert named.status_code == 200, named.text
    assert named.json()["name"] == "their-data"

    # It is a bucket now rather than a conflict.
    body = session.get(url(portal, "/api/buckets")).json()
    assert "their-data" in [bucket["name"] for bucket in body["buckets"]]
    assert hidden not in [conflict["bucket_id"] for conflict in body["conflicts"]]

    dropped = session.delete(url(portal, f"/api/aliases/{hidden}"), headers=csrf_of(session))
    assert dropped.status_code == 200, dropped.text
    body = session.get(url(portal, "/api/buckets")).json()
    assert hidden in [conflict["bucket_id"] for conflict in body["conflicts"]], "shadowed again"


@pytest.mark.requires_openbao
def test_a_bucket_is_unregistered_through_the_portal_and_its_files_are_not(portal):
    """§7.2's last act and §12 Q4's promise in one: the bucket goes, the
    directory stays.

    On a bucket seeded here rather than one of the module's, because there is
    no way back — registering it again is the proxy's to prove and this stack
    runs none, so a test that removed a shared fixture would take it from every
    test after it.
    """
    session = _signed_in(portal)
    path = portal.root / "buckets" / "leaving"
    path.mkdir(parents=True, exist_ok=True)
    (path / "keep.txt").write_text("still here afterwards\n")
    portal.directory.add_bucket(
        Bucket(
            name="leaving",
            data_path=path,
            grants=(
                Grant("uid", str(portal.me.pw_uid), "read_write"),
                # Somebody else's access, so that what ends is not only the
                # owner's: every grant goes with the bucket.
                Grant("uid", str(COLLEAGUE_UID), "read_only"),
            ),
            bucket_id="bkt-leaving",
            owner_uid=portal.me.pw_uid,
        )
    )

    listed = session.get(url(portal, "/api/buckets"))
    assert "bkt-leaving" in [b["bucket_id"] for b in listed.json()["buckets"]], listed.text

    gone = session.delete(
        url(portal, "/api/buckets/bkt-leaving"),
        json={"password": portal.password},
        headers=csrf_of(session),
    )
    assert gone.status_code == 200, gone.text
    # The name, because the page says it back — the bucket id is not what
    # anybody called it.
    assert gone.json()["name"] == "leaving", gone.text
    assert gone.json()["ends_within_secs"] >= 0, gone.text

    listed = session.get(url(portal, "/api/buckets"))
    assert "bkt-leaving" not in [b["bucket_id"] for b in listed.json()["buckets"]], listed.text

    # The sentence the page prints, asserted rather than trusted.
    assert (path / "keep.txt").read_text() == "still here afterwards\n"
    assert path.is_dir()

    # And once is once: the second call is `not_found`, which is also what a
    # bucket belonging to somebody else answers.
    again = session.delete(
        url(portal, "/api/buckets/bkt-leaving"),
        json={"password": portal.password},
        headers=csrf_of(session),
    )
    assert again.status_code == 404, again.text
    assert again.json()["error"] == "not_found", again.text


@pytest.mark.requires_openbao
def test_what_unregistering_refuses_before_it_relays_anything(portal):
    """None of these reaches `admind`, which is the point: a bucket id goes
    into a **signed path** by substitution, and with no password on this route
    (design note 2026-12-09) the session and its CSRF token are all that
    authorise the act."""
    session = _signed_in(portal)

    for aimed in ["..", "..%2Fcredentials%2Fself", "a%2Fb", "bkt-data%3Fx%3D1"]:
        answer = session.delete(url(portal, f"/api/buckets/{aimed}"), headers=csrf_of(session))
        assert answer.status_code in (404, 405), f"{aimed}: {answer.status_code} {answer.text}"

    forged = session.delete(url(portal, "/api/buckets/bkt-data"))
    assert forged.status_code == 400 and forged.json()["error"] == "malformed_request", forged.text

    anonymous = browser(portal)
    out = anonymous.delete(url(portal, "/api/buckets/bkt-data"))
    assert out.status_code == 401 and out.json()["error"] == "invalid_credentials", out.text

    # None of that removed it.
    listed = session.get(url(portal, "/api/buckets"))
    assert "bkt-data" in [b["bucket_id"] for b in listed.json()["buckets"]], listed.text


@pytest.mark.requires_openbao
def test_the_portal_says_what_it_does_not_know_about_s3(portal):
    """§12 Q13's answer at this level: there is no proxy here and so no
    channel, and the honest answer to all three questions is nothing at all.

    This is the case that used to be a *configured* nothing — `webui.yaml`'s
    `s3` section left out — and it has to keep reading correctly, because it is
    what every deployment looks like before an operator has written
    `server.public_endpoint` on the proxy.
    """
    session = _signed_in(portal)

    answer = session.get(url(portal, "/api/s3"))
    assert answer.status_code == 200, answer.text
    assert answer.json() == {}, answer.text

    # And it is not in `/api/site` any more, which is the route that is served
    # before anybody has signed in.
    site = session.get(url(portal, "/api/site"))
    assert site.status_code == 200, site.text
    assert "s3" not in site.json(), site.text


@pytest.mark.requires_openbao
def test_what_this_deployment_looks_like_needs_a_session(portal):
    """Not personal, but not public either: `admind` authenticates every route,
    and this one is relayed with the session's own portal token rather than a
    service credential — which is what keeps that credential optional."""
    anonymous = browser(portal)
    out = anonymous.get(url(portal, "/api/s3"))
    assert out.status_code == 401, out.text
    assert out.json()["error"] == "invalid_credentials", out.text


@pytest.fixture(scope="module")
def crowded(tmp_path_factory):
    """A portal that lets one person hold two sessions.

    The shipped limit is ten, which is ten logins to prove one retirement; two
    is the same rule with the number made small — as `throttled` does for the
    edge ceiling.
    """
    with Stack(
        root=tmp_path_factory.mktemp("crowded") / "stack",
        level="login",
        webui_config={"session": {"max_sessions": 50, "max_per_user": 2}},
    ) as stack:
        yield stack


def test_one_person_signing_in_again_and_again_never_fills_the_store(crowded):
    """§12 Q12, end to end. A client that discards its cookie used to
    accumulate sessions without limit, and a full store then refused
    **everybody**.

    Each `browser()` is a fresh cookie jar, which is what a script looping — or
    a client with storage turned off — looks like from here: no session cookie
    is presented, so nothing of theirs is replaced. Twelve of those against a
    store bounded at fifty: before this, twelve entries; now, two.
    """
    jars = []
    for attempt in range(12):
        # Every one of them succeeds. That is the property: this client can no
        # longer drive the service into refusing logins — its own or anybody's.
        jars.append(_signed_in(crowded))
        assert jars[-1].get(url(crowded, "/api/session")).status_code == 200, attempt

    # And exactly the newest two stand, because their oldest is what gives way
    # and the login being made never is.
    live = [
        index
        for index, jar in enumerate(jars)
        if jar.get(url(crowded, "/api/session")).status_code == 200
    ]
    assert live == [10, 11], live

    # The retired ones are told the plain thing, and the same thing an expired
    # session is told: there is nothing here that says why.
    gone = jars[0].get(url(crowded, "/api/session"))
    assert gone.status_code == 401, gone.text
    assert gone.json()["error"] == "invalid_credentials", gone.text

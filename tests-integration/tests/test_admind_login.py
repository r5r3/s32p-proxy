"""`s32p-admind`: login and logout, against the `static` provider.

The static provider exists only in a build with the `static-auth` cargo feature,
which `pixi run build` turns on for this suite (web UI design §5.4, layer 1). No
directory is needed: whether a portal token authenticates shows on a route that
does not exist, which answers `not_found` to an authenticated caller and
`invalid_credentials` to anyone else.

What only a running service shows:

* a token from login signs requests, and logout ends exactly that token;
* every refusal before the group check is the same response;
* a signature on a login must verify when it is there;
* every attempt is in the audit log, and the password never is;
* a login provider without `required_group` does not start;
* a source past its ceiling is told when to retry, and failed logins slow a
  username down without ever locking it out.
"""

from __future__ import annotations

import json
import time
from pathlib import Path

import pytest
import requests
import yaml

from s32p_test.admind import AdmindHarness, send_signed

PASSWORD = "correct-horse-battery"  # a test fixture, not a real secret
WRONG = "incorrect-donkey-staple"
USERS = [
    {"username": "alice", "password": PASSWORD, "uid": 4242, "groups": ["s3-users"]},
    {"username": "bob", "password": PASSWORD, "uid": 4343, "groups": ["staff"]},
    {"username": "storage-admin", "password": PASSWORD, "uid": 4545, "groups": ["s3-users"]},
]


def _users_file(directory: Path) -> Path:
    path = directory / "users.yaml"
    path.write_text(yaml.safe_dump({"users": USERS}))
    path.chmod(0o600)
    return path


@pytest.fixture(scope="module")
def admind(tmp_path_factory, tls_material):
    cert, key = tls_material
    session = tmp_path_factory.mktemp("admind-login")
    h = AdmindHarness(
        session_dir=session,
        cert=cert,
        key=key,
        extra_config={
            "auth": {
                "required_group": "s3-users",
                "never_login": ["storage-admin"],
                "static_users": str(_users_file(session)),
            }
        },
    )
    h.start()
    try:
        yield h
    finally:
        h.stop()


def _login(h: AdmindHarness, cert, username: str, password: str = PASSWORD) -> requests.Response:
    return requests.post(
        f"{h.base_url}/v1/auth/login",
        json={"username": username, "password": password},
        verify=str(cert),
        timeout=10,
    )


def _token(h: AdmindHarness, cert, username: str = "alice") -> dict:
    r = _login(h, cert, username)
    assert r.status_code == 200, r.text
    return r.json()


def _authenticates(h: AdmindHarness, cert, token: dict) -> bool:
    """Whether `token` authenticates: `not_found` from the route that does not
    exist.

    A key the token store no longer holds goes on to the directory, like any
    unknown key, and this `admind` has none it can reach — so a refused token
    answers `internal` here, where a deployment answers `invalid_credentials`.
    Either is a refusal.
    """
    r = send_signed(
        h, cert, "GET", "/v1/nope", access_key=token["access_key"], secret_key=token["secret_key"]
    )
    assert r.status_code in (401, 404, 500), r.text
    return r.status_code == 404


def test_the_static_provider_announces_itself(admind):
    assert "auth.static_users is set" in admind.log_tail(lines=400), admind.log_tail()


def test_a_login_gets_a_portal_token_that_signs_requests(admind, tls_material):
    cert, _ = tls_material
    token = _token(admind, cert)
    assert set(token) == {
        "access_key",
        "secret_key",
        "username",
        "idle_timeout_secs",
        "expires_at_epoch_secs",
    }
    assert token["username"] == "alice"
    assert token["access_key"].startswith("ASIA")
    assert _authenticates(admind, cert, token)


def test_every_refusal_before_the_group_check_looks_the_same(admind, tls_material):
    """A wrong password, an unknown user, a barred account and an empty
    password: nothing in the response tells them apart."""
    cert, _ = tls_material
    answers = {
        (username, password): (r.status_code, r.content)
        for username, password in [
            ("alice", WRONG),
            ("carol", PASSWORD),
            ("storage-admin", PASSWORD),
            ("root", PASSWORD),
            ("alice", ""),
        ]
        for r in [_login(admind, cert, username, password)]
    }
    assert set(answers.values()) == {(401, b'{"error":"invalid_credentials"}')}, answers


def test_outside_the_required_group_is_not_entitled(admind, tls_material):
    cert, _ = tls_material
    r = _login(admind, cert, "bob")
    assert (r.status_code, r.json()) == (403, {"error": "not_entitled"})


def test_a_signature_on_a_login_must_verify_when_it_is_there(admind, tls_material):
    """A relayed login signed by a live token is served; the same login under a
    signature that does not verify is refused, with the right password."""
    cert, _ = tls_material
    agent = _token(admind, cert)
    body = json.dumps({"username": "alice", "password": PASSWORD}).encode()

    relayed = send_signed(
        admind,
        cert,
        "POST",
        "/v1/auth/login",
        access_key=agent["access_key"],
        secret_key=agent["secret_key"],
        body=body,
    )
    assert relayed.status_code == 200, relayed.text

    forged = send_signed(
        admind,
        cert,
        "POST",
        "/v1/auth/login",
        access_key=agent["access_key"],
        secret_key="not-the-token-secret",
        body=body,
    )
    assert (forged.status_code, forged.json()) == (401, {"error": "invalid_credentials"})


def test_logout_ends_exactly_the_token_that_signed_it(admind, tls_material):
    cert, _ = tls_material
    first, second = _token(admind, cert), _token(admind, cert)
    r = send_signed(
        admind,
        cert,
        "POST",
        "/v1/auth/logout",
        access_key=first["access_key"],
        secret_key=first["secret_key"],
    )
    assert r.status_code == 204, r.text
    assert not _authenticates(admind, cert, first)
    assert _authenticates(admind, cert, second)


def test_every_attempt_is_audited_and_the_password_never_is(admind, tls_material):
    cert, _ = tls_material
    _login(admind, cert, "alice", WRONG)
    token = _token(admind, cert)

    log = admind.log_tail(lines=1000)
    audit = [line for line in log.splitlines() if "audit:" in line]
    assert any(
        "outcome=refused" in line and 'typed="alice"' in line and "reason=not authenticated" in line
        for line in audit
    ), audit
    assert any(
        "outcome=success" in line
        and f"token={token['access_key']}" in line
        and "username=alice" in line
        and "uid=4242" in line
        for line in audit
    ), audit
    assert PASSWORD not in log and WRONG not in log


def test_a_login_provider_without_a_required_group_does_not_start(tmp_path, tls_material):
    cert, key = tls_material
    h = AdmindHarness(
        session_dir=tmp_path,
        cert=cert,
        key=key,
        extra_config={"auth": {"static_users": str(_users_file(tmp_path))}},
    )
    rc, log = h.run_until_exit()
    assert rc != 0, log
    assert "auth.required_group must be set" in log, log


def _limited(tmp_path: Path, tls_material, rate_limit: dict) -> AdmindHarness:
    """An `admind` of its own, so that its allowances and delays start fresh."""
    cert, key = tls_material
    return AdmindHarness(
        session_dir=tmp_path,
        cert=cert,
        key=key,
        extra_config={
            "auth": {
                "required_group": "s3-users",
                "static_users": str(_users_file(tmp_path)),
                "rate_limit": rate_limit,
            }
        },
    )


def test_a_source_past_its_ceiling_is_told_when_to_retry(tmp_path, tls_material):
    cert, _ = tls_material
    h = _limited(tmp_path, tls_material, {"per_source": {"per_minute": 2}})
    h.start()
    try:
        assert [_login(h, cert, "bob").status_code for _ in range(2)] == [403, 403]
        r = _login(h, cert, "alice")
        assert (r.status_code, r.json()) == (429, {"error": "too_many_attempts"})
        assert r.headers["Retry-After"] == "30", r.headers
        assert "reason=source over its ceiling" in h.log_tail(), h.log_tail()
    finally:
        h.stop()


def test_failed_logins_slow_a_username_down_and_never_lock_it_out(tmp_path, tls_material):
    """Two wrong passwords, then the right one: it waits out the delay, and is
    served. A success clears the delay for whatever comes next."""
    cert, _ = tls_material
    h = _limited(tmp_path, tls_material, {"per_username": {"base_delay_ms": 800, "max_delay_s": 5}})
    h.start()
    try:
        assert _login(h, cert, "alice", WRONG).status_code == 401
        assert _login(h, cert, "alice", WRONG).status_code == 401  # after 0.8 s

        started = time.monotonic()
        r = _login(h, cert, "alice")  # after 1.6 s
        assert r.status_code == 200, r.text
        assert time.monotonic() - started >= 1.4

        started = time.monotonic()
        assert _login(h, cert, "alice", WRONG).status_code == 401
        assert time.monotonic() - started < 0.7, "the success cleared the delay"
    finally:
        h.stop()


def _unknown_key(h: AdmindHarness, cert) -> requests.Response:
    return send_signed(h, cert, "GET", "/v1/nope", access_key="NOSUCHKEY", secret_key="x")


def test_failed_authentications_throttle_their_source_and_a_token_is_still_served(
    tmp_path, tls_material
):
    """Only failed authentications spend a source's allowance. Once they have, a
    key the directory would be asked about is refused before the lookup — this
    `admind` has no directory it can reach, so a request that got that far
    answers `internal` — while a portal token, which needs no lookup, is served."""
    cert, _ = tls_material
    h = _limited(tmp_path, tls_material, {"per_source": {"per_minute": 3}})
    h.start()
    try:
        token = _token(h, cert)  # a login spends one
        assert _unknown_key(h, cert).status_code == 500, "went on to the directory, unspent"
        assert _authenticates(h, cert, token), "a verified request spends nothing"
        for _ in range(2):
            forged = send_signed(
                h, cert, "GET", "/v1/nope",
                access_key=token["access_key"], secret_key="not-the-secret",
            )  # fmt: skip
            assert forged.status_code == 401, forged.text

        refused = _unknown_key(h, cert)
        assert (refused.status_code, refused.json()) == (429, {"error": "too_many_attempts"})
        assert int(refused.headers["Retry-After"]) >= 1, refused.headers
        assert _authenticates(h, cert, token), "a portal token needs no lookup"
        throttled_lines = [
            line for line in h.log_tail(lines=400).splitlines()
            if "status=429" in line and "path=/v1/nope" in line
        ]  # fmt: skip
        assert throttled_lines == [], "a throttled source's request line is at debug"
    finally:
        h.stop()


def test_a_uid_past_its_rate_is_refused_and_another_uid_is_served(tmp_path, tls_material):
    cert, _ = tls_material
    h = _limited(tmp_path, tls_material, {"per_uid": {"per_minute": 2}})
    h.start()
    try:
        alice = _token(h, cert)
        assert _authenticates(h, cert, alice) and _authenticates(h, cert, alice)
        r = send_signed(
            h, cert, "GET", "/v1/nope", access_key=alice["access_key"], secret_key=alice["secret_key"]
        )
        assert (r.status_code, r.json()) == (429, {"error": "too_many_requests"})
        assert r.headers["Retry-After"] == "30", r.headers
        assert "uid=4242" in h.log_tail(), "the refused request's line names the caller"

        other = _token(h, cert, "storage-admin")
        assert _authenticates(h, cert, other), "another uid has an allowance of its own"
    finally:
        h.stop()


def test_tokens_lost_in_a_restart_cost_no_lookup_and_throttle_nothing(tmp_path, tls_material):
    """After a restart every token a web UI or a login node holds fails at once.
    They are refused without a directory lookup — this `admind` reaches none, so
    one would answer `internal` — and spend nothing, so the logins that replace
    them, and the address's lookups, are still served."""
    cert, _ = tls_material
    h = _limited(tmp_path, tls_material, {"per_source": {"per_minute": 3}})
    h.start()
    try:
        tokens = [_token(h, cert), _token(h, cert)]
    finally:
        h.stop()

    h.start()
    try:
        for token in tokens * 3:
            r = send_signed(
                h, cert, "GET", "/v1/nope",
                access_key=token["access_key"], secret_key=token["secret_key"],
            )  # fmt: skip
            assert (r.status_code, r.json()) == (401, {"error": "invalid_credentials"}), r.text
        assert _token(h, cert)["username"] == "alice", "the login is served"
        assert _unknown_key(h, cert).status_code == 500, "and the address's lookups too"
    finally:
        h.stop()

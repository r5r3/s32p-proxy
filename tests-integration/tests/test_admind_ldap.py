"""`s32p-admind` logging in against LDAP: §8.5's bind pitfalls, closed.

Against a fake directory that records what `admind` sends
(`s32p_test.fake_ldap`), which is how the pitfalls that are invisible from the
outside are seen (web UI design §5.4):

| Pitfall                           | Seen as                                               |
| --------------------------------- | ----------------------------------------------------- |
| empty password → anonymous bind   | no bind arrives at all                                |
| the username reaches a DN         | no bind for a username that would change the DN       |
| a case-insensitive directory      | `ALICE` logs in as passwd's `alice`                   |
| bind success ≠ account enabled    | a locked account, and one `account_filter` excludes   |
| LDAPS/StartTLS with verification  | an unknown CA and a wrong name both fail, both ways   |

Every login that succeeds is the running user's: login resolves a directory's
username against passwd, and theirs is the one account the test can count on.
"""

from __future__ import annotations

import grp
import os
import pwd
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

import pytest
import requests

from s32p_test.admind import AdmindHarness, send_signed
from s32p_test.fake_ldap import (
    PASSWORD_POLICY_OID,
    Entry,
    FakeLdapServer,
    ldaptor_available,
)
from s32p_test.tls import Pki, make_pki

pytestmark = [
    pytest.mark.requires_ldap,
    pytest.mark.skipif(not ldaptor_available(), reason="ldaptor is not installed"),
]

PASSWORD = "directory-password"  # a test fixture, not a real secret
PEOPLE = "uid={username},ou=people,dc=example,dc=org"
STAFF = "uid={username},ou=staff,dc=example,dc=org"
ME = pwd.getpwuid(os.getuid())
GROUP = grp.getgrgid(ME.pw_gid).gr_name


def dn(template: str, username: str = ME.pw_name) -> str:
    return template.replace("{username}", username)


@dataclass
class World:
    ldap: FakeLdapServer
    admind: AdmindHarness
    cert: Path


@contextmanager
def world(
    tmp_path: Path,
    pki: Pki,
    *,
    entries: list[Entry],
    starttls: bool = False,
    templates: tuple[str, ...] = (PEOPLE,),
    account_filter: str | None = None,
    server_pki: Pki | None = None,
    trusted_ca: Path | None = None,
) -> Iterator[World]:
    """A fake directory, and an `admind` whose logins are checked against it.
    `server_pki` is the directory's certificate, `trusted_ca` what `admind`
    trusts: by default the suite's own, which verify."""
    served = server_pki or pki
    ldap = FakeLdapServer(
        tmp_path / "ldap", cert=served.cert, key=served.key, entries=entries, starttls=starttls
    )
    settings: dict = {
        "url": ldap.url,
        "user_dn_templates": list(templates),
        "ca_file": str(trusted_ca or served.ca),
        "starttls": starttls,
    }
    if account_filter is not None:
        settings["account_filter"] = account_filter
    session = tmp_path / "admind"
    session.mkdir(parents=True)
    admind = AdmindHarness(
        session_dir=session,
        cert=pki.cert,
        key=pki.key,
        extra_config={"ldap": settings, "auth": {"required_group": GROUP}},
    )
    ldap.start()
    try:
        admind.start()
        try:
            yield World(ldap=ldap, admind=admind, cert=pki.cert)
        finally:
            admind.stop()
    finally:
        ldap.stop()


def _login(w: World, username: str, password: str = PASSWORD) -> requests.Response:
    return requests.post(
        f"{w.admind.base_url}/v1/auth/login",
        json={"username": username, "password": password},
        verify=str(w.cert),
        timeout=30,
    )


def _authenticates(w: World, token: dict) -> bool:
    r = send_signed(
        w.admind,
        w.cert,
        "GET",
        "/v1/nope",
        access_key=token["access_key"],
        secret_key=token["secret_key"],
    )
    return r.status_code == 404


def _error(r: requests.Response) -> tuple[int, dict]:
    return r.status_code, r.json()


def test_the_right_password_binds_as_the_templated_dn_and_logs_in(tmp_path, tls_pki):
    with world(tmp_path, tls_pki, entries=[Entry(dn(PEOPLE), PASSWORD)]) as w:
        r = _login(w, ME.pw_name)
        assert r.status_code == 200, r.text
        token = r.json()
        assert token["username"] == ME.pw_name
        assert _authenticates(w, token)

        (bind,) = w.ldap.binds()
        assert bind["dn"] == dn(PEOPLE)
        assert PASSWORD_POLICY_OID in bind["controls"], "every bind asks about the account"


def test_a_blank_password_never_reaches_the_directory(tmp_path, tls_pki):
    """The fake directory would accept either as an unauthenticated bind."""
    with world(tmp_path, tls_pki, entries=[Entry(dn(PEOPLE), PASSWORD)]) as w:
        for password in ["", "   "]:
            r = _login(w, ME.pw_name, password)
            assert _error(r) == (401, {"error": "invalid_credentials"}), password
        assert w.ldap.binds() == []


def test_a_username_that_would_change_the_dn_never_reaches_the_directory(tmp_path, tls_pki):
    with world(tmp_path, tls_pki, entries=[Entry(dn(PEOPLE), PASSWORD)]) as w:
        for username in ["alice,ou=admins", "alice)(uid=*", "cn=admin", "alice\\", " alice"]:
            r = _login(w, username)
            assert _error(r) == (401, {"error": "invalid_credentials"}), username
        assert w.ldap.binds() == []


def test_another_spelling_logs_in_as_the_one_system_account(tmp_path, tls_pki):
    shouted = ME.pw_name.upper()
    if ME.pw_name != ME.pw_name.lower() or shouted == ME.pw_name:
        pytest.skip("the running user's name has no lower-case letters to change")
    with world(tmp_path, tls_pki, entries=[Entry(dn(PEOPLE), PASSWORD)]) as w:
        r = _login(w, shouted)
        assert r.status_code == 200, r.text
        assert r.json()["username"] == ME.pw_name, "passwd's spelling, one account"


def test_a_password_accepted_for_a_locked_or_expired_account_is_refused(tmp_path, tls_pki):
    entries = [
        Entry(dn(PEOPLE, "lockedaccount"), PASSWORD, policy_error=1),
        Entry(dn(PEOPLE, "expiredpassword"), PASSWORD, policy_error=0),
    ]
    with world(tmp_path, tls_pki, entries=entries) as w:
        for username in ["lockedaccount", "expiredpassword"]:
            r = _login(w, username)
            assert _error(r) == (401, {"error": "invalid_credentials"}), username
        assert [b["dn"] for b in w.ldap.binds()] == [e.dn for e in entries], "both binds succeeded"


def test_an_entry_the_account_filter_excludes_is_refused(tmp_path, tls_pki):
    entries = [
        Entry(dn(PEOPLE), PASSWORD),
        Entry(dn(PEOPLE, "disabledaccount"), PASSWORD, attributes={"nsAccountLock": ["TRUE"]}),
    ]
    with world(
        tmp_path, tls_pki, entries=entries, account_filter="(!(nsAccountLock=TRUE))"
    ) as w:
        r = _login(w, "disabledaccount")
        assert _error(r) == (401, {"error": "invalid_credentials"})
        searches = [q for q in w.ldap.requests() if q["op"] == "search"]
        assert [s["base"] for s in searches] == [dn(PEOPLE, "disabledaccount")]

        r = _login(w, ME.pw_name)
        assert r.status_code == 200, r.text


@pytest.mark.parametrize("starttls", [False, True], ids=["ldaps", "starttls"])
def test_a_directory_certificate_that_does_not_verify_gets_no_password(
    tmp_path, tls_pki, starttls
):
    entries = [Entry(dn(PEOPLE), PASSWORD)]
    unknown_ca = make_pki(tmp_path / "unknown-ca", sans=("IP:127.0.0.1",))
    wrong_name = make_pki(tmp_path / "wrong-name", sans=("DNS:elsewhere.example",))

    for case, kwargs in [
        ("an unknown CA", {"trusted_ca": unknown_ca.ca}),
        ("a certificate for another name", {"server_pki": wrong_name}),
    ]:
        with world(
            tmp_path / case.replace(" ", "-"), tls_pki, entries=entries, starttls=starttls, **kwargs
        ) as w:
            r = _login(w, ME.pw_name)
            assert _error(r) == (500, {"error": "internal"}), case
            assert w.ldap.binds() == [], f"{case}: the password was never sent"

    with world(tmp_path / "verified", tls_pki, entries=entries, starttls=starttls) as w:
        r = _login(w, ME.pw_name)
        assert r.status_code == 200, r.text
        ops = [q["op"] for q in w.ldap.requests()]
        assert ops == (["starttls", "bind"] if starttls else ["bind"]), ops


def test_a_user_under_a_later_template_logs_in(tmp_path, tls_pki):
    with world(
        tmp_path, tls_pki, entries=[Entry(dn(STAFF), PASSWORD)], templates=(PEOPLE, STAFF)
    ) as w:
        r = _login(w, ME.pw_name)
        assert r.status_code == 200, r.text
        assert [b["dn"] for b in w.ldap.binds()] == [dn(PEOPLE), dn(STAFF)]


def test_a_directory_user_with_no_system_account_is_not_entitled(tmp_path, tls_pki):
    ghost = "nosuchaccount-s32p-test"
    with world(tmp_path, tls_pki, entries=[Entry(dn(PEOPLE, ghost), PASSWORD)]) as w:
        r = _login(w, ghost)
        assert _error(r) == (403, {"error": "not_entitled"})


def test_plain_ldap_is_refused_at_startup(tmp_path, tls_pki):
    h = AdmindHarness(
        session_dir=tmp_path,
        cert=tls_pki.cert,
        key=tls_pki.key,
        extra_config={
            "ldap": {"url": "ldap://127.0.0.1:389", "user_dn_templates": [PEOPLE]},
            "auth": {"required_group": GROUP},
        },
    )
    rc, log = h.run_until_exit()
    assert rc != 0, log
    assert "plain ldap://" in log, log

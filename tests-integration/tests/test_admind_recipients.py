"""`GET /v1/recipients?q=`: names the share dialog can offer (companion §15 Q8b).

Against the fake directory that records what `admind` puts on the wire
(`s32p_test.fake_ldap`), because the two properties that matter most are
invisible from the outside:

| Property                                  | Seen as                                  |
| ----------------------------------------- | ---------------------------------------- |
| the search carries **no credential**      | the bind that arrives has an empty DN    |
| nothing is searched below the minimum     | no search arrives at all                 |

The rest is asserted from the answer: a name the directory holds but this
system could not share with is not offered, and what comes back is exactly the
value a share request carries. That a **long-term key may not ask** is the
handler's own rule and is tested where it lives (`recipients.rs`): a key needs
a directory behind it to authenticate at all, which this world deliberately
does not have.

**A suggestion is never authority**, and that is why there is no test here that
a suggested name can be shared with: it has nothing to do with this route. The
share resolves the name through `getpwnam`/`getgrnam` as it resolves one nobody
suggested (`test_admind_shares.py`).
"""

from __future__ import annotations

import grp
import json
import os
import pwd
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

import pytest
import requests

from s32p_test.admind import AdmindHarness, send_signed
from s32p_test.fake_ldap import Entry, FakeLdapServer, ldaptor_available
from s32p_test.tls import Pki

pytestmark = [
    pytest.mark.requires_ldap,
    pytest.mark.skipif(not ldaptor_available(), reason="ldaptor is not installed"),
]

PASSWORD = "directory-password"  # a test fixture, not a real secret
ME = pwd.getpwuid(os.getuid())
LOGIN_GROUP = grp.getgrgid(ME.pw_gid).gr_name
PEOPLE = "ou=people,dc=example,dc=org"
GROUPS = "ou=groups,dc=example,dc=org"


def person(uid: str, display: str | None = None) -> Entry:
    attributes = {"uid": [uid], "objectClass": ["posixAccount"]}
    if display is not None:
        attributes["cn"] = [display]
    return Entry(f"uid={uid},{PEOPLE}", PASSWORD, attributes=attributes)


def group(cn: str) -> Entry:
    return Entry(f"cn={cn},{GROUPS}", PASSWORD, attributes={"cn": [cn], "objectClass": ["posixGroup"]})


#: The person who logs in, plus a directory with names worth searching for.
DIRECTORY = [
    # The runner's own entry, under `uid=`, so the login works: `admind`
    # resolves a directory username against passwd, and theirs is the one
    # account a test can count on.
    Entry(
        f"uid={ME.pw_name},{PEOPLE}",
        PASSWORD,
        attributes={"uid": [ME.pw_name], "uidNumber": [str(ME.pw_uid)], "cn": ["The Runner"]},
    ),
    person("mmueller", "Maria Müller"),
    person("mmustermann", "Max Mustermann"),
    person("bschmidt", "Bernd Schmidt"),
    group("meteorology"),
    group("meteo-archive"),
    group("physics"),
    # A real directory holds names this system cannot make a share to. sssd on
    # a joined host really does answer with this one.
    group("domain users"),
]

SUGGEST = {
    "users": {
        "base_dn": PEOPLE,
        "filter": "(&(objectClass=posixAccount)(|(uid=*{q}*)(cn=*{q}*)))",
        "name_attribute": "uid",
        "display_attribute": "cn",
    },
    "groups": {
        "base_dn": GROUPS,
        "filter": "(&(objectClass=posixGroup)(cn=*{q}*))",
        "name_attribute": "cn",
    },
}


@dataclass
class World:
    ldap: FakeLdapServer
    admind: AdmindHarness
    cert: Path
    token: dict


@contextmanager
def world(tmp_path: Path, pki: Pki, *, suggest: dict | None = SUGGEST) -> Iterator[World]:
    ldap = FakeLdapServer(tmp_path / "ldap", cert=pki.cert, key=pki.key, entries=DIRECTORY)
    extra: dict = {
        "ldap": {
            "url": ldap.url,
            "user_dn_templates": [f"uid={{username}},{PEOPLE}"],
            "ca_file": str(pki.ca),
            "verify_uid_attribute": "uidNumber",
        },
        "auth": {"required_group": LOGIN_GROUP},
    }
    if suggest is not None:
        # A block of its own, not part of `ldap`: searching for names and
        # checking passwords are different jobs against possibly different
        # servers. Here they happen to be the same server.
        extra["directory_search"] = {"url": ldap.url, "ca_file": str(pki.ca), **suggest}

    session = tmp_path / "admind"
    session.mkdir(parents=True)
    admind = AdmindHarness(
        session_dir=session,
        cert=pki.cert,
        key=pki.key,
        extra_config=extra,
    )
    ldap.start()
    try:
        admind.start()
        try:
            signed_in = requests.post(
                f"{admind.base_url}/v1/auth/login",
                json={"username": ME.pw_name, "password": PASSWORD},
                verify=str(pki.cert),
                timeout=30,
            )
            assert signed_in.status_code == 200, signed_in.text
            yield World(ldap=ldap, admind=admind, cert=pki.cert, token=signed_in.json())
        finally:
            admind.stop()
    finally:
        ldap.stop()


def _ask(w: World, query: str) -> requests.Response:
    return send_signed(
        w.admind,
        w.cert,
        "GET",
        f"/v1/recipients?q={requests.utils.quote(query, safe='')}",
        access_key=w.token["access_key"],
        secret_key=w.token["secret_key"],
    )


def _to(r: requests.Response) -> list[str]:
    return [s["to"] for s in r.json()["suggestions"]]


def _requests_to_ldap(w: World) -> list[dict]:
    return [json.loads(line) for line in w.ldap.record_path.read_text().splitlines() if line]


def test_a_search_carries_no_credential_and_finds_what_was_typed(tmp_path, tls_pki):
    """The bind that opens a suggestion search is **anonymous** — an empty DN
    and an empty password.

    `admind` holds no directory credential (companion §8.5) and this route is
    not a reason to give it one. Seen on the wire, because from the outside an
    authenticated search and an anonymous one look identical.
    """
    with world(tmp_path, tls_pki) as w:
        found = _ask(w, "mmu")
        assert found.status_code == 200, found.text
        assert _to(found) == ["user:mmueller", "user:mmustermann"]

        # The display name rides along and is never what the share is made to.
        by_name = {s["to"]: s.get("display") for s in found.json()["suggestions"]}
        assert by_name["user:mmueller"] == "Maria Müller"

        binds = [r for r in _requests_to_ldap(w) if r["op"] == "bind"]
        searches = [r for r in _requests_to_ldap(w) if r["op"] == "search"]
        assert any(b["dn"] == "" and b["empty_password"] for b in binds), (
            "the suggestion search binds as nobody: " + repr(binds)
        )
        assert [s for s in searches if s.get("subtree")], "a subtree search was made"
        assert all(s["anonymous"] for s in searches if s.get("subtree")), (
            "and it was made on the anonymous connection, never the login's"
        )


def test_a_name_is_found_by_any_part_of_it(tmp_path, tls_pki):
    """Not only by how it starts.

    People look for the part of a name they remember, and for a colleague that
    is rarely the beginning of a login: `schmidt` is the name, `bschmidt` is
    the account. The wildcards sit on both sides of `{q}` in the operator's
    filter, which is also why the filter is theirs — a leading wildcard cannot
    use an index, and whether that trade is worth it is a fact about their
    directory, not about this service.
    """
    with world(tmp_path, tls_pki) as w:
        middle = _ask(w, "schmid")
        assert middle.status_code == 200, middle.text
        assert _to(middle) == ["user:bschmidt"]

        # And by the name people actually call them, which is the attribute
        # shown beside the login name rather than the one shared with.
        by_display = _ask(w, "müller")
        assert by_display.status_code == 200, by_display.text
        assert _to(by_display) == ["user:mmueller"], by_display.text


def test_groups_are_searched_too_and_an_unusable_name_is_not_offered(tmp_path, tls_pki):
    with world(tmp_path, tls_pki) as w:
        found = _ask(w, "met")
        assert found.status_code == 200, found.text
        assert _to(found) == ["group:meteo-archive", "group:meteorology"]

        # `domain users` is in the directory and matches; it is not offered,
        # because a share could not be made to it — the space is outside the
        # character set a recipient is held to. Offering it would be offering
        # something that is refused the moment it is submitted.
        everything = _ask(w, "dom")
        assert everything.status_code == 200, everything.text
        assert _to(everything) == []


def test_nothing_is_searched_until_enough_has_been_typed(tmp_path, tls_pki):
    """The control that bounds enumeration.

    The per-uid rate limit bounds how *fast* somebody asks, not how much they
    learn — a patient caller walking the alphabet would read the directory out
    at an ordinary request rate. Below the minimum nothing reaches the
    directory at all, which is what the recording shows.
    """
    with world(tmp_path, tls_pki) as w:
        before = len([r for r in _requests_to_ldap(w) if r["op"] == "search"])
        for short in ("", "m", "me"):
            refused = _ask(w, short)
            assert refused.status_code == 400, refused.text
            assert refused.json()["error"] == "malformed_request"
        after = [r for r in _requests_to_ldap(w) if r["op"] == "search"]
        assert len(after) == before, f"nothing was searched: {after[before:]}"


def test_a_site_that_configured_no_search_answers_nothing_rather_than_failing(
    tmp_path, tls_pki
):
    """The route is served either way, and says the same thing a query that
    matched nothing says.

    The page cannot tell the two apart, on purpose: a portal announcing
    "suggestions are unavailable here" would apologise for a feature the site
    never bought.
    """
    with world(tmp_path, tls_pki, suggest=None) as w:
        found = _ask(w, "mmu")
        assert found.status_code == 200, found.text
        assert found.json() == {"suggestions": []}
        assert not [r for r in _requests_to_ldap(w) if r.get("subtree")]

"""`GET /v1/recipients?q=`: names the share dialog can offer (companion §15 Q8b).

Against the fake directory that records what `admind` puts on the wire
(`s32p_test.fake_ldap`), because the two properties that matter most are
invisible from the outside:

| Property                                  | Seen as                                  |
| ----------------------------------------- | ---------------------------------------- |
| the search carries **no credential**      | the bind that arrives has an empty DN    |
| nothing is searched below the minimum     | no search arrives at all                 |

**A name is offered only if a share would be accepted for it**, which is asked
with the share routes' own resolution — the directory and the operating system
are different sources and they disagree. Here that means the *only* names this
world can offer are the runner's real groups: everybody in the fake directory
is fictional, and `getpwnam` has never heard of them.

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
from s32p_test.groups import real_groups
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

#: Groups the runner is really in, which are the **only** names this world can
#: offer: everybody else in the directory below is invented, and the filter asks
#: the operating system. `()` on a host that gives them only the login group.
REAL = tuple(g for g in real_groups() if g != LOGIN_GROUP)
OFFERED = REAL[0] if REAL else None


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
    # Invented, and in the searched subtree: the directory holds them, the OS
    # does not, and the list must not offer them.
    group("zz-invented-alpha"),
    group("zz-invented-beta"),
    # A real directory holds names this system cannot make a share to. sssd on
    # a joined host really does answer with this one.
    group("domain users"),
    # …and the runner's own groups, which really are shareable.
    *(group(name) for name in REAL),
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


needs_a_group = pytest.mark.skipif(
    OFFERED is None, reason="the runner is in no group besides the login group"
)


@needs_a_group
def test_a_search_carries_no_credential_and_finds_what_was_typed(tmp_path, tls_pki):
    """The bind that opens a suggestion search is **anonymous** — an empty DN
    and an empty password.

    `admind` holds no directory credential (companion §8.5) and this route is
    not a reason to give it one. Seen on the wire, because from the outside an
    authenticated search and an anonymous one look identical.
    """
    assert OFFERED is not None
    with world(tmp_path, tls_pki) as w:
        found = _ask(w, OFFERED[:3])
        assert found.status_code == 200, found.text
        assert f"group:{OFFERED}" in _to(found), found.text

        binds = [r for r in _requests_to_ldap(w) if r["op"] == "bind"]
        searches = [r for r in _requests_to_ldap(w) if r["op"] == "search"]
        assert any(b["dn"] == "" and b["empty_password"] for b in binds), (
            "the suggestion search binds as nobody: " + repr(binds)
        )
        assert [s for s in searches if s.get("subtree")], "a subtree search was made"
        assert all(s["anonymous"] for s in searches if s.get("subtree")), (
            "and it was made on the anonymous connection, never the login's"
        )


@needs_a_group
def test_a_name_is_found_by_any_part_of_it(tmp_path, tls_pki):
    """Not only by how it starts.

    People look for the part of a name they remember, and that is rarely the
    beginning: `schmidt` is the name, `bschmidt` is the account. The wildcards
    sit on both sides of `{q}` in the operator's filter, which is also why the
    filter is theirs — a leading wildcard cannot use an index, and whether that
    trade is worth it is a fact about their directory.
    """
    assert OFFERED is not None
    middle = OFFERED[2:6]
    if len(middle) < 3:
        pytest.skip(f"{OFFERED!r} is too short to search the middle of")
    with world(tmp_path, tls_pki) as w:
        found = _ask(w, middle)
        assert found.status_code == 200, found.text
        assert f"group:{OFFERED}" in _to(found), found.text


def test_a_name_the_system_would_refuse_is_never_offered(tmp_path, tls_pki):
    """The list only offers what a share would be accepted for.

    The directory and the operating system are different sources and they
    disagree — an entry can sit in the searched subtree and have no account
    here. Offering such a name means offering a share that is refused the
    moment it is submitted, which is exactly what somebody who picked it did
    not do wrong. So the answer is filtered by the share routes' own
    resolution, and nothing else in this directory survives it.
    """
    with world(tmp_path, tls_pki) as w:
        # Invented groups, both of them matched by the search.
        invented = _ask(w, "zz-invented")
        assert invented.status_code == 200, invented.text
        assert _to(invented) == [], invented.text

        # Invented people, likewise — two entries match `mmu`.
        people = _ask(w, "mmu")
        assert people.status_code == 200, people.text
        assert _to(people) == [], people.text

        # `domain users` is in the directory and matches; it never reaches the
        # filter, because the space is outside the character set a recipient is
        # held to (`Recipient`'s own parser).
        assert _to(_ask(w, "dom")) == []

        # And the caller themselves: their entry is in the directory, the OS
        # knows them, and a bucket's owner cannot share it with themselves —
        # which is the confusing refusal this filtering removes from the list.
        assert f"user:{ME.pw_name}" not in _to(_ask(w, ME.pw_name[:4]))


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

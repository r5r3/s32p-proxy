"""`s32p-admind`: the bucket endpoints, against a real OpenBao directory.

`GET /v1/buckets` and `GET /v1/conflicts` answer for the **person** — the uid
authentication produced — whichever of their credentials signed (companion
§6.1). What is worth pinning end to end, on the backend the web UI runs on:

* the list is the person's: the same for every key of theirs, and without a
  retired access-key grant (§15 Q9) even for the key that grant names;
* `data_path` is disclosed to an owner only;
* a conflict names the bucket that kept the name, inside the same response;
* a key whose uid has no passwd entry is refused as `not_entitled`.
"""

from __future__ import annotations

import os
import pwd
import uuid

import pytest

from s32p_test.admind import AdmindHarness, send_signed
from s32p_test.directory import Bucket, Grant, OpenBaoDirectory, User, openbao_setup

pytestmark = pytest.mark.requires_openbao

KEY = "ADMINDBUCKETS1"
SECOND_KEY = "ADMINDBUCKETS2"
NOBODY_KEY = "ADMINDNOBODY1"
SECRET = "admind-buckets-secret"  # a test fixture, not a real secret

# An owner with no passwd entry, as in test_openbao.py: ownership is a number in
# a document, and the response reports it without a username.
OTHER_UID = 525252
# A uid no passwd database here has.
NOBODY_UID = 3_999_999_999


@pytest.fixture(scope="module")
def world(openbao_server, tmp_path_factory, tls_material):
    """An `admind` over a directory where the running user owns `data`, another
    uid shares two buckets with them — one under its own name, one under
    `data` — and a retired grant names the running user's first key."""
    cert, key = tls_material
    session = tmp_path_factory.mktemp("admind-buckets")
    creds = session / "openbao-creds"
    # A prefix of its own: the OpenBao server is shared with other modules.
    prefix = f"admind-b-{uuid.uuid4().hex[:8]}"
    openbao_setup(
        address=openbao_server.address,
        token=openbao_server.root_token,
        proxy_role_id_file=creds / "proxy-role-id",
        proxy_secret_id_file=creds / "proxy-secret-id",
        admin_role_id_file=creds / "admin-role-id",
        admin_secret_id_file=creds / "admin-secret-id",
        prefix=prefix,
    )
    directory = OpenBaoDirectory(
        address=openbao_server.address,
        role_id_file=creds / "admin-role-id",
        secret_id_file=creds / "admin-secret-id",
        prefix=prefix,
    )

    me = pwd.getpwuid(os.getuid())
    for access_key in (KEY, SECOND_KEY):
        directory.add_user(User(
            access_key=access_key,
            secret_key=SECRET,
            username=me.pw_name,
            uid=me.pw_uid,
            gid=me.pw_gid,
        ))
    directory.add_user(User(
        access_key=NOBODY_KEY,
        secret_key=SECRET,
        username="admind-nobody",
        uid=NOBODY_UID,
        gid=NOBODY_UID,
    ))

    buckets = session / "buckets"
    to_me = str(me.pw_uid)
    directory.add_bucket(Bucket(
        name="data",
        data_path=buckets / "mine",
        grants=(Grant("uid", to_me, "read_write"),),
        bucket_id="ab-mine",
        owner_uid=me.pw_uid,
    ))
    directory.add_bucket(Bucket(
        name="theirs",
        data_path=buckets / "theirs",
        grants=(Grant("uid", to_me, "read_only", share_as="from-them"),),
        bucket_id="ab-theirs",
        owner_uid=OTHER_UID,
    ))
    # Shared under a name the person already owns: hidden, and reported.
    directory.add_bucket(Bucket(
        name="clash",
        data_path=buckets / "clash",
        grants=(Grant("uid", to_me, "read_only", share_as="data"),),
        bucket_id="ab-clash",
        owner_uid=OTHER_UID,
    ))
    # Retired: reaches the first key on the S3 path, never the person.
    directory.add_bucket(Bucket(
        name="legacy",
        data_path=buckets / "legacy",
        grants=(Grant("ak", KEY, "read_only"),),
        bucket_id="ab-legacy",
    ))

    h = AdmindHarness(
        session_dir=session,
        cert=cert,
        key=key,
        openbao_address=openbao_server.address,
        openbao_prefix=prefix,
        role_id_file=creds / "admin-role-id",
        secret_id_file=creds / "admin-secret-id",
    )
    h.start()
    try:
        yield h, me, buckets
    finally:
        h.stop()


def _get(h: AdmindHarness, cert, path: str, access_key: str = KEY):
    return send_signed(h, cert, "GET", path, access_key=access_key, secret_key=SECRET)


def _expected(me, buckets) -> dict:
    """The whole response, as the web UI and the CLI will parse it."""
    my_uid_grant = {"kind": "grant", "principal": {"type": "uid", "uid": me.pw_uid}}
    return {
        "buckets": [
            {
                "bucket_id": "ab-mine",
                "name": "data",
                "access": "read_write",
                "owned": True,
                "owner": {"uid": me.pw_uid, "username": me.pw_name},
                "data_path": str(buckets / "mine"),
                "name_source": {"kind": "owner"},
            },
            {
                "bucket_id": "ab-theirs",
                "name": "from-them",
                "access": "read_only",
                "owned": False,
                "owner": {"uid": OTHER_UID},
                "name_source": my_uid_grant,
            },
        ],
        "conflicts": [
            {
                "bucket_id": "ab-clash",
                "name": "data",
                "kept_by": "ab-mine",
                "owner": {"uid": OTHER_UID},
                "name_source": my_uid_grant,
            },
        ],
    }


def test_the_bucket_list_is_the_persons(world, tls_material):
    """Exactly the person's buckets: `ab-legacy` is granted to the key that
    signed, and is still not in it. The owner sees the path; the recipient of a
    share does not."""
    h, me, buckets = world
    cert, _ = tls_material
    r = _get(h, cert, "/v1/buckets")
    assert r.status_code == 200, r.text
    assert r.json() == _expected(me, buckets)


def test_every_key_of_the_person_gets_the_same_list(world, tls_material):
    """Only the first key holds the retired grant, and the answer does not
    change with the key: the list belongs to the uid."""
    h, _, _ = world
    cert, _ = tls_material
    first = _get(h, cert, "/v1/buckets", access_key=KEY)
    second = _get(h, cert, "/v1/buckets", access_key=SECOND_KEY)
    assert first.status_code == second.status_code == 200
    assert first.json() == second.json()


def test_conflicts_are_the_same_list_on_their_own(world, tls_material):
    h, me, buckets = world
    cert, _ = tls_material
    r = _get(h, cert, "/v1/conflicts")
    assert r.status_code == 200, r.text
    assert r.json() == {"conflicts": _expected(me, buckets)["conflicts"]}


def test_a_key_whose_uid_has_no_passwd_entry_is_not_entitled(world, tls_material):
    """The key authenticates — the secret is right — but its uid is no person on
    this host. Refused, rather than answered with an empty list."""
    h, _, _ = world
    cert, _ = tls_material
    r = _get(h, cert, "/v1/buckets", access_key=NOBODY_KEY)
    assert (r.status_code, r.json()) == (403, {"error": "not_entitled"})
    assert f"status=403 uid={NOBODY_UID} access_key={NOBODY_KEY}" in h.log_tail(), h.log_tail()


def test_a_method_a_route_does_not_serve_answers_the_error_contract(world, tls_material):
    """Not axum's empty 405: every body on this service is a code."""
    h, _, _ = world
    cert, _ = tls_material
    r = send_signed(h, cert, "POST", "/v1/buckets", access_key=KEY, secret_key=SECRET, body=b"{}")
    assert (r.status_code, r.json()) == (404, {"error": "not_found"})

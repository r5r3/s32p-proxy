"""Phase 5.3: sharing through `s32p-admind`, seen from the recipient's key.

The whole chain: the owner logs in to `admind` and shares a bucket; `admind`
checks the recipient against NSS and the name against the recipient's own view,
writes the grant to OpenBao with check-and-set, and tells the proxy about the
person over the channel; the recipient's S3 key then lists the bucket — at
once, although the proxy caches for ten minutes. A withdrawal ends it the same
way. A group share is not told to the proxy (its members are not `admind`'s to
know), and says so: it answers with `sharing.group_propagation_secs` and is not
yet visible.

**Who is who.** The recipient has to be a person who could log in here, which
`admind` checks against NSS — so it is the running user, the one real account a
test host is sure to have. The owner therefore cannot be: sharing with oneself
is refused. So the owner is a static login-provider user with a uid of its own,
and the bucket is made theirs with `s32p-ctl bucket set-owner`, as an operator
hands over a bucket. Nothing here reads the bucket's data: its directory is the
running user's, and the §7.3 recheck at worker spawn would drop the rule for a
bucket owned by somebody else, as it should. What is under test is who is shown
the bucket, and when.
"""

from __future__ import annotations

import grp
import http.client
import json
import os
import pwd
import socket
import uuid
from pathlib import Path

import boto3
import pytest
import requests
import yaml
from botocore.client import Config

from s32p_test.admind import AdmindHarness, send_signed
from s32p_test.directory import Bucket, Grant, OpenBaoDirectory, User, openbao_setup
from s32p_test.groups import other_group
from s32p_test.proxy import ProxyHarness

pytestmark = pytest.mark.requires_openbao

ME = pwd.getpwuid(os.getuid())
LOGIN_GROUP = grp.getgrgid(ME.pw_gid).gr_name
OWNER_UID = 777_777
OWNER = "sharer"
PASSWORD = "correct horse battery staple"  # the static provider's, not a real secret
RECIPIENT_KEY = ("SHARERECIPIENT", "share-recipient-secret")  # a test fixture
BUCKET_ID = "bkt-owners"
BUCKET = "owners-data"
ALREADY = "already-mine"
GOING_ID = "bkt-going"
GOING = "going-away"
#: `sharing.group_propagation_secs`. Since 2026-09-24 it is the **fallback**
#: (web UI §12 Q13): where there is a proxy channel, `admind` asks the proxy
#: what its own caches cost and answers with that. This fixture has one, so
#: this number is deliberately *not* what the tests below expect — it is here
#: so that a figure the proxy happened to share would not pass by accident.
GROUP_DELAY = 77


class _UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, path: Path):
        super().__init__("localhost", timeout=30)
        self._unix_path = str(path)

    def connect(self):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._unix_path)
        self.sock = sock


def _proxy_says_within(sock: Path) -> int:
    """How long the proxy says a change it is not told about takes to arrive.

    Asked of the proxy rather than worked out here, because the point of
    §12 Q13 is that this figure has exactly one source.
    """
    conn = _UnixHTTPConnection(sock)
    try:
        conn.request("POST", "/v1/facts", headers={"content-type": "application/json"})
        response = conn.getresponse()
        assert response.status == 200
        return int(json.loads(response.read())["propagation_secs"])
    finally:
        conn.close()


def _drop_proxy_cache(sock: Path, uid: int) -> None:
    """What the proxy's cache expiring does, without waiting ten minutes."""
    conn = _UnixHTTPConnection(sock)
    try:
        conn.request(
            "POST",
            "/v1/invalidate",
            body=json.dumps({"uid": uid}).encode(),
            headers={"content-type": "application/json"},
        )
        assert conn.getresponse().status == 200
    finally:
        conn.close()


@pytest.fixture(scope="module")
def world(openbao_server, tmp_path_factory, tls_material, io_uring_required):
    cert, key = tls_material
    session_dir = tmp_path_factory.mktemp("admind-shares")
    creds = session_dir / "creds"
    prefix = f"admind-share-{uuid.uuid4().hex[:8]}"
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
    directory.add_user(
        User(
            access_key=RECIPIENT_KEY[0],
            secret_key=RECIPIENT_KEY[1],
            username=ME.pw_name,
            uid=ME.pw_uid,
            gid=ME.pw_gid,
        )
    )
    # The owner's bucket, with the owner's own grant, handed to them.
    directory.add_bucket(
        Bucket(
            name=BUCKET,
            data_path=session_dir / "buckets" / BUCKET,
            grants=(Grant("uid", str(OWNER_UID), "read_write"),),
            bucket_id=BUCKET_ID,
            owner_uid=OWNER_UID,
        )
    )
    # One the owner will unregister while it is shared.
    directory.add_bucket(
        Bucket(
            name=GOING,
            data_path=session_dir / "buckets" / GOING,
            grants=(Grant("uid", str(OWNER_UID), "read_write"),),
            bucket_id=GOING_ID,
            owner_uid=OWNER_UID,
        )
    )
    # One the recipient already sees, so a name of theirs is taken.
    directory.add_bucket(
        Bucket(
            name=ALREADY,
            data_path=session_dir / "buckets" / ALREADY,
            grants=(Grant("uid", str(ME.pw_uid), "read_only"),),
            bucket_id="bkt-already",
        )
    )

    proxy = ProxyHarness(
        session_dir=session_dir,
        channel_enabled=True,
        auth_config={
            "backend": "openbao",
            "openbao": {
                "address": openbao_server.address,
                "approle_mount": "approle",
                "role_id_file": str(creds / "proxy-role-id"),
                "secret_id_file": str(creds / "proxy-secret-id"),
                "kv_mount": "secret",
                "prefix": prefix,
            },
            # Long, so that "visible at once" can only be the channel's doing.
            "cache": {
                "enabled": True,
                "user_ttl_secs": 600,
                "buckets_ttl_secs": 600,
                "negative_ttl_secs": 600,
            },
        },
    )
    proxy.start()

    users = session_dir / "users.yaml"
    users.write_text(
        yaml.safe_dump(
            {
                "users": [
                    {
                        "username": OWNER,
                        "password": PASSWORD,
                        "uid": OWNER_UID,
                        "groups": [LOGIN_GROUP],
                    },
                    # The recipient logs in too, to name what is shared with them.
                    {
                        "username": ME.pw_name,
                        "password": PASSWORD,
                        "uid": ME.pw_uid,
                        "groups": [LOGIN_GROUP],
                    },
                ]
            }
        )
    )
    users.chmod(0o600)
    admind_dir = session_dir / "admind"
    admind_dir.mkdir()
    admind = AdmindHarness(
        session_dir=admind_dir,
        cert=cert,
        key=key,
        openbao_address=openbao_server.address,
        openbao_prefix=prefix,
        role_id_file=creds / "admin-role-id",
        secret_id_file=creds / "admin-secret-id",
        extra_config={
            "proxy_channel": {"socket": str(proxy.channel_socket)},
            "auth": {"required_group": LOGIN_GROUP, "static_users": str(users)},
            "sharing": {"group_propagation_secs": GROUP_DELAY},
        },
    )
    admind.start()
    try:
        r = requests.post(
            f"{admind.base_url}/v1/auth/login",
            json={"username": OWNER, "password": PASSWORD},
            verify=str(cert),
            timeout=30,
        )
        assert r.status_code == 200, r.text
        token = (r.json()["access_key"], r.json()["secret_key"])
        yield admind, cert, proxy, token
    finally:
        admind.stop()
        proxy.stop()


def _send(world, method: str, path: str, body: dict | None = None) -> requests.Response:
    admind, cert, _, token = world
    raw = b"" if body is None else json.dumps(body).encode()
    return send_signed(
        admind, cert, method, path, access_key=token[0], secret_key=token[1], body=raw
    )


def _recipient_sees(world) -> set[str]:
    _, _, proxy, _ = world
    s3 = boto3.client(
        "s3",
        endpoint_url=proxy.base_url,
        region_name=proxy.region,
        aws_access_key_id=RECIPIENT_KEY[0],
        aws_secret_access_key=RECIPIENT_KEY[1],
        config=Config(
            signature_version="s3v4",
            s3={"addressing_style": "path"},
            retries={"max_attempts": 1, "mode": "standard"},
        ),
    )
    return {b["Name"] for b in s3.list_buckets()["Buckets"]}


def test_a_share_to_a_person_reaches_their_key_at_once_and_so_does_its_withdrawal(
    world,
):
    # Warm the proxy's cache with the view before the share.
    assert BUCKET not in _recipient_sees(world)
    me = f"user:{ME.pw_name}"

    r = _send(
        world, "GET", f"/v1/buckets/{BUCKET_ID}/shares/check?to=user%3A{ME.pw_name}"
    )
    assert r.status_code == 200, r.text
    assert r.json() == {"name": BUCKET, "available": True}

    r = _send(
        world,
        "POST",
        f"/v1/buckets/{BUCKET_ID}/shares",
        {"to": me, "access": "read_only", "password": PASSWORD},
    )
    assert r.status_code == 201, r.text
    assert r.json()["share"]["to"] == me
    assert r.json()["visible_within_secs"] == 0, "the proxy confirmed it"
    assert BUCKET in _recipient_sees(world), "a ten-minute cache, and visible at once"

    r = _send(world, "GET", f"/v1/buckets/{BUCKET_ID}/shares")
    assert r.status_code == 200, r.text
    assert [s["to"] for s in r.json()["shares"]] == [me]

    r = _send(world, "DELETE", f"/v1/buckets/{BUCKET_ID}/shares/{me}")
    assert r.status_code == 200, r.text
    assert r.json() == {"to": me, "visible_within_secs": 0}
    assert BUCKET not in _recipient_sees(world), "withdrawn, and gone at once"


def test_a_name_the_recipient_uses_is_taken_and_another_is_suggested(world):
    me = f"user:{ME.pw_name}"
    r = _send(
        world,
        "GET",
        f"/v1/buckets/{BUCKET_ID}/shares/check?to=user%3A{ME.pw_name}&name={ALREADY}",
    )
    assert r.status_code == 200, r.text
    answer = r.json()
    # Which free name it suggests is drawn at random, so that the answer cannot
    # be read as "the ones below it are taken either" (phase 5.6).
    assert (answer["name"], answer["available"]) == (ALREADY, False), answer
    assert answer["suggestion"].startswith(f"{ALREADY}-"), answer

    r = _send(
        world,
        "POST",
        f"/v1/buckets/{BUCKET_ID}/shares",
        {"to": me, "access": "read_only", "share_as": ALREADY, "password": PASSWORD},
    )
    assert (r.status_code, r.json()) == (409, {"error": "share_name_taken"}), r.text
    assert ALREADY in _recipient_sees(world)


def test_a_group_share_says_how_long_it_takes_and_takes_that_long(world):
    group = other_group(LOGIN_GROUP)
    if group is None:
        pytest.skip("the running user is in no group besides the login group")
    _, _, proxy, _ = world
    # `<owner>-<bucket>`, not `<group>-<bucket>`: a group sees a share under
    # the name of whoever owns it, because "who gave me this" is the useful
    # half and the group's own name is the one thing its members already know
    # (companion §4.3, changed 2026-09-22).
    shown = f"{OWNER}-{BUCKET}"
    before = _recipient_sees(world)
    assert shown not in before

    r = _send(
        world,
        "POST",
        f"/v1/buckets/{BUCKET_ID}/shares",
        {"to": f"group:{group}", "access": "read_only", "password": PASSWORD},
    )
    assert r.status_code == 201, r.text
    assert r.json()["share"]["share_as"] == shown
    # The **proxy's** figure, not `sharing.group_propagation_secs` — which was
    # the same sum hand-copied, and is now what answers only where there is no
    # channel (§12 Q13).
    within = _proxy_says_within(proxy.channel_socket)
    assert within != GROUP_DELAY, "the fixture's fallback must not be the proxy's own figure"
    assert r.json()["visible_within_secs"] == within

    # Nobody told the proxy: the member's cached view stands until it expires.
    assert shown not in _recipient_sees(world)
    _drop_proxy_cache(proxy.channel_socket, ME.pw_uid)
    assert shown in _recipient_sees(world)

    r = _send(world, "DELETE", f"/v1/buckets/{BUCKET_ID}/shares/group:{group}")
    assert r.status_code == 200, r.text
    assert r.json()["visible_within_secs"] == within


def test_the_login_group_and_the_owner_themselves_are_no_recipients(world):
    for to in [f"group:{LOGIN_GROUP}", f"user:{OWNER}", "user:nobody-at-all-here"]:
        r = _send(
            world,
            "POST",
            f"/v1/buckets/{BUCKET_ID}/shares",
            {"to": to, "access": "read_only", "password": PASSWORD},
        )
        assert (r.status_code, r.json()) == (422, {"error": "invalid_recipient"}), (
            to,
            r.text,
        )


def test_unregistering_a_shared_bucket_ends_the_recipients_access_at_once(world):
    """Phase 5.3c: an unregistration takes other people's shares with it, so it
    is a revocation, and tells the proxy about each of them as a withdrawal
    does."""
    me = f"user:{ME.pw_name}"
    r = _send(
        world,
        "POST",
        f"/v1/buckets/{GOING_ID}/shares",
        {"to": me, "access": "read_only", "password": PASSWORD},
    )
    assert r.status_code == 201, r.text
    assert GOING in _recipient_sees(world)

    r = _send(world, "DELETE", f"/v1/buckets/{GOING_ID}", {"password": PASSWORD})
    assert r.status_code == 200, r.text
    # The recipient was told, and there was no group grant on it: in effect now.
    assert r.json()["ends_within_secs"] == 0, r.text
    assert GOING not in _recipient_sees(world), "a ten-minute cache, and gone at once"


def test_the_recipient_names_a_shared_bucket_their_own_way_at_once(world):
    """Phase 5.4: `PUT /v1/aliases/{id}` with the recipient's own portal token,
    through the check-and-set alias document in OpenBao; their key lists the
    bucket under the alias at once, and under the offered name again once it is
    removed."""
    admind, cert, _, _ = world
    me = f"user:{ME.pw_name}"
    r = _send(
        world,
        "POST",
        f"/v1/buckets/{BUCKET_ID}/shares",
        {"to": me, "access": "read_only", "password": PASSWORD},
    )
    assert r.status_code == 201, r.text
    assert BUCKET in _recipient_sees(world)

    r = requests.post(
        f"{admind.base_url}/v1/auth/login",
        json={"username": ME.pw_name, "password": PASSWORD},
        verify=str(cert),
        timeout=30,
    )
    assert r.status_code == 200, r.text
    recipient = (r.json()["access_key"], r.json()["secret_key"])

    def as_recipient(method: str, body: dict | None = None) -> requests.Response:
        raw = b"" if body is None else json.dumps(body).encode()
        return send_signed(
            admind,
            cert,
            method,
            f"/v1/aliases/{BUCKET_ID}",
            access_key=recipient[0],
            secret_key=recipient[1],
            body=raw,
        )

    # A name another of theirs has is refused; their own choice lands.
    r = as_recipient("PUT", {"name": ALREADY})
    assert (r.status_code, r.json()) == (409, {"error": "bucket_name_taken"}), r.text
    r = as_recipient("PUT", {"name": "from-the-sharer"})
    assert r.status_code == 200, r.text
    assert r.json() == {
        "bucket_id": BUCKET_ID,
        "name": "from-the-sharer",
        "visible_within_secs": 0,
    }
    seen = _recipient_sees(world)
    assert "from-the-sharer" in seen and BUCKET not in seen, seen

    r = as_recipient("DELETE")
    assert r.status_code == 200, r.text
    seen = _recipient_sees(world)
    assert BUCKET in seen and "from-the-sharer" not in seen, seen

    r = _send(world, "DELETE", f"/v1/buckets/{BUCKET_ID}/shares/{me}")
    assert r.status_code == 200, r.text

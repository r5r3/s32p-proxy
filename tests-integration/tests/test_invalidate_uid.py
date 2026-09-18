"""Phase 5.2: `admind` tells the proxy about a *person*, not only about a key.

A share made to someone or withdrawn from them changes what every key of theirs
sees, and no key's document. The key form of the channel's invalidation cannot
reach that: it drops the key's own entries and retires its workers, and a
person may hold several keys. So the channel takes a uid too, and the proxy
drops the resolved buckets of every key it knows to be that uid's and retires
every worker running as it.

What must be true is that a withdrawn share ends *at once*, on every key of the
person — the decision for phase 5 (a revoke must not wait out the cache). On the
OpenBao backend, with long TTLs, for the reason `test_disabled_key.py` gives: a
YAML directory is read once, and only a real write followed by a long-lived
cached answer makes "the proxy still holds the old answer" a fact of the test.
"""

from __future__ import annotations

import http.client
import json
import os
import pwd
import socket
import uuid
from pathlib import Path

import boto3
import pytest
from botocore.client import Config
from botocore.exceptions import ClientError

from s32p_test.directory import Bucket, Grant, OpenBaoDirectory, User, openbao_setup
from s32p_test.proxy import ProxyHarness

pytestmark = pytest.mark.requires_openbao

KEYS = {"PERSONKEYONE": "person-secret-one", "PERSONKEYTWO": "person-secret-two"}
BUCKET = "shared-with-me"
BUCKET_ID = "bkt-shared-with-me"
KEY = "hello.txt"
BODY = b"hello"
SOMEONE_ELSE = 424242


class _UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, path: Path, timeout: float = 30.0):
        super().__init__("localhost", timeout=timeout)
        self._unix_path = str(path)

    def connect(self):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._unix_path)
        self.sock = sock


def _invalidate(sock: Path, request: dict) -> tuple[int, dict]:
    conn = _UnixHTTPConnection(sock)
    try:
        conn.request(
            "POST",
            "/v1/invalidate",
            body=json.dumps(request).encode(),
            headers={"content-type": "application/json"},
        )
        resp = conn.getresponse()
        return resp.status, json.loads(resp.read())
    finally:
        conn.close()


def _s3(h: ProxyHarness, access_key: str):
    return boto3.client(
        "s3",
        endpoint_url=h.base_url,
        region_name=h.region,
        aws_access_key_id=access_key,
        aws_secret_access_key=KEYS[access_key],
        config=Config(
            signature_version="s3v4",
            s3={"addressing_style": "path"},
            retries={"max_attempts": 1, "mode": "standard"},
        ),
    )


def _listed(s3) -> set[str]:
    return {b["Name"] for b in s3.list_buckets()["Buckets"]}


@pytest.fixture(scope="module")
def world(openbao_server, tmp_path_factory, io_uring_required):
    session_dir = tmp_path_factory.mktemp("s32p-invalidate-uid")
    creds = session_dir / "creds"
    prefix = f"inv-uid-{uuid.uuid4().hex[:8]}"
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
    for access_key, secret in KEYS.items():
        directory.add_user(
            User(
                access_key=access_key,
                secret_key=secret,
                username=me.pw_name,
                uid=me.pw_uid,
                gid=me.pw_gid,
            )
        )
    data = session_dir / "buckets" / BUCKET
    # Somebody else's grant, so the bucket exists before it is shared to us;
    # unowned, so the worker's §7.3 recheck has no owner to compare.
    directory.add_bucket(
        Bucket(
            name=BUCKET,
            data_path=data,
            grants=(Grant("uid", str(SOMEONE_ELSE), "read_only"),),
            bucket_id=BUCKET_ID,
        )
    )
    (data / KEY).write_bytes(BODY)
    directory.share(BUCKET_ID, me.pw_uid)

    h = ProxyHarness(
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
            # Long enough that only an invalidation ends the old answer's life.
            "cache": {
                "enabled": True,
                "user_ttl_secs": 600,
                "buckets_ttl_secs": 600,
                "negative_ttl_secs": 600,
            },
        },
    )
    h.start()
    try:
        yield h, directory, me.pw_uid
    finally:
        h.stop()


def test_a_withdrawn_share_ends_at_once_on_every_key_of_the_person(world):
    h, directory, uid = world
    clients = {key: _s3(h, key) for key in KEYS}
    for s3 in clients.values():
        assert s3.get_object(Bucket=BUCKET, Key=KEY)["Body"].read() == BODY
        assert BUCKET in _listed(s3)

    directory.unshare(BUCKET_ID, uid)

    # Nothing has told the proxy, so both keys still hold the answer they read:
    # the window a revoke would otherwise stay open for, a whole TTL long.
    for s3 in clients.values():
        assert s3.get_object(Bucket=BUCKET, Key=KEY)["Body"].read() == BODY

    # The key form reaches one key only. The person's other key would keep the
    # bucket — why a share needs the uid form.
    status, answer = _invalidate(h.channel_socket, {"access_key": "PERSONKEYONE"})
    assert status == 200, answer
    assert BUCKET not in _listed(clients["PERSONKEYONE"])
    assert clients["PERSONKEYTWO"].get_object(Bucket=BUCKET, Key=KEY)["Body"].read() == BODY

    # The uid form: every key of the person, and the worker still running with
    # the old bucket set.
    status, answer = _invalidate(h.channel_socket, {"uid": uid})
    assert status == 200, answer
    assert answer["workers_retired"] >= 1, answer
    for key, s3 in clients.items():
        assert BUCKET not in _listed(s3), key
        with pytest.raises(ClientError) as gone:
            s3.get_object(Bucket=BUCKET, Key=KEY)
        assert gone.value.response["Error"]["Code"] in ("NoSuchBucket", "AccessDenied"), (
            key,
            gone.value.response,
        )

    # And the other direction: a new share reaches both keys at once too.
    directory.share(BUCKET_ID, uid)
    status, _ = _invalidate(h.channel_socket, {"uid": uid})
    assert status == 200
    for s3 in clients.values():
        assert s3.get_object(Bucket=BUCKET, Key=KEY)["Body"].read() == BODY


def test_an_invalidation_naming_both_or_neither_is_refused(world):
    h, _, uid = world
    for request in [{"access_key": "PERSONKEYONE", "uid": uid}, {}, {"group": "physics"}]:
        status, answer = _invalidate(h.channel_socket, request)
        assert status == 400, (request, answer)

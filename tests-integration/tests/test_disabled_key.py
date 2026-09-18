"""§10.9 control 3: a key with a `disabled_at` stamp serves nothing.

The deprovisioning sweep in `s32p-admind` sets that stamp when a document's
username stops resolving, or resolves to another uid, and an operator sets it by
hand with `s32p-ctl user disable`. It is a stamp rather than a deletion because
the two ambiguous cases — "alice was renamed" and "alice left and her uid was
reissued" — look identical from passwd, so the document has to survive for
somebody to look at, and the grace period needs a state to be spent in.

What must be true for any of that to matter is here: the **proxy** refuses a
request signed with a disabled key, before a worker, a bucket read or a routing
decision. The sweep is unit-tested against a fake resolver
(`deprovision.rs`); this is the other half.

On the OpenBao backend on purpose. `YamlDirectory` parses its file once and
never reads it again, so disabling a key there changes nothing the proxy could
see — the same trap phase 4.6 found in the invalidation test. Here the disable is
a real write, and the cache's long TTLs make "the proxy still holds the old
answer" a fact of the test rather than a race.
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

ACCESS_KEY = "DISABLEDKEY"
SECRET = "disabled-key-secret"  # a test fixture, not a real secret
BUCKET = "disabled-bucket"
KEY = "hello.txt"
BODY = b"hello"


class _UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, path: Path, timeout: float = 30.0):
        super().__init__("localhost", timeout=timeout)
        self._unix_path = str(path)

    def connect(self):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._unix_path)
        self.sock = sock


def _invalidate(sock: Path, access_key: str) -> int:
    """The call `admind` makes after any credential write, so a change takes
    effect now instead of at the end of the cache's TTL."""
    conn = _UnixHTTPConnection(sock)
    body = json.dumps({"access_key": access_key}).encode()
    try:
        conn.request(
            "POST", "/v1/invalidate", body=body, headers={"content-type": "application/json"}
        )
        resp = conn.getresponse()
        assert resp.status == 200, resp.read()
        return json.loads(resp.read())["workers_retired"]
    finally:
        conn.close()


def _s3(h: ProxyHarness):
    return boto3.client(
        "s3",
        endpoint_url=h.base_url,
        region_name=h.region,
        aws_access_key_id=ACCESS_KEY,
        aws_secret_access_key=SECRET,
        config=Config(
            signature_version="s3v4",
            s3={"addressing_style": "path"},
            retries={"max_attempts": 1, "mode": "standard"},
        ),
    )


@pytest.fixture(scope="module")
def world(openbao_server, tmp_path_factory, io_uring_required):
    session_dir = tmp_path_factory.mktemp("s32p-disabled-key")
    creds = session_dir / "creds"
    prefix = f"disabled-{uuid.uuid4().hex[:8]}"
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
    directory.add_user(
        User(
            access_key=ACCESS_KEY,
            secret_key=SECRET,
            username=me.pw_name,
            uid=me.pw_uid,
            gid=me.pw_gid,
        )
    )
    data = session_dir / "buckets" / BUCKET
    directory.add_bucket(
        Bucket(
            name=BUCKET,
            data_path=data,
            grants=(Grant("uid", str(me.pw_uid), "read_write"),),
            bucket_id=f"bkt-{BUCKET}",
        )
    )
    (data / KEY).write_bytes(BODY)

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
        yield h, directory
    finally:
        h.stop()


def test_a_disabled_key_serves_nothing_and_enabling_it_again_restores_it(world):
    h, directory = world
    s3 = _s3(h)
    assert s3.get_object(Bucket=BUCKET, Key=KEY)["Body"].read() == BODY

    directory.disable_user(ACCESS_KEY)

    # Nothing has told the proxy yet, so it still holds the answer it read —
    # which is the window `disabled_at` shares with every other credential
    # change, and the reason the channel exists.
    assert s3.get_object(Bucket=BUCKET, Key=KEY)["Body"].read() == BODY

    # The call `admind` makes after writing the stamp. It also retires the
    # worker that is running for the key.
    assert _invalidate(h.channel_socket, ACCESS_KEY) == 1

    with pytest.raises(ClientError) as refused:
        s3.get_object(Bucket=BUCKET, Key=KEY)
    assert refused.value.response["Error"]["Code"] == "AccessDenied", refused.value.response

    # Listing is refused too: the refusal is before any routing decision, not
    # per operation.
    with pytest.raises(ClientError) as listed:
        s3.list_buckets()
    assert listed.value.response["Error"]["Code"] == "AccessDenied", listed.value.response

    # And the whole point of a stamp rather than a deletion: an operator who
    # decides this was a rename, not a departure, can put it back. The key and
    # its secret were never touched, so the client needs no new credentials.
    directory.enable_user(ACCESS_KEY)
    _invalidate(h.channel_socket, ACCESS_KEY)
    assert s3.get_object(Bucket=BUCKET, Key=KEY)["Body"].read() == BODY

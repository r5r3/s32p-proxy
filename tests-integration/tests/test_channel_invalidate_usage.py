"""The channel's calls that are not browsing: invalidation and usage.

`admind` writes a credential and then tells the proxy to forget what it holds
for that key, so the change takes effect at once instead of waiting out the
cache's `user_ttl` — and so a worker still running with the old secret is
retired rather than serving it.

The proxy also counts what each key served. `admind` drains those counts over
the same socket and writes them as `last_used_at`; a poll reports what the last
one left behind.

The directory cache is switched on here with long TTLs, so "the proxy still
holds the old key" is a fact of the test rather than a race.
"""

from __future__ import annotations

import http.client
import json
import os
import pwd
import socket
import time
import uuid
from dataclasses import replace
from pathlib import Path

import boto3
import pytest
from botocore.client import Config
from botocore.exceptions import ClientError

from s32p_test.directory import (
    Bucket,
    Grant,
    OpenBaoDirectory,
    User,
    YamlDirectory,
    openbao_setup,
)
from s32p_test.proxy import ProxyHarness

ACCESS_KEY = "CHANNELKEY"
OLD_SECRET = "channel-secret-old"  # a test fixture, not a real secret
NEW_SECRET = "channel-secret-new"  # a test fixture, not a real secret
BUCKET = "channel-bucket"
KEY = "hello.txt"


class _UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, path: Path, timeout: float = 30.0):
        super().__init__("localhost", timeout=timeout)
        self._unix_path = str(path)

    def connect(self):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._unix_path)
        self.sock = sock


def _call(sock: Path, path: str, body=None):
    conn = _UnixHTTPConnection(sock)
    data = None if body is None else json.dumps(body).encode()
    try:
        conn.request("POST", path, body=data, headers={"content-type": "application/json"})
        resp = conn.getresponse()
        return resp.status, json.loads(resp.read())
    finally:
        conn.close()


def _invalidate(sock: Path, access_key: str):
    return _call(sock, "/v1/invalidate", {"access_key": access_key})


def _usage(sock: Path):
    return _call(sock, "/v1/usage")


def _facts(sock: Path):
    return _call(sock, "/v1/facts")


def _s3(h: ProxyHarness, secret: str):
    return boto3.client(
        "s3",
        endpoint_url=h.base_url,
        region_name=h.region,
        aws_access_key_id=ACCESS_KEY,
        aws_secret_access_key=secret,
        config=Config(
            signature_version="s3v4",
            s3={"addressing_style": "path"},
            retries={"max_attempts": 1, "mode": "standard"},
        ),
    )


@pytest.fixture(scope="module")
def harness(tmp_path_factory, io_uring_required):
    session_dir = tmp_path_factory.mktemp("s32p-channel")
    directory_path = session_dir / "directory.yaml"
    directory = YamlDirectory(directory_path)
    me = pwd.getpwuid(os.getuid())
    directory.add_user(
        User(
            access_key=ACCESS_KEY,
            secret_key=OLD_SECRET,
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
    (data / KEY).write_text("hello")

    h = ProxyHarness(
        session_dir=session_dir,
        channel_enabled=True,
        auth_config={
            "backend": "yaml",
            "yaml": {"path": str(directory_path)},
            # Long enough that only an invalidation can end the old key's life.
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
        yield h, directory_path
    finally:
        h.stop()


def _get(s3) -> bytes:
    return s3.get_object(Bucket=BUCKET, Key=KEY)["Body"].read()


def test_the_counts_report_what_a_key_served_and_a_poll_drains_them(harness):
    h, _ = harness
    s3 = _s3(h, OLD_SECRET)
    assert _get(s3) == b"hello"

    # Start from a known point: whatever earlier requests counted is drained.
    _usage(h.channel_socket)
    for _ in range(2):
        assert _get(s3) == b"hello"

    status, report = _usage(h.channel_socket)
    assert status == 200, report
    counted = {entry["access_key"]: entry for entry in report["keys"]}
    assert counted[ACCESS_KEY]["requests"] == 2, report
    assert abs(counted[ACCESS_KEY]["last_used_at"] - int(time.time())) < 60
    assert report["dropped"] == 0

    status, second = _usage(h.channel_socket)
    assert (status, second["keys"]) == (200, []), second


def test_an_invalidation_retires_the_running_worker_and_breaks_nothing(harness):
    """What the YAML backend can show: the call reaches the proxy, retires the
    worker running for that key, and leaves a key that is still valid working.

    It cannot show the *secret* half. `YamlDirectory` parses its file once into
    a map and never reads it again, so rewriting the file changes nothing the
    proxy would see, invalidation or not — that claim is proved against the
    OpenBao backend below, where a rotation is a real write.
    """
    h, _ = harness
    s3 = _s3(h, OLD_SECRET)
    assert _get(s3) == b"hello", "the key works to begin with"

    status, answer = _invalidate(h.channel_socket, ACCESS_KEY)
    assert (status, answer["workers_retired"]) == (200, 1), answer

    # A new worker is started for the next request: dropping what the proxy
    # holds must not cost a valid key its access.
    assert _get(s3) == b"hello"


@pytest.fixture(scope="module")
def openbao_harness(openbao_server, tmp_path_factory, io_uring_required):
    """The same proxy on the **OpenBao** backend, where rotating a secret is a
    write the proxy can see once it stops holding the old one."""
    session_dir = tmp_path_factory.mktemp("s32p-channel-openbao")
    creds = session_dir / "creds"
    prefix = f"channel-{uuid.uuid4().hex[:8]}"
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
    user = User(
        access_key=ACCESS_KEY,
        secret_key=OLD_SECRET,
        username=me.pw_name,
        uid=me.pw_uid,
        gid=me.pw_gid,
    )
    directory.add_user(user)
    data = session_dir / "buckets" / BUCKET
    directory.add_bucket(
        Bucket(
            name=BUCKET,
            data_path=data,
            grants=(Grant("uid", str(me.pw_uid), "read_write"),),
            bucket_id=f"bkt-{BUCKET}",
        )
    )
    (data / KEY).write_text("hello")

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
            # Long enough that only an invalidation can end the old key's life.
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
        yield h, directory, user
    finally:
        h.stop()


@pytest.mark.requires_openbao
def test_an_invalidated_key_takes_its_new_secret_at_once(openbao_harness):
    """§10.5's claim, end to end on the real backend: a rotated secret works at
    once rather than after `user_ttl`, and the old one stops."""
    h, directory, user = openbao_harness
    old = _s3(h, OLD_SECRET)
    assert _get(old) == b"hello", "the old secret works to begin with"

    # The rotation an operator or `admind` makes: the same key, a new secret.
    directory.add_user(replace(user, secret_key=NEW_SECRET))

    # Nothing has told the proxy, so it still holds the old key, and the worker
    # already running still carries the old secret.
    assert _get(old) == b"hello"
    with pytest.raises(ClientError) as refused:
        _get(_s3(h, NEW_SECRET))
    assert refused.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

    status, answer = _invalidate(h.channel_socket, ACCESS_KEY)
    assert (status, answer["workers_retired"]) == (200, 1), answer

    assert _get(_s3(h, NEW_SECRET)) == b"hello", "the new secret works right away"
    with pytest.raises(ClientError) as stale:
        _get(old)
    assert stale.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403


def test_a_malformed_or_unknown_channel_call_is_refused(harness):
    h, _ = harness
    status, error = _invalidate(h.channel_socket, "")
    assert (status, error["code"]) == (400, "bad_request"), error
    # A key or a person, never both (`{"uid": …}` alone is the person form, 5.2),
    # and nothing the channel does not know.
    for request in [{"access_key": "K", "uid": 7}, {"group": "physics"}]:
        status, error = _call(h.channel_socket, "/v1/invalidate", request)
        assert (status, error["code"]) == (400, "bad_request"), (request, error)
    status, error = _call(h.channel_socket, "/v1/nope", {})
    assert (status, error["code"]) == (404, "not_found"), error
    # Browsing is not configured on this proxy.
    status, error = _call(h.channel_socket, "/v1/browse/list", {"uid": os.getuid(), "root": "x"})
    assert (status, error["code"]) == (503, "unavailable"), error


def test_the_proxy_reports_the_facts_only_it_holds(harness):
    """What `admind` relays to the portal so those three are not configured a
    second time (web UI §12 Q13).

    The endpoint is the one the proxy cannot work out: `listen` is a bind
    address, so the answer is `server.public_endpoint` and nothing else. The
    harness sets it, because a proxy that reported its bind address would put
    `127.0.0.1:port` into somebody's client configuration.
    """
    h, _ = harness
    status, facts = _facts(h.channel_socket)
    assert status == 200, facts

    assert facts["region"] == h.region, facts
    assert facts["endpoint"] == h.base_url, facts

    # The sum of the three waits a change has to outlast. This harness sets a
    # 600 s bucket TTL on purpose, so the figure is visibly its own rather than
    # a default that would pass whatever the proxy did.
    assert facts["propagation_secs"] >= 600, facts


def test_a_proxy_that_was_never_told_its_address_leaves_the_field_out(tmp_path):
    """The ordinary state of a site that has not written
    `server.public_endpoint`: the region and the wait are still answered, and
    the endpoint is **absent** rather than guessed from `listen`."""
    session_dir = tmp_path / "quiet"
    session_dir.mkdir()
    directory_path = session_dir / "directory.yaml"
    YamlDirectory(directory_path)

    h = ProxyHarness(
        session_dir=session_dir,
        channel_enabled=True,
        public_endpoint=None,
        auth_config={"backend": "yaml", "yaml": {"path": str(directory_path)}},
    )
    h.start()
    try:
        status, facts = _facts(h.channel_socket)
        assert status == 200, facts
        assert "endpoint" not in facts, facts
        assert facts["region"] == h.region, facts
        assert facts["propagation_secs"] > 0, facts
    finally:
        h.stop()

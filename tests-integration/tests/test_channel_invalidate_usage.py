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
from pathlib import Path

import boto3
import pytest
import yaml
from botocore.client import Config
from botocore.exceptions import ClientError

from s32p_test.directory import Bucket, Grant, User, YamlDirectory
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


def _rotate(directory_path: Path, secret: str) -> None:
    """The secret `admind` would write, with everything else left alone."""
    doc = yaml.safe_load(directory_path.read_text())
    for user in doc["users"]:
        if user["access_key"] == ACCESS_KEY:
            user["secret_key"] = secret
    directory_path.write_text(yaml.safe_dump(doc, sort_keys=False))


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


def test_an_invalidated_key_takes_its_new_secret_at_once(harness):
    h, directory_path = harness
    assert _get(_s3(h, OLD_SECRET)) == b"hello", "the old secret works to begin with"

    _rotate(directory_path, NEW_SECRET)

    # Nothing told the proxy, so it still holds the old key, and the worker
    # already running still carries the old secret.
    assert _get(_s3(h, OLD_SECRET)) == b"hello"
    with pytest.raises(ClientError) as refused:
        _get(_s3(h, NEW_SECRET))
    assert refused.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

    status, answer = _invalidate(h.channel_socket, ACCESS_KEY)
    assert (status, answer["workers_retired"]) == (200, 1), answer

    assert _get(_s3(h, NEW_SECRET)) == b"hello", "the new secret works right away"
    with pytest.raises(ClientError) as stale:
        _get(_s3(h, OLD_SECRET))
    assert stale.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403


def test_a_malformed_or_unknown_channel_call_is_refused(harness):
    h, _ = harness
    status, error = _invalidate(h.channel_socket, "")
    assert (status, error["code"]) == (400, "bad_request"), error
    status, error = _call(h.channel_socket, "/v1/invalidate", {"uid": 7})
    assert (status, error["code"]) == (400, "bad_request"), error
    status, error = _call(h.channel_socket, "/v1/nope", {})
    assert (status, error["code"]) == (404, "not_found"), error
    # Browsing is not configured on this proxy.
    status, error = _call(h.channel_socket, "/v1/browse/list", {"uid": os.getuid(), "root": "x"})
    assert (status, error["code"]) == (503, "unavailable"), error

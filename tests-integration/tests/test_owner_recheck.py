"""§7.3: the ownership a registration proved is rechecked every time a worker
starts.

A registration proves that the caller owns a directory (`POST /v1/buckets`, one
`stat` by a process running as them). The bucket document then outlives the
filesystem state it described, so the check is repeated at every spawn — by
`restricted-exec`, on the very descriptor it builds each Landlock rule from, and
as the person, because the proxy must not `stat` a user's paths itself
(invariant 1).

What it defends against is **re-export**: the owner replaces their registered
directory with a symbolic link to somebody else's world-readable one. Landlock
would build its rule on the resolved target, and the worker — running as the
owner, who may read it anyway — would serve it over S3 to everyone the bucket is
shared with. The resolved target's `st_uid` is not the owner's, so the bucket
loses its rule.

Ownership here is *a number in a document*, so "the directory is no longer this
owner's" needs a uid that is not the one who owns it on disk, not a second real
account — the same reasoning conftest's name-resolution scenarios use. The
directories below all belong to the test runner; one bucket claims another uid
as its owner, and that is the one that must stop serving.

The granularity is the point: the bucket that fails is dropped, the others in the
same worker keep working. And it is *dropped*, not hidden — it stays listed,
because hiding it would mean the proxy stat'ing the path. `AccessDenied` is the
honest answer for a directory that is not what it was registered as.
"""

from __future__ import annotations

import os
import pwd
import re
import subprocess

import boto3
import pytest
from botocore.client import Config
from botocore.exceptions import ClientError

from s32p_test.directory import Bucket, Grant, User, YamlDirectory
from s32p_test.paths import restricted_exec_binary
from s32p_test.proxy import ProxyHarness

ACCESS_KEY = "OWNERCHECKKEY"
SECRET = "owner-check-secret"  # a test fixture, not a real secret
KEY = "hello.txt"
BODY = b"hello"

MINE = "own-ok"  # owned by the uid that owns the directory
STALE = "own-stale"  # owned, in the document, by a uid that does not
OPERATORS = "own-none"  # no owner at all, so nothing to recheck

ANSI = re.compile(r"\x1b\[[0-9;]*m")


def _skip_without_landlock() -> None:
    probe = subprocess.run(
        [str(restricted_exec_binary()), "--rox", "/", "--", "true"],
        capture_output=True,
        timeout=20,
    )
    if probe.returncode != 0:
        pytest.skip(f"Landlock is not enforced here: {probe.stdout!r}")


@pytest.fixture(scope="module")
def world(tmp_path_factory, io_uring_required):
    _skip_without_landlock()
    session_dir = tmp_path_factory.mktemp("s32p-owner-recheck")
    directory_path = session_dir / "directory.yaml"
    directory = YamlDirectory(directory_path)
    me = pwd.getpwuid(os.getuid())
    # A uid that is not the one owning the directories below. It needs no passwd
    # entry: §7.3 compares numbers.
    not_mine = me.pw_uid + 1
    directory.add_user(
        User(
            access_key=ACCESS_KEY,
            secret_key=SECRET,
            username=me.pw_name,
            uid=me.pw_uid,
            gid=me.pw_gid,
        )
    )
    for name, owner in ((MINE, me.pw_uid), (STALE, not_mine), (OPERATORS, None)):
        data = session_dir / "buckets" / name
        directory.add_bucket(
            Bucket(
                name=name,
                data_path=data,
                grants=(Grant("uid", str(me.pw_uid), "read_write"),),
                bucket_id=f"bkt-{name}",
                owner_uid=owner,
            )
        )
        (data / KEY).write_bytes(BODY)

    h = ProxyHarness(
        session_dir=session_dir,
        auth_config={"backend": "yaml", "yaml": {"path": str(directory_path)}},
    )
    h.start()
    try:
        yield h, not_mine
    finally:
        h.stop()


@pytest.fixture(scope="module")
def s3(world):
    h, _ = world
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


def test_a_bucket_whose_directory_is_its_owners_serves(s3):
    assert s3.get_object(Bucket=MINE, Key=KEY)["Body"].read() == BODY


def test_a_bucket_with_no_owner_is_not_rechecked(s3):
    """`owner_uid: None` is operator-created: nothing was ever proved about it
    this way, so there is nothing to repeat (§7.3)."""
    assert s3.get_object(Bucket=OPERATORS, Key=KEY)["Body"].read() == BODY


def test_a_directory_that_is_no_longer_its_owners_stops_serving(s3):
    """The rule is dropped, so the kernel refuses the read — and it is dropped
    for this bucket alone."""
    with pytest.raises(ClientError) as refused:
        s3.get_object(Bucket=STALE, Key=KEY)
    assert refused.value.response["Error"]["Code"] == "AccessDenied", refused.value.response
    with pytest.raises(ClientError) as listed:
        s3.list_objects_v2(Bucket=STALE)
    assert listed.value.response["Error"]["Code"] == "AccessDenied", listed.value.response

    # The other two buckets in the same worker are untouched: one directory
    # changing underneath must not cost the person the rest.
    assert s3.get_object(Bucket=MINE, Key=KEY)["Body"].read() == BODY
    assert s3.get_object(Bucket=OPERATORS, Key=KEY)["Body"].read() == BODY


def test_the_bucket_is_dropped_and_not_hidden(s3):
    """Hiding it would mean the proxy stat'ing a user's path, which invariant 1
    forbids. So it is still listed, and every access to it is refused — which is
    the honest answer for a directory that is not what it was registered as."""
    listed = {b["Name"] for b in s3.list_buckets()["Buckets"]}
    assert {MINE, STALE, OPERATORS} <= listed, listed


def test_the_launcher_says_which_path_it_dropped_and_why(world, s3):
    """An operator has to be able to tell this from a permission problem: the
    line names the path, the uid the document requires and the uid the directory
    actually has."""
    h, not_mine = world
    # A request that has certainly started a worker for this key.
    s3.get_object(Bucket=MINE, Key=KEY)
    log = ANSI.sub("", h.log_path.read_text(errors="replace"))
    dropped = [line for line in log.splitlines() if "dropping it from the ruleset" in line]
    assert dropped, log[-4000:]
    assert any(STALE in line and f"required_uid={not_mine}" in line for line in dropped), dropped

"""A key's scope on the S3 path (companion §10.1).

A scope is an allow-list of bucket ids on one key. It is applied after
resolution, so it narrows what the key sees and never changes a name — and
because the narrowed set is what reaches staging, the key's worker is
Landlock-confined to it: a bucket outside the scope is not reachable through
that key at all, while the person's other keys still reach it.

YAML backend, with the scope written into the directory file as an operator or
`admind` would store it. The OpenBao backend's copy of the check is in
`test_openbao.py`, and setting a scope through `admind` in
`test_admind_credentials.py`.
"""

from __future__ import annotations

import os
import pwd

import boto3
import pytest
import yaml
from botocore.client import Config
from botocore.exceptions import ClientError

from s32p_test.directory import Bucket, Grant, User, YamlDirectory
from s32p_test.proxy import ProxyHarness

FULL = ("SCOPEFULLKEY", "scope-full-secret")  # a test fixture, not a real secret
SCOPED = ("SCOPEDKEY", "scoped-secret")  # a test fixture, not a real secret
INSIDE = "scope-inside"
OUTSIDE = "scope-outside"


@pytest.fixture(scope="module")
def harness(tmp_path_factory):
    """Two keys of the running user, both granted two buckets through the uid;
    `SCOPED` is scoped to one of them."""
    session_dir = tmp_path_factory.mktemp("s32p-scope")
    me = pwd.getpwuid(os.getuid())
    h = ProxyHarness(session_dir=session_dir)
    for access_key, secret_key in (FULL, SCOPED):
        h.directory.add_user(User(
            access_key=access_key, secret_key=secret_key, username=me.pw_name,
            uid=me.pw_uid, gid=me.pw_gid,
        ))
    for name in (INSIDE, OUTSIDE):
        data = session_dir / "buckets" / name
        h.directory.add_bucket(Bucket(
            name=name,
            data_path=data,
            grants=(Grant("uid", str(me.pw_uid), "read_write"),),
            bucket_id=f"bkt-{name}",
        ))
        (data / "hello.txt").write_text(name)

    doc = yaml.safe_load(h.directory_path.read_text())
    for user in doc["users"]:
        if user["access_key"] == SCOPED[0]:
            user["scope"] = [f"bkt-{INSIDE}"]
    h.directory_path.write_text(yaml.safe_dump(doc, sort_keys=False))

    h.start()
    try:
        yield h
    finally:
        h.stop()


def _s3(h: ProxyHarness, creds: tuple[str, str]):
    return boto3.client(
        "s3",
        endpoint_url=h.base_url,
        region_name=h.region,
        aws_access_key_id=creds[0],
        aws_secret_access_key=creds[1],
        config=Config(
            signature_version="s3v4",
            s3={"addressing_style": "path"},
            retries={"max_attempts": 1, "mode": "standard"},
        ),
    )


def _listed(s3) -> set[str]:
    return {b["Name"] for b in s3.list_buckets()["Buckets"]}


def test_a_scoped_key_lists_only_its_scope(harness):
    assert _listed(_s3(harness, FULL)) == {INSIDE, OUTSIDE}
    assert _listed(_s3(harness, SCOPED)) == {INSIDE}


def test_a_scoped_key_reaches_its_scope_and_nothing_else(harness):
    s3 = _s3(harness, SCOPED)
    assert s3.get_object(Bucket=INSIDE, Key="hello.txt")["Body"].read() == INSIDE.encode()
    s3.put_object(Bucket=INSIDE, Key="written.txt", Body=b"inside")

    with pytest.raises(ClientError) as read:
        s3.get_object(Bucket=OUTSIDE, Key="hello.txt")
    assert read.value.response["Error"]["Code"] in ("NoSuchBucket", "AccessDenied"), read.value
    with pytest.raises(ClientError):
        s3.put_object(Bucket=OUTSIDE, Key="written.txt", Body=b"outside")
    assert not (harness.session_dir / "buckets" / OUTSIDE / "written.txt").exists()

    # The same person's unscoped key, with a worker of its own, still reaches it.
    full = _s3(harness, FULL)
    assert full.get_object(Bucket=OUTSIDE, Key="hello.txt")["Body"].read() == OUTSIDE.encode()


def test_re_adding_a_yaml_key_keeps_its_scope_date_and_kind(tmp_path):
    """`s32p-ctl user add` over a key already in a YAML directory keeps what it
    keeps of an OpenBao one: re-adding a scoped key must not widen it, nor a
    service credential hand it to the person under its uid."""
    d = YamlDirectory(tmp_path / "directory.yaml")

    def add(*flags: str, secret: str) -> None:
        # uid and gid given, so no passwd entry is needed.
        d._run(
            "user", "add", *flags,
            "--access-key", "YAMLKEY", "--secret-key", secret,
            "--username", "webui", "--uid", "424242", "--gid", "424242",
        )

    add("--service", secret="one")
    doc = yaml.safe_load(d.path.read_text())
    doc["users"][0].update(scope=[INSIDE], created_at=1_600_000_000)
    d.path.write_text(yaml.safe_dump(doc))

    add(secret="two")
    [again] = yaml.safe_load(d.path.read_text())["users"]
    assert again["secret_key"] == "two", again
    assert again["scope"] == [INSIDE] and again["kind"] == "service", again
    assert again["created_at"] == 1_600_000_000 and again["rotated_at"] > 1_600_000_000, again

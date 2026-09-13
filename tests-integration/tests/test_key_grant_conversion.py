"""`s32p-ctl convert-key-grants`, and the other places retired grants show up.

A grant to an access key reaches that one key; a grant to a uid reaches every
key of the person (companion §15 Q9). Conversion has to keep what each grant
gives — access, share name, age — and, on OpenBao, move the bucket from the
access-key index to the uid index, or the converted grant is stored and never
found.
"""

from __future__ import annotations

import os
import pwd
import subprocess
import uuid

import pytest
import yaml

from s32p_test.admind import AdmindHarness, send_signed
from s32p_test.directory import (
    Bucket,
    Grant,
    OpenBaoDirectory,
    User,
    YamlDirectory,
    openbao_setup,
)
from s32p_test.paths import s32p_ctl_binary

# YAML only: a number in a document, never resolved against passwd.
UID = 424242
KEY = "KEYGRANT1"
SECOND_KEY = "KEYGRANT2"
GHOST = "NOBODYHOLDSTHIS"
SECRET = "key-grant-secret"  # a test fixture, not a real secret


@pytest.fixture
def yaml_dir(tmp_path) -> YamlDirectory:
    """Two keys of one person. `kg-legacy` is granted to the first key only,
    `kg-both` to the person and (with more access) to the first key, and
    `kg-orphan` to the person and to a key nobody holds."""
    d = YamlDirectory(tmp_path / "directory.yaml")
    for access_key in (KEY, SECOND_KEY):
        d.add_user(User(
            access_key=access_key, secret_key=SECRET, username="keygrant", uid=UID, gid=UID
        ))
    d.add_bucket(Bucket(
        name="legacy",
        data_path=tmp_path / "legacy",
        grants=(Grant("ak", KEY, "read_write", share_as="legacy-name"),),
        bucket_id="kg-legacy",
    ))
    d.add_bucket(Bucket(
        name="both",
        data_path=tmp_path / "both",
        grants=(Grant("uid", str(UID), "read_only"), Grant("ak", KEY, "read_write")),
        bucket_id="kg-both",
    ))
    d.add_bucket(Bucket(
        name="orphan",
        data_path=tmp_path / "orphan",
        grants=(Grant("uid", str(UID), "read_only"), Grant("ak", GHOST, "read_only")),
        bucket_id="kg-orphan",
    ))
    return d


def _acl(d: YamlDirectory, bucket_id: str) -> list[dict]:
    doc = yaml.safe_load(d.path.read_text())
    return next(b["acl"] for b in doc["buckets"] if b["id"] == bucket_id)


def test_a_report_changes_nothing_and_exits_2(yaml_dir):
    before = yaml_dir.path.read_bytes()
    rc, out = yaml_dir.convert_key_grants()
    assert rc == 2, out
    assert f"would convert ak:{KEY} -> uid:{UID} on kg-legacy (legacy)" in out
    assert f"would remove ak:{GHOST} on kg-orphan (orphan): no user holds this key" in out
    assert "3 access-key grant(s)" in out
    assert yaml_dir.path.read_bytes() == before


def test_the_report_names_the_other_keys_a_conversion_reaches(yaml_dir):
    """A conversion widens a grant from one key to the person. Whoever relied on
    that key being confined has to see which keys gain the bucket."""
    _, out = yaml_dir.convert_key_grants()
    assert (
        f"would convert ak:{KEY} -> uid:{UID} on kg-both (both), merged with that uid's "
        f"existing grant; now also reaches key(s) {SECOND_KEY}"
    ) in out


def test_conversion_keeps_access_name_and_age(yaml_dir):
    """Age is what keeps a bucket's claim on a contested name, so a conversion
    that re-dated a grant could hand the name to another bucket."""
    legacy_before = _acl(yaml_dir, "kg-legacy")
    both_before = {e["principal"]["type"]: e for e in _acl(yaml_dir, "kg-both")}

    rc, out = yaml_dir.convert_key_grants(write=True)
    assert rc == 0, out

    assert _acl(yaml_dir, "kg-legacy") == [
        {**legacy_before[0], "principal": {"type": "uid", "uid": UID}}
    ]

    [both] = _acl(yaml_dir, "kg-both")
    assert both["principal"] == {"type": "uid", "uid": UID}
    assert both["access"] == "read_write", "the higher of the two grants"
    assert both["created_at"] == min(
        both_before["uid"]["created_at"], both_before["access_key"]["created_at"]
    )

    assert [e["principal"] for e in _acl(yaml_dir, "kg-orphan")] == [
        {"type": "uid", "uid": UID}
    ]

    # And nothing is left to convert.
    rc, out = yaml_dir.convert_key_grants()
    assert rc == 0, out
    assert "no access-key grants" in out


def test_the_report_names_a_name_that_moves_to_another_bucket(yaml_dir, tmp_path):
    """A converted grant keeps its age, so on a key that never held it, it can
    take a name another bucket holds — and an S3 client of that key would then
    read and write the other bucket under the name it has always used."""
    yaml_dir.add_bucket(Bucket(
        name="data",
        data_path=tmp_path / "data",
        grants=(Grant("uid", str(UID), "read_only"),),
        bucket_id="kg-data",
    ))
    yaml_dir.add_bucket(Bucket(
        name="taker",
        data_path=tmp_path / "taker",
        grants=(Grant("ak", KEY, "read_only", share_as="data"),),
        bucket_id="kg-taker",
    ))
    # By hand, because `bucket add` stamps both grants in the same second: the
    # grant to the key is the older claim on `data`.
    doc = yaml.safe_load(yaml_dir.path.read_text())
    ages = {"kg-data": 500, "kg-taker": 100}
    for b in doc["buckets"]:
        if b["id"] in ages:
            b["acl"][0]["created_at"] = ages[b["id"]]
    yaml_dir.path.write_text(yaml.safe_dump(doc))

    # Only the second key: the first already sees `kg-taker` as `data`, and the
    # synthetic uid has no passwd entry, so there is no admin API view.
    rc, out = yaml_dir.convert_key_grants()
    assert rc == 2, out
    assert (
        f'uid:{UID} (key {SECOND_KEY}): "data" would name kg-taker instead of kg-data, '
        "which would be hidden as a conflict"
    ) in out, out

    rc, out = yaml_dir.convert_key_grants(write=True)
    assert rc == 0, out
    assert (
        f'uid:{UID} (key {SECOND_KEY}): "data" now names kg-taker instead of kg-data, '
        "which is now hidden as a conflict"
    ) in out, out


def test_a_bucket_left_without_grants_is_reported(yaml_dir, tmp_path):
    """A bucket whose only grant names a key nobody holds is written with an
    empty ACL, which `bucket add` and `acl-set` refuse: the operator has to see
    that, not find it later."""
    yaml_dir.add_bucket(Bucket(
        name="dead",
        data_path=tmp_path / "dead",
        grants=(Grant("ak", GHOST, "read_only"),),
        bucket_id="kg-dead",
    ))

    _, out = yaml_dir.convert_key_grants()
    assert "would leave kg-dead (dead) with no grants" in out, out
    assert "kg-orphan (orphan) with no grants" not in out, "it keeps its uid grant"

    rc, out = yaml_dir.convert_key_grants(write=True)
    assert rc == 0, out
    assert "left kg-dead (dead) with no grants" in out, out
    assert _acl(yaml_dir, "kg-dead") == []


@pytest.mark.skipif(os.geteuid() == 0, reason="root writes a read-only file anyway")
def test_a_failed_write_claims_no_conversion(yaml_dir):
    """The lines are printed once the change is saved: an operator reading
    `converted` has to be able to rely on it."""
    before = yaml_dir.path.read_bytes()
    yaml_dir.path.chmod(0o400)
    try:
        result = subprocess.run(
            [str(s32p_ctl_binary()), *yaml_dir._backend_args(), "convert-key-grants", "--write"],
            capture_output=True,
            text=True,
            check=False,
        )
    finally:
        yaml_dir.path.chmod(0o600)

    assert result.returncode not in (0, 2), result.stdout
    assert "converted" not in result.stdout, result.stdout
    assert "removed" not in result.stdout, result.stdout
    assert yaml_dir.path.read_bytes() == before


def test_writing_a_grant_to_an_access_key_warns(yaml_dir):
    """Warned, not refused: directories in use hold these grants."""
    warned = yaml_dir._run(
        "bucket", "acl-set", "--bucket-id", "kg-legacy", "--grant", f"ak:{KEY}:read_only"
    )
    assert "retired" in warned.stderr and KEY in warned.stderr, warned.stderr

    quiet = yaml_dir._run(
        "bucket", "acl-set", "--bucket-id", "kg-legacy", "--grant", f"uid:{UID}:read_only"
    )
    assert "retired" not in quiet.stderr, quiet.stderr


def test_the_health_checks_say_how_many_remain(yaml_dir):
    """`reindex-names` and `user verify` are where an operator looks. They
    mention remaining grants without failing over them: the grants still
    work."""
    note = "3 access-key grant(s) remain on 3 bucket(s)"

    rc, out = yaml_dir.reindex_names()
    assert rc == 0, out
    assert note in out

    # Exits 2 on its own finding — the synthetic uid has no passwd entry — which
    # is not what this test is about.
    verify = subprocess.run(
        [str(s32p_ctl_binary()), *yaml_dir._backend_args(), "user", "verify"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert note in verify.stderr, verify.stderr

    yaml_dir.convert_key_grants(write=True)
    _, out = yaml_dir.reindex_names()
    assert "access-key grant" not in out, out


@pytest.mark.requires_openbao
def test_a_converted_grant_is_found_through_the_uid_index(
    openbao_server, tmp_path_factory, tls_material
):
    """OpenBao finds a grant through an index, not by reading every bucket.
    The person's view reads only the uid index, so it shows a converted grant
    only if the conversion moved the bucket there — and asked with the second
    key, which never held the grant.

    `kg-both` is also renamed for that key and for the admin API: the first
    key's named grant merges into the person's unnamed one. The report has to
    say so, with the views read from OpenBao and passwd."""
    cert, key = tls_material
    session = tmp_path_factory.mktemp("key-grant-conversion")
    creds = session / "openbao-creds"
    prefix = f"kg-{uuid.uuid4().hex[:8]}"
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
    directory.add_bucket(Bucket(
        name="legacy",
        data_path=session / "legacy",
        grants=(Grant("ak", KEY, "read_write", share_as="legacy-name"),),
        bucket_id="kg-legacy",
    ))
    directory.add_bucket(Bucket(
        name="both",
        data_path=session / "both",
        grants=(
            Grant("uid", str(me.pw_uid), "read_only"),
            Grant("ak", KEY, "read_write", share_as="key-name"),
        ),
        bucket_id="kg-both",
    ))
    rename = f'uid:{me.pw_uid} (key {SECOND_KEY}, admin API): kg-both {{}} "key-name" instead of "both"'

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
        def seen_by_second_key() -> dict[str, tuple[str, str]]:
            r = send_signed(h, cert, "GET", "/v1/buckets", access_key=SECOND_KEY, secret_key=SECRET)
            assert r.status_code == 200, r.text
            return {b["bucket_id"]: (b["name"], b["access"]) for b in r.json()["buckets"]}

        assert seen_by_second_key() == {"kg-both": ("both", "read_only")}

        rc, out = directory.convert_key_grants()
        assert rc == 2, out
        assert rename.format("would be") in out, out
        assert seen_by_second_key() == {"kg-both": ("both", "read_only")}, "a report writes nothing"

        rc, out = directory.convert_key_grants(write=True)
        assert rc == 0, out
        assert rename.format("is now") in out, out
        assert seen_by_second_key() == {
            "kg-both": ("key-name", "read_write"),
            "kg-legacy": ("legacy-name", "read_write"),
        }
    finally:
        h.stop()

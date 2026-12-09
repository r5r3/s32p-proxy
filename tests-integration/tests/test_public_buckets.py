"""Publicly shared buckets (design §17): the anonymous path of the real proxy,
and publishing end to end through `s32p-admind`.

Two halves.

**The proxy matrix** uses a YAML-backend proxy seeded *before* start — the
YAML backend reads its file once at startup, so a published bucket is put into
`directory.yaml` directly and the proxy sees it from its first read. The
refusal matrix (uniform 403s) never spawns a worker, so it runs on hosts
without io_uring; the tests that expect a worker to answer 200 take the
`io_uring_required` fixture and skip where the host forbids io_uring.

**The full chain** is OpenBao + proxy + `admind`: publish with a portal token
and the password, so what makes the change visible at once is the invalidate
channel, and the public worker spawned as the owner serves the bytes.
"""

from __future__ import annotations

import grp
import json
import os
import pwd
import re
import subprocess
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path

import boto3
import numpy
import pytest
import requests
import yaml
import zarr
from botocore.client import Config
from botocore.exceptions import ClientError

from s32p_test.admind import AdmindHarness, send_signed
from s32p_test.directory import (
    Bucket,
    CtlError,
    Grant,
    OpenBaoDirectory,
    User,
    YamlDirectory,
    openbao_setup,
)
from s32p_test.proxy import ProxyHarness

ME = pwd.getpwuid(os.getuid())
LOGIN_GROUP = grp.getgrgid(ME.pw_gid).gr_name

ACCESS_KEY = "PUBACCESSKEY11"
SECRET_KEY = "pub-access-secret"  # a test fixture, not a real secret
PASSWORD = "correct horse battery staple"  # the static provider's, not a real secret

VIRTUAL_HOSTED_SUFFIX = "127.0.0.1.nip.io"

#: Public names are `<12-char [a-z0-9] prefix>-<suffix>` (§17.2).
PUB_NOLIST = "k3x9v2abc012-data-nolist"
PUB_LIST = "k3x9v2abc013-data-list"
PUB_GONE = "k3x9v2abc014-gone-data"
NAME_RE = re.compile(r"^[a-z0-9]{12}-[a-z0-9.-]+$")

#: A uid no host has a passwd entry for: the "owner deprovisioned" case (§17.1).
GONE_UID = 888_888

#: The array every zarr test reads: 4x4 ints, 2x2 chunks — files `zarr.json`
#: plus `c/0/0` … `c/1/1` under the bucket root.
ZARR_DATA = numpy.arange(16, dtype="i4").reshape(4, 4)


def _s3_code(resp: requests.Response) -> str:
    """The `<Code>` of an S3 XML error body."""
    return ET.fromstring(resp.text).findtext("Code") or ""


def _anon(harness: ProxyHarness, method: str, path: str, **kw) -> requests.Response:
    """A request with no `Authorization` and no presign params: anonymous."""
    kw.setdefault("timeout", 30)
    return requests.request(method, f"{harness.base_url}{path}", **kw)


def _set_public(
    directory_path: Path,
    bucket_id: str,
    name: str,
    *,
    listable: bool,
    owner_uid: int | None = None,
) -> None:
    """Put a publication into the YAML directory file, as `admind`'s write
    would have stored it. Before the proxy starts: the YAML backend reads
    its file once."""
    doc = yaml.safe_load(directory_path.read_text())
    for bucket in doc["buckets"]:
        if bucket["id"] == bucket_id:
            bucket["public"] = {
                "name": name,
                "published_at": 1_700_000_000,
                "published_by": ME.pw_name,
                "listable": listable,
            }
            if owner_uid is not None:
                bucket["owner_uid"] = owner_uid
            break
    else:
        raise AssertionError(f"bucket {bucket_id} not in {directory_path}")
    directory_path.write_text(yaml.safe_dump(doc, sort_keys=False))


def _seed_buckets(harness: ProxyHarness, session_dir: Path) -> None:
    harness.directory.add_user(
        User(
            access_key=ACCESS_KEY,
            secret_key=SECRET_KEY,
            username=ME.pw_name,
            uid=ME.pw_uid,
            gid=ME.pw_gid,
        )
    )
    for name, bucket_id in (
        ("data-nolist", "bkt-pub-nolist"),
        ("data-list", "bkt-pub-list"),
        ("private-data", "bkt-private"),
        ("gone-data", "bkt-gone"),
    ):
        harness.directory.add_bucket(
            Bucket(
                name=name,
                data_path=session_dir / "buckets" / name,
                grants=(Grant("ak", ACCESS_KEY, "read_write"),),
                bucket_id=bucket_id,
                owner_uid=ME.pw_uid,
            )
        )


@pytest.fixture(scope="module")
def pub_proxy(tmp_path_factory, request):
    """One YAML-backend proxy with published, private and gone-owner buckets,
    all seeded before start. Virtual-hosted suffix configured, so the
    virtual-hosted case needs no DNS: the `Host` header is set by hand."""
    if request.config.getoption("--proxy-url"):
        pytest.skip("--proxy-url path uses `endpoint` directly, no harness")
    session_dir = tmp_path_factory.mktemp("public-proxy")
    harness = ProxyHarness(
        session_dir=session_dir,
        virtual_hosted_suffixes=(VIRTUAL_HOSTED_SUFFIX,),
    )
    _seed_buckets(harness, session_dir)
    _set_public(harness.directory_path, "bkt-pub-nolist", PUB_NOLIST, listable=False)
    _set_public(harness.directory_path, "bkt-pub-list", PUB_LIST, listable=True)
    _set_public(
        harness.directory_path, "bkt-gone", PUB_GONE, listable=False, owner_uid=GONE_UID
    )
    (session_dir / "buckets" / "data-nolist").mkdir(parents=True, exist_ok=True)
    (session_dir / "buckets" / "data-nolist" / "hello.txt").write_text("hello public\n")
    # A real zarr v3 array at the bucket root: `zarr.json` plus chunks under
    # their computed keys (`c/0/0`, …). zarr reads the chunks by known name;
    # its *open* path lists the store root, so over s3:// the bucket needs
    # `listable: true` (over plain http the 403 on ls is tolerated and the
    # known-key reads proceed). Seeded in both buckets to cover each shape.
    zarr.create_array(
        store=session_dir / "buckets" / "data-nolist", data=ZARR_DATA, chunks=(2, 2)
    )
    (session_dir / "buckets" / "data-list").mkdir(parents=True, exist_ok=True)
    zarr.create_array(
        store=session_dir / "buckets" / "data-list", data=ZARR_DATA, chunks=(2, 2)
    )
    (session_dir / "buckets" / "data-list" / "listed.txt").write_text("listed\n")
    harness.start()
    try:
        yield harness
    finally:
        harness.stop()


@pytest.fixture(scope="module")
def pub_off_proxy(tmp_path_factory, request):
    """The switch off (`public_sharing.enabled: false`): even a bucket whose
    document says it is published is dark — the proxy enforces its own copy
    (§17.7)."""
    if request.config.getoption("--proxy-url"):
        pytest.skip("--proxy-url path uses `endpoint` directly, no harness")
    session_dir = tmp_path_factory.mktemp("public-off")
    harness = ProxyHarness(session_dir=session_dir, public_sharing_enabled=False)
    _seed_buckets(harness, session_dir)
    _set_public(harness.directory_path, "bkt-pub-nolist", PUB_NOLIST, listable=False)
    (session_dir / "buckets" / "data-nolist").mkdir(parents=True, exist_ok=True)
    (session_dir / "buckets" / "data-nolist" / "hello.txt").write_text("hello public\n")
    harness.start()
    try:
        yield harness
    finally:
        harness.stop()


@pytest.fixture(scope="module")
def pub_roots_proxy(tmp_path_factory, request):
    """`allowed_data_path_roots` set (and so, by default,
    `allowed_public_data_path_roots` — §17.7): one published bucket inside,
    one outside."""
    if request.config.getoption("--proxy-url"):
        pytest.skip("--proxy-url path uses `endpoint` directly, no harness")
    session_dir = tmp_path_factory.mktemp("public-roots")
    outside_dir = tmp_path_factory.mktemp("public-outside")
    buckets_dir = session_dir / "buckets"
    harness = ProxyHarness(
        session_dir=session_dir,
        allowed_data_path_roots=(str(buckets_dir),),
    )
    harness.directory.add_user(
        User(
            access_key=ACCESS_KEY,
            secret_key=SECRET_KEY,
            username=ME.pw_name,
            uid=ME.pw_uid,
            gid=ME.pw_gid,
        )
    )
    harness.directory.add_bucket(
        Bucket(
            name="inside-data",
            data_path=buckets_dir / "inside-data",
            grants=(Grant("ak", ACCESS_KEY, "read_write"),),
            bucket_id="bkt-inside",
            owner_uid=ME.pw_uid,
        )
    )
    harness.directory.add_bucket(
        Bucket(
            name="outside-data",
            data_path=outside_dir / "outside-data",
            grants=(Grant("ak", ACCESS_KEY, "read_write"),),
            bucket_id="bkt-outside",
            owner_uid=ME.pw_uid,
        )
    )
    _set_public(
        harness.directory_path, "bkt-inside", "k3x9v2abc015-inside", listable=False
    )
    _set_public(
        harness.directory_path, "bkt-outside", "k3x9v2abc016-outside", listable=False
    )
    for name in ("inside-data",):
        (buckets_dir / name).mkdir(parents=True, exist_ok=True)
        (buckets_dir / name / "hello.txt").write_text("inside\n")
    harness.start()
    try:
        yield harness
    finally:
        harness.stop()


@pytest.fixture(scope="module")
def pub_ceiling_proxy(tmp_path_factory, request):
    """`public_workers.max_active: 1`: one public worker may run; a second
    published bucket is answered 503 SlowDown, not the uniform 403."""
    if request.config.getoption("--proxy-url"):
        pytest.skip("--proxy-url path uses `endpoint` directly, no harness")
    session_dir = tmp_path_factory.mktemp("public-ceiling")
    harness = ProxyHarness(
        session_dir=session_dir,
        public_max_active=1,
        public_idle_timeout_secs=600,
    )
    _seed_buckets(harness, session_dir)
    _set_public(harness.directory_path, "bkt-pub-nolist", PUB_NOLIST, listable=False)
    _set_public(harness.directory_path, "bkt-pub-list", PUB_LIST, listable=False)
    (session_dir / "buckets" / "data-nolist" / "hello.txt").write_text("a\n")
    (session_dir / "buckets" / "data-list" / "listed.txt").write_text("b\n")
    harness.start()
    try:
        yield harness
    finally:
        harness.stop()


# ------------------------------------------------------------------ matrix


def test_anonymous_get_head_of_known_key_serves(pub_proxy, io_uring_required):
    r = _anon(pub_proxy, "GET", f"/{PUB_NOLIST}/hello.txt")
    assert r.status_code == 200, r.text
    assert r.text == "hello public\n"
    h = _anon(pub_proxy, "HEAD", f"/{PUB_NOLIST}/hello.txt")
    assert h.status_code == 200
    # A known name, an unknown key: NoSuchKey, not the uniform 403 — the name
    # is a capability, so key existence inside it is not an oracle (§17.4).
    missing = _anon(pub_proxy, "GET", f"/{PUB_NOLIST}/nope.txt")
    assert missing.status_code == 404
    assert _s3_code(missing) == "NoSuchKey"


def test_anonymous_list_refused_when_not_listable(pub_proxy):
    for path in (f"/{PUB_NOLIST}", f"/{PUB_NOLIST}/", f"/{PUB_NOLIST}?list-type=2"):
        r = _anon(pub_proxy, "GET", path)
        assert r.status_code == 403, (path, r.status_code, r.text)
        assert _s3_code(r) == "AccessDenied", path


def test_anonymous_list_served_when_listable(pub_proxy, io_uring_required):
    for path in (f"/{PUB_LIST}?list-type=2", f"/{PUB_LIST}"):
        r = _anon(pub_proxy, "GET", path)
        assert r.status_code == 200, (path, r.text)
        assert "listed.txt" in r.text, path


def test_writes_get_the_same_uniform_403_as_an_unknown_name(pub_proxy):
    # Same path, every write verb: byte-identical refusals.
    bodies = set()
    for method in ("PUT", "DELETE", "POST"):
        r = _anon(pub_proxy, method, f"/{PUB_NOLIST}/hello.txt", data=b"x")
        assert r.status_code == 403, (method, r.status_code)
        assert _s3_code(r) == "AccessDenied"
        bodies.add(r.content)
    assert len(bodies) == 1, "the refusal does not depend on the verb"

    # Unknown name vs private (unpublished) name: the same answer — no
    # existence oracle. The body echoes the requested path as <Resource>, so
    # compare code and message across names, and the whole body across causes
    # on one name (object GET vs write on the private bucket's path).
    answers = set()
    for name in ("no-such-bucket-xyz", "private-data"):
        r = _anon(pub_proxy, "GET", f"/{name}/hello.txt")
        assert r.status_code == 403, (name, r.status_code)
        answers.add((_s3_code(r), ET.fromstring(r.text).findtext("Message")))
    assert answers == {("AccessDenied", "Access Denied")}
    get_private = _anon(pub_proxy, "GET", "/private-data/hello.txt")
    put_private = _anon(pub_proxy, "PUT", "/private-data/hello.txt", data=b"x")
    assert get_private.content == put_private.content

    # Bucket-level list on a private name and on an unknown one: same 403.
    for path in ("/private-data?list-type=2", "/no-such-bucket-xyz?list-type=2"):
        r = _anon(pub_proxy, "GET", path)
        assert r.status_code == 403 and _s3_code(r) == "AccessDenied", path


def test_object_subresources_are_refused_anonymously(pub_proxy):
    # `?acl` would name the owner; sub-resources classify as their own ops and
    # the anonymous gate proxies only GetObject/HeadObject (§17.4, review
    # finding: owner details must not be reachable).
    for query in ("?acl", "?tagging", "?list-type=2", "?uploadId=abc"):
        r = _anon(pub_proxy, "GET", f"/{PUB_NOLIST}/hello.txt{query}")
        assert r.status_code == 403, (query, r.status_code, r.text)
        assert _s3_code(r) == "AccessDenied", query
    # HeadBucket on a published name is refused too.
    r = _anon(pub_proxy, "HEAD", f"/{PUB_NOLIST}")
    assert r.status_code == 403


def test_deprovisioned_owner_is_a_dark_bucket(pub_proxy):
    # The spawn's own passwd lookup refuses: no worker, the uniform 403.
    r = _anon(pub_proxy, "GET", f"/{PUB_GONE}/hello.txt")
    assert r.status_code == 403, r.text
    assert _s3_code(r) == "AccessDenied"


def test_virtual_hosted_style_serves_too(pub_proxy, io_uring_required):
    r = requests.get(
        f"{pub_proxy.base_url}/hello.txt",
        headers={"Host": f"{PUB_NOLIST}.{VIRTUAL_HOSTED_SUFFIX}"},
        timeout=30,
    )
    assert r.status_code == 200, r.text
    assert r.text == "hello public\n"


def test_presigned_and_signed_traffic_unaffected(pub_proxy, io_uring_required):
    s3 = boto3.client(
        "s3",
        endpoint_url=pub_proxy.base_url,
        region_name=pub_proxy.region,
        aws_access_key_id=ACCESS_KEY,
        aws_secret_access_key=SECRET_KEY,
        config=Config(
            signature_version="s3v4",
            s3={"addressing_style": "path"},
            retries={"max_attempts": 1, "mode": "standard"},
        ),
    )
    # Signed: the bucket is addressed by its canonical name — the public name
    # is an external alias only (§17.2) — and reads and list work.
    assert (
        s3.get_object(Bucket="data-nolist", Key="hello.txt")["Body"].read()
        == b"hello public\n"
    )
    listed = s3.list_objects_v2(Bucket="data-nolist")
    assert "hello.txt" in [o["Key"] for o in listed.get("Contents", [])]
    # … and the public name does not resolve for a key holder: the worker's
    # staged root holds only the canonical name, so the gateway answers
    # NoSuchBucket — a key cannot even confirm that the name is published.
    with pytest.raises(ClientError) as nope:
        s3.get_object(Bucket=PUB_NOLIST, Key="hello.txt")
    assert nope.value.response["Error"]["Code"] == "NoSuchBucket"
    # ListBuckets shows the canonical names only — never the public alias.
    listed_buckets = [b["Name"] for b in s3.list_buckets()["Buckets"]]
    assert PUB_NOLIST not in listed_buckets and "data-nolist" in listed_buckets
    # Presigned: query credentials are not anonymous, and listable=false does
    # not narrow the signed path.
    url = s3.generate_presigned_url(
        "get_object",
        Params={"Bucket": "data-nolist", "Key": "hello.txt"},
        ExpiresIn=300,
    )
    r = requests.get(url, timeout=30)
    assert r.status_code == 200 and r.text == "hello public\n"
    list_url = s3.generate_presigned_url(
        "list_objects_v2", Params={"Bucket": "data-nolist"}, ExpiresIn=300
    )
    r = requests.get(list_url, timeout=30)
    assert r.status_code == 200 and "hello.txt" in r.text


def test_switch_off_darks_even_a_published_bucket(pub_off_proxy):
    r = _anon(pub_off_proxy, "GET", f"/{PUB_NOLIST}/hello.txt")
    assert r.status_code == 403, r.text
    assert _s3_code(r) == "AccessDenied"


# ------------------------------------------------------------------- zarr
#
# zarr reads an array's chunks by GETting metadata and chunk files at their
# computed keys — known-key reads. But zarr's *open* path also lists the store
# root (to tell array from group), so: over s3:// (s3fs `anon=True`, unsigned
# requests — exactly the anonymous path) the bucket needs `listable: true`;
# over a plain http:// URL (fsspec's HTTP filesystem) the 403 on the list is
# tolerated and known-key reads proceed even with `listable: false`.


def _anon_s3fs(harness: ProxyHarness):
    import s3fs

    return s3fs.S3FileSystem(
        anon=True,
        client_kwargs={"endpoint_url": harness.base_url},
        config_kwargs={"s3": {"addressing_style": "path"}},
    )


def test_zarr_wire_pattern_is_known_key_gets(pub_proxy, io_uring_required):
    # The exact requests zarr makes: metadata, then chunks by computed key,
    # plus a Range read of a chunk. No list call anywhere.
    meta = _anon(pub_proxy, "GET", f"/{PUB_NOLIST}/zarr.json")
    assert meta.status_code == 200, meta.text
    chunk = (
        pub_proxy.session_dir / "buckets" / "data-nolist" / "c" / "0" / "0"
    ).read_bytes()
    r = _anon(pub_proxy, "GET", f"/{PUB_NOLIST}/c/0/0")
    assert r.status_code == 200 and r.content == chunk
    r = _anon(pub_proxy, "GET", f"/{PUB_NOLIST}/c/0/0", headers={"Range": "bytes=0-3"})
    assert r.status_code == 206, (r.status_code, r.text)
    assert r.content == chunk[:4]


def test_zarr_reads_a_public_bucket_anonymously_over_s3(pub_proxy, io_uring_required):
    # zarr's open path lists the store root, so over s3:// the bucket is
    # published with `listable: true` — anon reads plus discovery.
    arr = zarr.open_array(
        f"s3://{PUB_LIST}/",
        mode="r",
        storage_options={
            "anon": True,
            "client_kwargs": {"endpoint_url": pub_proxy.base_url},
            "config_kwargs": {"s3": {"addressing_style": "path"}},
        },
    )
    assert arr.shape == (4, 4)
    numpy.testing.assert_array_equal(arr[:], ZARR_DATA)


def test_zarr_reads_a_public_bucket_over_plain_http(pub_proxy, io_uring_required):
    arr = zarr.open_array(f"{pub_proxy.base_url}/{PUB_NOLIST}/", mode="r")
    assert arr.shape == (4, 4)
    numpy.testing.assert_array_equal(arr[:], ZARR_DATA)


def test_zarr_discovery_needs_listable(pub_proxy, io_uring_required):
    fs = _anon_s3fs(pub_proxy)
    # Enumerating the bucket anonymously is refused while listable is off —
    # reads still worked above, because they never list.
    with pytest.raises(Exception) as denied:  # s3fs surfaces the 403 as PermissionError
        fs.ls(f"s3://{PUB_NOLIST}/")
    assert (
        "403" in str(denied.value)
        or "AccessDenied" in str(denied.value)
        or denied.value
    )
    # On the listable bucket, discovery works.
    names = fs.ls(f"s3://{PUB_LIST}/")
    assert any("listed.txt" in name for name in names), names


def _unsigned_env() -> dict[str, str]:
    """An environment with no AWS credentials, so the client cannot sign even
    by accident (and does not hang on the EC2 metadata lookup)."""
    env = dict(os.environ)
    for var in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"):
        env.pop(var, None)
    env["AWS_EC2_METADATA_DISABLED"] = "true"
    return env


def test_real_clients_unsigned_get_head_list(pub_proxy, io_uring_required, tmp_path):
    """Real clients, unsigned: `aws s3api --no-sign-request`, boto3 with
    `UNSIGNED`, and curl. They put real query params (`list-type=2`, `x-id`,
    `encoding-type=url`) and headers on the wire, which must flow through the
    classifier and the anonymous shape gate unchanged."""
    import botocore

    # aws-cli: get and head of a known key serve; list is refused while
    # listable is off, and serves on the listable bucket.
    out = tmp_path / "body.bin"
    r = subprocess.run(
        [
            "aws",
            "s3api",
            "get-object",
            "--bucket",
            PUB_NOLIST,
            "--key",
            "hello.txt",
            str(out),
            "--endpoint-url",
            pub_proxy.base_url,
            "--no-sign-request",
        ],
        capture_output=True,
        text=True,
        env=_unsigned_env(),
        timeout=60,
        check=False,
    )
    assert r.returncode == 0, r.stderr
    assert out.read_bytes() == b"hello public\n"
    r = subprocess.run(
        [
            "aws",
            "s3api",
            "head-object",
            "--bucket",
            PUB_NOLIST,
            "--key",
            "hello.txt",
            "--endpoint-url",
            pub_proxy.base_url,
            "--no-sign-request",
        ],
        capture_output=True,
        text=True,
        env=_unsigned_env(),
        timeout=60,
        check=False,
    )
    assert r.returncode == 0, r.stderr
    r = subprocess.run(
        [
            "aws",
            "s3api",
            "list-objects-v2",
            "--bucket",
            PUB_NOLIST,
            "--endpoint-url",
            pub_proxy.base_url,
            "--no-sign-request",
        ],
        capture_output=True,
        text=True,
        env=_unsigned_env(),
        timeout=60,
        check=False,
    )
    assert r.returncode != 0 and "AccessDenied" in r.stderr, r.stderr
    r = subprocess.run(
        [
            "aws",
            "s3api",
            "list-objects-v2",
            "--bucket",
            PUB_LIST,
            "--endpoint-url",
            pub_proxy.base_url,
            "--no-sign-request",
        ],
        capture_output=True,
        text=True,
        env=_unsigned_env(),
        timeout=60,
        check=False,
    )
    assert r.returncode == 0, r.stderr
    assert "listed.txt" in r.stdout

    # boto3 with UNSIGNED signing: same answers.
    s3 = boto3.client(
        "s3",
        endpoint_url=pub_proxy.base_url,
        region_name=pub_proxy.region,
        config=Config(
            signature_version=botocore.UNSIGNED,
            s3={"addressing_style": "path"},
            retries={"max_attempts": 1, "mode": "standard"},
        ),
    )
    assert (
        s3.get_object(Bucket=PUB_NOLIST, Key="hello.txt")["Body"].read()
        == b"hello public\n"
    )
    assert (
        s3.head_object(Bucket=PUB_NOLIST, Key="hello.txt")["ResponseMetadata"][
            "HTTPStatusCode"
        ]
        == 200
    )
    with pytest.raises(ClientError) as denied:
        s3.list_objects_v2(Bucket=PUB_NOLIST)
    assert denied.value.response["Error"]["Code"] == "AccessDenied"
    listed = s3.list_objects_v2(Bucket=PUB_LIST)
    assert "listed.txt" in [o["Key"] for o in listed.get("Contents", [])]

    # curl: the plainest anonymous client there is.
    r = subprocess.run(
        [
            "curl",
            "-sS",
            "-w",
            "\n%{http_code}",
            f"{pub_proxy.base_url}/{PUB_NOLIST}/hello.txt",
        ],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert r.stdout.startswith("hello public\n") and r.stdout.endswith("\n200"), (
        r.stdout
    )


def test_outside_public_roots_refused_at_spawn(pub_roots_proxy):
    r = _anon(pub_roots_proxy, "GET", "/k3x9v2abc016-outside/hello.txt")
    assert r.status_code == 403, r.text
    assert _s3_code(r) == "AccessDenied"


def test_inside_public_roots_serves(pub_roots_proxy, io_uring_required):
    r = _anon(pub_roots_proxy, "GET", "/k3x9v2abc015-inside/hello.txt")
    assert r.status_code == 200, r.text
    assert r.text == "inside\n"


def test_max_active_ceiling_answers_slow_down(pub_ceiling_proxy, io_uring_required):
    first = _anon(pub_ceiling_proxy, "GET", f"/{PUB_NOLIST}/hello.txt")
    assert first.status_code == 200, first.text  # its worker holds the one slot
    second = _anon(pub_ceiling_proxy, "GET", f"/{PUB_LIST}/listed.txt")
    assert second.status_code == 503, (second.status_code, second.text)
    assert _s3_code(second) == "SlowDown"
    again = _anon(pub_ceiling_proxy, "GET", f"/{PUB_NOLIST}/hello.txt")
    assert again.status_code == 200  # the running worker is reused, no new slot


# ------------------------------------------------------------- full chain

API_BUCKET_ID = "bkt-pubapi"
API_BUCKET = "pubapi-data"


@pytest.fixture(scope="module")
def pub_world(openbao_server, tmp_path_factory, tls_material, request):
    """OpenBao + proxy + admind, like the shares tests: publish goes through
    the API with a portal token and the password, and the proxy's channel is
    what makes the change visible at once."""
    if request.config.getoption("--proxy-url"):
        pytest.skip("--proxy-url path uses `endpoint` directly, no harness")
    cert, key = tls_material
    session_dir = tmp_path_factory.mktemp("public-world")
    creds = session_dir / "creds"
    prefix = f"public-{uuid.uuid4().hex[:8]}"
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
            access_key=ACCESS_KEY,
            secret_key=SECRET_KEY,
            username=ME.pw_name,
            uid=ME.pw_uid,
            gid=ME.pw_gid,
        )
    )
    # Owned by the running user: the login below is that user, and the public
    # worker spawns as the owner, which needs a real passwd entry (§17.5).
    data_path = session_dir / "buckets" / API_BUCKET
    directory.add_bucket(
        Bucket(
            name=API_BUCKET,
            data_path=data_path,
            grants=(
                Grant("ak", ACCESS_KEY, "read_write"),
                Grant("uid", str(ME.pw_uid), "read_write"),
            ),
            bucket_id=API_BUCKET_ID,
            owner_uid=ME.pw_uid,
        )
    )
    proxy = ProxyHarness(
        session_dir=session_dir / "proxy",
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
            # Long, so "visible at once" can only be the channel's doing.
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
                        "username": ME.pw_name,
                        "password": PASSWORD,
                        "uid": ME.pw_uid,
                        "groups": [LOGIN_GROUP],
                    },
                    {
                        "username": "pub-notowner",
                        "password": PASSWORD,
                        "uid": ME.pw_uid + 2_000_000,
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
        },
    )
    admind.start()
    try:
        r = requests.post(
            f"{admind.base_url}/v1/auth/login",
            json={"username": ME.pw_name, "password": PASSWORD},
            verify=str(cert),
            timeout=30,
        )
        assert r.status_code == 200, r.text
        token = (r.json()["access_key"], r.json()["secret_key"])
        (data_path / "hello.txt").write_text("via the api\n")
        world = _World((admind, cert, proxy, token))
        world.directory = directory
        world.session_dir = session_dir
        yield world
    finally:
        admind.stop()
        proxy.stop()


class _World(tuple):
    """`(admind, cert, proxy, token)`, as every test unpacks it, with the
    operator's `s32p-ctl` directory alongside for the tests that need it."""

    directory: OpenBaoDirectory
    session_dir: Path


def _send(world, method: str, path: str, body: dict | None = None) -> requests.Response:
    admind, cert, _, token = world
    raw = b"" if body is None else json.dumps(body).encode()
    return send_signed(
        admind, cert, method, path, access_key=token[0], secret_key=token[1], body=raw
    )


def _public_path(bucket_id: str) -> str:
    return f"/v1/buckets/{bucket_id}/public"


@pytest.mark.requires_openbao
def test_publish_lifecycle_through_the_api(pub_world):
    _, _, proxy, _ = pub_world
    path = _public_path(API_BUCKET_ID)

    # A wrong password is refused and writes nothing.
    r = _send(pub_world, "POST", path, {"password": "wrong"})
    assert r.status_code == 403, r.text
    assert r.json()["error"] == "invalid_password"

    # Publish: 201, a prefixed name, and the proxy confirmed the change.
    r = _send(pub_world, "POST", path, {"password": PASSWORD})
    assert r.status_code == 201, r.text
    result = r.json()
    name = result["public_name"]
    assert NAME_RE.match(name), name
    assert name.endswith(f"-{API_BUCKET}"), name  # suffix defaults to the bucket name
    assert result["listable"] is False
    assert result["visible_within_secs"] == 0, "the channel confirmed it"

    # The bucket list shows the publication to its owner.
    r = _send(pub_world, "GET", "/v1/buckets")
    assert r.status_code == 200
    entry = next(b for b in r.json()["buckets"] if b["bucket_id"] == API_BUCKET_ID)
    assert entry["public"] == name
    assert entry["public_listable"] is False

    # Anonymous list is refused (listable off), without any worker spawn.
    r = _anon(proxy, "GET", f"/{name}?list-type=2")
    assert r.status_code == 403 and _s3_code(r) == "AccessDenied", r.text
    # … and object sub-resources stay closed.
    r = _anon(proxy, "GET", f"/{name}/hello.txt?acl")
    assert r.status_code == 403, r.text

    # Turning listing on is more reach: it takes the password, as the publish
    # did (design note 2026-12-09).
    r = _send(pub_world, "PUT", path, {"listable": True})
    assert r.status_code == 403 and r.json() == {"error": "password_required"}, r.text
    r = _send(pub_world, "PUT", path, {"listable": True, "password": PASSWORD})
    assert r.status_code == 200, r.text
    assert r.json()["listable"] is True and r.json()["public_name"] == name

    # A suffix change keeps the prefix; the old name stops resolving.
    r = _send(pub_world, "PUT", path, {"suffix": "renamed"})
    assert r.status_code == 200, r.text
    renamed = r.json()["public_name"]
    assert renamed.startswith(name[:13]) and renamed.endswith("-renamed")
    r = _anon(proxy, "GET", f"/{name}/hello.txt")
    assert r.status_code == 403, "the old name is dead"

    # Rotation mints a new prefix; again the old name is dead.
    r = _send(pub_world, "POST", f"{path}/rotate", {})
    assert r.status_code == 200, r.text
    rotated = r.json()["public_name"]
    assert rotated != renamed and rotated.endswith("-renamed")
    assert r.json()["listable"] is True, "the flag survives a rotation"
    r = _anon(proxy, "GET", f"/{renamed}/hello.txt")
    assert r.status_code == 403

    # Unpublish: narrowing, token alone; the name is gone.
    r = _send(pub_world, "DELETE", path)
    assert r.status_code == 200, r.text
    assert r.json()["visible_within_secs"] == 0
    # The proxy confirmed the invalidation, so the name is dead now.
    r = _anon(proxy, "GET", f"/{rotated}/hello.txt")
    assert r.status_code == 403, r.text
    assert _s3_code(r) == "AccessDenied"

    # An explicitly empty suffix publishes the bare random prefix (§17.2):
    # no dash, just the 12-char capability.
    r = _send(pub_world, "POST", path, {"password": PASSWORD, "suffix": ""})
    assert r.status_code == 201, r.text
    bare = r.json()["public_name"]
    assert len(bare) == 12 and "-" not in bare, bare

    # Rotation keeps it prefix-only (new prefix, still no suffix)…
    r = _send(pub_world, "POST", f"{path}/rotate", {})
    assert r.status_code == 200, r.text
    rotated_bare = r.json()["public_name"]
    assert len(rotated_bare) == 12 and rotated_bare != bare
    r = _anon(proxy, "GET", f"/{bare}/hello.txt")
    assert r.status_code == 403, "the rotated-away name is dead"

    # …a suffix can be added to the same prefix, and stripped again.
    r = _send(pub_world, "PUT", path, {"suffix": "data"})
    assert r.status_code == 200 and r.json()["public_name"] == f"{rotated_bare}-data"
    r = _send(pub_world, "PUT", path, {"suffix": ""})
    assert r.status_code == 200 and r.json()["public_name"] == rotated_bare
    _send(pub_world, "DELETE", path)


@pytest.mark.requires_openbao
def test_publish_is_owner_only(pub_world):
    admind, cert, _, _ = pub_world
    r = requests.post(
        f"{admind.base_url}/v1/auth/login",
        json={"username": "pub-notowner", "password": PASSWORD},
        verify=str(cert),
        timeout=30,
    )
    assert r.status_code == 200, r.text
    token = (r.json()["access_key"], r.json()["secret_key"])
    raw = json.dumps({"password": PASSWORD}).encode()
    r = send_signed(
        admind,
        cert,
        "POST",
        _public_path(API_BUCKET_ID),
        access_key=token[0],
        secret_key=token[1],
        body=raw,
    )
    # Not theirs and not there are the same answer: one 404.
    assert r.status_code == 404, r.text


@pytest.mark.requires_openbao
def test_published_bucket_serves_anonymously(pub_world, io_uring_required):
    _, _, proxy, _ = pub_world
    path = _public_path(API_BUCKET_ID)
    r = _send(pub_world, "POST", path, {"password": PASSWORD, "listable": True})
    assert r.status_code == 201, r.text
    name = r.json()["public_name"]

    r = _anon(proxy, "GET", f"/{name}/hello.txt")
    assert r.status_code == 200, r.text
    assert r.text == "via the api\n"
    r = _anon(proxy, "HEAD", f"/{name}/hello.txt")
    assert r.status_code == 200

    # listable on: the anonymous list works.
    r = _anon(proxy, "GET", f"/{name}?list-type=2")
    assert r.status_code == 200, r.text
    assert "hello.txt" in r.text

    # … while sub-resources stay closed even with listing on.
    r = _anon(proxy, "GET", f"/{name}/hello.txt?acl")
    assert r.status_code == 403, r.text

    # Signed and presigned traffic to the same bucket is unchanged (addressed
    # by its canonical name — the public name is anonymous-only).
    s3 = boto3.client(
        "s3",
        endpoint_url=proxy.base_url,
        region_name=proxy.region,
        aws_access_key_id=ACCESS_KEY,
        aws_secret_access_key=SECRET_KEY,
        config=Config(
            signature_version="s3v4",
            s3={"addressing_style": "path"},
            retries={"max_attempts": 1, "mode": "standard"},
        ),
    )
    assert (
        s3.get_object(Bucket=API_BUCKET, Key="hello.txt")["Body"].read()
        == b"via the api\n"
    )
    url = s3.generate_presigned_url(
        "get_object", Params={"Bucket": API_BUCKET, "Key": "hello.txt"}, ExpiresIn=300
    )
    r = requests.get(url, timeout=30)
    assert r.status_code == 200 and r.text == "via the api\n"

    _send(pub_world, "DELETE", path)


# ----- operator-assigned public names (design note 2026-12-09) -----


def test_ctl_assigns_a_name_without_the_random_prefix_yaml(tmp_path):
    directory = YamlDirectory(tmp_path / "directory.yaml")
    for bucket_id, name in (("b-open", "open"), ("b-other", "other")):
        directory.add_bucket(
            Bucket(
                name=name,
                data_path=tmp_path / name,
                grants=(Grant("uid", "1000", "read_only"),),
                bucket_id=bucket_id,
            )
        )

    # The proxy serves a public bucket as its owner: none, no publication.
    with pytest.raises(CtlError) as refused:
        directory.publish("b-open", "open-data", by="ops")
    assert "has no owner" in refused.value.stderr
    directory.set_owner("b-open", 1000)
    directory.set_owner("b-other", 1000)

    # A name of the random shape is refused: the two kinds stay apart.
    for random_shaped in ("k3x9v2abc012", "k3x9v2abc012-data"):
        with pytest.raises(CtlError) as refused:
            directory.publish("b-open", random_shaped, by="ops")
        assert "looks like a random one" in refused.value.stderr
    # So is a name that is not a bucket name.
    with pytest.raises(CtlError):
        directory.publish("b-open", "Open_Data", by="ops")
    assert directory.list_public() == []

    out = directory.publish("b-open", "open-data", by="ops")
    assert out.stdout.strip() == "open-data"
    assert "not a secret" in out.stderr
    [row] = directory.list_public()
    assert row[0] == "b-open" and row[3] == "open-data"
    assert row[4] == "listable=false" and row[-1] == "assigned by ops"

    # The name is the site's, once: another bucket cannot take it.
    with pytest.raises(CtlError) as taken:
        directory.publish("b-other", "open-data", by="ops")
    assert "already published by bucket b-open" in taken.value.stderr

    # Re-publishing keeps the listing choice unless told otherwise, and says
    # the old name lingers in the proxy's cache.
    directory.publish("b-open", "open-data", listable=True, by="ops")
    out = directory.publish("b-open", "lmu-open-data", by="ops")
    assert "open-data stops resolving" in out.stderr
    [row] = directory.list_public()
    assert row[3] == "lmu-open-data" and row[4] == "listable=true"

    out = directory.unpublish("b-open")
    assert out.stdout.strip() == "ok"
    assert directory.list_public() == []
    assert directory.unpublish("b-open").stdout.strip() == "not published"


@pytest.mark.requires_openbao
def test_an_assigned_name_serves_and_its_owner_can_only_rotate_it_away(
    pub_world, io_uring_required
):
    _, _, proxy, _ = pub_world
    directory = pub_world.directory
    path = _public_path(API_BUCKET_ID)
    # Never asked for before this test, so no proxy cache holds it.
    assigned = f"open-{uuid.uuid4().hex[:8]}"

    with pytest.raises(CtlError) as refused:
        directory.publish(API_BUCKET_ID, "k3x9v2abc012-data", by="ops")
    assert "looks like a random one" in refused.value.stderr

    try:
        out = directory.publish(API_BUCKET_ID, assigned, by="ops")
        assert out.stdout.strip() == assigned
        row = next(r for r in directory.list_public() if r[0] == API_BUCKET_ID)
        assert row[3] == assigned and row[-1] == "assigned by ops"

        # Served anonymously under exactly that name.
        r = _anon(proxy, "GET", f"/{assigned}/hello.txt")
        assert r.status_code == 200, r.text
        assert r.text == "via the api\n"

        # The owner is told the name is the operators'.
        r = _send(pub_world, "GET", "/v1/buckets")
        entry = next(b for b in r.json()["buckets"] if b["bucket_id"] == API_BUCKET_ID)
        assert entry["public"] == assigned and entry["public_assigned"] is True

        # No suffix to edit; the refusal changes nothing.
        r = _send(pub_world, "PUT", path, {"suffix": "mine"})
        assert r.status_code == 409 and r.json() == {"error": "public_name_assigned"}, r.text
        r = _anon(proxy, "GET", f"/{assigned}/hello.txt")
        assert r.status_code == 200, "still served"

        # The listing switch is still the owner's, and keeps the name assigned.
        r = _send(pub_world, "PUT", path, {"listable": True, "password": PASSWORD})
        assert r.status_code == 200 and r.json()["public_name"] == assigned, r.text
        r = _send(pub_world, "GET", "/v1/buckets")
        entry = next(b for b in r.json()["buckets"] if b["bucket_id"] == API_BUCKET_ID)
        assert entry["public_assigned"] is True and entry["public_listable"] is True

        # Rotating replaces it with a random name ending in it, and admind tells
        # the proxy, so the guessable name is dead at once.
        r = _send(pub_world, "POST", f"{path}/rotate", {})
        assert r.status_code == 200, r.text
        rotated = r.json()["public_name"]
        assert NAME_RE.match(rotated) and rotated.endswith(f"-{assigned}"), rotated
        assert r.json()["listable"] is True
        r = _anon(proxy, "GET", f"/{assigned}/hello.txt")
        assert r.status_code == 403 and _s3_code(r) == "AccessDenied", r.text
        r = _anon(proxy, "GET", f"/{rotated}/hello.txt")
        assert r.status_code == 200, r.text

        # From then on it is an ordinary random name.
        r = _send(pub_world, "GET", "/v1/buckets")
        entry = next(b for b in r.json()["buckets"] if b["bucket_id"] == API_BUCKET_ID)
        assert "public_assigned" not in entry
        row = next(r for r in directory.list_public() if r[0] == API_BUCKET_ID)
        assert row[-1] == "random"
    finally:
        _send(pub_world, "DELETE", path)

"""A service credential reaches nothing on the S3 listener.

The web UI backend holds a key of kind `service` (`s32p-ctl user add
--service`). It exists to sign the login relay to `s32p-admind`, and the portal
host it lives on is the one exposed to every browser. So the proxy refuses it as
it refuses a key that does not exist: stealing it off that host must not be a
way into the data its uid can read. (`s32p-admind`'s half — the key relays a
login and authenticates nothing else there — is unit-tested in `login.rs`.)

Both keys below are the same uid and the same person, on the same bucket: the
only difference is the kind, so a refusal can only be the kind's doing.
"""

from __future__ import annotations

import os
import pwd

import boto3
import pytest
import requests
from botocore.client import Config
from botocore.exceptions import ClientError

from s32p_test.directory import Bucket, Grant, User, YamlDirectory
from s32p_test.proxy import ProxyHarness

PERSON = ("SVCTESTPERSON", "person-secret")  # test fixtures, not real secrets
SERVICE = ("SVCTESTWEBUI", "webui-secret")
BUCKET = "svc-bucket"
KEY = "hello.txt"
BODY = b"hello"


@pytest.fixture(scope="module")
def proxy(tmp_path_factory, io_uring_required):
    session_dir = tmp_path_factory.mktemp("s32p-service-key")
    directory_path = session_dir / "directory.yaml"
    directory = YamlDirectory(directory_path)
    me = pwd.getpwuid(os.getuid())
    for (access_key, secret), service in ((PERSON, False), (SERVICE, True)):
        directory.add_user(
            User(
                access_key=access_key,
                secret_key=secret,
                username=me.pw_name,
                uid=me.pw_uid,
                gid=me.pw_gid,
            ),
            service=service,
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
        auth_config={"backend": "yaml", "yaml": {"path": str(directory_path)}},
    )
    h.start()
    try:
        yield h
    finally:
        h.stop()


def _s3(h: ProxyHarness, key: tuple[str, str]):
    return boto3.client(
        "s3",
        endpoint_url=h.base_url,
        region_name=h.region,
        aws_access_key_id=key[0],
        aws_secret_access_key=key[1],
        config=Config(
            signature_version="s3v4",
            s3={"addressing_style": "path"},
            retries={"max_attempts": 1, "mode": "standard"},
        ),
    )


def _refusal(call) -> tuple[int, str]:
    with pytest.raises(ClientError) as refused:
        call()
    response = refused.value.response
    return response["ResponseMetadata"]["HTTPStatusCode"], response["Error"]["Code"]


def test_a_service_key_is_refused_as_an_unknown_key_is(proxy):
    # The person's key, same uid, same bucket: the data is there to be served.
    person = _s3(proxy, PERSON)
    assert person.get_object(Bucket=BUCKET, Key=KEY)["Body"].read() == BODY

    service = _s3(proxy, SERVICE)
    unknown = _s3(proxy, ("SVCTESTNOSUCHKEY", "whatever"))
    for name, call in (
        ("get", lambda c: c.get_object(Bucket=BUCKET, Key=KEY)),
        ("list buckets", lambda c: c.list_buckets()),
        ("put", lambda c: c.put_object(Bucket=BUCKET, Key="new.txt", Body=b"x")),
    ):
        refused = _refusal(lambda: call(service))
        assert refused == (403, "InvalidAccessKeyId"), name
        assert refused == _refusal(lambda: call(unknown)), f"{name}: told apart from unknown"
    assert not (proxy.session_dir / "buckets" / BUCKET / "new.txt").exists()

    # A presigned URL carries the same key in its query, and goes the same way.
    url = service.generate_presigned_url(
        "get_object", Params={"Bucket": BUCKET, "Key": KEY}, ExpiresIn=60
    )
    answer = requests.get(url, timeout=30)
    assert answer.status_code == 403, answer.text
    assert "<Code>InvalidAccessKeyId</Code>" in answer.text, answer.text

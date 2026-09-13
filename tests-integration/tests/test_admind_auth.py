"""`s32p-admind`: SigV4 authentication against a real OpenBao directory.

Companion §8.1. The caller signs with their own S3 credential, verified by the
proxy's own verifier — and the body is part of the signature, which the S3 data
path deliberately does not require.

The properties worth testing are the ones an attacker would probe:

* an unknown access key and a wrong secret are **indistinguishable**;
* a skewed clock answers `request_expired` **whether or not the key exists**,
  so the one actionable authentication error is not an existence oracle;
* a body is accepted only if it is the body the signature covered.
"""

from __future__ import annotations

import datetime
import hashlib
import os
import pwd
import uuid

import botocore.auth
import botocore.awsrequest
import botocore.credentials
import pytest
import requests

from s32p_test.admind import AdmindHarness
from s32p_test.directory import OpenBaoDirectory, User, openbao_setup

pytestmark = pytest.mark.requires_openbao

ACCESS_KEY = "ADMINDTESTKEY1"
SECRET_KEY = "admind-test-secret"  # a test fixture, not a real secret
MAX_BODY_BYTES = 64 * 1024


@pytest.fixture(scope="module")
def admind(openbao_server, tmp_path_factory, tls_material):
    """An `admind` holding the admin AppRole, over a directory with one user."""
    cert, key = tls_material
    session = tmp_path_factory.mktemp("admind-auth")
    creds = session / "openbao-creds"
    # A prefix of its own: the OpenBao server is shared with the backend tests,
    # and the AppRole policy is scoped to `<prefix>/*`.
    prefix = f"admind-{uuid.uuid4().hex[:8]}"
    openbao_setup(
        address=openbao_server.address,
        token=openbao_server.root_token,
        proxy_role_id_file=creds / "proxy-role-id",
        proxy_secret_id_file=creds / "proxy-secret-id",
        admin_role_id_file=creds / "admin-role-id",
        admin_secret_id_file=creds / "admin-secret-id",
        prefix=prefix,
    )

    me = pwd.getpwuid(os.getuid())
    OpenBaoDirectory(
        address=openbao_server.address,
        role_id_file=creds / "admin-role-id",
        secret_id_file=creds / "admin-secret-id",
        prefix=prefix,
    ).add_user(User(
        access_key=ACCESS_KEY,
        secret_key=SECRET_KEY,
        username=me.pw_name,
        uid=me.pw_uid,
        gid=me.pw_gid,
    ))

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
        yield h
    finally:
        h.stop()


def _send(
    h: AdmindHarness,
    cert,
    method: str,
    path: str,
    *,
    body: bytes = b"",
    send: bytes | None = None,
    access_key: str = ACCESS_KEY,
    secret_key: str = SECRET_KEY,
    service: str = "s3",
    payload_hash: str | None = None,
) -> requests.Response:
    """Sign with botocore, then send — optionally a different body than signed."""
    url = f"{h.base_url}{path}"
    digest = payload_hash if payload_hash is not None else hashlib.sha256(body).hexdigest()
    req = botocore.awsrequest.AWSRequest(
        method=method, url=url, data=body, headers={"X-Amz-Content-SHA256": digest}
    )
    botocore.auth.SigV4Auth(
        botocore.credentials.Credentials(access_key, secret_key), service, "us-east-1"
    ).add_auth(req)
    return requests.request(
        method,
        url,
        data=body if send is None else send,
        headers=dict(req.headers.items()),
        verify=str(cert),
        timeout=10,
    )


def _error(r: requests.Response) -> tuple[int, dict]:
    return r.status_code, r.json()


def test_a_signed_request_is_authenticated(admind, tls_material):
    """Authenticated, so the answer is about the path — there is no route yet —
    and the request log names the caller."""
    cert, _ = tls_material
    assert _error(_send(admind, cert, "GET", "/v1/nope")) == (404, {"error": "not_found"})

    me = pwd.getpwuid(os.getuid())
    log = admind.log_tail()
    assert f"uid={me.pw_uid} access_key={ACCESS_KEY}" in log, log


def test_a_signed_body_is_accepted(admind, tls_material):
    cert, _ = tls_material
    r = _send(admind, cert, "POST", "/v1/nope", body=b'{"name": "data"}')
    assert _error(r) == (404, {"error": "not_found"})


def test_a_wrong_secret_is_invalid_credentials(admind, tls_material):
    cert, _ = tls_material
    r = _send(admind, cert, "GET", "/v1/nope", secret_key="not-the-secret")
    assert _error(r) == (401, {"error": "invalid_credentials"})


def test_an_unknown_key_is_indistinguishable_from_a_wrong_secret(admind, tls_material):
    """Otherwise the endpoint tells anyone who can reach it which keys exist."""
    cert, _ = tls_material
    unknown = _send(admind, cert, "GET", "/v1/nope", access_key="NOSUCHKEY999")
    wrong = _send(admind, cert, "GET", "/v1/nope", secret_key="not-the-secret")
    assert _error(unknown) == _error(wrong) == (401, {"error": "invalid_credentials"})


def _rewrite_secret(server, prefix: str, access_key: str, secret: str) -> None:
    """Store a new secret as a new KV version, the way every write to the
    document does, rotation included; KV v2 keeps the old versions."""
    url = f"{server.address}/v1/secret/data/{prefix}/users/{access_key}"
    headers = {"X-Vault-Token": server.root_token}
    current = requests.get(url, headers=headers, timeout=10)
    current.raise_for_status()
    doc = current.json()["data"]["data"]
    doc["secret_key"] = secret
    requests.post(url, headers=headers, json={"data": doc}, timeout=10).raise_for_status()


def test_a_rotated_away_secret_does_not_authenticate(admind, tls_material, openbao_server):
    """Not under the access key, and not under a spelling of it that asks the
    directory for an older version of its document.

    The access key used to reach the KV path unchecked, so signing as
    `KEY?version=1` with the old secret read version 1 and authenticated. A key
    that cannot exist is now answered as an unknown one — the same code, so it
    is also no probe for which keys do exist.
    """
    cert, _ = tls_material
    rotated = "ROTATEDKEY1"
    me = pwd.getpwuid(os.getuid())
    OpenBaoDirectory(
        address=admind.openbao_address,
        role_id_file=admind.role_id_file,
        secret_id_file=admind.secret_id_file,
        prefix=admind.openbao_prefix,
    ).add_user(User(
        access_key=rotated,
        secret_key="old-secret",
        username=me.pw_name,
        uid=me.pw_uid,
        gid=me.pw_gid,
    ))
    _rewrite_secret(openbao_server, admind.openbao_prefix, rotated, "new-secret")

    current = _send(admind, cert, "GET", "/v1/nope", access_key=rotated, secret_key="new-secret")
    assert _error(current) == (404, {"error": "not_found"})

    for spelled in (rotated, f"{rotated}?version=1"):
        r = _send(admind, cert, "GET", "/v1/nope", access_key=spelled, secret_key="old-secret")
        assert _error(r) == (401, {"error": "invalid_credentials"}), spelled


def _one_hour_ago():
    return datetime.datetime.now(datetime.UTC).replace(tzinfo=None) - datetime.timedelta(hours=1)


def test_a_skewed_clock_is_request_expired(admind, tls_material, monkeypatch):
    """The one authentication failure with a cause the user can fix."""
    cert, _ = tls_material
    monkeypatch.setattr(botocore.auth, "get_current_datetime", _one_hour_ago)
    r = _send(admind, cert, "GET", "/v1/nope")
    assert _error(r) == (401, {"error": "request_expired"})


def test_a_skewed_clock_answers_the_same_for_an_unknown_key(admind, tls_material, monkeypatch):
    """The skew check does not depend on the secret, so reporting it only for
    keys that exist would make `request_expired` an existence oracle."""
    cert, _ = tls_material
    monkeypatch.setattr(botocore.auth, "get_current_datetime", _one_hour_ago)
    known = _send(admind, cert, "GET", "/v1/nope")
    unknown = _send(admind, cert, "GET", "/v1/nope", access_key="NOSUCHKEY999")
    assert _error(unknown) == _error(known) == (401, {"error": "request_expired"})


def test_an_unsigned_payload_is_refused(admind, tls_material):
    """Legitimate on the S3 data path; here it means the body is not authenticated."""
    cert, _ = tls_material
    r = _send(admind, cert, "POST", "/v1/nope", body=b"{}", payload_hash="UNSIGNED-PAYLOAD")
    assert _error(r) == (400, {"error": "unsigned_payload"})


def test_a_body_other_than_the_signed_one_is_refused(admind, tls_material):
    """Same length, different content: the signature verifies over the declared
    digest, and only the comparison catches the substitution."""
    cert, _ = tls_material
    r = _send(admind, cert, "POST", "/v1/nope", body=b'{"a": 1}', send=b'{"a": 2}')
    assert _error(r) == (400, {"error": "body_hash_mismatch"})


def test_a_signature_for_another_service_is_refused(admind, tls_material):
    cert, _ = tls_material
    r = _send(admind, cert, "GET", "/v1/nope", service="execute-api")
    assert _error(r) == (401, {"error": "invalid_credentials"})


def test_an_oversized_body_is_refused(admind, tls_material):
    """The body is buffered before the caller is known, so it is bounded."""
    cert, _ = tls_material
    body = b"x" * (MAX_BODY_BYTES + 1)
    r = _send(admind, cert, "POST", "/v1/nope", body=body)
    assert _error(r) == (400, {"error": "malformed_request"})

"""`s32p-admind`'s credential endpoints, against a real OpenBao.

Companion §10.6, and §8.6 measures 3 and 4: a person lists their long-term keys
with any of their credentials, and creates, rotates or deletes one only with a
portal token *and* the password again. A secret is in exactly two responses,
never cached, never logged.

The login is the static provider's, as the running user: a new key's gid comes
from passwd, and the running user is the one account passwd is sure to have.
"""

from __future__ import annotations

import grp
import json
import os
import pwd
import uuid
from dataclasses import dataclass
from pathlib import Path

import pytest
import requests
import yaml

from s32p_test.admind import AdmindHarness, send_signed
from s32p_test.directory import Bucket, Grant, OpenBaoDirectory, User, openbao_setup

pytestmark = pytest.mark.requires_openbao

ME = pwd.getpwuid(os.getuid())
GROUP = grp.getgrgid(ME.pw_gid).gr_name
PASSWORD = "the-right-password"  # a test fixture, not a real secret
WRONG = "not-the-password"
# A key an operator gave the running user, with `s32p-ctl`.
SEED = ("SEEDLONGTERMKEY", "seed-long-term-secret")  # a test fixture, not a real secret
MAX_KEYS = 3
OTHER_UID = 525252


@dataclass
class World:
    admind: AdmindHarness
    cert: Path
    directory: OpenBaoDirectory
    server: object
    prefix: str


@pytest.fixture
def world(openbao_server, tmp_path, tls_material):
    """A fresh directory prefix holding `SEED`, and an `admind` writing to it."""
    cert, key = tls_material
    creds = tmp_path / "openbao-creds"
    prefix = f"credentials-{uuid.uuid4().hex[:8]}"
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
    directory.add_user(User(
        access_key=SEED[0], secret_key=SEED[1], username=ME.pw_name, uid=ME.pw_uid, gid=ME.pw_gid
    ))
    # Two buckets the running user sees, and one only somebody else does.
    for bucket_id, uid in [("bkt-one", ME.pw_uid), ("bkt-two", ME.pw_uid), ("bkt-other", OTHER_UID)]:
        directory.add_bucket(Bucket(
            name=bucket_id,
            data_path=tmp_path / "buckets" / bucket_id,
            grants=(Grant("uid", str(uid), "read_write"),),
            bucket_id=bucket_id,
        ))

    users = tmp_path / "users.yaml"
    users.write_text(yaml.safe_dump({"users": [
        {"username": ME.pw_name, "password": PASSWORD, "uid": ME.pw_uid, "groups": [GROUP]}
    ]}))
    users.chmod(0o600)
    session = tmp_path / "admind"
    session.mkdir()
    h = AdmindHarness(
        session_dir=session,
        cert=cert,
        key=key,
        openbao_address=openbao_server.address,
        openbao_prefix=prefix,
        role_id_file=creds / "admin-role-id",
        secret_id_file=creds / "admin-secret-id",
        extra_config={
            "auth": {"required_group": GROUP, "static_users": str(users)},
            "credentials": {"max_keys_per_user": MAX_KEYS},
        },
    )
    h.start()
    try:
        yield World(h, cert, directory, openbao_server, prefix)
    finally:
        h.stop()


def _token(w: World) -> tuple[str, str]:
    r = requests.post(
        f"{w.admind.base_url}/v1/auth/login",
        json={"username": ME.pw_name, "password": PASSWORD},
        verify=str(w.cert),
        timeout=30,
    )
    assert r.status_code == 200, r.text
    return r.json()["access_key"], r.json()["secret_key"]


def _send(w: World, method: str, path: str, signer, body: dict | None = None):
    raw = b"" if body is None else json.dumps(body).encode()
    return send_signed(
        w.admind, w.cert, method, path, access_key=signer[0], secret_key=signer[1], body=raw
    )


def _keys(w: World, signer) -> list[str]:
    r = _send(w, "GET", "/v1/credentials/self", signer)
    assert r.status_code == 200, r.text
    assert "secret" not in r.text
    return sorted(k["access_key"] for k in r.json()["keys"])


def _key_index(w: World) -> list[str]:
    r = requests.get(
        f"{w.server.address}/v1/secret/data/{w.prefix}/index/uid/{ME.pw_uid}",
        headers={"X-Vault-Token": w.server.root_token},
        timeout=5,
    )
    r.raise_for_status()
    return r.json()["data"]["data"]["access_keys"]


def _error(r: requests.Response) -> tuple[int, dict]:
    return r.status_code, r.json()


def _kv_doc(w: World, rel: str) -> dict:
    r = requests.get(
        f"{w.server.address}/v1/secret/data/{w.prefix}/{rel}",
        headers={"X-Vault-Token": w.server.root_token},
        timeout=5,
    )
    r.raise_for_status()
    return r.json()["data"]["data"]


def test_a_key_is_scoped_to_buckets_its_person_sees_and_unscoped_again(world):
    w = world
    token = _token(w)
    path = f"/v1/credentials/{SEED[0]}/scope"

    r = _send(w, "PUT", path, token, {"bucket_ids": ["bkt-two", "bkt-one", "bkt-one"]})
    assert r.status_code == 200, r.text
    assert r.headers["Cache-Control"] == "no-store"
    assert r.json()["scope"] == ["bkt-one", "bkt-two"], "sorted, once each"
    listed = _send(w, "GET", "/v1/credentials/self", token).json()["keys"]
    assert listed == [r.json()]
    assert _kv_doc(w, f"users/{SEED[0]}")["scope"] == ["bkt-one", "bkt-two"]

    # Somebody else's bucket, and one that does not exist, alike.
    for ids in [["bkt-one", "bkt-other"], ["bkt-nonexistent"]]:
        r = _send(w, "PUT", path, token, {"bucket_ids": ids})
        assert _error(r) == (400, {"error": "invalid_scope"}), ids
    # A long-term key cannot widen itself, even to what its person sees.
    r = _send(w, "PUT", path, SEED, {"bucket_ids": None, "password": PASSWORD})
    assert _error(r) == (403, {"error": "portal_token_required"})
    # Narrower needs no password; wider needs it (design note 2026-12-09).
    r = _send(w, "PUT", path, token, {"bucket_ids": ["bkt-one"]})
    assert r.status_code == 200, r.text
    for wider in [["bkt-one", "bkt-two"], None]:
        r = _send(w, "PUT", path, token, {"bucket_ids": wider})
        assert _error(r) == (403, {"error": "password_required"}), wider
        r = _send(w, "PUT", path, token, {"bucket_ids": wider, "password": WRONG})
        assert _error(r) == (403, {"error": "invalid_password"}), wider
    assert _kv_doc(w, f"users/{SEED[0]}")["scope"] == ["bkt-one"]

    r = _send(w, "PUT", path, token, {"bucket_ids": None, "password": PASSWORD})
    assert r.status_code == 200, r.text
    assert "scope" not in r.json()
    assert "scope" not in _kv_doc(w, f"users/{SEED[0]}")


def test_a_key_is_created_and_rotated_with_the_password_and_deleted_without(world):
    w = world
    token = _token(w)
    assert _keys(w, token) == [SEED[0]]

    r = _send(w, "POST", "/v1/credentials", token, {"password": PASSWORD})
    assert r.status_code == 201, r.text
    assert r.headers["Cache-Control"] == "no-store"
    created = r.json()
    assert created["access_key"] == ME.pw_name
    new = (created["access_key"], created["secret_key"])
    # It signs at once: this service reads the directory uncached.
    assert _keys(w, new) == sorted([SEED[0], ME.pw_name])
    assert ME.pw_name in _key_index(w)

    r = _send(w, "POST", f"/v1/credentials/{ME.pw_name}/rotate", token, {"password": PASSWORD})
    assert r.status_code == 200, r.text
    assert r.headers["Cache-Control"] == "no-store"
    rotated = (ME.pw_name, r.json()["secret_key"])
    assert rotated[1] != new[1]
    assert _error(_send(w, "GET", "/v1/credentials/self", new)) == (
        401, {"error": "invalid_credentials"}
    ), "the rotated-away secret"
    assert ME.pw_name in _keys(w, rotated)

    # Deleting only takes reach away: no password (design note 2026-12-09).
    r = _send(w, "DELETE", f"/v1/credentials/{ME.pw_name}", token)
    assert r.status_code == 204, r.text
    assert _error(_send(w, "GET", "/v1/credentials/self", rotated)) == (
        401, {"error": "invalid_credentials"}
    )
    assert _keys(w, token) == [SEED[0]]
    assert ME.pw_name not in _key_index(w)


def test_suffixes_name_further_keys_up_to_the_limit(world):
    w = world
    token = _token(w)
    for suffix in ["ci", "laptop"]:
        r = _send(w, "POST", "/v1/credentials", token, {"suffix": suffix, "password": PASSWORD})
        assert r.status_code == 201, r.text

    # The operator's key counts: three of three.
    assert _keys(w, token) == sorted([SEED[0], f"{ME.pw_name}-ci", f"{ME.pw_name}-laptop"])
    r = _send(w, "POST", "/v1/credentials", token, {"suffix": "more", "password": PASSWORD})
    assert _error(r) == (409, {"error": "too_many_keys"})
    r = _send(w, "GET", "/v1/credentials/self", token)
    assert r.json()["max_keys"] == MAX_KEYS


def test_a_name_another_uid_holds_is_taken(world):
    w = world
    # A previous holder of the username, whose key is still in the directory.
    w.directory.add_user(User(
        access_key=ME.pw_name, secret_key="theirs", username="previous", uid=OTHER_UID,
        gid=OTHER_UID,
    ))
    token = _token(w)
    r = _send(w, "POST", "/v1/credentials", token, {"password": PASSWORD})
    assert _error(r) == (409, {"error": "key_name_taken"})
    # And it is not the caller's to rotate or delete either.
    for method, path in [
        ("POST", f"/v1/credentials/{ME.pw_name}/rotate"),
        ("DELETE", f"/v1/credentials/{ME.pw_name}"),
    ]:
        assert _error(_send(w, method, path, token, {"password": PASSWORD})) == (
            404, {"error": "not_found"}
        ), path


def test_a_login_nobody_relayed_never_gets_a_confirmation_window(world):
    """Design note 2026-12-09: the window is the web UI's. An unsigned login —
    what `s32p login` sends — gets a token that never has one, however often
    the password is typed again with it."""
    w = world
    token = _token(w)
    r = _send(w, "GET", "/v1/auth/confirmation", token)
    assert r.status_code == 200, r.text
    assert r.json() == {"window_secs": 0}

    scope = f"/v1/credentials/{SEED[0]}/scope"
    r = _send(w, "PUT", scope, token, {"bucket_ids": ["bkt-one"]})
    assert r.status_code == 200, r.text
    r = _send(w, "PUT", scope, token, {"bucket_ids": None, "password": PASSWORD})
    assert r.status_code == 200, r.text
    assert _send(w, "GET", "/v1/auth/confirmation", token).json() == {"window_secs": 0}
    # So the next widening still wants the password.
    r = _send(w, "PUT", scope, token, {"bucket_ids": ["bkt-one"]})
    assert r.status_code == 200, r.text
    r = _send(w, "PUT", scope, token, {"bucket_ids": None})
    assert _error(r) == (403, {"error": "password_required"})
    r = _send(w, "PUT", scope, token, {"bucket_ids": None, "password": PASSWORD})
    assert r.status_code == 200, r.text

    # And a long-term key has no window to ask about.
    assert _send(w, "GET", "/v1/auth/confirmation", SEED).status_code == 404


def test_a_wrong_password_changes_nothing_and_ends_no_login(world):
    w = world
    token = _token(w)
    for method, path in [
        ("POST", "/v1/credentials"),
        ("POST", f"/v1/credentials/{SEED[0]}/rotate"),
    ]:
        r = _send(w, method, path, token, {"password": WRONG})
        assert _error(r) == (403, {"error": "invalid_password"}), path
    assert _keys(w, token) == [SEED[0]], "the login still signs"
    assert _keys(w, SEED) == [SEED[0]], "and the key still has its secret"


def test_only_a_portal_token_changes_keys(world):
    w = world
    for method, path in [
        ("POST", "/v1/credentials"),
        ("POST", f"/v1/credentials/{SEED[0]}/rotate"),
        ("DELETE", f"/v1/credentials/{SEED[0]}"),
    ]:
        r = _send(w, method, path, SEED, {"password": PASSWORD})
        assert _error(r) == (403, {"error": "portal_token_required"}), path
    assert _keys(w, SEED) == [SEED[0]]


def test_each_change_is_audited_and_no_secret_or_password_is_logged(world):
    w = world
    token = _token(w)
    r = _send(w, "POST", "/v1/credentials", token, {"suffix": "audit", "password": PASSWORD})
    assert r.status_code == 201, r.text
    secret = r.json()["secret_key"]
    name = f"{ME.pw_name}-audit"
    r = _send(w, "DELETE", f"/v1/credentials/{name}", token, {"password": PASSWORD})
    assert r.status_code == 204, r.text

    log = w.admind.log_tail(lines=1000)
    events = [line for line in log.splitlines() if "action=credential." in line]
    for action in ["credential.create", "credential.delete"]:
        assert any(
            f"action={action}" in line
            and "outcome=success" in line
            and f'target="{name}"' in line
            and f"token={token[0]}" in line
            for line in events
        ), f"{action}:\n" + "\n".join(events)
    assert PASSWORD not in log
    assert secret not in log

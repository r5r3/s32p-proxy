"""`POST /v1/buckets` and `DELETE /v1/buckets/{id}`: registering a directory.

The whole chain, with nothing faked: OpenBao holds the browse roots and the
caller's key, `s32p-admind` signs the caller in against the static login
provider, the proxy starts the caller's own browse worker under
`restricted-exec --list`, that worker answers what the path *is*, and only then
is the bucket written — and it then resolves for the person like any other.

Covered:

* a directory the caller owns becomes a bucket of theirs, with the path the
  proxy resolved, and `GET /v1/buckets` lists it;
* the root the registration is made under is the one carrying
  `browse_register`, not the nested one the directory would be browsed through;
* a path where the caller may browse but not register, and one under nothing of
  theirs, told apart;
* a file where a directory was named;
* a root whose path is a symbolic link: the listing shows the spelling the
  person recognises and the bucket stores the one the proxy resolved;
* a directory reached *through* a link, which a listing shows and the ownership
  check refuses to follow;
* only a portal token may register, or unregister — and neither carries the
  password (design note 2026-12-09); a body that still does is refused;
* unregistering removes the entry and leaves the directory alone.

The quota is `admind`'s own arithmetic and is covered by its unit tests; what
needs the whole chain is everything above.
"""

from __future__ import annotations

import grp
import json
import os
import pwd
import subprocess
import urllib.parse
import uuid
from pathlib import Path

import pytest
import requests
import yaml

from s32p_test.admind import AdmindHarness, send_signed
from s32p_test.directory import OpenBaoDirectory, User, openbao_setup
from s32p_test.paths import restricted_exec_binary
from s32p_test.proxy import ProxyHarness

pytestmark = pytest.mark.requires_openbao

ME = pwd.getpwuid(os.getuid())
MY_GROUP = grp.getgrgid(ME.pw_gid).gr_name
GROUP = MY_GROUP
PASSWORD = "correct horse battery staple"  # the static provider's, not a real secret
SEED = ("REGSEEDKEY", "reg-seed-secret")  # a test fixture, not a real secret


def _skip_without_landlock() -> None:
    probe = subprocess.run(
        [str(restricted_exec_binary()), "--rox", "/", "--", "true"],
        capture_output=True,
        timeout=20,
    )
    if probe.returncode != 0:
        pytest.skip(f"Landlock is not enforced here: {probe.stdout!r}")


def _tree(base: Path) -> dict[str, Path]:
    """`data/` may be registered in; `nested/` is a root of its own inside it
    that may only be browsed; `shown/` may only be browsed and has nothing
    above it.

    `linked/` is a second root on `data/`, reached through a symbolic link — what
    a site has when `/scratch/users` is a link to the filesystem's own spelling.
    `data/link-to-a` is a link *inside* a root, which a listing follows and the
    ownership check does not.
    """
    data = base / "data"
    (data / "a").mkdir(parents=True)
    (data / "nested" / "deep").mkdir(parents=True)
    (data / "file.txt").write_bytes(b"12345")
    (data / "link-to-a").symlink_to(data / "a")
    (base / "shown" / "x").mkdir(parents=True)
    linked = base / "linked"
    linked.symlink_to(data)
    return {
        "data": data,
        "nested": data / "nested",
        "shown": base / "shown",
        "linked": linked,
    }


@pytest.fixture(scope="module")
def world(openbao_server, tmp_path_factory, tls_material):
    """OpenBao, a proxy with browse workers and its channel, and `admind` with
    both the channel and a login provider — a registration needs a portal token
    and a worker, so it needs all of it."""
    _skip_without_landlock()
    cert, key = tls_material
    session_dir = tmp_path_factory.mktemp("admind-registration")
    creds = session_dir / "creds"
    prefix = f"admind-reg-{uuid.uuid4().hex[:8]}"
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
            access_key=SEED[0],
            secret_key=SEED[1],
            username=ME.pw_name,
            uid=ME.pw_uid,
            gid=ME.pw_gid,
        )
    )
    paths = _tree(session_dir / "tree")
    directory.add_browse_root(
        "data", paths["data"], grants=(f"uid:{ME.pw_uid}:browse_register",)
    )
    directory.add_browse_root("nested", paths["nested"], grants=(f"uid:{ME.pw_uid}:browse",))
    directory.add_browse_root("shown", paths["shown"], grants=(f"uid:{ME.pw_uid}:browse",))
    directory.add_browse_root(
        "linked", paths["linked"], grants=(f"uid:{ME.pw_uid}:browse_register",)
    )

    proxy = ProxyHarness(
        session_dir,
        browse_enabled=True,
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
                        "groups": [GROUP],
                    }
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
            "auth": {"required_group": GROUP, "static_users": str(users)},
        },
    )
    admind.start()
    try:
        yield admind, cert, proxy, paths
    finally:
        admind.stop()
        proxy.stop()


@pytest.fixture(scope="module")
def login(world) -> tuple[str, str]:
    """A portal token, which is the only thing that may register."""
    admind, cert, _, _ = world
    r = requests.post(
        f"{admind.base_url}/v1/auth/login",
        json={"username": ME.pw_name, "password": PASSWORD},
        verify=str(cert),
        timeout=30,
    )
    assert r.status_code == 200, r.text
    return r.json()["access_key"], r.json()["secret_key"]


def _send(world, method: str, path: str, signer, body: dict | None = None):
    admind, cert, _, _ = world
    raw = b"" if body is None else json.dumps(body).encode()
    return send_signed(
        admind, cert, method, path, access_key=signer[0], secret_key=signer[1], body=raw
    )


def _register(world, signer, data_path: Path | str, name: str, **extra):
    body = {"data_path": str(data_path), "name": name, **extra}
    r = _send(world, "POST", "/v1/buckets", signer, body)
    return r.status_code, r.json() if r.content else {}


def _browse(world, signer, **params) -> tuple[int, dict]:
    """A signed `GET /v1/browse`: what the person is shown, which is where a
    client takes a `data_path` and a `register_root` from."""
    admind, cert, _, _ = world
    query = f"?{urllib.parse.urlencode(params)}" if params else ""
    r = send_signed(
        admind,
        cert,
        "GET",
        f"/v1/browse{query}",
        access_key=signer[0],
        secret_key=signer[1],
    )
    return r.status_code, r.json()


def _buckets(world, signer) -> dict[str, dict]:
    r = _send(world, "GET", "/v1/buckets", signer)
    assert r.status_code == 200, r.text
    return {b["name"]: b for b in r.json()["buckets"]}


def test_a_directory_the_caller_owns_becomes_a_bucket_of_theirs(world, login):
    _, _, _, paths = world
    status, made = _register(world, login, paths["data"] / "a", "runs")
    assert status == 201, made
    assert made["name"] == "runs"
    assert made["root"] == "data"
    # The path the proxy resolved while proving ownership, which is what was
    # stored (phase 4.1).
    assert made["data_path"] == str((paths["data"] / "a").resolve())

    # And it resolves for the person like any other bucket of theirs, with the
    # path an owner may see.
    mine = _buckets(world, login)["runs"]
    assert (mine["bucket_id"], mine["owned"]) == (made["bucket_id"], True)
    assert mine["data_path"] == made["data_path"]
    assert mine["access"] == "read_write"


def test_the_root_that_carries_the_grant_is_the_one_used(world, login):
    """`nested` may only be browsed, and sits inside `data`, which may be
    registered in. Grants across roots add up, so this is registerable — under
    `data` (phase 4.3), which is also the root the proxy is told about and the
    one it checks the grant on (phase 4.0)."""
    _, _, _, paths = world
    status, made = _register(world, login, paths["nested"] / "deep", "deep")
    assert status == 201, made
    assert made["root"] == "data"
    assert made["data_path"] == str((paths["nested"] / "deep").resolve())


def test_where_a_registration_may_not_go(world, login):
    _, _, _, paths = world
    # A real place the caller may browse, with no root above it that allows
    # registering: not `not_found`, which would send them looking for a typo.
    status, answer = _register(world, login, paths["shown"] / "x", "shown-x")
    assert (status, answer) == (403, {"error": "not_registerable"}), answer

    # Nothing of theirs at all says nothing about what exists.
    status, answer = _register(world, login, "/etc", "etc")
    assert (status, answer) == (404, {"error": "not_found"}), answer

    # A file, which only the person's own worker can tell us.
    status, answer = _register(world, login, paths["data"] / "file.txt", "afile")
    assert (status, answer) == (409, {"error": "not_a_directory"}), answer

    # And a name that cannot be a bucket's, refused before anything is asked
    # of the person's worker.
    status, answer = _register(world, login, paths["data"] / "a", "A")
    assert (status, answer) == (400, {"error": "invalid_bucket_name"}), answer


def test_the_path_stored_is_the_one_the_proxy_resolved(world, login):
    """`linked` is a root whose path is a symbolic link to `data`, which is what
    a site has whenever a published path is not the filesystem's own.

    Both spellings are right and each has a job (phase 4.1): the listing shows
    the one the person recognises, and the bucket stores the one the proxy
    canonicalised while proving ownership. Which means `registration.deny_paths`
    has two spellings to be written in, and is checked against both.
    """
    _, _, _, paths = world
    status, answer = _browse(world, login, path=str(paths["linked"]))
    assert status == 200, answer
    listing = answer["listing"]
    # What the client is shown, and offered: the link's own spelling.
    assert listing["data_path"] == str(paths["linked"])
    assert listing["register_root"] == "linked"

    status, made = _register(world, login, paths["linked"] / "a", "through-a-link")
    assert status == 201, made
    assert made["root"] == "linked"
    # What is stored is the other spelling, and the response says so.
    assert made["data_path"] == str((paths["data"] / "a").resolve())
    assert made["data_path"] != str(paths["linked"] / "a")
    assert _buckets(world, login)["through-a-link"]["data_path"] == made["data_path"]


def test_a_directory_reached_through_a_link_is_not_registerable(world, login):
    """`/_ctl/list` follows a link that stays inside its root and `/_ctl/stat`
    follows none — a link can be pointed elsewhere after the check (§7.3). So a
    person can be looking at a directory that cannot be registered, and the
    answer has to say that rather than `not_found`, which would tell them there
    is nothing where they are looking.
    """
    _, _, _, paths = world
    link = paths["data"] / "link-to-a"
    status, answer = _browse(world, login, path=str(link))
    assert status == 200, answer
    assert answer["listing"]["register_root"] == "data", "the listing offers it"

    status, answer = _register(world, login, link, "vialink")
    assert (status, answer) == (403, {"error": "not_registerable"}), answer
    assert "vialink" not in _buckets(world, login)


def test_only_a_portal_token_may_register_and_without_a_password(world, login):
    _, _, _, paths = world
    # The long-term key that browses cannot register: a bucket is how data
    # becomes readable over S3, so a credential that leaked must not make one.
    status, answer = _register(world, SEED, paths["data"] / "a", "bykey")
    assert (status, answer) == (403, {"error": "portal_token_required"}), answer

    # A client from before, still sending the password, is told its request is
    # not one rather than having a field silently dropped.
    status, answer = _register(world, login, paths["data"] / "a", "stale", password=PASSWORD)
    assert (status, answer) == (400, {"error": "malformed_request"}), answer
    assert "stale" not in _buckets(world, login)


def test_unregistering_removes_the_entry_and_leaves_the_directory(world, login):
    _, _, _, paths = world
    directory = paths["data"] / "nested"
    status, made = _register(world, login, directory, "temporary")
    assert status == 201, made

    # A long-term key may not unregister either.
    r = _send(world, "DELETE", f"/v1/buckets/{made['bucket_id']}", SEED)
    assert (r.status_code, r.json()) == (403, {"error": "portal_token_required"}), r.text

    # A bucket that is not the caller's, and one that never existed: one answer.
    r = _send(world, "DELETE", "/v1/buckets/b-nothing", login)
    assert (r.status_code, r.json()) == (404, {"error": "not_found"}), r.text

    # No password: unregistering only takes reach away.
    r = _send(world, "DELETE", f"/v1/buckets/{made['bucket_id']}", login)
    assert r.status_code == 200, r.text
    # It says when the people it was shared with stop being served (5.6); this
    # one was shared with nobody, and this `admind` has a channel.
    assert r.json()["ends_within_secs"] == 0, r.text
    assert "temporary" not in _buckets(world, login)
    # "Delete bucket" means something else in S3, and this is not that.
    assert directory.is_dir(), "the filesystem is not this service's to touch"

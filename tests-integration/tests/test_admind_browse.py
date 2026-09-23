"""`GET /v1/browse`: a person's browse roots, and one directory beneath one.

The whole chain, with nothing faked: OpenBao holds the roots and the caller's
key, `s32p-admind` answers the signed request, the proxy starts that uid's
browse worker under `restricted-exec --list`, and the worker reads the
directory.

Covered:

* the roots the caller holds a grant on, and no others, with the grant that
  decides whether registering is offered at all;
* a listing through the caller's own worker, with the entries' owner and group
  names and the absolute path a registration will name;
* paging, passed through to the worker;
* *jump to path*: an absolute path resolved to the root that holds it, and one
  under no granted root refused without the proxy being asked;
* a file where a directory was asked for, and a link leading out of the root;
* the roots still answered when the proxy cannot be reached, since reading them
  needs no proxy at all.
"""

from __future__ import annotations

import grp
import os
import pwd
import re
import subprocess
import urllib.parse
import uuid
from pathlib import Path

import pytest

from s32p_test.admind import AdmindHarness, send_signed
from s32p_test.directory import OpenBaoDirectory, User, openbao_setup
from s32p_test.groups import other_group
from s32p_test.paths import restricted_exec_binary
from s32p_test.proxy import ProxyHarness

pytestmark = pytest.mark.requires_openbao

ME = pwd.getpwuid(os.getuid())
MY_GROUP = grp.getgrgid(ME.pw_gid).gr_name
SEED = ("BROWSESEEDKEY", "browse-seed-secret")  # a test fixture, not a real secret

#: What `auth.required_group` is set to below. A group the runner is really in,
#: because the point of setting it is that a root granted to it is a root
#: granted to everyone — and the answer says *everyone* rather than naming it.
LOGIN_GROUP = grp.getgrgid(ME.pw_gid).gr_name

#: A group of theirs that is *not* everybody, so the third answer has a root
#: too. `None` on a host that gives them only the one.
OTHER_GROUP = other_group(LOGIN_GROUP)


def _skip_without_landlock() -> None:
    probe = subprocess.run(
        [str(restricted_exec_binary()), "--rox", "/", "--", "true"],
        capture_output=True,
        timeout=20,
    )
    if probe.returncode != 0:
        pytest.skip(f"Landlock is not enforced here: {probe.stdout!r}")


def _tree(base: Path) -> dict[str, Path]:
    """`data/` holds a directory, a file, a link inside the root and one out of
    it; `nested/` is a root of its own inside it; `other/` is nobody's,
    `shared/` is everybody's and `team/` one group's."""
    data = base / "data"
    (data / "a" / "sub").mkdir(parents=True)
    (data / "a" / "file.txt").write_bytes(b"12345")
    (data / "b").mkdir()
    (data / "nested" / "deep").mkdir(parents=True)
    (base / "outside").mkdir()
    (data / "rel-dir").symlink_to("a")
    (data / "out").symlink_to(base / "outside")
    (base / "other").mkdir()
    (base / "shared").mkdir()
    (base / "team").mkdir()
    return {
        "data": data,
        "nested": data / "nested",
        "other": base / "other",
        "shared": base / "shared",
        "team": base / "team",
    }


@pytest.fixture
def world(openbao_server, tmp_path_factory, tls_material):
    """OpenBao, a proxy with browse workers and its channel, and `admind`
    pointed at that channel."""
    _skip_without_landlock()
    cert, key = tls_material
    session_dir = tmp_path_factory.mktemp("admind-browse")
    creds = session_dir / "creds"
    prefix = f"admind-browse-{uuid.uuid4().hex[:8]}"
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
    # The key that signs: a long-term key, so browsing needs no login.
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
    directory.add_browse_root("other", paths["other"])
    # Granted to the login group, which is how a root open to everybody is
    # written (companion §9.7): there is no "everyone" principal.
    directory.add_browse_root(
        "shared", paths["shared"], grants=(f"group:{LOGIN_GROUP}:browse",)
    )
    # A group that is theirs and is not everybody's, so the third answer is
    # covered too. Skipped where the host gives them only the login group.
    if OTHER_GROUP is not None:
        directory.add_browse_root(
            "team", paths["team"], grants=(f"group:{OTHER_GROUP}:browse",)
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
            # Not a login provider — the seed key signs here — but this is the
            # group `admind` reads to know which grant means "everyone".
            "auth": {"required_group": LOGIN_GROUP},
        },
    )
    admind.start()
    try:
        yield admind, cert, proxy, paths
    finally:
        admind.stop()
        proxy.stop()


def _browse(admind, cert, **params) -> tuple[int, dict]:
    """A signed `GET /v1/browse`.

    The query is built from the parameters rather than written out, so its
    values are percent-encoded — `path=/a/b` goes on the wire as `%2Fa%2Fb`.
    That is what a client that builds a URL does (reqwest, `requests`,
    botocore's own serializer), and SigV4 canonicalises the encoded form: a
    literal `/` in a query value is signed verbatim by some clients and
    canonicalised as `%2F` by the service, and the two do not meet.
    """
    query = f"?{urllib.parse.urlencode(params)}" if params else ""
    r = send_signed(
        admind,
        cert,
        "GET",
        f"/v1/browse{query}",
        access_key=SEED[0],
        secret_key=SEED[1],
    )
    return r.status_code, r.json()


def _entries(answer: dict) -> dict[str, dict]:
    return {e["name"]: e for e in answer["listing"]["entries"]}


def _log(path: Path) -> str:
    return re.sub(r"\x1b\[[0-9;]*m", "", path.read_text(errors="replace"))


def test_the_roots_are_the_ones_the_caller_holds_a_grant_on(world):
    admind, cert, _, paths = world
    status, answer = _browse(admind, cert)
    assert status == 200, answer
    assert answer["roots"] == [
        {
            "name": "data",
            "path": str(paths["data"]),
            "grant": "browse_register",
            "via": {"kind": "you"},
        },
        {
            "name": "nested",
            "path": str(paths["nested"]),
            "grant": "browse",
            "via": {"kind": "you"},
        },
        # Granted to the login group in the directory, and answered as what
        # that means: a page must not tell somebody they see a root "through
        # the group s3-users" when every account that can sign in is in it
        # (web UI design §12 Q3). Which group that is, is configuration, so the
        # translation is `admind`'s — the directory only says which of the
        # caller's identities carried the grant.
        {
            "name": "shared",
            "path": str(paths["shared"]),
            "grant": "browse",
            "via": {"kind": "everyone"},
        },
    ] + (
        []
        if OTHER_GROUP is None
        else [
            # A group that is not everybody *is* named: it is a fact about this
            # person worth knowing, and it is why they can see the root.
            {
                "name": "team",
                "path": str(paths["team"]),
                "grant": "browse",
                "via": {"kind": "group", "name": OTHER_GROUP},
            },
        ]
    ), answer
    # `other` is granted to nobody, and nothing was listed.
    assert "listing" not in answer


def test_a_directory_is_listed_by_the_callers_own_worker(world):
    admind, cert, proxy, paths = world
    status, answer = _browse(admind, cert, root="data")
    assert status == 200, answer

    listing = answer["listing"]
    assert (listing["root"], listing["path"]) == ("data", "")
    assert listing["data_path"] == str(paths["data"])
    entries = _entries(answer)
    assert sorted(entries) == ["a", "b", "nested", "out", "rel-dir"]

    a = entries["a"]["meta"]
    assert (a["is_dir"], a["uid"], a["owner"]) == (True, ME.pw_uid, ME.pw_name)
    assert a["group"] == grp.getgrgid(os.stat(paths["data"] / "a").st_gid).gr_name
    # A link inside the root shows its target; one leading out says nothing.
    assert entries["rel-dir"]["symlink"] and entries["rel-dir"]["meta"]["is_dir"]
    assert entries["out"] == {"name": "out", "symlink": True}
    # It really was this uid's own worker that read it.
    assert re.search(
        rf"browse worker started.*uid={ME.pw_uid}\b", _log(proxy.log_path)
    ), _log(proxy.log_path)

    # A level down, and the absolute path follows it.
    status, answer = _browse(admind, cert, root="data", path="a")
    assert status == 200, answer
    assert answer["listing"]["data_path"] == str(paths["data"] / "a")
    assert sorted(_entries(answer)) == ["file.txt", "sub"]
    assert _entries(answer)["file.txt"]["meta"]["size"] == 5


def test_paging_reaches_the_worker(world):
    admind, cert, _, _ = world
    status, first = _browse(admind, cert, root="data", limit=2)
    assert status == 200, first
    assert sorted(_entries(first)) == ["a", "b"]
    assert first["listing"]["next"] == "b"

    status, second = _browse(admind, cert, root="data", limit=2, after="b")
    assert status == 200, second
    assert sorted(_entries(second)) == ["nested", "out"]


def test_an_absolute_path_lands_in_the_root_that_holds_it(world):
    admind, cert, _, paths = world
    # Inside `data`, one level down.
    status, answer = _browse(admind, cert, path=str(paths["data"] / "a"))
    assert status == 200, answer
    assert (answer["listing"]["root"], answer["listing"]["path"]) == ("data", "a")

    # Inside both roots; the nested one is deeper, so that is where it lands.
    status, answer = _browse(admind, cert, path=str(paths["nested"] / "deep"))
    assert status == 200, answer
    assert (answer["listing"]["root"], answer["listing"]["path"]) == ("nested", "deep")
    assert answer["listing"]["data_path"] == str(paths["nested"] / "deep")


def test_a_listing_says_which_root_a_registration_would_name(world):
    """Grants across roots add up. `nested` may only be browsed, but it sits
    inside `data`, which may be registered in — so a directory listed through
    `nested` is still registerable, under `data` (§7.2, §9.3). A client offers
    the action by reading this field rather than matching prefixes itself."""
    admind, cert, _, paths = world

    status, answer = _browse(admind, cert, root="data", path="a")
    assert (status, answer["listing"]["register_root"]) == (200, "data"), answer

    status, answer = _browse(admind, cert, root="nested")
    listing = answer["listing"]
    assert (status, listing["root"], listing["register_root"]) == (200, "nested", "data"), answer

    # Jumped to rather than navigated: the same answer, and the same roots.
    status, answer = _browse(admind, cert, path=str(paths["nested"] / "deep"))
    listing = answer["listing"]
    assert (status, listing["root"], listing["path"]) == (200, "nested", "deep"), answer
    assert listing["register_root"] == "data", answer


def test_a_path_outside_every_granted_root_is_refused(world):
    admind, cert, _, paths = world
    for query in [
        {"path": "/etc"},
        {"path": str(paths["other"])},
        {"root": "other"},
        {"root": "nope"},
    ]:
        status, answer = _browse(admind, cert, **query)
        assert (status, answer) == (404, {"error": "not_found"}), query


def test_a_file_and_a_link_out_of_the_root_are_told_apart(world):
    admind, cert, _, _ = world
    status, answer = _browse(admind, cert, root="data", path="a/file.txt")
    assert (status, answer) == (409, {"error": "not_a_directory"}), answer

    status, answer = _browse(admind, cert, root="data", path="out")
    assert (status, answer) == (404, {"error": "not_found"}), answer


def test_a_parameter_the_api_does_not_know_is_refused(world):
    admind, cert, _, _ = world
    for query in [
        {"recursive": "true"},
        {"root": "data", "limit": "lots"},
        {"path": "data/a"},
        {"root": "data", "path": "../outside"},
        # A page of nothing: refused by the API, not passed to the worker, whose
        # own refusal would reach the caller as `internal`.
        {"root": "data", "limit": 0},
    ]:
        status, answer = _browse(admind, cert, **query)
        assert (status, answer) == (400, {"error": "malformed_request"}), query


def test_the_roots_are_answered_with_the_proxy_stopped(world):
    """Reading them needs no proxy, so the picker survives one that is down —
    only the listing itself is unavailable."""
    admind, cert, proxy, _ = world
    proxy.stop()

    status, answer = _browse(admind, cert)
    assert status == 200, answer
    expected = ["data", "nested", "shared"] + ([] if OTHER_GROUP is None else ["team"])
    assert [r["name"] for r in answer["roots"]] == expected

    status, answer = _browse(admind, cert, root="data")
    assert (status, answer) == (503, {"error": "browse_unavailable"}), answer
    assert "the proxy could not answer a browse call" in _log(admind.log_path)

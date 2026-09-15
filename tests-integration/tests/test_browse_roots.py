"""Browse roots in the directory, through `s32p-ctl`, on both backends.

Which roots a person sees is decided in `s32p_directory::browse` and covered by
its unit tests. What only a run against the backends shows:

* `browse-root add | grant | revoke | rm | ls` write and read the same thing on
  YAML and on OpenBao, the latter under the admin AppRole's policy;
* a root's name is one root's, is given up by a rename or a removal, and is
  claimed again by an import;
* a root travels through export and import;
* on OpenBao, a root is stored and indexed where data resolution never reads:
  not under `buckets/`, `index/group/` or `index/uid_grant/`.
"""

from __future__ import annotations

import uuid

import pytest
import requests

from s32p_test.directory import CtlError, OpenBaoDirectory, YamlDirectory, openbao_setup

GROUP = "physics"
# A uid in a document only; no passwd entry is needed.
UID = 424242


def _openbao_directory(server, tmp_path) -> OpenBaoDirectory:
    """A directory of its own prefix, written through the admin AppRole, so the
    policy is exercised on the new paths too."""
    creds = tmp_path / "creds"
    prefix = f"browse-{uuid.uuid4().hex[:8]}"
    openbao_setup(
        address=server.address,
        token=server.root_token,
        proxy_role_id_file=creds / "proxy-role-id",
        proxy_secret_id_file=creds / "proxy-secret-id",
        admin_role_id_file=creds / "admin-role-id",
        admin_secret_id_file=creds / "admin-secret-id",
        prefix=prefix,
    )
    d = OpenBaoDirectory(
        address=server.address,
        role_id_file=creds / "admin-role-id",
        secret_id_file=creds / "admin-secret-id",
        prefix=prefix,
    )
    d.server = server  # type: ignore[attr-defined]
    return d


@pytest.fixture(params=["yaml", pytest.param("openbao", marks=pytest.mark.requires_openbao)])
def directory(request, tmp_path):
    if request.param == "yaml":
        return YamlDirectory(tmp_path / "directory.yaml")
    return _openbao_directory(request.getfixturevalue("openbao_server"), tmp_path)


def test_a_root_is_added_granted_listed_and_removed(directory):
    root_id = directory.add_browse_root("scratch", "/scratch", grants=(f"group:{GROUP}:browse",))
    assert directory.list_browse_roots() == [[root_id, "scratch", "/scratch", f"group:{GROUP}=browse"]]

    directory.grant_browse_root(root_id, uid=UID, grant="browse_register")
    # Replaces the group's grant rather than adding a second one.
    directory.grant_browse_root(root_id, group=GROUP, grant="browse_register")
    assert directory.list_browse_roots()[0][3] == (
        f"group:{GROUP}=browse_register,uid:{UID}=browse_register"
    )

    assert directory.revoke_browse_root(root_id, group=GROUP) == "ok"
    assert directory.revoke_browse_root(root_id, group=GROUP) == "no such grant"
    assert directory.list_browse_roots()[0][3] == f"uid:{UID}=browse_register"

    assert directory.rm_browse_root(root_id) == "ok"
    assert directory.rm_browse_root(root_id) == "no such browse root"
    assert directory.list_browse_roots() == []


def test_a_root_is_granted_to_groups_and_uids_never_to_an_access_key(directory):
    with pytest.raises(CtlError) as refused:
        directory.add_browse_root("scratch", "/scratch", grants=("ak:SOMEKEY:browse",))
    assert "cannot be granted to an access key" in refused.value.stderr
    assert directory.list_browse_roots() == []


@pytest.mark.parametrize("path", ["scratch", "/", "/scratch/", "/scratch/../etc"])
def test_a_root_path_is_absolute_and_plain(directory, path):
    with pytest.raises(CtlError) as refused:
        directory.add_browse_root("scratch", path)
    assert "invalid browse root path" in refused.value.stderr


def test_a_root_name_is_one_roots_until_it_is_given_up(directory):
    directory.add_browse_root("scratch", "/scratch", root_id="r-first")
    with pytest.raises(CtlError) as refused:
        directory.add_browse_root("scratch", "/data", root_id="r-second")
    assert "already used by browse root r-first" in refused.value.stderr

    # A rename gives the old name up, and so does a removal.
    directory.add_browse_root("scratch-old", "/scratch", root_id="r-first")
    directory.add_browse_root("scratch", "/data", root_id="r-second")
    directory.rm_browse_root("r-second")
    directory.add_browse_root("scratch", "/elsewhere", root_id="r-third")

    names = {row[0]: row[1] for row in directory.list_browse_roots()}
    assert names == {"r-first": "scratch-old", "r-third": "scratch"}


def test_a_root_travels_through_export_and_import(directory, tmp_path):
    root_id = directory.add_browse_root(
        "scratch", "/scratch", grants=(f"group:{GROUP}:browse_register", f"uid:{UID}:browse")
    )
    before = directory.list_browse_roots()
    exported = tmp_path / "exported.yaml"
    directory.export_yaml(exported)
    assert "browse_roots:" in exported.read_text()

    directory.rm_browse_root(root_id)
    directory.import_yaml(exported)
    assert directory.list_browse_roots() == before
    # Its name is claimed again.
    with pytest.raises(CtlError):
        directory.add_browse_root("scratch", "/data", root_id="r-other")


def _kv_get(d: OpenBaoDirectory, rel: str) -> dict | None:
    r = requests.get(
        f"{d.server.address}/v1/{d.kv_mount}/data/{d.prefix}/{rel}",  # type: ignore[attr-defined]
        headers={"X-Vault-Token": d.server.root_token},  # type: ignore[attr-defined]
        timeout=5,
    )
    if r.status_code == 404:
        return None
    r.raise_for_status()
    return r.json()["data"]["data"]


@pytest.mark.requires_openbao
def test_a_root_is_stored_and_indexed_apart_from_buckets(openbao_server, tmp_path):
    d = _openbao_directory(openbao_server, tmp_path)
    root_id = d.add_browse_root(
        "scratch", "/scratch", grants=(f"group:{GROUP}:browse", f"uid:{UID}:browse_register")
    )

    assert _kv_get(d, f"browse_roots/{root_id}")["path"] == "/scratch"
    assert _kv_get(d, f"index/browse_group/{GROUP}") == {"root_ids": [root_id]}
    assert _kv_get(d, f"index/browse_uid/{UID}") == {"root_ids": [root_id]}
    assert _kv_get(d, "index/browse_name/scratch") == {"root_id": root_id}
    # Nothing data resolution reads names it.
    for rel in (f"buckets/{root_id}", f"index/group/{GROUP}", f"index/uid_grant/{UID}"):
        assert _kv_get(d, rel) is None, rel

    d.revoke_browse_root(root_id, group=GROUP)
    assert _kv_get(d, f"index/browse_group/{GROUP}") is None, "a withdrawn grant leaves its index"

    d.rm_browse_root(root_id)
    for rel in (f"browse_roots/{root_id}", f"index/browse_uid/{UID}", "index/browse_name/scratch"):
        assert _kv_get(d, rel) is None, rel

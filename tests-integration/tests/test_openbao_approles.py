"""`s32p-ctl setup` and `s32p-ctl secret-id` against a real OpenBao.

`setup` creates three AppRoles (s32p-proxy, s32p-admin, s32p-admind), may
bind them to source addresses, and issues a new secret id for each on every
run; `secret-id ls / rm / prune` find and revoke the ones no longer in use.

A dev server of its own, not the session's `openbao_server`: policies are
global in OpenBao and `setup` rewrites them, and a role bound to an address
other than loopback would lock out every other module that logs in with it.
"""

from __future__ import annotations

import os
import shutil
import stat
import subprocess

import pytest
import requests

from s32p_test.openbao import OpenBaoServer
from s32p_test.paths import s32p_ctl_binary

pytestmark = pytest.mark.requires_openbao


@pytest.fixture(scope="module")
def bao(tmp_path_factory):
    binary = shutil.which(os.environ.get("S32P_BAO_BIN", "bao"))
    if binary is None:
        pytest.skip("needs the `bao` binary on PATH (set S32P_BAO_BIN to override)")
    srv = OpenBaoServer(bao_bin=binary, work_dir=tmp_path_factory.mktemp("openbao-approles"))
    srv.start()
    try:
        yield srv
    finally:
        srv.stop()


def ctl(bao, *args, token=True):
    cmd = [str(s32p_ctl_binary()), "--backend", "openbao", "--address", bao.address]
    if token:
        cmd += ["--token", bao.root_token]
    env = {k: v for k, v in os.environ.items() if k not in ("VAULT_TOKEN", "VAULT_ADDR")}
    return subprocess.run(cmd + list(args), capture_output=True, text=True, env=env)


def ok(result):
    assert result.returncode == 0, result.stderr
    return result


def api(bao, method, path, **kw):
    return requests.request(
        method, f"{bao.address}/v1/{path}", headers={"X-Vault-Token": bao.root_token}, **kw
    )


def login(bao, role_id, secret_id):
    return requests.post(
        f"{bao.address}/v1/auth/approle/login",
        json={"role_id": role_id, "secret_id": secret_id},
    )


def setup(bao, tmp_path, *extra):
    files = {
        f"{role}_{kind}": tmp_path / f"{role}_{kind}"
        for role in ("proxy", "admin", "admind")
        for kind in ("role_id", "secret_id")
    }
    args = ["setup"]
    for name, path in files.items():
        args += [f"--{name.replace('_', '-')}-file", str(path)]
    ok(ctl(bao, *args, *extra))
    return {name: path.read_text().strip() for name, path in files.items()}, files


def accessors(bao, role):
    out = ok(ctl(bao, "secret-id", "ls", "--role", role)).stdout
    return [line.split("\t")[1] for line in out.splitlines() if "(no secret ids)" not in line]


def test_setup_creates_a_role_for_admind_with_a_policy_of_its_own(bao, tmp_path):
    creds, files = setup(bao, tmp_path)

    for path in files.values():
        assert stat.S_IMODE(path.stat().st_mode) == 0o600

    role = api(bao, "GET", "auth/approle/role/s32p-admind").json()["data"]
    assert role["token_policies"] == ["s32p-admind"]
    policy = api(bao, "GET", "sys/policies/acl/s32p-admind").json()["data"]["policy"]
    assert '"secret/data/s32p/*"' in policy and '"create"' in policy

    r = login(bao, creds["admind_role_id"], creds["admind_secret_id"])
    assert r.status_code == 200, r.text
    assert r.json()["auth"]["token_policies"] == ["s32p-admind"]


def test_a_role_bound_elsewhere_refuses_a_login_from_here_and_keeps_its_binding(
    bao, tmp_path
):
    # Loopback for the proxy and admind, another network for the operator's
    # role: the test talks to OpenBao from 127.0.0.1.
    creds, _ = setup(bao, tmp_path, "--cidr", "127.0.0.1", "--admin-cidr", "192.0.2.0/24")

    role = api(bao, "GET", "auth/approle/role/s32p-admin").json()["data"]
    assert role["secret_id_bound_cidrs"] == ["192.0.2.0/24"]
    assert login(bao, creds["proxy_role_id"], creds["proxy_secret_id"]).status_code == 200
    refused = login(bao, creds["admin_role_id"], creds["admin_secret_id"])
    assert refused.status_code != 200
    assert "CIDR" in refused.text

    # A later setup that names no address leaves the binding alone.
    ok(ctl(bao, "setup"))
    role = api(bao, "GET", "auth/approle/role/s32p-admin").json()["data"]
    assert role["secret_id_bound_cidrs"] == ["192.0.2.0/24"]

    # Free it again for the tests after this one.
    api(
        bao,
        "POST",
        "auth/approle/role/s32p-admin",
        json={"secret_id_bound_cidrs": [], "token_bound_cidrs": []},
    )


def test_a_binding_that_is_not_an_address_is_refused_before_anything_is_written(bao):
    r = ctl(bao, "setup", "--cidr", "10.0.0.300")
    assert r.returncode != 0
    assert "neither an IP address nor a CIDR" in r.stderr


def test_prune_revokes_every_secret_id_but_the_one_in_use(bao, tmp_path):
    setup(bao, tmp_path / "old")
    creds, files = setup(bao, tmp_path / "new")
    before = accessors(bao, "proxy")
    assert len(before) >= 2

    report = ctl(bao, "secret-id", "prune", "--role", "proxy", "--in-use", str(files["proxy_secret_id"]))
    assert report.returncode == 2, report.stderr
    assert accessors(bao, "proxy") == before, "a report run must revoke nothing"

    ok(
        ctl(
            bao, "secret-id", "prune", "--role", "proxy",
            "--in-use", str(files["proxy_secret_id"]), "--write",
        )
    )
    after = accessors(bao, "proxy")
    assert len(after) == 1
    assert login(bao, creds["proxy_role_id"], creds["proxy_secret_id"]).status_code == 200

    # Nothing left to do: a report run now exits 0.
    ok(ctl(bao, "secret-id", "prune", "--role", "proxy", "--in-use", str(files["proxy_secret_id"])))


def test_prune_refuses_to_keep_nothing_and_a_file_of_another_role(bao, tmp_path):
    _, files = setup(bao, tmp_path)

    r = ctl(bao, "secret-id", "prune", "--role", "admind", "--write")
    assert r.returncode != 0 and "every secret id" in r.stderr

    r = ctl(
        bao, "secret-id", "prune", "--role", "admind",
        "--in-use", str(files["proxy_secret_id"]), "--write",
    )
    assert r.returncode != 0 and "holds no secret id of role s32p-admind" in r.stderr
    assert accessors(bao, "admind"), "a refused prune must revoke nothing"


def test_keep_newest_keeps_the_last_secret_id_issued(bao, tmp_path):
    for i in range(3):
        _, files = setup(bao, tmp_path / str(i))
    ok(ctl(bao, "secret-id", "prune", "--role", "admin", "--keep-newest", "1", "--write"))

    out = ok(
        ctl(bao, "secret-id", "ls", "--role", "admin", "--in-use", str(files["admin_secret_id"]))
    ).stdout.splitlines()
    assert len(out) == 1
    assert "in use:" in out[0]


def test_rm_revokes_by_accessor_and_names_an_unknown_one(bao, tmp_path):
    creds, _ = setup(bao, tmp_path)
    target = accessors(bao, "admind")[0]

    r = ctl(bao, "secret-id", "rm", "--role", "admind", "no-such-accessor")
    assert r.returncode != 0 and "no-such-accessor" in r.stderr

    ok(ctl(bao, "secret-id", "rm", "--role", "admind", target))
    assert target not in accessors(bao, "admind")


def test_the_secret_ids_themselves_are_never_listed(bao, tmp_path):
    creds, files = setup(bao, tmp_path)
    out = ok(ctl(bao, "secret-id", "ls", "--in-use", str(files["admind_secret_id"]))).stdout
    for name in ("proxy_secret_id", "admin_secret_id", "admind_secret_id"):
        assert creds[name] not in out
    assert "s32p-proxy" in out and "s32p-admin\t" in out and "s32p-admind" in out


def test_secret_id_commands_need_a_token(bao):
    r = ctl(bao, "secret-id", "ls", token=False)
    assert r.returncode != 0 and "needs a token" in r.stderr

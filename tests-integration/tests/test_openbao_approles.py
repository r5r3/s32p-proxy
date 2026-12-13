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


def test_role_sets_up_only_the_roles_named(bao, tmp_path):
    setup(bao, tmp_path / "all")
    before = {r: accessors(bao, r) for r in ("proxy", "admin", "admind")}
    admind_binding = api(bao, "GET", "auth/approle/role/s32p-admind").json()["data"][
        "secret_id_bound_cidrs"
    ]
    ok(ctl(bao, "setup", "--role", "proxy", "--cidr", "127.0.0.2"))
    before["proxy"] = accessors(bao, "proxy")

    out = ok(ctl(bao, "setup", "--role", "proxy", "--cidr", "127.0.0.1")).stdout
    assert "s32p-proxy" in out and "s32p-admin " not in out and "s32p-admind" not in out

    assert len(accessors(bao, "proxy")) == len(before["proxy"]) + 1
    assert accessors(bao, "admin") == before["admin"]
    assert accessors(bao, "admind") == before["admind"]
    # --cidr went to the proxy role only
    assert api(bao, "GET", "auth/approle/role/s32p-proxy").json()["data"][
        "secret_id_bound_cidrs"
    ] == ["127.0.0.1/32"]
    assert (
        api(bao, "GET", "auth/approle/role/s32p-admind").json()["data"]["secret_id_bound_cidrs"]
        == admind_binding
    )

    r = ctl(bao, "setup", "--role", "proxy", "--admind-cidr", "127.0.0.1")
    assert r.returncode != 0 and "--admind-cidr" in r.stderr


def write_configs(bao, tmp_path, prefix="s32p"):
    etc = tmp_path / "etc"
    etc.mkdir()
    proxy = etc / "s32p-proxy.yaml"
    proxy.write_text(
        "auth:\n"
        "  backend: openbao\n"
        "  openbao:\n"
        f"    address: {bao.address}\n"
        f"    role_id_file: {etc}/proxy_role_id\n"
        f"    secret_id_file: {etc}/proxy_secret_id\n"
        f"    admin_role_id_file: {etc}/admin_role_id\n"
        f"    admin_secret_id_file: {etc}/admin_secret_id\n"
        "    kv_mount: secret\n"
        "    prefix: s32p\n"
    )
    admind = etc / "admind.yaml"
    admind.write_text(
        "bind: 127.0.0.1:8081\n"
        "openbao:\n"
        f"  address: {bao.address}\n"
        f"  role_id_file: {etc}/admind_role_id\n"
        f"  secret_id_file: {etc}/admind_secret_id\n"
        "  kv_mount: secret\n"
        f"  prefix: {prefix}\n"
    )
    return etc, proxy, admind


def ctl_config(bao, proxy, *args):
    cmd = [str(s32p_ctl_binary()), "--config", str(proxy), "--token", bao.root_token]
    env = {k: v for k, v in os.environ.items() if k not in ("VAULT_TOKEN", "VAULT_ADDR")}
    return subprocess.run(cmd + list(args), capture_output=True, text=True, env=env)


def test_setup_writes_the_files_the_configs_name(bao, tmp_path):
    etc, proxy, admind = write_configs(bao, tmp_path)
    out = ok(ctl_config(bao, proxy, "setup", "--admind-config", str(admind))).stdout

    for name in (
        "proxy_role_id", "proxy_secret_id", "admin_role_id", "admin_secret_id",
        "admind_role_id", "admind_secret_id",
    ):
        path = etc / name
        assert path.exists(), name
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        assert f"wrote {path}" in out

    r = login(bao, (etc / "admind_role_id").read_text(), (etc / "admind_secret_id").read_text())
    assert r.status_code == 200, r.text

    # The admin pair from the config is what s32p-ctl logs in with afterwards.
    env = {k: v for k, v in os.environ.items() if k not in ("VAULT_TOKEN", "VAULT_ADDR")}
    r = subprocess.run(
        [str(s32p_ctl_binary()), "--config", str(proxy), "user", "ls"],
        capture_output=True, text=True, env=env,
    )
    assert r.returncode == 0, r.stderr


def test_with_role_only_that_roles_files_are_written(bao, tmp_path):
    etc, proxy, admind = write_configs(bao, tmp_path)
    ok(ctl_config(bao, proxy, "setup", "--role", "admind", "--admind-config", str(admind)))
    assert sorted(p.name for p in etc.glob("*_id")) == ["admind_role_id", "admind_secret_id"]


def test_an_admind_config_for_another_prefix_is_refused(bao, tmp_path):
    etc, proxy, admind = write_configs(bao, tmp_path, prefix="elsewhere")
    before = accessors(bao, "admind")
    r = ctl_config(bao, proxy, "setup", "--admind-config", str(admind))
    assert r.returncode != 0 and "openbao.prefix" in r.stderr
    assert accessors(bao, "admind") == before, "a refused setup must issue nothing"
    assert not list(etc.glob("*_id"))


def lookup(bao, role, secret_id):
    return api(
        bao, "POST", f"auth/approle/role/{role}/secret-id/lookup", json={"secret_id": secret_id}
    ).json()["data"]


def setup_for_host(bao, tmp_path, host, secret_cidr):
    """`setup --role admind` as if run for `host`, its secret id bound to `secret_cidr`."""
    role_id, secret_id = tmp_path / host / "role_id", tmp_path / host / "secret_id"
    ok(
        ctl(
            bao, "setup", "--role", "admind",
            "--admind-cidr", "127.0.0.0/8,10.9.9.0/24",
            "--host", host, "--secret-cidr", secret_cidr,
            "--admind-role-id-file", str(role_id), "--admind-secret-id-file", str(secret_id),
        )
    )
    return role_id.read_text().strip(), secret_id.read_text().strip(), secret_id


def test_a_secret_id_carries_its_host_and_works_from_that_host_only(bao, tmp_path):
    role_id, here, _ = setup_for_host(bao, tmp_path, "vm-a", "127.0.0.1")
    _, elsewhere, _ = setup_for_host(bao, tmp_path, "vm-b", "10.9.9.9")

    info = lookup(bao, "s32p-admind", here)
    assert info["metadata"] == {"s32p_host": "vm-a"}
    assert info["cidr_list"] == ["127.0.0.1/32"]
    assert login(bao, role_id, here).status_code == 200

    # The role admits both hosts; vm-b's secret id is still refused from here.
    r = login(bao, role_id, elsewhere)
    assert r.status_code != 200 and "secret ID" in r.text

    out = ok(ctl(bao, "secret-id", "ls", "--role", "admind", "--host", "vm-b")).stdout
    assert out.count("\n") == 1 and "host vm-b" in out and "cidrs 10.9.9.9/32" in out


def test_prune_for_one_host_leaves_the_other_hosts_secret_ids_alone(bao, tmp_path):
    _, _, _ = setup_for_host(bao, tmp_path / "1", "vm-a", "127.0.0.1")
    role_id, a_now, a_file = setup_for_host(bao, tmp_path / "2", "vm-a", "127.0.0.1")
    _, b_now, _ = setup_for_host(bao, tmp_path / "3", "vm-b", "10.9.9.9")

    def of(host):
        out = ok(ctl(bao, "secret-id", "ls", "--role", "admind", "--host", host)).stdout
        return [line.split("\t")[1] for line in out.splitlines() if "(no secret ids)" not in line]

    b_before = of("vm-b")
    out = ok(
        ctl(
            bao, "secret-id", "prune", "--role", "admind", "--host", "vm-a",
            "--in-use", str(a_file), "--write",
        )
    ).stdout
    assert "not issued for vm-a left alone" in out
    assert len(of("vm-a")) == 1
    assert of("vm-b") == b_before
    assert lookup(bao, "s32p-admind", b_now)["metadata"] == {"s32p_host": "vm-b"}
    assert login(bao, role_id, a_now).status_code == 200


def test_setup_records_this_machines_name_by_default(bao, tmp_path):
    with open("/proc/sys/kernel/hostname") as f:
        me = f.read().strip()
    _, files = setup(bao, tmp_path)
    secret = files["admind_secret_id"].read_text().strip()
    assert lookup(bao, "s32p-admind", secret)["metadata"] == {"s32p_host": me}

    out = ok(ctl(bao, "secret-id", "ls", "--role", "admind", "--this-host")).stdout
    assert out and all(f"host {me}" in line for line in out.splitlines())


def test_a_secret_binding_outside_the_roles_is_refused_by_openbao(bao, tmp_path):
    r = ctl(
        bao, "setup", "--role", "admind", "--admind-cidr", "127.0.0.0/8",
        "--secret-cidr", "192.0.2.1",
    )
    assert r.returncode != 0
    assert "s32p-admind" in r.stderr and "subset" in r.stderr

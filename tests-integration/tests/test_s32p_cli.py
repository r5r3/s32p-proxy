"""`s32p`, the user CLI, against a real `admind` over a real OpenBao directory.

Its unit tests cover what the program does on its own. What only a run against
the service shows:

* the Rust signer is accepted, and `--json` is the service's response as sent —
  nothing lost on the way through the contract's types;
* the site file and the flags that override it decide where `s32p` connects and
  which CA it trusts, and the service's certificate really is verified;
* a refusal reaches the person as a sentence with the contract's code, exit 1,
  and never with the secret in it;
* `s32p login` keeps a private token that later commands sign with, for that
  service only, and a login that has ended is explained and forgotten.
"""

from __future__ import annotations

import json
import os
import pwd
import re
import stat
import subprocess
import uuid
from dataclasses import dataclass
from pathlib import Path

import pytest
import yaml

from s32p_test.admind import AdmindHarness, send_signed
from s32p_test.directory import Bucket, Grant, OpenBaoDirectory, User, openbao_setup
from s32p_test.paths import s32p_binary
from s32p_test.tls import make_pki

pytestmark = pytest.mark.requires_openbao

KEY = "S32PCLIUSER1"
NOBODY_KEY = "S32PCLINOBODY1"
SECRET = "s32p-cli-secret"  # a test fixture, not a real secret
PASSWORD = "s32p-cli-password"  # the running user's, for the static login provider

# An owner with no passwd entry: reported by uid, without a username.
OTHER_UID = 525252
# A uid no passwd database here has.
NOBODY_UID = 3_999_999_999


@dataclass(frozen=True, slots=True)
class World:
    harness: AdmindHarness
    me: pwd.struct_passwd
    buckets: Path
    # The site file a login node would have: the service's URL and the site CA.
    site: Path


@pytest.fixture(scope="module")
def world(openbao_server, tmp_path_factory, tls_material, tls_ca):
    """An `admind` over a directory where the running user owns `data`, and
    another uid shares one bucket under its own name and one under `data`."""
    cert, key = tls_material
    session = tmp_path_factory.mktemp("s32p-cli")
    creds = session / "openbao-creds"
    # A prefix of its own: the OpenBao server is shared with other modules.
    prefix = f"s32p-cli-{uuid.uuid4().hex[:8]}"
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
    directory.add_user(User(
        access_key=KEY,
        secret_key=SECRET,
        username=me.pw_name,
        uid=me.pw_uid,
        gid=me.pw_gid,
    ))
    directory.add_user(User(
        access_key=NOBODY_KEY,
        secret_key=SECRET,
        username="s32p-cli-nobody",
        uid=NOBODY_UID,
        gid=NOBODY_UID,
    ))

    buckets = session / "buckets"
    to_me = str(me.pw_uid)
    directory.add_bucket(Bucket(
        name="data",
        data_path=buckets / "mine",
        grants=(Grant("uid", to_me, "read_write"),),
        bucket_id="cli-mine",
        owner_uid=me.pw_uid,
    ))
    directory.add_bucket(Bucket(
        name="theirs",
        data_path=buckets / "theirs",
        grants=(Grant("uid", to_me, "read_only", share_as="from-them"),),
        bucket_id="cli-theirs",
        owner_uid=OTHER_UID,
    ))
    directory.add_bucket(Bucket(
        name="clash",
        data_path=buckets / "clash",
        grants=(Grant("uid", to_me, "read_only", share_as="data"),),
        bucket_id="cli-clash",
        owner_uid=OTHER_UID,
    ))

    # The running user can log in too, through the static provider the suite's
    # build carries.
    users = session / "users.yaml"
    users.write_text(yaml.safe_dump({"users": [{
        "username": me.pw_name,
        "password": PASSWORD,
        "uid": me.pw_uid,
        "groups": ["s3-users"],
    }]}))
    users.chmod(0o600)

    h = AdmindHarness(
        session_dir=session,
        cert=cert,
        key=key,
        openbao_address=openbao_server.address,
        openbao_prefix=prefix,
        role_id_file=creds / "admin-role-id",
        secret_id_file=creds / "admin-secret-id",
        extra_config={"auth": {"required_group": "s3-users", "static_users": str(users)}},
    )
    site = session / "client.yaml"
    site.write_text(yaml.safe_dump({"admin_url": h.base_url, "ca_file": str(tls_ca)}))
    h.start()
    try:
        yield World(harness=h, me=me, buckets=buckets, site=site)
    finally:
        h.stop()


def s32p(
    *args: str, stdin: str = SECRET + "\n", home: Path | None = None
) -> subprocess.CompletedProcess[str]:
    """Run `s32p`. Its stdin is a pipe, not a terminal, so it reads a secret or a
    password from there — as a script would pipe one in. `home` is where it keeps
    its login."""
    env = None if home is None else {**os.environ, "HOME": str(home)}
    return subprocess.run(
        [str(s32p_binary()), *args],
        input=stdin,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
        env=env,
    )


def _cells(text: str) -> list[list[str]]:
    """A printed table, split into cells at the two-space column gaps."""
    return [re.split(r" {2,}", line) for line in text.splitlines()]


@pytest.mark.parametrize("command", ["buckets", "conflicts"])
def test_the_json_is_the_services_response(world, tls_material, command):
    """`s32p` signs, and `admind` accepts; the response it prints back equals
    the one the service sends a request signed elsewhere."""
    run = s32p("--config", str(world.site), "--access-key", KEY, "--json", command)
    assert run.returncode == 0, run.stderr

    cert, _ = tls_material
    direct = send_signed(
        world.harness, cert, "GET", f"/v1/{command}", access_key=KEY, secret_key=SECRET
    )
    assert direct.status_code == 200, direct.text
    assert json.loads(run.stdout) == direct.json()
    # Not two empty answers agreeing.
    assert [c["bucket_id"] for c in direct.json()["conflicts"]] == ["cli-clash"]


def test_the_table_says_whose_each_bucket_is_and_what_is_hidden(world):
    run = s32p("--config", str(world.site), "buckets", "--access-key", KEY)
    assert run.returncode == 0, run.stderr
    assert _cells(run.stdout) == [
        ["NAME", "ACCESS", "OWNER", "VIA", "PATH"],
        ["data", "read-write", "you", "owner", str(world.buckets / "mine")],
        ["from-them", "read-only", f"uid {OTHER_UID}", "shared with you"],
        [""],
        ["Hidden, because another bucket already has the name:"],
        ["NAME", "BUCKET ID", "KEPT BY", "OWNER", "VIA"],
        ["data", "cli-clash", "cli-mine", f"uid {OTHER_UID}", "shared with you"],
    ], run.stdout


def test_the_flags_override_the_site_file(world, tmp_path, tls_ca):
    """A site file with the wrong address and a CA that did not sign the
    service's certificate. Each flag is seen to take effect: the address alone
    reaches the service and fails verification; with the CA too, it works."""
    other = make_pki(tmp_path / "other-ca", sans=("IP:127.0.0.1",))
    stale = tmp_path / "client.yaml"
    stale.write_text(yaml.safe_dump({"admin_url": "https://127.0.0.1:1", "ca_file": str(other.ca)}))
    base = ("--config", str(stale), "--access-key", KEY, "buckets")

    unreachable = s32p(*base)
    assert unreachable.returncode == 1, unreachable.stdout
    assert "Connection refused" in unreachable.stderr, unreachable.stderr

    wrong_ca = s32p(*base, "--admin-url", world.harness.base_url)
    assert wrong_ca.returncode == 1, wrong_ca.stdout
    assert "invalid peer certificate" in wrong_ca.stderr, wrong_ca.stderr

    both = s32p(*base, "--admin-url", world.harness.base_url, "--ca-file", str(tls_ca))
    assert both.returncode == 0, both.stderr
    assert both.stdout.startswith("NAME"), both.stdout


def test_without_the_site_ca_the_certificate_is_not_trusted(world, tmp_path):
    """No `ca_file`: the system roots, which do not hold the test CA. The
    handshake fails rather than the request going to an unverified server."""
    site = tmp_path / "client.yaml"
    site.write_text(yaml.safe_dump({"admin_url": world.harness.base_url}))
    run = s32p("--config", str(site), "--access-key", KEY, "buckets")
    assert run.returncode == 1, run.stdout
    assert run.stderr.startswith("s32p: could not reach the admin API"), run.stderr
    assert "invalid peer certificate" in run.stderr, run.stderr


def test_a_wrong_secret_is_a_sentence_with_the_code(world):
    wrong = "not-the-secret"
    run = s32p("--config", str(world.site), "--access-key", KEY, "buckets", stdin=wrong)
    assert (run.returncode, run.stdout) == (1, ""), run.stdout
    assert run.stderr.startswith(
        "s32p: the access key or its secret is wrong (invalid_credentials"
    ), run.stderr
    assert wrong not in run.stderr


def test_a_key_whose_account_does_not_exist_here_is_not_entitled(world):
    run = s32p("--config", str(world.site), "--access-key", NOBODY_KEY, "buckets")
    assert (run.returncode, run.stdout) == (1, ""), run.stdout
    assert run.stderr.startswith(
        "s32p: the account this key belongs to does not exist on the service's host (not_entitled"
    ), run.stderr
    assert SECRET not in run.stderr


def _login(world, home: Path, password: str = PASSWORD) -> subprocess.CompletedProcess[str]:
    return s32p("--config", str(world.site), "login", stdin=password + "\n", home=home)


def _token_file(home: Path) -> Path:
    return home / ".s32p" / "token.json"


def test_login_keeps_a_private_token_that_later_commands_sign_with(world, tls_material, tmp_path):
    run = _login(world, tmp_path)
    assert run.returncode == 0, run.stderr
    assert run.stdout.startswith(f"Logged in as {world.me.pw_name}."), run.stdout

    token_file = _token_file(tmp_path)
    assert stat.S_IMODE(token_file.stat().st_mode) == 0o600
    assert stat.S_IMODE(token_file.parent.stat().st_mode) == 0o700
    assert PASSWORD not in token_file.read_text(), "the password is never kept"

    # Nothing on stdin: the token signs, and no secret is asked for.
    listed = s32p("--config", str(world.site), "--json", "buckets", stdin="", home=tmp_path)
    assert listed.returncode == 0, listed.stderr
    cert, _ = tls_material
    direct = send_signed(
        world.harness, cert, "GET", "/v1/buckets", access_key=KEY, secret_key=SECRET
    )
    assert json.loads(listed.stdout) == direct.json(), "the same person, whichever credential"


def test_logout_ends_the_token_on_the_service_and_here(world, tls_material, tmp_path):
    assert _login(world, tmp_path).returncode == 0
    token = json.loads(_token_file(tmp_path).read_text())

    out = s32p("--config", str(world.site), "logout", stdin="", home=tmp_path)
    assert (out.returncode, out.stdout) == (0, "logged out\n"), out.stderr
    assert not _token_file(tmp_path).exists()

    cert, _ = tls_material
    r = send_signed(
        world.harness,
        cert,
        "GET",
        "/v1/buckets",
        access_key=token["access_key"],
        secret_key=token["secret_key"],
    )
    assert (r.status_code, r.json()) == (401, {"error": "invalid_credentials"})

    after = s32p("--config", str(world.site), "buckets", stdin="", home=tmp_path)
    assert after.returncode == 1 and "not logged in" in after.stderr, after.stderr


def test_a_login_ended_elsewhere_is_explained_and_forgotten(world, tls_material, tmp_path):
    assert _login(world, tmp_path).returncode == 0
    token = json.loads(_token_file(tmp_path).read_text())
    cert, _ = tls_material
    ended = send_signed(
        world.harness,
        cert,
        "POST",
        "/v1/auth/logout",
        access_key=token["access_key"],
        secret_key=token["secret_key"],
    )
    assert ended.status_code == 204, ended.text

    run = s32p("--config", str(world.site), "buckets", stdin="", home=tmp_path)
    assert run.returncode == 1, run.stdout
    assert run.stderr.startswith("s32p: your login has ended"), run.stderr
    assert "(invalid_credentials)" in run.stderr, run.stderr
    assert not _token_file(tmp_path).exists(), "a token that will never work again is removed"


def test_a_wrong_password_keeps_nothing(world, tmp_path):
    run = _login(world, tmp_path, password="not-the-password")
    assert run.returncode == 1, run.stdout
    assert run.stderr.startswith(
        "s32p: the username or password is wrong (invalid_credentials"
    ), run.stderr
    assert "not-the-password" not in run.stderr
    assert not _token_file(tmp_path).exists()


def test_a_token_others_can_read_is_not_used(world, tmp_path):
    assert _login(world, tmp_path).returncode == 0
    _token_file(tmp_path).chmod(0o644)
    run = s32p("--config", str(world.site), "buckets", stdin="", home=tmp_path)
    assert run.returncode == 1, run.stdout
    assert "open to other users" in run.stderr, run.stderr


def test_a_token_is_sent_only_to_the_service_that_issued_it(world, tmp_path):
    assert _login(world, tmp_path).returncode == 0
    run = s32p(
        "--config", str(world.site), "--admin-url", "https://127.0.0.1:1", "buckets",
        stdin="", home=tmp_path,
    )  # fmt: skip
    assert run.returncode == 1, run.stdout
    assert "run `s32p login` for this service" in run.stderr, run.stderr
    assert "could not reach" not in run.stderr, "refused before anything was sent"


def test_an_unusable_address_is_refused_before_the_secret_is_read(world):
    """Nothing on stdin: had `s32p` read the secret first, it would say none was
    given. It names the address instead — a person at a prompt learns of a
    misconfiguration before typing a secret, not after."""
    run = s32p(
        "--config", str(world.site), "--admin-url", "http://127.0.0.1:1",
        "--access-key", KEY, "buckets",
        stdin="",
    )  # fmt: skip
    assert run.returncode == 1, run.stdout
    assert "must use https" in run.stderr, run.stderr
    assert "no secret" not in run.stderr, run.stderr

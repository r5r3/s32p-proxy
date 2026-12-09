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

import grp
import json
import os
import pwd
import re
import stat
import subprocess
import time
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
    # For a test that needs a bucket of its own.
    directory: OpenBaoDirectory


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
        yield World(harness=h, me=me, buckets=buckets, site=site, directory=directory)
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
        ["NAME", "ACCESS", "OWNER", "VIA", "PATH", "PUBLIC"],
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


def test_a_login_is_used_however_the_services_url_is_spelled(world, tmp_path):
    """The site file, a flag and a kept file may spell one service differently."""
    assert _login(world, tmp_path).returncode == 0
    slash = world.harness.base_url + "/"
    run = s32p(
        "--config", str(world.site), "--admin-url", slash, "buckets", stdin="", home=tmp_path
    )  # fmt: skip
    assert run.returncode == 0, run.stderr

    # A file kept in another spelling, as one written before a spelling was kept.
    token_file = _token_file(tmp_path)
    token = json.loads(token_file.read_text())
    token_file.write_text(json.dumps({**token, "admin_url": slash}))
    run = s32p("--config", str(world.site), "buckets", stdin="", home=tmp_path)
    assert run.returncode == 0, run.stderr


def test_a_login_this_machine_cannot_keep_asks_for_no_password(world, tmp_path):
    """Nothing on stdin: had `s32p` read the password first, it would say none was
    given — and a token would have been issued for nobody to hold."""
    kept = tmp_path / ".s32p"
    kept.mkdir()
    kept.chmod(0o755)
    run = s32p("--config", str(world.site), "login", stdin="", home=tmp_path)
    assert run.returncode == 1, run.stdout
    assert "open to other users" in run.stderr and "no secret" not in run.stderr, run.stderr


@pytest.mark.skipif(os.geteuid() == 0, reason="root writes where the mode forbids it")
def test_a_login_that_cannot_be_kept_after_all_is_ended_again(world, tmp_path):
    kept = tmp_path / ".s32p"
    kept.mkdir()
    kept.chmod(0o500)  # private, but nothing can be written into it
    try:
        run = _login(world, tmp_path)
    finally:
        kept.chmod(0o700)
    assert run.returncode == 1, run.stdout
    assert "could not be kept here; ended it" in run.stderr, run.stderr
    assert PASSWORD not in run.stderr
    assert not _token_file(tmp_path).exists()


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


# ---------------------------------------------------------------------------
# `s32p keys`
# ---------------------------------------------------------------------------


def _keys(world, home: Path, *args: str, stdin: str = "") -> subprocess.CompletedProcess[str]:
    return s32p("--config", str(world.site), "keys", *args, stdin=stdin, home=home)


def _listed(world, home: Path) -> dict[str, dict]:
    run = s32p("--config", str(world.site), "--json", "keys", stdin="", home=home)
    assert run.returncode == 0, run.stderr
    return {k["access_key"]: k for k in json.loads(run.stdout)["keys"]}


def _scope_cell(world, home: Path, key: str) -> str:
    run = _keys(world, home)
    assert run.returncode == 0, run.stderr
    [row] = [r for r in _cells(run.stdout) if r[0] == key]
    return row[-1]


def _status_cell(world, home: Path, key: str) -> str:
    run = _keys(world, home)
    assert run.returncode == 0, run.stderr
    [row] = [r for r in _cells(run.stdout) if r[0] == key]
    return row[-2]


def _secret_shown(run: subprocess.CompletedProcess[str]) -> str:
    assert run.returncode == 0, run.stderr
    found = re.search(r"^secret key: (\S+)$", run.stdout, re.MULTILINE)
    assert found, run.stdout
    return found.group(1)


def _signs(world, access_key: str, secret: str) -> bool:
    run = s32p(
        "--config", str(world.site), "--access-key", access_key, "buckets", stdin=secret + "\n"
    )
    return run.returncode == 0


@pytest.mark.slow
def test_a_password_typed_slowly_does_not_break_the_request_that_follows_it(
    world, tmp_path
):
    """Every command that carries a password reads first and posts afterwards —
    `rotate` lists the caller's keys, prompts, then posts — with a person
    typing in between. The service closes an idle connection after ten seconds
    (`admind`'s HEADER_READ_TIMEOUT), so a client that kept one in its pool
    sent the post down a connection that was already gone, and reqwest does not
    retry a request with a body: the prompt broke the request that came after
    it, and no key could be rotated by anyone who types slowly.
    """
    assert _login(world, tmp_path).returncode == 0
    name = f"{world.me.pw_name}-slow"
    assert _keys(world, tmp_path, "create", "slow", stdin=PASSWORD + "\n").returncode == 0

    # Long enough that the service has closed the connection the listing used.
    proc = subprocess.Popen(
        [str(s32p_binary()), "--config", str(world.site), "keys", "rotate", name],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env={**os.environ, "HOME": str(tmp_path)},
    )
    time.sleep(13)
    out, err = proc.communicate(PASSWORD + "\n", timeout=60)
    assert proc.returncode == 0, f"{out}\n{err}"
    assert out.startswith(f"New secret for key {name}.\n"), out

    assert _keys(world, tmp_path, "rm", name, stdin=PASSWORD + "\n").returncode == 0


def test_a_key_is_created_scoped_rotated_and_deleted_with_a_login(world, tmp_path):
    assert _login(world, tmp_path).returncode == 0
    name = f"{world.me.pw_name}-cli"

    created = _keys(world, tmp_path, "create", "cli", stdin=PASSWORD + "\n")
    secret = _secret_shown(created)
    assert created.stdout.startswith(f"Created key {name}.\n"), created.stdout
    assert PASSWORD not in created.stdout + created.stderr
    assert _signs(world, name, secret), "the secret printed is the key's"
    assert _scope_cell(world, tmp_path, name) == "all buckets"

    # Already one of this person's keys: refused before the password is read.
    twice = _keys(world, tmp_path, "create", "cli")
    assert twice.returncode == 1, twice.stdout
    assert f'you already have a key named "{name}"' in twice.stderr, twice.stderr
    assert "no secret" not in twice.stderr, twice.stderr

    # By the name `s32p buckets` shows, and the bucket a conflict hides by its id.
    scoped = _keys(world, tmp_path, "scope", name, "data", "cli-clash")
    assert scoped.returncode == 0, scoped.stderr
    assert scoped.stdout.startswith(
        f"Key {name} now reaches cli-clash (hidden), data."
    ), scoped.stdout
    assert _listed(world, tmp_path)[name]["scope"] == ["cli-clash", "cli-mine"]
    assert _scope_cell(world, tmp_path, name) == "cli-clash (hidden), data"

    # A shown bucket's id is not its name.
    unknown = _keys(world, tmp_path, "scope", name, "cli-mine", "nope")
    assert unknown.returncode == 1, unknown.stdout
    assert 'no bucket named "cli-mine", "nope"' in unknown.stderr, unknown.stderr
    assert _listed(world, tmp_path)[name]["scope"] == ["cli-clash", "cli-mine"], "unchanged"

    # Widening asks for the password, after the service has said it is one
    # (design note 2026-12-09); with nothing typed, nothing changes.
    refused = _keys(world, tmp_path, "scope", name, "--all")
    assert refused.returncode == 1, refused.stdout
    assert _listed(world, tmp_path)[name]["scope"] == ["cli-clash", "cli-mine"], "unchanged"
    unscoped = _keys(world, tmp_path, "scope", name, "--all", stdin=PASSWORD + "\n")
    assert unscoped.returncode == 0, unscoped.stderr
    assert PASSWORD not in unscoped.stdout + unscoped.stderr
    assert "scope" not in _listed(world, tmp_path)[name]

    rotated = _keys(world, tmp_path, "rotate", name, stdin=PASSWORD + "\n")
    new_secret = _secret_shown(rotated)
    assert rotated.stdout.startswith(f"New secret for key {name}.\n"), rotated.stdout
    assert new_secret != secret
    assert _signs(world, name, new_secret) and not _signs(world, name, secret)

    # No password for a deletion: with nothing to read on stdin it still
    # succeeds, so none was asked for.
    deleted = _keys(world, tmp_path, "rm", name)
    assert (deleted.returncode, deleted.stdout) == (
        0, f"Deleted key {name}. S3 stops accepting it within 30 seconds.\n"
    ), deleted.stderr
    assert name not in _listed(world, tmp_path)
    assert not _signs(world, name, new_secret)

    # The name can be taken again: the deleted key's versions stay behind, and
    # the new key is written after them.
    again = _keys(world, tmp_path, "create", "cli", stdin=PASSWORD + "\n")
    assert _signs(world, name, _secret_shown(again))
    assert _keys(world, tmp_path, "rm", name).returncode == 0


def test_a_disabled_key_reads_as_disabled_and_not_as_a_working_one(world, tmp_path):
    """Design §3.5. The sweep disables a leaving person's keys for their grace
    period, and the proxy refuses them from that moment. If the listing does not
    say so, the owner's first clue is a `SignatureDoesNotMatch` from whichever
    client hits it first."""
    assert _login(world, tmp_path).returncode == 0
    name = f"{world.me.pw_name}-off"
    assert _keys(world, tmp_path, "create", "off", stdin=PASSWORD + "\n").returncode == 0

    try:
        assert _status_cell(world, tmp_path, name) == "active"
        assert "disabled_at_epoch_secs" not in _listed(world, tmp_path)[name], "nothing to say"

        world.directory.disable_user(name)

        assert _status_cell(world, tmp_path, name) == "disabled"
        assert _listed(world, tmp_path)[name]["disabled_at_epoch_secs"] > 0
        # And a sentence, because the word alone says neither who did it nor
        # that S3 is already refusing the key.
        listed = _keys(world, tmp_path)
        assert f"disabled, and refused by S3: {name} (" in listed.stdout, listed.stdout
    finally:
        world.directory.enable_user(name)
        _keys(world, tmp_path, "rm", name, stdin=PASSWORD + "\n")


def test_a_change_to_a_key_is_refused_before_the_password_is_read(world, tmp_path):
    """Nothing on stdin: had `s32p` read the password first, it would say none was
    given. Each refusal names its reason instead."""
    with_key = s32p(
        "--config", str(world.site), "--access-key", KEY, "keys", "rm", KEY, stdin=""
    )
    assert with_key.returncode == 1, with_key.stdout
    assert "a change needs your login" in with_key.stderr, with_key.stderr

    assert _login(world, tmp_path).returncode == 0
    for args, said in [
        (("rm", "no-such-key"), 'you have no key named "no-such-key"'),
        (("rotate", "../buckets"), "cannot be a key's name"),
        (("create", "a b"), "that suffix cannot name a key"),
        (("scope", KEY, "nope"), 'no bucket named "nope"'),
    ]:
        run = _keys(world, tmp_path, *args)
        assert run.returncode == 1, (args, run.stdout)
        assert said in run.stderr and "no secret" not in run.stderr, (args, run.stderr)

    wrong = _keys(world, tmp_path, "create", "cli-wrong", stdin="not-the-password\n")
    assert wrong.returncode == 1, wrong.stdout
    assert wrong.stderr.startswith("s32p: the password is wrong (invalid_password"), wrong.stderr
    assert "not-the-password" not in wrong.stderr
    assert f"{world.me.pw_name}-cli-wrong" not in _listed(world, tmp_path)


def test_a_creation_after_the_service_restarted_asks_for_no_password(world, tmp_path):
    """A restart ends every login. `keys create` learns so from a signed call
    before the password is read, as `rotate` and `rm` do: nobody types a password
    only to be told to log in again."""
    assert _login(world, tmp_path).returncode == 0
    world.harness.stop()
    world.harness.start()
    run = _keys(world, tmp_path, "create", "after-restart")
    assert run.returncode == 1, run.stdout
    assert run.stderr.startswith("s32p: your login has ended"), run.stderr
    assert "no secret" not in run.stderr, run.stderr
    assert not _token_file(tmp_path).exists()


# ---------------------------------------------------------------------------
# Buckets, shares and aliases (phase 5.5)
#
# This `admind` has no proxy channel, so no change is confirmed as in effect at
# once, and every answer names the configured bound. Its login group is not one
# NSS knows, so no real account is a recipient a share could be made to: the
# shares here go to the running user's primary group, which exists and is not
# the login group.

MY_GROUP = grp.getgrgid(os.getgid()).gr_name


def _change(world, home: Path, *args: str, stdin: str = "") -> subprocess.CompletedProcess[str]:
    return s32p("--config", str(world.site), *args, stdin=stdin, home=home)


def _own_bucket(world, bucket_id: str, name: str) -> None:
    world.directory.add_bucket(
        Bucket(
            name=name,
            data_path=world.buckets / bucket_id,
            grants=(Grant("uid", str(world.me.pw_uid), "read_write"),),
            bucket_id=bucket_id,
            owner_uid=world.me.pw_uid,
        )
    )


def test_a_bucket_is_shared_listed_and_withdrawn_with_a_login(world, tmp_path):
    assert _login(world, tmp_path).returncode == 0
    group = f"group:{MY_GROUP}"
    # The group default is the **owner's** name, not the group's (companion
    # §4.3): the group says how a member comes to see the bucket, which they can
    # already read; the owner says whose it is.
    default = f"{world.me.pw_name.lower().replace('_', '-')}-data"

    shared = _change(world, tmp_path, "share", "data", group, stdin=PASSWORD + "\n")
    assert (shared.returncode, shared.stdout) == (
        0,
        f"Shared data with {group}, read-only, as {default}. Its members see it within "
        "2 minutes.\n",
    ), shared.stderr
    assert PASSWORD not in shared.stdout + shared.stderr

    listed = _change(world, tmp_path, "shares", "data")
    assert listed.returncode == 0, listed.stderr
    rows = _cells(listed.stdout)
    assert rows[0] == ["TO", "ACCESS", "SHARED AS", "SINCE"]
    assert rows[1][:3] == [group, "read-only", default]
    as_json = json.loads(_change(world, tmp_path, "--json", "shares", "data").stdout)
    assert [s["to"] for s in as_json["shares"]] == [group]
    # A read: an access key signs it as well as the login.
    with_key = s32p(
        "--config", str(world.site), "--access-key", KEY, "shares", "data", stdin=SECRET + "\n"
    )
    assert with_key.returncode == 0 and group in with_key.stdout, with_key.stderr

    withdrawn = _change(world, tmp_path, "unshare", "data", group)
    assert (withdrawn.returncode, withdrawn.stdout) == (
        0,
        f"Withdrew the share of data from {group}. It ends for its members within 2 minutes.\n",
    ), withdrawn.stderr
    assert _change(world, tmp_path, "shares", "data").stdout == "data is not shared with anyone\n"


def test_a_taken_share_name_is_found_out_and_another_offered_before_the_password(
    world, tmp_path
):
    """Nothing on stdin, as for a key: had `s32p` read the password first, it
    would say none was given."""
    assert _login(world, tmp_path).returncode == 0
    group = f"group:{MY_GROUP}"
    _own_bucket(world, "cli-spare", "spare")
    try:
        first = _change(
            world, tmp_path, "share", "data", group, "--as", "cli-shared", stdin=PASSWORD + "\n"
        )
        assert first.returncode == 0, first.stderr
        taken = _change(world, tmp_path, "share", "spare", group, "--as", "cli-shared")
        assert taken.returncode == 1, taken.stdout
        # The name it offers is one of the free ones, drawn at random (5.6).
        assert re.fullmatch(
            rf's32p: {re.escape(group)} already has a bucket named "cli-shared"; '
            r"share it with --as cli-shared-\d+\n",
            taken.stderr,
        ), taken.stderr
    finally:
        _change(world, tmp_path, "unshare", "data", group)
        world.directory.rm_bucket("cli-spare")


def test_a_change_to_a_bucket_is_refused_before_the_password_is_read(world, tmp_path):
    with_key = s32p(
        "--config", str(world.site), "--access-key", KEY, "share", "data", "bob", stdin=""
    )
    assert with_key.returncode == 1, with_key.stdout
    assert "a change needs your login" in with_key.stderr, with_key.stderr

    assert _login(world, tmp_path).returncode == 0
    for args, said in [
        (("share", "from-them", f"group:{MY_GROUP}"), "is shared with you, not yours"),
        (("share", "nope", f"group:{MY_GROUP}"), 'you own no bucket named "nope"'),
        (("share", "data", "uid:4242"), "may only be withdrawn"),
        (("share", "data", "team:x"), "is not a recipient"),
        # A value that would not stay in its path segment: `?` started a query
        # and the service withdrew `bob`'s grant instead (phase 5.6, finding 2).
        (("unshare", "data", "bob?evil"), "is not a recipient"),
        (("unshare", "data", "../../credentials"), "is not a recipient"),
        (("share", "data", "group:bad group"), "is not a recipient"),
        (("share", "data", f"group:{MY_GROUP}", "--as", "Bad_Name"), "not a usable bucket name"),
        (("unregister", "from-them"), "is shared with you, not yours"),
        (("register", str(world.buckets), "data"), 'you already have a bucket named "data"'),
        (("register", "/scratch/../etc", "etc-copy"), "without `..`"),
        (("alias", "data", "mine"), "your own bucket"),
        (("alias", "nope", "mine"), 'you see no bucket named "nope"'),
    ]:
        run = _change(world, tmp_path, *args)
        assert run.returncode == 1, (args, run.stdout)
        assert said in run.stderr and "no secret" not in run.stderr, (args, run.stderr)

    # One the service refuses: somebody who could not log in here.
    refused = _change(world, tmp_path, "share", "data", "nobody-at-all-here", stdin=PASSWORD + "\n")
    assert refused.returncode == 1, refused.stdout
    assert refused.stderr.startswith("s32p: that is not someone this bucket can be shared with"), (
        refused.stderr
    )


def test_a_shared_bucket_is_named_ones_own_way_and_back(world, tmp_path):
    assert _login(world, tmp_path).returncode == 0

    def names() -> set[str]:
        run = _change(world, tmp_path, "--json", "buckets")
        assert run.returncode == 0, run.stderr
        return {b["name"] for b in json.loads(run.stdout)["buckets"]}

    named = _change(world, tmp_path, "alias", "from-them", "cli-theirs-mine")
    assert (named.returncode, named.stdout) == (
        0,
        "You now see that bucket as cli-theirs-mine. Your keys see it within 2 minutes.\n",
    ), named.stderr
    assert "cli-theirs-mine" in names() and "from-them" not in names()

    # The one a conflict hides, by its id: now it has a name of its own.
    hidden = _change(world, tmp_path, "alias", "cli-clash", "cli-clash-mine")
    assert hidden.returncode == 0, hidden.stderr
    assert "cli-clash-mine" in names()

    for bucket in ["cli-theirs-mine", "cli-clash-mine"]:
        removed = _change(world, tmp_path, "alias", bucket, "--remove")
        assert removed.returncode == 0, removed.stderr
        assert removed.stdout.startswith("Removed your own name for it"), removed.stdout
    assert "from-them" in names() and "cli-clash-mine" not in names()


def test_a_bucket_is_unregistered_with_a_login_and_the_directory_stays(world, tmp_path):
    assert _login(world, tmp_path).returncode == 0
    _own_bucket(world, "cli-going", "going")
    (world.buckets / "cli-going").mkdir(parents=True, exist_ok=True)

    # No password: unregistering only takes reach away (design note 2026-12-09).
    run = _change(world, tmp_path, "unregister", "going")
    assert run.returncode == 0, run.stderr
    # No proxy channel in this world, so the CLI says the bound the service
    # answered rather than claiming it is already in effect (5.6).
    assert run.stdout.startswith(
        "Unregistered going. People it was shared with stop reaching it within 2 minutes."
    ), run.stdout
    listed = json.loads(_change(world, tmp_path, "--json", "buckets").stdout)
    assert "going" not in {b["name"] for b in listed["buckets"]}
    assert (world.buckets / "cli-going").is_dir(), "the filesystem is not the CLI's to touch"


def test_an_alias_of_a_bucket_no_longer_shared_can_still_be_dropped(world, tmp_path):
    """Phase 5.6, finding 10: the alias is the caller's own document, and the
    service reads nothing else to remove it — but the CLI resolved the bucket
    against the current listing first, so a share withdrawn meanwhile left the
    name stuck, and it would reapply if the bucket were ever shared again."""
    assert _login(world, tmp_path).returncode == 0
    _own_bucket(world, "cli-lent", "lent")
    world.directory.set_owner("cli-lent", OTHER_UID)
    world.directory.share("cli-lent", world.me.pw_uid, share_as="lent-to-me")
    try:
        named = _change(world, tmp_path, "alias", "lent-to-me", "my-lent")
        assert named.returncode == 0, named.stderr

        # The owner withdraws the share: the bucket leaves the listing entirely.
        world.directory.unshare("cli-lent", world.me.pw_uid)
        listed = json.loads(_change(world, tmp_path, "--json", "buckets").stdout)
        assert "my-lent" not in {b["name"] for b in listed["buckets"]}

        dropped = _change(world, tmp_path, "alias", "cli-lent", "--remove")
        assert dropped.returncode == 0, dropped.stderr
        assert dropped.stdout.startswith("Removed your own name for it"), dropped.stdout
        assert _change(world, tmp_path, "alias", "cli-lent", "--remove").returncode == 1
    finally:
        world.directory.rm_bucket("cli-lent")


"""`s32p`, the user CLI, against a real `admind` over a real OpenBao directory.

Its unit tests cover what the program does on its own. What only a run against
the service shows:

* the Rust signer is accepted, and `--json` is the service's response as sent —
  nothing lost on the way through the contract's types;
* the site file and the flags that override it decide where `s32p` connects and
  which CA it trusts, and the service's certificate really is verified;
* a refusal reaches the person as a sentence with the contract's code, exit 1,
  and never with the secret in it.
"""

from __future__ import annotations

import json
import os
import pwd
import re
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

    h = AdmindHarness(
        session_dir=session,
        cert=cert,
        key=key,
        openbao_address=openbao_server.address,
        openbao_prefix=prefix,
        role_id_file=creds / "admin-role-id",
        secret_id_file=creds / "admin-secret-id",
    )
    site = session / "client.yaml"
    site.write_text(yaml.safe_dump({"admin_url": h.base_url, "ca_file": str(tls_ca)}))
    h.start()
    try:
        yield World(harness=h, me=me, buckets=buckets, site=site)
    finally:
        h.stop()


def s32p(*args: str, stdin: str = SECRET + "\n") -> subprocess.CompletedProcess[str]:
    """Run `s32p`. Its stdin is a pipe, not a terminal, so it reads the secret
    from there — as a script would pipe one in."""
    return subprocess.run(
        [str(s32p_binary()), *args],
        input=stdin,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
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

"""Smoke coverage for the OpenBao directory backend.

The bulk of the suite runs against the YAML backend; these tests cover the
parts that only execute when `auth.backend: openbao` is in play:

  * `s32p-ctl --backend openbao` write path — AppRole login, KV v2 writes,
    and index-doc maintenance (exercised by `setup` + seeding below).
  * The proxy's runtime `OpenBaoDirectory` read path — AppRole login plus
    user/secret and buckets-for-access-key lookups on every request.

We don't re-run the whole client matrix here (that's the YAML backend's
job); a focused set of boto3 ops is enough to prove both code paths work
end to end. The whole module is gated behind `requires_openbao` and skips
when the `bao` binary isn't installed.

OpenBao provisioning: a single `bao server -dev` is spawned per session
(in-memory, discarded on exit). `openbao_setup()` bootstraps the
proxy/admin AppRoles; the proxy authenticates with the proxy pair, and
seeding goes through the *admin* AppRole so its policy is exercised too
(rather than the all-powerful root token).
"""

from __future__ import annotations

import os
import pwd
import shutil
import uuid

import boto3
import pytest
import requests
import yaml
from botocore.client import Config
from botocore.exceptions import ClientError

from s32p_test.directory import (
    Bucket,
    CtlError,
    Grant,
    OpenBaoDirectory,
    User,
    openbao_setup,
)
from s32p_test.openbao import OpenBaoServer
from s32p_test.proxy import ProxyHarness

pytestmark = pytest.mark.requires_openbao

# Fixed test credentials, distinct from the YAML suite's so a shared dev
# OpenBao (if ever reused) wouldn't collide.
OB_ACCESS_KEY = "OBACCESSKEY123"
OB_SECRET_KEY = "OBSECRETKEY456"  # noqa: S105 (test fixture, not a real secret)
OB_BUCKET = "openbao-bucket"


@pytest.fixture(scope="session")
def openbao_server(tmp_path_factory):
    bao = shutil.which(os.environ.get("S32P_BAO_BIN", "bao"))
    if bao is None:
        pytest.skip(
            "openbao backend tests need the `bao` binary on PATH "
            "(set S32P_BAO_BIN to override); none found"
        )
    work = tmp_path_factory.mktemp("openbao")
    srv = OpenBaoServer(bao_bin=bao, work_dir=work)
    srv.start()
    try:
        yield srv
    finally:
        srv.stop()


@pytest.fixture(scope="session")
def openbao_harness(openbao_server, tmp_path_factory) -> ProxyHarness:
    """A proxy backed by OpenBao, seeded with one user + one bucket.

    Single-uid: the seeded user is the test runner, so workers spawn as us
    (the harness keeps `pass_user_flag_if_root=False`).
    """
    session_dir = tmp_path_factory.mktemp("s32p-openbao")
    me = pwd.getpwuid(os.getuid())

    # Bootstrap AppRoles + policies with the dev root token; capture the
    # four credential files s32p-ctl writes (mode 0600).
    creds = session_dir / "openbao-creds"
    proxy_role_id = creds / "proxy-role-id"
    proxy_secret_id = creds / "proxy-secret-id"
    admin_role_id = creds / "admin-role-id"
    admin_secret_id = creds / "admin-secret-id"
    openbao_setup(
        address=openbao_server.address,
        token=openbao_server.root_token,
        proxy_role_id_file=proxy_role_id,
        proxy_secret_id_file=proxy_secret_id,
        admin_role_id_file=admin_role_id,
        admin_secret_id_file=admin_secret_id,
    )

    # Seed via the admin AppRole — exercises its policy + s32p-ctl's
    # AppRole login, not just the root token.
    directory = OpenBaoDirectory(
        address=openbao_server.address,
        role_id_file=admin_role_id,
        secret_id_file=admin_secret_id,
    )
    directory.add_user(User(
        access_key=OB_ACCESS_KEY,
        secret_key=OB_SECRET_KEY,
        username=me.pw_name,
        uid=me.pw_uid,
        gid=me.pw_gid,
    ))
    directory.add_bucket(Bucket(
        name=OB_BUCKET,
        data_path=session_dir / "buckets" / OB_BUCKET,
        grants=(Grant("ak", OB_ACCESS_KEY, "read_write"),),
        bucket_id="bkt-openbao",
    ))

    # Proxy reads via the proxy AppRole pair.
    auth_config = {
        "backend": "openbao",
        "openbao": {
            "address": openbao_server.address,
            "approle_mount": "approle",
            "role_id_file": str(proxy_role_id),
            "secret_id_file": str(proxy_secret_id),
            "kv_mount": "secret",
            "prefix": "s32p",
        },
    }
    harness = ProxyHarness(session_dir=session_dir, auth_config=auth_config)
    harness.start()
    try:
        yield harness
    finally:
        harness.stop()


def _s3(harness: ProxyHarness, *, access_key=OB_ACCESS_KEY, secret_key=OB_SECRET_KEY):
    """Path-style boto3 client with one-shot retries (so an auth failure
    surfaces immediately as a ClientError rather than looping)."""
    return boto3.client(
        "s3",
        endpoint_url=harness.base_url,
        region_name=harness.region,
        aws_access_key_id=access_key,
        aws_secret_access_key=secret_key,
        config=Config(
            signature_version="s3v4",
            s3={"addressing_style": "path"},
            retries={"max_attempts": 1, "mode": "standard"},
        ),
    )


def test_list_buckets_reflects_openbao_grant(openbao_harness):
    """ListBuckets resolves the caller and their buckets-for-access-key
    index entirely through the OpenBao read path."""
    s3 = _s3(openbao_harness)
    names = [b["Name"] for b in s3.list_buckets()["Buckets"]]
    assert OB_BUCKET in names


def test_put_get_roundtrip(openbao_harness):
    """A full object round-trip: proves the proxy authorizes + spawns a
    worker off OpenBao-resolved identity."""
    s3 = _s3(openbao_harness)
    key = f"roundtrip-{uuid.uuid4().hex}.txt"
    body = b"openbao backend smoke test"
    s3.put_object(Bucket=OB_BUCKET, Key=key, Body=body)
    got = s3.get_object(Bucket=OB_BUCKET, Key=key)["Body"].read()
    assert got == body


def test_list_objects(openbao_harness):
    s3 = _s3(openbao_harness)
    prefix = f"list-{uuid.uuid4().hex}/"
    keys = {f"{prefix}a", f"{prefix}b", f"{prefix}c"}
    for k in keys:
        s3.put_object(Bucket=OB_BUCKET, Key=k, Body=b"x")
    listed = {
        o["Key"]
        for o in s3.list_objects_v2(Bucket=OB_BUCKET, Prefix=prefix).get("Contents", [])
    }
    assert keys <= listed


def test_wrong_secret_rejected(openbao_harness):
    """SigV4 verification uses the secret fetched from OpenBao; a wrong
    secret for a known access key must be rejected."""
    s3 = _s3(openbao_harness, secret_key="WRONGSECRET000")  # noqa: S106
    with pytest.raises(ClientError) as ei:
        s3.list_buckets()
    assert ei.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403


def test_unknown_access_key_rejected(openbao_harness):
    """An access key with no OpenBao record is rejected (directory miss)."""
    s3 = _s3(openbao_harness, access_key="NOSUCHKEY999", secret_key="NOSUCHSECRET")  # noqa: S106
    with pytest.raises(ClientError) as ei:
        s3.list_buckets()
    assert ei.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403


# --------------------------------------------------------- canonical names
#
# The name index (`index/name/<owner>/<name>`) exists only in the OpenBao
# backend: it is a check-and-set claim, and a YAML directory is one file with no
# concurrent writers to serialise. So these live here rather than in the main
# suite, and they need no proxy — the whole mechanism is `s32p-ctl` plus KV.
#
# Design: companion §5 (per-owner uniqueness), §12 (`_operator` duplicates are
# reported, not fatal), `s32p-admin::reserve_name`.


@pytest.fixture
def claim_dir(openbao_server, tmp_path_factory, request):
    """An admin-AppRole directory with a prefix of its own per test.

    A fresh prefix keeps each test's namespace isolated, and going through the
    *admin AppRole* rather than the root token means the policy is exercised on
    the new `index/name/*` paths too — if it did not cover them, claims would
    fail in production and pass under root.
    """
    session_dir = tmp_path_factory.mktemp("s32p-claims")
    creds = session_dir / "creds"
    admin_role_id = creds / "admin-role-id"
    admin_secret_id = creds / "admin-secret-id"
    # The policy is scoped to `<prefix>/*`, so setup has to be told the same
    # prefix the directory will use — otherwise every write is denied.
    prefix = f"claims-{uuid.uuid4().hex[:8]}"
    openbao_setup(
        address=openbao_server.address,
        token=openbao_server.root_token,
        proxy_role_id_file=creds / "proxy-role-id",
        proxy_secret_id_file=creds / "proxy-secret-id",
        admin_role_id_file=admin_role_id,
        admin_secret_id_file=admin_secret_id,
        prefix=prefix,
    )
    d = OpenBaoDirectory(
        address=openbao_server.address,
        role_id_file=admin_role_id,
        secret_id_file=admin_secret_id,
        prefix=prefix,
    )
    d.test_root = session_dir  # type: ignore[attr-defined]
    d.test_prefix = prefix  # type: ignore[attr-defined]
    return d


def _bucket(d, bucket_id: str, name: str, *, owner_uid=None, grants=()) -> Bucket:
    return d.add_bucket(Bucket(
        name=name,
        data_path=d.test_root / "buckets" / bucket_id,
        grants=grants or (Grant("uid", "424242", "read_only"),),
        bucket_id=bucket_id,
        owner_uid=owner_uid,
    ))


OWNER = 424242
OTHER_OWNER = 525252


def test_an_owned_name_is_claimed_exclusively(claim_dir):
    """Per-owner uniqueness is enforced: the second bucket cannot take a name
    the same owner already uses."""
    _bucket(claim_dir, "c-first", "shared-name", owner_uid=OWNER)
    _bucket(claim_dir, "c-second", "shared-name")  # unowned, so allowed

    with pytest.raises(CtlError) as exc:
        claim_dir.set_owner("c-second", OWNER)
    # The message has to name the holder, or the user cannot act on it.
    assert "already used by bucket c-first" in exc.value.stderr


def test_a_refused_claim_leaves_the_bucket_untouched(claim_dir):
    """The claim is written *before* the document, so a refusal cannot leave a
    half-applied change behind. Proven by the bucket still being claimable for
    a different owner afterwards — which only holds if its owner_uid never
    moved."""
    _bucket(claim_dir, "c-held", "contested", owner_uid=OWNER)
    _bucket(claim_dir, "c-loser", "contested")  # unowned, so allowed

    with pytest.raises(CtlError):
        claim_dir.set_owner("c-loser", OWNER)

    # Still unowned, so a *different* owner can take it.
    claim_dir.set_owner("c-loser", OTHER_OWNER)


def test_the_same_name_is_free_under_a_different_owner(claim_dir):
    """Names are unique per owner, never globally — which is also why a
    registration attempt cannot be used to probe for other people's buckets."""
    _bucket(claim_dir, "c-mine", "project", owner_uid=OWNER)
    _bucket(claim_dir, "c-theirs", "project")
    claim_dir.set_owner("c-theirs", OTHER_OWNER)  # same name, different owner: fine


def test_the_operator_namespace_tolerates_duplicates(claim_dir):
    """Unowned buckets have always been allowed to share a name; resolution
    shadows the loser deterministically. Enforcing uniqueness there would break
    existing operator workflows to police a namespace nobody registers into."""
    _bucket(claim_dir, "c-op-one", "duplicate-name")
    _bucket(claim_dir, "c-op-two", "duplicate-name")  # must not raise


def test_clearing_an_owner_releases_the_claim(claim_dir):
    """`set-owner --none` moves the name into `_operator` and frees the owner's
    namespace, so the name becomes available there again."""
    _bucket(claim_dir, "c-a", "reusable", owner_uid=OWNER)
    _bucket(claim_dir, "c-b", "reusable")

    with pytest.raises(CtlError):
        claim_dir.set_owner("c-b", OWNER)

    claim_dir.set_owner("c-a", None)  # release
    claim_dir.set_owner("c-b", OWNER)  # now free


def test_deleting_a_bucket_frees_its_name(claim_dir):
    """A claim outliving its bucket would make the name permanently
    unusable."""
    _bucket(claim_dir, "c-gone", "recycled", owner_uid=OWNER)
    _bucket(claim_dir, "c-next", "recycled")

    with pytest.raises(CtlError):
        claim_dir.set_owner("c-next", OWNER)

    claim_dir.rm_bucket("c-gone")
    claim_dir.set_owner("c-next", OWNER)


def test_reindex_names_reports_duplicates_and_exits_2(claim_dir):
    """Read-only by default, with a non-zero exit as the monitoring hook — the
    same convention as `user verify`."""
    _bucket(claim_dir, "c-dup-a", "twice")
    _bucket(claim_dir, "c-dup-b", "twice")
    _bucket(claim_dir, "c-unique", "once")

    rc, out = claim_dir.reindex_names()
    assert rc == 2, out
    assert "twice" in out
    assert "_operator" in out
    # Names which claim of the pair keeps the name, in incumbency order.
    assert "c-dup-a keeps the name" in out
    assert "once" not in out.replace("twice", "")


def test_reindex_names_write_claims_a_pre_index_directory(claim_dir, openbao_server):
    """The migration path: a directory whose buckets predate the name index.

    Deliberate bypass — the index is wiped with raw KV calls, because no CLI
    path produces a pre-index directory (every write claims as it goes). This is
    the state a real deployment upgrades *from*.
    """
    _bucket(claim_dir, "c-m-one", "migrate-one", owner_uid=OWNER)
    _bucket(claim_dir, "c-m-two", "migrate-two")

    base = f"{openbao_server.address}/v1/secret/metadata/{claim_dir.test_prefix}/index/name"
    headers = {"X-Vault-Token": openbao_server.root_token}
    for path in (f"{OWNER}/migrate-one", "_operator/migrate-two"):
        requests.delete(f"{base}/{path}", headers=headers, timeout=5).raise_for_status()

    rc, out = claim_dir.reindex_names(write=True)
    assert rc == 0, out
    assert "claims written: 2" in out

    # Idempotent: nothing left to claim, and the claims really landed.
    rc, out = claim_dir.reindex_names(write=True)
    assert rc == 0, out
    assert "claims written: 0" in out

    # And the restored claim is enforced again: a second bucket named
    # "migrate-one" is fine while unowned (that is `_operator`), but cannot be
    # moved into OWNER's namespace, because the reindexed claim is there.
    _bucket(claim_dir, "c-m-three", "migrate-one")
    with pytest.raises(CtlError) as exc:
        claim_dir.set_owner("c-m-three", OWNER)
    assert "already used by bucket c-m-one" in exc.value.stderr


def test_an_import_with_duplicate_owned_names_changes_nothing(claim_dir):
    """`import-yaml --replace` purges before it writes, so a document it cannot
    apply has to be refused *before* the purge.

    Per-owner uniqueness is enforced one claim at a time, which is right for
    concurrent writers and wrong for a bulk write: the refusal would otherwise
    arrive from the middle of the loop, with the previous directory already
    destroyed and the replacement half-written. The YAML loader only warns about
    duplicates (failing a load would take down access to every unrelated
    bucket), so such a document really can reach an import.
    """
    _bucket(claim_dir, "c-keep", "survivor", owner_uid=OWNER)

    exported = claim_dir.test_root / "dup.yaml"
    claim_dir.export_yaml(exported)
    doc = yaml.safe_load(exported.read_text())
    twins = [
        {**doc["buckets"][0], "id": "c-twin-a", "name": "contested"},
        {**doc["buckets"][0], "id": "c-twin-b", "name": "contested"},
    ]
    doc["buckets"] = twins
    exported.write_text(yaml.safe_dump(doc))

    with pytest.raises(CtlError) as exc:
        claim_dir.import_yaml(exported)
    assert "unique per owner" in exc.value.stderr
    assert "c-twin-a, c-twin-b" in exc.value.stderr

    # The point of the check: the directory it was imported over is untouched.
    assert "c-keep" in claim_dir.list_buckets()
    assert "c-twin" not in claim_dir.list_buckets()


def test_an_import_may_swap_two_names(claim_dir):
    """Merging a document that exchanges two of one owner's names.

    The set is conflict-free once applied, but no order of single-bucket writes
    gets there: whichever bucket is written first wants a name the other still
    holds. So the import releases the claims it is moving away from before it
    starts writing.
    """
    _bucket(claim_dir, "c-swap-a", "alpha", owner_uid=OWNER)
    _bucket(claim_dir, "c-swap-b", "beta", owner_uid=OWNER)

    exported = claim_dir.test_root / "swap.yaml"
    claim_dir.export_yaml(exported)
    doc = yaml.safe_load(exported.read_text())
    for b in doc["buckets"]:
        b["name"] = {"alpha": "beta", "beta": "alpha"}[b["name"]]
    exported.write_text(yaml.safe_dump(doc))

    claim_dir.import_yaml(exported, replace=False)

    listed = claim_dir.list_buckets()
    assert "c-swap-a" in listed and "c-swap-b" in listed
    # The claims moved with the names: each bucket now holds the other's, so a
    # third bucket can take neither.
    _bucket(claim_dir, "c-swap-c", "alpha")
    with pytest.raises(CtlError) as exc:
        claim_dir.set_owner("c-swap-c", OWNER)
    assert "already used by bucket c-swap-b" in exc.value.stderr


# A claim can outlive the bucket that made it: `upsert_bucket` claims the new
# name before it writes the document and releases the old claim after, so an
# interruption in either gap leaves a claim the document does not corroborate.
# Nothing else in the system ever looks at a claim it did not expect, so before
# the prune pass such a claim blocked its name for that owner permanently.
#
# These fabricate the leak with raw KV calls, for the same reason the migration
# test above does: no CLI path produces one, because every write path is careful.


def _write_claim(server, claim_dir, owner, name: str, bucket_id: str) -> None:
    """Plant a name claim directly, bypassing every guard."""
    ns = str(owner) if owner is not None else "_operator"
    url = (
        f"{server.address}/v1/secret/data/{claim_dir.test_prefix}"
        f"/index/name/{ns}/{name}"
    )
    r = requests.post(
        url,
        headers={"X-Vault-Token": server.root_token},
        json={"data": {"bucket_id": bucket_id}},
        timeout=5,
    )
    r.raise_for_status()


def test_a_leaked_claim_is_reported_and_then_removed(claim_dir, openbao_server):
    """The finding: a claim whose bucket never materialised holds its name for
    that owner forever, and `reindex-names` could only ever add claims."""
    _write_claim(openbao_server, claim_dir, OWNER, "recoverable", "c-ghost")

    # A real bucket wants that name in that namespace, and cannot have it.
    _bucket(claim_dir, "c-real", "recoverable")
    with pytest.raises(CtlError) as exc:
        claim_dir.set_owner("c-real", OWNER)
    assert "already used by bucket c-ghost" in exc.value.stderr

    # Read-only: reported, nothing touched, non-zero exit as the monitoring hook.
    rc, out = claim_dir.reindex_names(min_age_secs=0)
    assert rc == 2, out
    assert "stale claim" in out
    assert "recoverable" in out
    assert "c-ghost" in out
    assert "no longer exists" in out
    with pytest.raises(CtlError):
        claim_dir.set_owner("c-real", OWNER)

    # Repaired, and the name is usable again.
    rc, out = claim_dir.reindex_names(write=True, min_age_secs=0)
    assert rc == 0, out
    assert "claims removed: 1" in out
    claim_dir.set_owner("c-real", OWNER)


def test_a_claim_left_behind_by_a_rename_is_removed(claim_dir, openbao_server):
    """The other leak: the bucket still exists, but is not called that any more,
    so its real claim is under a different key and this one backs nothing."""
    _bucket(claim_dir, "c-moved", "current-name", owner_uid=OWNER)
    _write_claim(openbao_server, claim_dir, OWNER, "former-name", "c-moved")

    rc, out = claim_dir.reindex_names(min_age_secs=0)
    assert rc == 2, out
    assert "former-name" in out
    assert "called something else now" in out

    rc, out = claim_dir.reindex_names(write=True, min_age_secs=0)
    assert rc == 0, out
    assert "claims removed: 1" in out

    # The claim it does need was never in doubt.
    _bucket(claim_dir, "c-rival", "current-name")
    with pytest.raises(CtlError) as exc:
        claim_dir.set_owner("c-rival", OWNER)
    assert "already used by bucket c-moved" in exc.value.stderr


def test_a_leak_and_the_claim_it_displaced_are_fixed_in_one_run(claim_dir, openbao_server):
    """Stale claims are dropped before missing ones are written, so a bucket
    whose own name a leaked claim was holding gets it back in the same run
    instead of needing a second one."""
    _bucket(claim_dir, "c-owned", "displaced", owner_uid=OWNER)
    # Overwrite its legitimate claim with one naming a bucket that never existed:
    # the shape a crash between the two writes of a rename leaves behind.
    _write_claim(openbao_server, claim_dir, OWNER, "displaced", "c-ghost")

    rc, out = claim_dir.reindex_names(write=True, min_age_secs=0)
    assert rc == 0, out
    assert "claims removed: 1" in out
    assert "claims written: 1" in out

    # And the claim now names the bucket that is actually called that.
    _bucket(claim_dir, "c-other", "displaced")
    with pytest.raises(CtlError) as exc:
        claim_dir.set_owner("c-other", OWNER)
    assert "already used by bucket c-owned" in exc.value.stderr


def test_a_fresh_claim_is_never_mistaken_for_a_leaked_one(claim_dir, openbao_server):
    """The grace period. A registration that has claimed its name but not yet
    written its document is indistinguishable from an abandoned claim, so a
    young claim is left alone however stale it looks — removing it would hand
    the name to somebody else while the first registration is still running."""
    _write_claim(openbao_server, claim_dir, OWNER, "in-flight", "c-not-yet-written")

    rc, out = claim_dir.reindex_names(write=True)  # default grace period
    assert rc == 0, out
    assert "claims removed: 0" in out
    assert "left alone" in out

    # Still enforced, which is the whole point of not removing it.
    _bucket(claim_dir, "c-racer", "in-flight")
    with pytest.raises(CtlError) as exc:
        claim_dir.set_owner("c-racer", OWNER)
    assert "already used by bucket c-not-yet-written" in exc.value.stderr

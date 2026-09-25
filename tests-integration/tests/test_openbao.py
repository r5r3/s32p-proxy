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
import time
import uuid
from concurrent.futures import ThreadPoolExecutor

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
from s32p_test.proxy import ProxyHarness

pytestmark = pytest.mark.requires_openbao

# Fixed test credentials, distinct from the YAML suite's so a shared dev
# OpenBao (if ever reused) wouldn't collide.
OB_ACCESS_KEY = "OBACCESSKEY123"
OB_SECRET_KEY = "OBSECRETKEY456"  # noqa: S105 (test fixture, not a real secret)
OB_BUCKET = "openbao-bucket"

# Ownership is a uid in a document, so "owned by somebody else" needs a number
# that is not ours, not a second real account: this one has no passwd entry and
# needs none.
OB_OTHER_UID = 525252

# A file in a bucket's own directory, so a test can prove which directory a
# resolved name reached.
WHOSE = "whose.txt"


@pytest.fixture(scope="session")
def openbao_harness(openbao_server, tmp_path_factory, io_uring_required) -> ProxyHarness:
    """A proxy backed by OpenBao, seeded with one user + one bucket.

    Single-uid: the seeded user is the test runner, so workers spawn as us
    (the harness keeps `pass_user_flag_if_root=False`).

    `io_uring_required` because this builds a `ProxyHarness` of its own rather
    than taking `proxy_harness`, which probes for itself. Without it, a host
    with `kernel.io_uring_disabled=2` does not skip these — every worker spawn
    times out after 20s and nine tests fail on client timeouts, which reads as
    a broken build rather than as a machine the data path cannot run on.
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
    directory.add_user(
        User(
            access_key=OB_ACCESS_KEY,
            secret_key=OB_SECRET_KEY,
            username=me.pw_name,
            uid=me.pw_uid,
            gid=me.pw_gid,
        )
    )
    directory.add_bucket(
        Bucket(
            name=OB_BUCKET,
            data_path=session_dir / "buckets" / OB_BUCKET,
            grants=(Grant("ak", OB_ACCESS_KEY, "read_write"),),
            bucket_id="bkt-openbao",
        )
    )

    # The phase-1 name model, seeded before the proxy starts so no cache TTL is
    # involved. The rank *rules* are covered against the YAML backend
    # (tests/test_name_resolution.py); what is unique here is that the documents
    # have to be **found**. A uid grant is reachable only through
    # `index/uid_grant/<uid>`, an alias only through `aliases/<uid>`, and
    # ownership only by reading the bucket document — so a grant that is stored
    # but not indexed is invisible to this path and to no other. That was
    # exactly the bug in 403decb, and nothing outside these tests would catch it.
    scenarios = (
        # A uid grant and no access-key grant at all: only the uid index leads
        # here. The name falls back to the canonical one.
        (
            "uid-grant",
            "ob-uid-grant",
            None,
            (Grant("uid", str(me.pw_uid), "read_write"),),
        ),
        # Somebody else's bucket, shared to us under a name of their choosing.
        (
            "shared",
            "ob-share-canonical",
            OB_OTHER_UID,
            (Grant("uid", str(me.pw_uid), "read_write", share_as="ob-renamed"),),
        ),
        # A bucket that is not ours, renamed by us below. Unowned rather than
        # another uid's, because the alias test writes and reads an object:
        # rank 1 applies either way (an alias outranks a share and there is no
        # rank 0 for anyone here), while an owner the directory does not have
        # would lose the bucket its Landlock rule at spawn (§7.3).
        (
            "aliased",
            "ob-alias-canonical",
            None,
            (Grant("uid", str(me.pw_uid), "read_write"),),
        ),
        # Ours, and a rival pushing our own name at us from rank 2.
        ("owned", "ob-owned", me.pw_uid, (Grant("uid", str(me.pw_uid), "read_write"),)),
        (
            "owned-rival",
            "ob-owned-rival",
            OB_OTHER_UID,
            (Grant("uid", str(me.pw_uid), "read_only", share_as="ob-owned"),),
        ),
    )
    for suffix, name, owner_uid, grants in scenarios:
        directory.add_bucket(
            Bucket(
                name=name,
                data_path=session_dir / "buckets" / f"ob-{suffix}",
                grants=grants,
                bucket_id=f"bkt-ob-{suffix}",
                owner_uid=owner_uid,
            )
        )

    # A marker in each of the two directories that compete for the name
    # `ob-owned`, so a test can say *which* bucket the name reached and not
    # merely that the name is listed. A resolution bug that hands our own name
    # to somebody else's directory keeps both names looking right.
    (session_dir / "buckets" / "ob-owned" / WHOSE).write_text("ours")
    (session_dir / "buckets" / "ob-owned-rival" / WHOSE).write_text("the rival's")

    # Set after the bucket exists: this is what makes `bkt-ob-aliased` resolve to
    # `ob-aliased` rather than to its canonical name.
    directory.alias_set(me.pw_uid, "bkt-ob-aliased", "ob-aliased")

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


def _listed(s3) -> set[str]:
    return {b["Name"] for b in s3.list_buckets()["Buckets"]}


def test_a_uid_grant_is_reachable_through_the_uid_index(openbao_harness):
    """`bkt-ob-uid-grant` carries no access-key grant, so the only path to it is
    `index/uid_grant/<uid>`. A grant written to the document but not to that
    index is stored and invisible — the shape of the bug in 403decb, which no
    unit test and no YAML-backed test can see."""
    assert "ob-uid-grant" in _listed(_s3(openbao_harness))


def test_a_share_name_replaces_the_canonical_one(openbao_harness):
    """Their bucket, their choice of name for us: `share_as` travels in the ACL
    entry and the canonical name never reaches us."""
    listed = _listed(_s3(openbao_harness))
    assert "ob-renamed" in listed
    assert "ob-share-canonical" not in listed


def test_an_alias_comes_from_the_alias_document(openbao_harness):
    """The alias lives in `aliases/<uid>`, a document the resolver reads in the
    same fill as the indices. If that read were dropped the bucket would simply
    appear under its canonical name — a silent wrong answer, not an error."""
    listed = _listed(_s3(openbao_harness))
    assert "ob-aliased" in listed
    assert "ob-alias-canonical" not in listed


def test_ownership_read_from_the_document_outranks_a_share(openbao_harness):
    """rank 0 over rank 2, with `owner_uid` coming out of the bucket document.
    `bkt-ob-owned-rival` pushes `ob-owned` at us; ours keeps it and the rival is
    shadowed — absent, not renamed.

    The names alone do not say that. If the rival took the name, `ob-owned`
    would still be listed and `ob-owned-rival` still absent, while the name
    pointed at another user's directory — the silent wrong answer §4.2's rank 0
    exists to prevent. So the name is followed to the data.
    """
    s3 = _s3(openbao_harness)
    listed = _listed(s3)
    assert "ob-owned" in listed
    assert "ob-owned-rival" not in listed
    assert s3.get_object(Bucket="ob-owned", Key=WHOSE)["Body"].read() == b"ours"


def test_a_resolved_name_is_what_the_worker_staged(openbao_harness):
    """The names above are resolved in the proxy; this proves the worker was
    staged with them. An object written through the alias has to land in the
    aliased bucket's own directory, which is the whole chain: uid index, alias
    document, resolution, staging, io_uring."""
    s3 = _s3(openbao_harness)
    key = f"aliased-{uuid.uuid4().hex}.txt"
    body = b"reached through a name only this caller sees"
    s3.put_object(Bucket="ob-aliased", Key=key, Body=body)
    assert s3.get_object(Bucket="ob-aliased", Key=key)["Body"].read() == body

    # And it really is the aliased bucket's data path, not a coincidence of
    # naming: the canonical name is not addressable by us at all.
    with pytest.raises(ClientError) as ei:
        s3.get_object(Bucket="ob-alias-canonical", Key=key)
    assert ei.value.response["ResponseMetadata"]["HTTPStatusCode"] in (403, 404)


def test_a_scoped_key_sees_only_its_scope(openbao_harness, openbao_server):
    """The OpenBao backend applies a key's scope like the YAML one
    (`test_key_scope.py`): read with the document, after resolution."""
    me = pwd.getpwuid(os.getuid())
    access_key, secret_key = "OBSCOPEDKEY123", "OBSCOPEDSECRET456"  # test fixtures
    # Written whole, as `admind` stores a scope. Never looked up before, so no
    # cache entry holds an older answer.
    r = requests.post(
        f"{openbao_server.address}/v1/secret/data/s32p/users/{access_key}",
        headers={"X-Vault-Token": openbao_server.root_token},
        json={
            "data": {
                "access_key": access_key,
                "secret_key": secret_key,
                "username": me.pw_name,
                "uid": me.pw_uid,
                "gid": me.pw_gid,
                "scope": ["bkt-ob-uid-grant", "bkt-ob-owned"],
            }
        },
        timeout=5,
    )
    r.raise_for_status()
    s3 = _s3(openbao_harness, access_key=access_key, secret_key=secret_key)
    assert _listed(s3) == {"ob-uid-grant", "ob-owned"}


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
    return d.add_bucket(
        Bucket(
            name=name,
            data_path=d.test_root / "buckets" / bucket_id,
            grants=grants or (Grant("uid", "424242", "read_only"),),
            bucket_id=bucket_id,
            owner_uid=owner_uid,
        )
    )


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


def test_a_leak_and_the_claim_it_displaced_are_fixed_in_one_run(
    claim_dir, openbao_server
):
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
    # And a repair run says it left something: a run that is asked to repair
    # and answers 0 means the index is clean, which this one cannot promise.
    assert rc == 2, out
    assert "claims removed: 0" in out
    assert "left alone" in out

    # Still enforced, which is the whole point of not removing it.
    _bucket(claim_dir, "c-racer", "in-flight")
    with pytest.raises(CtlError) as exc:
        claim_dir.set_owner("c-racer", OWNER)
    assert "already used by bucket c-not-yet-written" in exc.value.stderr


# ---------------------------------------------------------------------------
# The key index: which access keys a uid holds
# ---------------------------------------------------------------------------
#
# `index/uid/<uid>` is what a person's keys are listed from and counted from
# against `max_keys_per_user` (companion §10.4). It may name too much but never
# too little: every write adds a key's entry before its document and removes it
# after, and readers drop entries with nothing behind them. These check that
# `s32p-ctl`'s write paths keep it, and that `reindex-keys` repairs what an
# interruption, or a directory written before the index, leaves behind. The
# `claim_dir` fixture is simply a fresh prefix under the admin AppRole.


def _kv(server, d, kind: str, rel: str) -> str:
    return f"{server.address}/v1/secret/{kind}/{d.test_prefix}/{rel}"


def _kv_get(server, d, rel: str) -> dict | None:
    r = requests.get(
        _kv(server, d, "data", rel),
        headers={"X-Vault-Token": server.root_token},
        timeout=5,
    )
    if r.status_code == 404:
        return None
    r.raise_for_status()
    return r.json()["data"]["data"]


def _kv_put(server, d, rel: str, data: dict) -> None:
    """Write a document directly, bypassing every guard."""
    r = requests.post(
        _kv(server, d, "data", rel),
        headers={"X-Vault-Token": server.root_token},
        json={"data": data},
        timeout=5,
    )
    r.raise_for_status()


def _kv_soft_delete(server, d, rel: str) -> None:
    """Delete the newest version and keep the path's metadata — `bao kv delete`,
    as against `_kv_drop`'s `bao kv metadata delete`. The document reads as
    absent afterwards, and its versions live on."""
    r = requests.delete(
        _kv(server, d, "data", rel),
        headers={"X-Vault-Token": server.root_token},
        timeout=5,
    )
    r.raise_for_status()


def _kv_drop(server, d, rel: str) -> None:
    r = requests.delete(
        _kv(server, d, "metadata", rel),
        headers={"X-Vault-Token": server.root_token},
        timeout=5,
    )
    r.raise_for_status()


def _key_index(server, d, uid: int) -> list[str] | None:
    doc = _kv_get(server, d, f"index/uid/{uid}")
    return None if doc is None else doc["access_keys"]


def _key(d, access_key: str, uid: int, secret: str = "first-secret") -> User:
    # uid and gid given, so no passwd entry is needed.
    return d.add_user(
        User(
            access_key=access_key,
            secret_key=secret,
            username="keyholder",
            uid=uid,
            gid=uid,
        )
    )


def test_a_key_is_indexed_under_its_uid_until_it_is_removed(claim_dir, openbao_server):
    _key(claim_dir, "k-one", OWNER)
    _key(claim_dir, "k-two", OWNER)
    _key(claim_dir, "k-other", OTHER_OWNER)
    assert _key_index(openbao_server, claim_dir, OWNER) == ["k-one", "k-two"]
    assert _key_index(openbao_server, claim_dir, OTHER_OWNER) == ["k-other"]

    claim_dir.rm_user("k-one")
    assert _key_index(openbao_server, claim_dir, OWNER) == ["k-two"]
    claim_dir.rm_user("k-two")
    assert _key_index(openbao_server, claim_dir, OWNER) == []

    rc, out = claim_dir.reindex_keys()
    assert rc == 0, out


def test_a_soft_deleted_key_index_does_not_block_that_uids_key_writes(
    claim_dir, openbao_server
):
    """An index whose newest version is deleted reads as absent but keeps its
    versions, so the `cas=0` a first write names is refused there — and every
    key write of that uid with it, for good, since the index is written before
    the document. The newest version is what such a write has to name."""
    _key(claim_dir, "k-one", OWNER)
    _kv_soft_delete(openbao_server, claim_dir, f"index/uid/{OWNER}")
    assert _key_index(openbao_server, claim_dir, OWNER) is None

    _key(claim_dir, "k-two", OWNER)
    assert _key_index(openbao_server, claim_dir, OWNER) == ["k-two"]
    # What the deleted version held is what `reindex-keys` is for.
    rc, out = claim_dir.reindex_keys(write=True)
    assert rc == 0, out
    assert _key_index(openbao_server, claim_dir, OWNER) == ["k-one", "k-two"]


def test_a_soft_deleted_grant_index_does_not_block_sharing(claim_dir, openbao_server):
    """The same for a grant index: a share writes the recipient's index before
    the bucket, so one deleted index would make every share to that recipient
    fail."""
    _bucket(claim_dir, "b-soft-one", "soft-one", owner_uid=OWNER)
    _bucket(claim_dir, "b-soft-two", "soft-two", owner_uid=OWNER)
    claim_dir.share("b-soft-one", uid=OTHER_OWNER)
    _kv_soft_delete(openbao_server, claim_dir, f"index/uid_grant/{OTHER_OWNER}")

    claim_dir.share("b-soft-two", uid=OTHER_OWNER)
    doc = _kv_get(openbao_server, claim_dir, f"index/uid_grant/{OTHER_OWNER}")
    assert doc["bucket_ids"] == ["b-soft-two"]


def test_keys_added_at_once_are_all_indexed(claim_dir, openbao_server):
    """Writers adding keys for one uid read the same index. Without
    check-and-set the later write drops the earlier key's entry, and that key is
    missing from its owner's listing and from the `max_keys_per_user` count.
    Six at once stays under the number of attempts a writer makes."""
    keys = [f"k-burst-{i}" for i in range(6)]
    with ThreadPoolExecutor(max_workers=len(keys)) as pool:
        list(pool.map(lambda k: _key(claim_dir, k, OWNER), keys))
    assert _key_index(openbao_server, claim_dir, OWNER) == sorted(keys)


def test_a_key_removed_and_added_at_once_is_indexed_whenever_it_exists(
    claim_dir, openbao_server
):
    """A removal takes the entry out after the document; an addition that
    lands in between finds the entry still there, writes the document, and
    loses the entry to the removal — a key its owner cannot list and the
    `max_keys_per_user` count does not see. Each round starts the two at a
    different offset, since the window is a few round trips wide."""
    for offset_ms in range(40):
        _key(claim_dir, "k-churn", OWNER)

        def add(delay=offset_ms / 1000):
            time.sleep(delay)
            try:
                _key(claim_dir, "k-churn", OWNER, secret=f"secret-{delay}")
            except CtlError as e:
                # Refused as changed meanwhile, which writes nothing.
                assert "changed while" in e.stderr, e.stderr

        def remove():
            try:
                claim_dir.rm_user("k-churn")
            except CtlError as e:
                # Refused as changed meanwhile, which deletes nothing.
                assert "changed while it was being deleted" in e.stderr, e.stderr

        with ThreadPoolExecutor(max_workers=2) as pool:
            removed = pool.submit(remove)
            added = pool.submit(add)
            removed.result()
            added.result()

        if _kv_get(openbao_server, claim_dir, "users/k-churn") is not None:
            index = _key_index(openbao_server, claim_dir, OWNER) or []
            assert "k-churn" in index, f"offset {offset_ms} ms: stored but not indexed"


def _kv_version(server, d, rel: str) -> int:
    r = requests.get(
        _kv(server, d, "metadata", rel),
        headers={"X-Vault-Token": server.root_token},
        timeout=5,
    )
    r.raise_for_status()
    return r.json()["data"]["current_version"]


def _kv_put_at(server, d, rel: str, data: dict, version: int) -> requests.Response:
    """A write pinned to `version`, as every key write is."""
    return requests.post(
        _kv(server, d, "data", rel),
        headers={"X-Vault-Token": server.root_token},
        json={"options": {"cas": version}, "data": data},
        timeout=5,
    )


def test_a_deleted_key_never_hands_its_versions_on(claim_dir, openbao_server):
    """A write built from a key it read — a scope change, an edit — is pinned to
    the version it read. A deleted key's versions keep counting, so that write
    fails on the deleted key and on a key created again under its name, where a
    count started over at 1 would let it land and bring the old secret back."""
    _key(claim_dir, "k-again", OWNER)
    read = _kv_get(openbao_server, claim_dir, "users/k-again")
    read_at = _kv_version(openbao_server, claim_dir, "users/k-again")

    claim_dir.rm_user("k-again")
    assert _kv_get(openbao_server, claim_dir, "users/k-again") is None
    stale = _kv_put_at(openbao_server, claim_dir, "users/k-again", read, read_at)
    assert stale.status_code == 400 and "check-and-set" in stale.text, stale.text

    _key(claim_dir, "k-again", OWNER, secret="second-secret")
    stale = _kv_put_at(openbao_server, claim_dir, "users/k-again", read, read_at)
    assert stale.status_code == 400 and "check-and-set" in stale.text, stale.text
    assert (
        _kv_get(openbao_server, claim_dir, "users/k-again")["secret_key"]
        == "second-secret"
    )


def test_a_key_deleted_outside_s32p_ctl_can_be_added_again(claim_dir, openbao_server):
    """`bao kv delete` keeps a key's versions too. The key is absent, and adding
    it again writes over the newest version rather than being refused."""
    _key(claim_dir, "k-soft", OWNER)
    r = requests.delete(
        _kv(openbao_server, claim_dir, "data", "users/k-soft"),
        headers={"X-Vault-Token": openbao_server.root_token},
        timeout=5,
    )
    r.raise_for_status()

    _key(claim_dir, "k-soft", OWNER, secret="second-secret")
    assert (
        _kv_get(openbao_server, claim_dir, "users/k-soft")["secret_key"]
        == "second-secret"
    )


def test_a_key_given_another_uid_moves_to_that_uids_index(claim_dir, openbao_server):
    _key(claim_dir, "k-mover", OWNER)
    # `--force`: the test's username has no passwd entry, which `user edit`
    # otherwise refuses as a recycled account would be.
    claim_dir._run(
        "user", "edit", "--access-key", "k-mover", "--uid", str(OTHER_OWNER), "--force"
    )
    assert _key_index(openbao_server, claim_dir, OWNER) == []
    assert _key_index(openbao_server, claim_dir, OTHER_OWNER) == ["k-mover"]


def test_a_key_records_when_it_was_created_and_when_its_secret_changed(
    claim_dir, openbao_server
):
    _key(claim_dir, "k-dated", OWNER)
    first = _kv_get(openbao_server, claim_dir, "users/k-dated")
    assert isinstance(first["created_at"], int), first
    # A person's key is written without `kind`, as documents always were.
    assert "rotated_at" not in first and "kind" not in first, first
    # Backdated, so a re-add that stamped the date again could not match it by
    # landing in the same second.
    created = 1_600_000_000
    _kv_put(
        openbao_server, claim_dir, "users/k-dated", {**first, "created_at": created}
    )

    _key(claim_dir, "k-dated", OWNER)  # the same secret again: nothing rotated
    again = _kv_get(openbao_server, claim_dir, "users/k-dated")
    assert again["created_at"] == created and "rotated_at" not in again, again

    _key(claim_dir, "k-dated", OWNER, secret="second-secret")
    rotated = _kv_get(openbao_server, claim_dir, "users/k-dated")
    assert rotated["created_at"] == created, "created once"
    assert rotated["rotated_at"] >= first["created_at"], rotated

    claim_dir._run(
        "user",
        "add",
        "--service",
        "--access-key",
        "k-service",
        "--secret-key",
        "service-secret",
        "--username",
        "webui",
        "--uid",
        str(OWNER),
        "--gid",
        str(OWNER),
    )
    assert _kv_get(openbao_server, claim_dir, "users/k-service")["kind"] == "service"
    assert "k-service" in _key_index(openbao_server, claim_dir, OWNER)


def test_reindex_keys_indexes_a_directory_written_before_the_index(
    claim_dir, openbao_server
):
    _key(claim_dir, "k-old", OWNER)
    _kv_drop(openbao_server, claim_dir, f"index/uid/{OWNER}")

    rc, out = claim_dir.reindex_keys()
    assert rc == 2, out
    assert f"missing from the key index: k-old (uid {OWNER})" in out
    assert _key_index(openbao_server, claim_dir, OWNER) is None, (
        "a report writes nothing"
    )

    rc, out = claim_dir.reindex_keys(write=True)
    assert rc == 0, out
    assert "entries written: 1" in out
    assert _key_index(openbao_server, claim_dir, OWNER) == ["k-old"]
    assert claim_dir.reindex_keys() == (0, "")


def test_a_leaked_index_entry_is_reported_and_then_removed(claim_dir, openbao_server):
    _key(claim_dir, "k-real", OWNER)
    _key(claim_dir, "k-elsewhere", OTHER_OWNER)
    # What an interrupted creation leaves, and an entry naming another uid's key.
    _kv_put(
        openbao_server,
        claim_dir,
        f"index/uid/{OWNER}",
        {"access_keys": ["k-elsewhere", "k-ghost", "k-real"]},
    )

    rc, out = claim_dir.reindex_keys(min_age_secs=0)
    assert rc == 2, out
    assert (
        f"stale entry k-ghost in the key index of uid {OWNER}: no key by that name"
        in out
    )
    assert (
        f"k-elsewhere in the key index of uid {OWNER}: the key belongs to uid {OTHER_OWNER}"
        in out
    )

    rc, out = claim_dir.reindex_keys(write=True, min_age_secs=0)
    assert rc == 0, out
    assert "entries removed: 2" in out
    assert _key_index(openbao_server, claim_dir, OWNER) == ["k-real"]
    assert _key_index(openbao_server, claim_dir, OTHER_OWNER) == ["k-elsewhere"]


def test_a_fresh_index_entry_is_never_mistaken_for_a_leaked_one(
    claim_dir, openbao_server
):
    """A key being created has its entry before its document: removing that
    entry would hide the key from its owner's listing and count."""
    _kv_put(
        openbao_server,
        claim_dir,
        f"index/uid/{OWNER}",
        {"access_keys": ["k-in-flight"]},
    )

    rc, out = claim_dir.reindex_keys(write=True)  # default grace period
    # Left alone, and said so: a repair run exits 0 only when nothing is
    # outstanding, or a monitoring hook that runs `--write` never fires.
    assert rc == 2, out
    assert "entries removed: 0" in out
    assert "left alone" in out
    assert _key_index(openbao_server, claim_dir, OWNER) == ["k-in-flight"]

    # Once the entry is old enough to judge, the same run repairs it and the
    # index is clean — which is the only thing a 0 may mean.
    rc, out = claim_dir.reindex_keys(write=True, min_age_secs=0)
    assert rc == 0, out
    assert "entries removed: 1" in out
    assert _key_index(openbao_server, claim_dir, OWNER) == []


def test_an_import_rebuilds_the_key_index(claim_dir, openbao_server, tmp_path):
    _key(claim_dir, "k-exported", OWNER)
    path = tmp_path / "directory.yaml"
    claim_dir.export_yaml(path)
    claim_dir.import_yaml(path, replace=True)
    assert _key_index(openbao_server, claim_dir, OWNER) == ["k-exported"]
    exported = yaml.safe_load(path.read_text())["users"]
    assert (
        exported[0]["created_at"]
        == _kv_get(openbao_server, claim_dir, "users/k-exported")["created_at"]
    ), "an export carries the date, and an import keeps it"


def test_re_adding_a_scoped_key_keeps_its_scope(claim_dir, openbao_server):
    """`user add` has no scope to give, and writing a key again — to replace its
    secret, say — must not silently widen it (companion §10.1)."""
    _key(claim_dir, "k-scoped", OWNER)
    doc = _kv_get(openbao_server, claim_dir, "users/k-scoped")
    _kv_put(openbao_server, claim_dir, "users/k-scoped", {**doc, "scope": ["bkt-one"]})

    _key(claim_dir, "k-scoped", OWNER, secret="second-secret")
    again = _kv_get(openbao_server, claim_dir, "users/k-scoped")
    assert again["secret_key"] == "second-secret"
    assert again["scope"] == ["bkt-one"]


def test_re_adding_a_service_credential_keeps_it_one_unless_told(
    claim_dir, openbao_server
):
    """Added again to replace its secret, a service credential must not become a
    person's key, which the person under its uid could then list, rotate and
    delete."""

    def add(*flags: str, secret: str) -> None:
        claim_dir._run(
            "user",
            "add",
            *flags,
            "--access-key",
            "k-svc",
            "--secret-key",
            secret,
            "--username",
            "webui",
            "--uid",
            str(OWNER),
            "--gid",
            str(OWNER),
        )

    add("--service", secret="one")
    add(secret="two")
    doc = _kv_get(openbao_server, claim_dir, "users/k-svc")
    assert doc["secret_key"] == "two" and doc["kind"] == "service", doc

    add("--long-term", secret="three")
    assert "kind" not in _kv_get(openbao_server, claim_dir, "users/k-svc")


# ---------------------------------------------------------------------------
# Bucket writes under concurrency (phase 5.0)
#
# Once people share their own buckets, two writers on one bucket — or on one
# recipient's grant index — are ordinary. Every bucket write is conditional on
# the version it was computed from and retried from a fresh read, and every
# grant-index write is check-and-set. Without either, the later writer silently
# drops the earlier one's grant, and a share racing an unregister can write the
# deleted bucket back.


def _uid_grants(server, d, uid: int) -> list[str]:
    doc = _kv_get(server, d, f"index/uid_grant/{uid}")
    return [] if doc is None else doc["bucket_ids"]


def _acl_uids(server, d, bucket_id: str) -> set[int]:
    doc = _kv_get(server, d, f"buckets/{bucket_id}")
    assert doc is not None, bucket_id
    return {
        e["principal"]["uid"] for e in doc["acl"] if e["principal"]["type"] == "uid"
    }


RECIPIENTS = [610_000 + i for i in range(6)]


def test_shares_of_one_bucket_made_at_once_all_land(claim_dir, openbao_server):
    """Six owners' worth of shares read the same version of the document. The
    old write replaced the ACL with whatever it had read plus its own grant, so
    all but one were lost — stored nowhere, and reported as success."""
    _bucket(claim_dir, "b-burst", "burst", owner_uid=OWNER)
    with ThreadPoolExecutor(max_workers=len(RECIPIENTS)) as pool:
        list(pool.map(lambda uid: claim_dir.share("b-burst", uid), RECIPIENTS))

    assert set(RECIPIENTS) <= _acl_uids(openbao_server, claim_dir, "b-burst")
    for uid in RECIPIENTS:
        assert _uid_grants(openbao_server, claim_dir, uid) == ["b-burst"], uid


def test_shares_to_one_person_made_at_once_are_all_indexed(claim_dir, openbao_server):
    """Different buckets, one recipient: the documents do not collide, the
    recipient's grant index does. An entry lost there is a share that is stored
    and that the read path never finds."""
    buckets = [f"b-to-one-{i}" for i in range(6)]
    for i, bid in enumerate(buckets):
        _bucket(claim_dir, bid, f"to-one-{i}", owner_uid=OWNER)
    with ThreadPoolExecutor(max_workers=len(buckets)) as pool:
        list(pool.map(lambda bid: claim_dir.share(bid, OTHER_OWNER), buckets))

    assert _uid_grants(openbao_server, claim_dir, OTHER_OWNER) == sorted(buckets)


def test_a_share_racing_a_removal_never_writes_the_bucket_back(
    claim_dir, openbao_server
):
    """The removal deletes the document; a share that read it before must not
    land afterwards, or an unregistered directory is exported again — with a
    fresh index entry and name claim to match. Each round starts the two at a
    different offset, since the window is a few round trips wide."""
    for offset_ms in range(30):
        bid = f"b-race-{offset_ms}"
        _bucket(claim_dir, bid, f"race-{offset_ms}", owner_uid=OWNER)

        def share(delay=offset_ms / 1000, bid=bid):
            time.sleep(delay)
            try:
                claim_dir.share(bid, OTHER_OWNER)
            except CtlError as e:
                # Too late: the bucket was already gone.
                assert "bucket not found" in e.stderr, e.stderr

        with ThreadPoolExecutor(max_workers=2) as pool:
            shared = pool.submit(share)
            removed = pool.submit(claim_dir.rm_bucket, bid)
            removed.result()
            shared.result()

        assert _kv_get(openbao_server, claim_dir, f"buckets/{bid}") is None, (
            f"offset {offset_ms} ms: the removed bucket was written back"
        )
        assert (
            _kv_get(openbao_server, claim_dir, f"index/name/{OWNER}/race-{offset_ms}")
            is None
        )


def test_a_share_and_an_unshare_at_once_keep_each_others_effect(
    claim_dir, openbao_server
):
    """Adding one grant and withdrawing another on the same bucket: each writer
    must keep what the other did. The withdrawal also takes an index entry out
    after its write, which must not take out one the share needs."""
    for round_ in range(10):
        bid = f"b-mix-{round_}"
        _bucket(claim_dir, bid, f"mix-{round_}", owner_uid=OWNER)
        claim_dir.share(bid, RECIPIENTS[0])

        with ThreadPoolExecutor(max_workers=2) as pool:
            added = pool.submit(claim_dir.share, bid, RECIPIENTS[1])
            gone = pool.submit(claim_dir.unshare, bid, RECIPIENTS[0])
            added.result()
            gone.result()

        uids = _acl_uids(openbao_server, claim_dir, bid)
        assert RECIPIENTS[1] in uids and RECIPIENTS[0] not in uids, (round_, uids)
        assert bid in _uid_grants(openbao_server, claim_dir, RECIPIENTS[1]), round_


def test_an_emptied_grant_index_is_kept_rather_than_deleted(claim_dir, openbao_server):
    """A delete cannot be conditional on a version, so the last withdrawal
    writes the index empty — and the read path takes an empty index as no
    grants."""
    _bucket(claim_dir, "b-empty", "empty", owner_uid=OWNER)
    claim_dir.share("b-empty", OTHER_OWNER)
    claim_dir.unshare("b-empty", OTHER_OWNER)
    assert _kv_get(openbao_server, claim_dir, f"index/uid_grant/{OTHER_OWNER}") == {
        "bucket_ids": []
    }


def test_a_group_share_is_indexed_under_the_group_and_withdrawn_with_it(
    claim_dir, openbao_server
):
    """Phase 5.1: sharing takes a group as well as a person, through the same
    check-and-set write — so a re-share keeps its date, and the group's index,
    which the read path and the §4.4 check both start from, follows the ACL."""
    _bucket(claim_dir, "b-grp", "grp", owner_uid=OWNER)
    claim_dir.share("b-grp", group="physics", share_as="physics-grp")
    doc = _kv_get(openbao_server, claim_dir, "buckets/b-grp")
    [entry] = [e for e in doc["acl"] if e["principal"]["type"] == "group_name"]
    assert entry["principal"]["name"] == "physics"
    assert entry["share_as"] == "physics-grp"
    assert _kv_get(openbao_server, claim_dir, "index/group/physics") == {
        "bucket_ids": ["b-grp"]
    }

    claim_dir.share("b-grp", group="physics", access="read_write")
    [again] = [
        e
        for e in _kv_get(openbao_server, claim_dir, "buckets/b-grp")["acl"]
        if e["principal"]["type"] == "group_name"
    ]
    assert again["access"] == "read_write"
    assert again["created_at"] == entry["created_at"], (
        "a re-share must keep the grant's age"
    )

    claim_dir.unshare("b-grp", group="physics")
    assert _kv_get(openbao_server, claim_dir, "index/group/physics") == {
        "bucket_ids": []
    }
    assert not any(
        e["principal"]["type"] == "group_name"
        for e in _kv_get(openbao_server, claim_dir, "buckets/b-grp")["acl"]
    )


def test_aliases_set_at_once_by_one_person_all_land(claim_dir, openbao_server):
    """Phase 5.4: a person's aliases are one document, written with
    check-and-set — two tabs of the portal naming two buckets at once must not
    lose one of the names."""
    buckets = [f"b-alias-{i}" for i in range(6)]
    for i, bid in enumerate(buckets):
        _bucket(claim_dir, bid, f"alias-src-{i}", owner_uid=OWNER)
    with ThreadPoolExecutor(max_workers=len(buckets)) as pool:
        list(
            pool.map(
                lambda bid: claim_dir.alias_set(OTHER_OWNER, bid, f"mine-{bid}"),
                buckets,
            )
        )
    names = _kv_get(openbao_server, claim_dir, f"aliases/{OTHER_OWNER}")["names"]
    assert names == {bid: f"mine-{bid}" for bid in buckets}

    # The last one removed leaves an empty document, never a deleted one: a
    # delete cannot be conditional on the version.
    for bid in buckets:
        claim_dir.alias_rm(OTHER_OWNER, bid)
    assert _kv_get(openbao_server, claim_dir, f"aliases/{OTHER_OWNER}") == {"names": {}}


def test_a_share_and_an_unshare_of_one_person_never_lose_the_index(claim_dir, openbao_server):
    """Phase 5.6, finding 1: the two writers touch one bucket *and* one grant
    index. The share adds the entry before its document write and skips the
    write when the entry is already there; the unshare takes it out after its
    own, and looks at the bucket to decide whether to put it back. Interleaved,
    that left the grant stored and the index not naming it — a share nobody
    could see, which no pass repairs. The invariant: if the stored ACL grants the
    uid, the uid's index names the bucket."""
    for offset_ms in range(40):
        bid = f"b-idx-{offset_ms}"
        _bucket(claim_dir, bid, f"idx-{offset_ms}", owner_uid=OWNER)
        claim_dir.share(bid, OTHER_OWNER)

        def share(delay=offset_ms / 1000, bid=bid):
            time.sleep(delay)
            claim_dir.share(bid, OTHER_OWNER, access="read_write")

        with ThreadPoolExecutor(max_workers=2) as pool:
            added = pool.submit(share)
            removed = pool.submit(claim_dir.unshare, bid, OTHER_OWNER)
            added.result()
            removed.result()

        granted = OTHER_OWNER in _acl_uids(openbao_server, claim_dir, bid)
        indexed = bid in _uid_grants(openbao_server, claim_dir, OTHER_OWNER)
        assert not granted or indexed, (
            f"offset {offset_ms} ms: the grant is stored and the index does not name it"
        )


def test_a_bucket_id_that_would_not_be_one_path_segment_is_refused(claim_dir):
    """Phase 5.8: nothing checked a bucket id, though every route addresses a
    bucket by it — `/v1/buckets/{id}/shares`. An id holding a slash was stored
    and then matched no route at all; one holding `..` broke the signature."""
    for bad in ["a/b", "..", ".hidden", "a b"]:
        with pytest.raises(CtlError) as refused:
            claim_dir.add_bucket(
                Bucket(
                    name="idcheck",
                    data_path=claim_dir.test_root / "buckets" / "idcheck",
                    grants=(Grant("uid", str(OWNER), "read_only"),),
                    bucket_id=bad,
                )
            )
        assert "invalid bucket id" in refused.value.stderr, (bad, refused.value.stderr)

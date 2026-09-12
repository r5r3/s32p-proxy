"""Name resolution: which name a bucket appears under, and who wins a clash.

Contract (`crates/s32p-directory/src/directory/resolve.rs`, design §4.2). Every
visible bucket yields exactly one candidate name, from the highest-priority
source that applies:

    rank 0  the caller owns it          -> bucket.name
    rank 1  the caller aliased it       -> aliases[bucket_id]
    rank 2  direct grant (uid or ak)    -> share_as, else bucket.name
    rank 3  group grant                 -> share_as, else bucket.name

Candidates are bound in rank order, so nothing another user pushes at you can
take a name you own or chose yourself. Within one rank the incumbent wins —
oldest grant, then oldest bucket, then lowest bucket id (phase 0).

What these tests add over the Rust unit tests in `resolve.rs`: they prove the
rule survives the whole stack. The name a client sees is the name the proxy
staged into the worker, so a bug anywhere between the directory document and
the Landlock ruleset shows up here and nowhere in a unit test.

Scenario buckets are declared in conftest (`name_scenarios`) before the proxy
starts — the YAML directory has no hot reload — and are named `nm-*`.
"""

from __future__ import annotations

import pytest

from s32p_test.clients.capabilities import Capability

# These bucket names don't end in `--x-s3`, so the directory-bucket adapter
# can't address them. Same reasoning as tests/test_acl.py.
pytestmark = pytest.mark.requires_capability(Capability.BUCKET_ACL)


def _listed(client) -> set[str]:
    return set(client.list_buckets())


# ------------------------------------------------------------------- rank 0


def test_owner_keeps_their_name_against_an_older_group_share(client):
    """rank 0 beats rank 3. `bkt-nm-own-rival` proposes `nm-owned` through a
    group grant; the bucket we own holds that name and keeps it."""
    listed = _listed(client)
    assert "nm-owned" in listed
    # The rival is shadowed, so it appears under no name at all — not under its
    # own canonical name either. Shadowing hides, it does not auto-rename.
    assert "nm-own-rival" not in listed


# ------------------------------------------------------------------- rank 1


def test_an_alias_renames_a_shared_bucket(client):
    """rank 1. We aliased `bkt-nm-alias` to `nm-aliased`; its canonical name
    belongs to its owner and we never see it."""
    listed = _listed(client)
    assert "nm-aliased" in listed
    assert "nm-alias-canonical" not in listed


def test_an_alias_beats_a_share_name(client):
    """rank 1 beats rank 2. `bkt-nm-alias-rival` was shared to us *as*
    `nm-aliased` — the name we had already chosen for another bucket. Our
    choice wins and the rival is hidden."""
    listed = _listed(client)
    assert "nm-aliased" in listed
    assert "nm-alias-rival" not in listed


# ------------------------------------------------------------------- rank 2/3


def test_a_direct_share_outranks_a_group_share(client):
    """rank 2 beats rank 3: both propose `nm-contested`, the uid grant wins."""
    listed = _listed(client)
    assert "nm-contested" in listed
    # Neither loser resurfaces under its canonical name.
    assert "nm-group-canonical" not in listed
    assert "nm-direct-canonical" not in listed


def test_a_share_name_applies_beside_an_access_key_grant(client):
    """rank 2, two matching entries. `bkt-nm-both-grants` grants us both an
    access-key grant with no name and a uid grant naming it `nm-named-share`.

    The entry that proposes a name supplies it. An unnamed entry expresses no
    opinion, and letting it win made `--share-as` silently inert on any bucket
    that also carried an access-key grant — and made the name depend on which of
    our keys we signed with, since an access-key entry only matches the key in
    use.
    """
    listed = _listed(client)
    assert "nm-named-share" in listed
    assert "nm-both-canonical" not in listed


def test_share_without_a_name_falls_back_to_the_canonical_name(client):
    """A grant carrying no `share_as` shows the bucket's own name — the
    behaviour every pre-migration grant has."""
    assert "nm-uid-only" in _listed(client)


# ------------------------------------------------------------- uid principals


def test_a_uid_grant_is_reachable_with_no_access_key_grant(client):
    """`bkt-nm-uid-only` grants `uid:<us>` and nothing else. Finding it at all
    exercises the uid index; the access-key index cannot lead to it.

    This is the property that makes shares survive key rotation: the grant
    names the person, not the key they happened to hold.
    """
    listed = _listed(client)
    assert "nm-uid-only" in listed


def test_a_uid_grant_carries_its_access_level(client):
    """read_write via a uid grant really is writable end to end — the grant
    reaches the Landlock ruleset, not just ListBuckets."""
    client.put_object("nm-uid-only", "probe.txt", b"written via a uid grant")
    assert client.get_object("nm-uid-only", "probe.txt").body == b"written via a uid grant"


# ----------------------------------------------------------------- ownerless


def test_an_unowned_bucket_resolves_to_its_own_name(client):
    """Unowned is a first-class state, not only a pre-migration one: group
    data, service-account data and browse roots all have no owner. It resolves
    by `bucket.name`, exactly as before ownership existed."""
    assert "nm-unowned" in _listed(client)


# ------------------------------------------------------------------ totality


def test_every_name_is_unique_and_no_shadowed_bucket_leaks(client):
    """The whole point of shadowing: a name maps to exactly one bucket, and a
    loser is absent rather than silently renamed."""
    names = client.list_buckets()
    nm = [n for n in names if n.startswith("nm-")]
    assert len(nm) == len(set(nm)), f"duplicate names in the view: {nm}"

    # Exactly the winners, nothing else.
    assert set(nm) == {
        "nm-owned",        # rank 0
        "nm-aliased",      # rank 1
        "nm-contested",    # rank 2 over rank 3
        "nm-named-share",  # rank 2, the entry that proposes a name
        "nm-uid-only",     # rank 2, no share_as
        "nm-unowned",      # unowned, canonical name
    }

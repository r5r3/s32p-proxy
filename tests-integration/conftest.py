"""Top-level pytest configuration for the s32p integration suite.

Adds CLI options (`--clients`, `--mode`, `--proxy-url`, `--addressing`) and
defines the parametrized `client` fixture that drives every test through
each registered S3 client adapter.

The proxy is spawned once per session (`proxy_harness`); the test user
and a fixed pool of buckets are seeded once and reused. Per-test
isolation is provided by the `bucket` fixture, which leases one bucket
from the pool and wipes its data dir before yielding.
"""

from __future__ import annotations

import grp
import os
import pwd
import shutil
import socket
from dataclasses import dataclass
from pathlib import Path

import pytest

from s32p_test.backend_fs import BackendFs
from s32p_test.browser import launch_arguments, system_chromium
from s32p_test.clients import S3Client, discover
from s32p_test.clients.base import Endpoint
from s32p_test.clients.capabilities import Capability
from s32p_test.directory import Bucket, Grant, User
from s32p_test.openbao import OpenBaoServer
from s32p_test.proxy import ProxyHarness
from s32p_test.tls import Pki, PkiUnavailable, make_pki


# Fixed test credentials. Stable across runs so an interrupted test leaves
# behind a reproducible footprint; the session_dir is fresh per run anyway.
TEST_ACCESS_KEY = "TESTACCESSKEY123"
TEST_SECRET_KEY = "TESTSECRETKEY456"  # noqa: S105 (test fixture, not a real secret)
BUCKET_POOL_SIZE = 8

# Additional credentials for ACL coverage. All three users share the test
# runner's uid/gid (single-uid mode) — ACL evaluation operates on the
# access key + group membership, not the uid. Matters for tests that
# need to compare what different access keys can see/do.
SECONDARY_ACCESS_KEY = "SECONDARYACCESSKEY222"
SECONDARY_SECRET_KEY = "SECONDARYSECRETKEY333"  # noqa: S105
TERTIARY_ACCESS_KEY = "TERTIARYACCESSKEY444"
TERTIARY_SECRET_KEY = "TERTIARYSECRETKEY555"  # noqa: S105


@dataclass(frozen=True, slots=True)
class UserCreds:
    access_key: str
    secret_key: str

# nip.io is wildcard DNS that resolves "<anything>.<ip>.nip.io" to <ip>.
# We use it for virtual-hosted-style tests so boto3 can issue requests
# like `https://<bucket>.127.0.0.1.nip.io:<port>/key` while the proxy
# still listens on plain loopback. Requires DNS at test time; gated
# behind --addressing including virtual.
VIRTUAL_HOSTED_SUFFIX = "127.0.0.1.nip.io"


# ----------------------------------------------------------------- CLI options


def pytest_addoption(parser):
    g = parser.getgroup("s32p", "s32p integration test options")
    g.addoption(
        "--clients",
        action="store",
        default=os.environ.get("S32P_CLIENTS", ""),
        help="Comma-separated client names to include (default: all registered).",
    )
    g.addoption(
        "--mode",
        action="store",
        default=os.environ.get("S32P_MODE", "single-uid"),
        choices=("single-uid", "multi-uid"),
        help="single-uid: proxy spawns workers as the test runner's uid (no sudo). "
             "multi-uid: requires root/CAP_SETUID and two test uids.",
    )
    g.addoption(
        "--proxy-url",
        action="store",
        default=os.environ.get("S32P_PROXY_URL"),
        help="Skip spawning a local proxy and target this URL instead "
             "(useful for hitting a dev instance).",
    )
    g.addoption(
        "--addressing",
        action="store",
        default="path",
        choices=("path", "virtual", "both"),
        help="Bucket addressing style. 'both' parametrizes each test over both.",
    )


# ----------------------------------------------------------------- mode/marker glue


def pytest_collection_modifyitems(config, items):
    mode = config.getoption("--mode")
    skip_multi = pytest.mark.skip(reason="needs --mode=multi-uid")
    skip_single = pytest.mark.skip(reason="needs --mode=single-uid")
    for item in items:
        if "multi_uid_only" in item.keywords and mode != "multi-uid":
            item.add_marker(skip_multi)
        if "single_uid_only" in item.keywords and mode != "single-uid":
            item.add_marker(skip_single)


# ----------------------------------------------------------------- failure log capture

# Bytes of the proxy log to attach to a failed test. 32 KiB is enough to
# cover a few worker spawns and a typical request/response cycle without
# drowning the report.
_PROXY_LOG_TAIL_BYTES = 32 * 1024


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    """When a test fails, attach the tail of the proxy log to its report.

    The proxy is shared across the whole session, so this is a *tail*, not
    a per-test slice — but it's still the single most useful artifact for
    diagnosing harness/gateway failures. Stored as a `sections` entry so
    pytest renders it with `-ra` / `--tb=short`.
    """
    outcome = yield
    rep = outcome.get_result()
    if rep.when != "call" or not rep.failed:
        return
    for attr in ("_s32p_harness", "_s32p_tls_harness"):
        harness = getattr(item.session, attr, None)
        if harness is None:
            continue
        try:
            log_bytes = harness.log_path.read_bytes()
        except OSError:
            continue
        tail = log_bytes[-_PROXY_LOG_TAIL_BYTES:].decode("utf-8", "replace")
        rep.sections.append((f"proxy log tail ({harness.log_path})", tail))


# ----------------------------------------------------------------- client matrix


def _selected_clients(config) -> list[type[S3Client]]:
    raw = config.getoption("--clients")
    only = [s.strip() for s in raw.split(",") if s.strip()] or None
    return discover(only)


def pytest_generate_tests(metafunc):
    """Parametrize any test that takes `client` (or `client_factory`) over
    the registered matrix.

    We do this in pytest_generate_tests (not as a parametrized fixture)
    because it gives us nice ids and lets us combine cleanly with
    --addressing=both. `client_factory` is included so ACL tests that only
    construct alternate-credential clients still get the same matrix.
    """
    if not (set(metafunc.fixturenames) & {"client", "client_factory"}):
        return

    classes = _selected_clients(metafunc.config)
    addressing_opt = metafunc.config.getoption("--addressing")
    addressings = ["path", "virtual"] if addressing_opt == "both" else [addressing_opt]

    params = []
    ids = []
    for cls in classes:
        for addr in addressings:
            if addr == "virtual" and Capability.VIRTUAL_HOSTED not in cls.capabilities:
                continue
            if addr == "path" and Capability.PATH_STYLE not in cls.capabilities:
                continue
            params.append((cls, addr))
            ids.append(f"{cls.name}-{addr}")

    metafunc.parametrize(("_client_cls", "_client_addressing"), params, ids=ids)


@pytest.fixture
def client(_client_cls, _client_addressing, endpoint, request):
    """Per-test client instance, parametrized over (adapter, addressing)."""
    inst = _client_cls(endpoint, addressing=_client_addressing)
    # Capability skip: a test marked with @pytest.mark.requires_capability(X)
    # is skipped for clients that don't advertise X.
    for marker in request.node.iter_markers("requires_capability"):
        cap: Capability = marker.args[0]
        if not inst.supports(cap):
            pytest.skip(f"{inst.name} lacks capability {cap.name}")
    return inst


# ----------------------------------------------------------------- harness fixtures


def _allocate_fake_gids(real_gid: int, n: int) -> list[int]:
    """Pick `n` synthetic gids that don't resolve to any real group.

    Used so test users can have empty group memberships. Walks upward from
    a high offset, skipping anything that turns out to map to a real group
    via getgrgid. Raises if it can't find enough free slots within a few
    thousand candidates (would mean the system has wildly populated gids,
    in which case the test author should pick a different range).
    """
    found: list[int] = []
    candidate = real_gid + 1_000_000
    tried = 0
    while len(found) < n:
        if tried > 5000:
            raise RuntimeError(
                f"could not find {n} unused gids near {real_gid + 1_000_000}; "
                "system has unusually high gid usage"
            )
        try:
            grp.getgrgid(candidate)
        except KeyError:
            found.append(candidate)
        candidate += 1
        tried += 1
    return found


def _virtual_hosted_dns_works(suffix: str) -> bool:
    """Probe whether wildcard DNS for a virtual-hosted suffix resolves.

    The probed name is `s32p-dns-probe.<suffix>` — a label that does not
    actually need to exist server-side, only to resolve via wildcard DNS
    (e.g. nip.io). We accept any successful resolution to a 127.0.0.0/8
    address; an unrelated A record would mean DNS is being intercepted
    and tests would fail in confusing ways.
    """
    try:
        infos = socket.getaddrinfo(f"s32p-dns-probe.{suffix}", None)
    except OSError:
        return False
    for family, _socktype, _proto, _canon, sockaddr in infos:
        if family == socket.AF_INET and sockaddr[0].startswith("127."):
            return True
    return False

# `kernel.io_uring_disabled`: 0 = allowed, 1 = restricted to
# `kernel.io_uring_group` (root always allowed), 2 = denied to everyone.
# Present since kernel 6.6; absent on older kernels, where io_uring is
# unconditionally available.
_IO_URING_MODE = Path("/proc/sys/kernel/io_uring_disabled")
_IO_URING_GROUP = Path("/proc/sys/kernel/io_uring_group")


def _sysctl_int(path: Path) -> int | None:
    try:
        return int(path.read_text().strip())
    except (OSError, ValueError):
        return None


def _io_uring_blocked() -> str | None:
    """Why io_uring is unusable here, or None if it looks available.

    The gateway worker creates an io_uring instance during startup and has
    no fallback path (`crates/s32p-gateway/src/uring_io.rs`), so when the
    host forbids it every worker spawn times out after 20s, the proxy
    answers 503, and each test fails on its *client's* timeout with no hint
    as to why. This probe turns that into one skip with the remedy in it.

    Best-effort by design: a container seccomp profile can block io_uring
    with this sysctl wide open, so a `None` here is "nothing ruled it out",
    not a guarantee.
    """
    mode = _sysctl_int(_IO_URING_MODE)
    if mode is None or mode == 0:
        return None

    if mode == 2:
        return "kernel.io_uring_disabled = 2 (io_uring denied to every process on this host)"

    if mode == 1:
        if os.geteuid() == 0:
            return None
        gid = _sysctl_int(_IO_URING_GROUP)
        if gid is not None and gid >= 0 and gid in os.getgroups():
            return None
        allowed = f"gid {gid}" if gid is not None and gid >= 0 else "root only"
        return (
            f"kernel.io_uring_disabled = 1 (io_uring restricted to {allowed}; "
            f"this process runs as uid {os.geteuid()})"
        )

    return f"kernel.io_uring_disabled = {mode} (unrecognised; assuming io_uring is unavailable)"


def _skip_without_io_uring() -> None:
    """Skip the calling fixture when this host forbids io_uring."""
    reason = _io_uring_blocked()
    if reason is None:
        return
    pytest.skip(
        f"{reason}. The gateway worker needs io_uring and has no fallback, so "
        "every spawn would time out after 20s and tests would fail on client "
        "timeouts instead. Fix with `sudo sysctl -w kernel.io_uring_disabled=0` "
        "(see README, 'Running (development)'), persist it via "
        "/etc/sysctl.d/, or point --proxy-url at a host that allows io_uring."
    )


@pytest.fixture(scope="session")
def io_uring_required() -> None:
    """Skip when this host forbids io_uring, which every data worker needs.

    For tests that build a `ProxyHarness` of their own instead of taking
    `proxy_harness`, which probes this itself. Browse workers need none of it.
    """
    _skip_without_io_uring()


@pytest.fixture(scope="session")
def proxy_harness(tmp_path_factory, request) -> ProxyHarness:
    """Session-scoped: spawn one proxy, seed the directory, tear down at end.

    With --proxy-url, skip spawning entirely — the test runner targets the
    given URL and the test user is expected to exist already (set
    S32P_ACCESS_KEY/S32P_SECRET_KEY/S32P_TEST_BUCKETS).
    """
    if request.config.getoption("--proxy-url"):
        pytest.skip("--proxy-url path uses `endpoint` directly, no harness")

    # Checked after the --proxy-url early-out: a remote proxy runs workers on
    # its own host, where this host's sysctl says nothing.
    _skip_without_io_uring()

    session_dir = tmp_path_factory.mktemp("s32p")
    me = pwd.getpwuid(os.getuid())

    # Activate virtual-hosted-style addressing only when --addressing asks
    # for it — otherwise a path-only run would acquire a DNS dependency it
    # doesn't need.
    addressing_opt = request.config.getoption("--addressing")
    needs_virtual = addressing_opt in ("virtual", "both")
    if needs_virtual and not _virtual_hosted_dns_works(VIRTUAL_HOSTED_SUFFIX):
        pytest.skip(
            f"virtual addressing requested but wildcard DNS for "
            f"{VIRTUAL_HOSTED_SUFFIX} does not resolve to loopback "
            "(likely no internet / blocked DNS); rerun with --addressing=path"
        )
    suffixes = (VIRTUAL_HOSTED_SUFFIX,) if needs_virtual else ()

    primary_group = grp.getgrgid(me.pw_gid).gr_name

    # Synthetic identities for SECONDARY/TERTIARY. They must NOT inherit the
    # test runner's group memberships, otherwise group-based ACL grants
    # would match them too and the per-access-key visibility tests can't
    # tell access-key grants apart from group grants. The directory crate
    # calls getgrouplist(username, primary_gid) — a fake username plus a
    # fake gid that resolves to no group makes the resulting set empty.
    # uids stay in a high range too because the worker manager uses
    # user.uid in staged_root paths (and historically in the UDS path; that
    # collision is now fixed by per-worker random suffixes, but distinct
    # uids still keep posix_root staging dirs cleanly separated).
    fake_gids = _allocate_fake_gids(me.pw_gid, n=2)
    secondary_uid = me.pw_uid + 1_000_000
    tertiary_uid = me.pw_uid + 2_000_000

    harness = ProxyHarness(session_dir=session_dir, virtual_hosted_suffixes=suffixes)
    user_specs = (
        # access_key,           secret_key,           username,         uid,           gid
        (TEST_ACCESS_KEY,      TEST_SECRET_KEY,      me.pw_name,       me.pw_uid,     me.pw_gid),
        (SECONDARY_ACCESS_KEY, SECONDARY_SECRET_KEY, "s32p-secondary", secondary_uid, fake_gids[0]),
        (TERTIARY_ACCESS_KEY,  TERTIARY_SECRET_KEY,  "s32p-tertiary",  tertiary_uid,  fake_gids[1]),
    )
    for ak, sk, name, uid, gid in user_specs:
        harness.directory.add_user(User(
            access_key=ak,
            secret_key=sk,
            username=name,
            uid=uid,
            gid=gid,
        ))
    # Pre-declare a pool of buckets. The bucket fixture leases one per test.
    bucket_data_root = session_dir / "buckets"
    for i in range(BUCKET_POOL_SIZE):
        name = f"test-bucket-{i:03d}"
        harness.directory.add_bucket(Bucket(
            name=name,
            data_path=bucket_data_root / name,
            grants=(Grant("ak", TEST_ACCESS_KEY, "read_write"),),
            bucket_id=f"bkt-{name}",
        ))

    # Parallel pool of directory-bucket-shaped names for adapters that
    # advertise Capability.DIRECTORY_BUCKET (boto3-directory, etc.).
    # The `--x-s3` suffix is what botocore's endpoint ruleset checks to
    # activate the S3 Express data plane (CreateSession + s3express
    # signing). Our gateway accepts any bucket name; the suffix only
    # exists to make boto3 cooperate. The `--use1-az4--` segment is
    # cosmetic (mimics AWS's `<base>--<az>--x-s3` shape).
    for i in range(BUCKET_POOL_SIZE):
        name = f"test-dirbucket-{i:03d}--use1-az4--x-s3"
        harness.directory.add_bucket(Bucket(
            name=name,
            data_path=bucket_data_root / name,
            grants=(Grant("ak", TEST_ACCESS_KEY, "read_write"),),
            bucket_id=f"bkt-dir-{i:03d}",
        ))

    # ACL test buckets. These are separate from the pool because each one
    # has a fixed grant configuration that the test relies on; the pool
    # buckets are all read_write to TEST and would defeat the purpose.
    # The YAML directory has no hot reload, so all ACL scenarios must be
    # declared before harness.start() — keep this list in sync with the
    # constants used by tests/test_acl.py.
    acl_scenarios = (
        # name, grants
        ("acl-readonly",  (Grant("ak", TEST_ACCESS_KEY, "read_only"),)),
        ("acl-rw",        (Grant("ak", TEST_ACCESS_KEY, "read_write"),)),
        # Only the secondary user has a grant; primary must be denied.
        ("acl-noaccess",  (Grant("ak", SECONDARY_ACCESS_KEY, "read_write"),)),
        # Group grant only — primary user has access via group membership.
        ("acl-group-rw",  (Grant("group", primary_group, "read_write"),)),
        # max-of-principals: read_only via access key + read_write via group
        # → effective is read_write. The test asserts the primary user can PUT.
        ("acl-max-merge", (
            Grant("ak", TEST_ACCESS_KEY, "read_only"),
            Grant("group", primary_group, "read_write"),
        )),
    )
    for name, grants in acl_scenarios:
        harness.directory.add_bucket(Bucket(
            name=name,
            data_path=bucket_data_root / name,
            grants=grants,
            bucket_id=f"bkt-{name}",
        ))

    # Name-resolution scenarios (§4.2 ranks). Every bucket below is visible to
    # the primary user; what is under test is the *name* each one resolves to,
    # and which one wins when two claim the same name.
    #
    # Same hot-reload constraint as the ACL scenarios above — declared before
    # `harness.start()`. Keep in sync with tests/test_name_resolution.py.
    #
    # These run in single-uid mode on purpose. Ownership is a uid in a document,
    # so "owned by somebody else" needs a *number* that is not ours, not a
    # second real account: `NAME_OTHER_UID` is the synthetic secondary uid,
    # which has no passwd entry and needs none.
    #
    # One limit of that device, since §7.3: a bucket whose document names an
    # owner that does not own the directory loses its Landlock rule when a
    # worker starts, and every access to it is refused. The directories here all
    # belong to the test runner, so a scenario that *touches data* must be
    # unowned (or ours) — a synthetic owner is fine for a scenario that is only
    # about the name. Nothing is lost: a real deployment cannot produce that
    # shape either, because a registration only stores an owner it has just
    # proved (§7.2), and a genuinely shared bucket's owner does own its
    # directory, so the recheck passes.
    name_owner_uid = me.pw_uid
    name_other_uid = secondary_uid

    name_scenarios = (
        # (bucket_id suffix, canonical name, owner_uid, grants)
        #
        # rank 0 — we own it, so `nm-owned` is ours and nothing can take it.
        ("own", "nm-owned", name_owner_uid, (Grant("uid", str(name_owner_uid), "read_write"),)),
        # rank 3 claiming the same name: a group share that proposes `nm-owned`.
        # Older than the owned bucket by every phase-0 tie-break, and must still
        # lose — rank is the primary sort key.
        ("own-rival", "nm-own-rival", None,
         (Grant("group", primary_group, "read_only", share_as="nm-owned"),)),

        # rank 1 — aliased below, after the directory exists. Canonical name is
        # deliberately unlike the alias so a pass cannot be a false positive.
        ("alias", "nm-alias-canonical", name_other_uid,
         (Grant("uid", str(name_owner_uid), "read_only"),)),
        # rank 2 claiming the alias's name.
        ("alias-rival", "nm-alias-rival", name_other_uid,
         (Grant("uid", str(name_owner_uid), "read_only", share_as="nm-aliased"),)),

        # rank 2 vs rank 3 on the same proposed name: direct share wins.
        ("direct", "nm-direct-canonical", name_other_uid,
         (Grant("uid", str(name_owner_uid), "read_only", share_as="nm-contested"),)),
        ("group", "nm-group-canonical", None,
         (Grant("group", primary_group, "read_only", share_as="nm-contested"),)),

        # Two grants for us on one bucket: an access-key grant proposing no name
        # beside a uid grant that proposes one. Written by one `bucket add`, so
        # their timestamps tie — the shape in which an unnamed entry used to win
        # and the share name silently did not apply.
        ("both-grants", "nm-both-canonical", name_other_uid,
         (Grant("ak", TEST_ACCESS_KEY, "read_only"),
          Grant("uid", str(name_owner_uid), "read_only", share_as="nm-named-share"))),

        # A uid grant with no access-key grant at all: reachable only through
        # the uid index, and the name falls back to the canonical one.
        #
        # Unowned rather than somebody else's, because its test writes and reads
        # an object: the name model does not care which of the two it is (both
        # give the caller rank 2), and an owner the directory does not have would
        # cost it its Landlock rule at spawn (§7.3, above).
        ("uid-only", "nm-uid-only", None,
         (Grant("uid", str(name_owner_uid), "read_write"),)),

        # Unowned and unnamed by the grant: resolves to `bucket.name`, which is
        # exactly what every pre-migration bucket does. A first-class state, not
        # a legacy one.
        ("unowned", "nm-unowned", None, (Grant("ak", TEST_ACCESS_KEY, "read_write"),)),
    )
    for suffix, name, owner_uid, grants in name_scenarios:
        harness.directory.add_bucket(Bucket(
            name=name,
            data_path=bucket_data_root / f"nm-{suffix}",
            grants=grants,
            bucket_id=f"bkt-nm-{suffix}",
            owner_uid=owner_uid,
        ))

    # The alias has to be set after the bucket exists; it is what makes
    # `bkt-nm-alias` resolve to `nm-aliased` instead of its canonical name.
    harness.directory.alias_set(name_owner_uid, "bkt-nm-alias", "nm-aliased")

    harness.start()
    # Stash on session so pytest_runtest_makereport can attach the proxy
    # log tail to any failed test report without needing the fixture.
    request.session._s32p_harness = harness
    try:
        yield harness
    finally:
        harness.stop()


@pytest.fixture(scope="session")
def endpoint(request, proxy_harness) -> Endpoint:
    """Endpoint to drive S3 clients against. Source: spawned proxy or
    --proxy-url. The proxy_harness fixture handles the skip-when-external
    branch."""
    url = request.config.getoption("--proxy-url")
    if url:
        return Endpoint(
            base_url=url,
            region=os.environ.get("S32P_REGION", "us-east-1"),
            access_key=os.environ["S32P_ACCESS_KEY"],
            secret_key=os.environ["S32P_SECRET_KEY"],
            virtual_hosted_suffix=os.environ.get("S32P_VHOST_SUFFIX"),
        )
    return Endpoint(
        base_url=proxy_harness.base_url,
        region=proxy_harness.region,
        access_key=TEST_ACCESS_KEY,
        secret_key=TEST_SECRET_KEY,
        virtual_hosted_suffix=(
            proxy_harness.virtual_hosted_suffixes[0]
            if proxy_harness.virtual_hosted_suffixes
            else None
        ),
    )


# Lease counter for bucket fixture. xdist note: this module-global is
# intentional — under xdist each worker is its own Python process, so it
# gets its own counter, its own proxy_harness, its own session_dir, its
# own listen port, and its own bucket pool. Don't "fix" this with
# multiprocessing locks or a shared file: there is nothing shared to
# coordinate.
#
# Constraint: BUCKET_POOL_SIZE must be >= the number of *concurrent* bucket
# leases per test (today: 1, enforced by pytest's per-name fixture caching
# — `bucket` and `bucket_fs` share one `_leased_bucket` instance). If a
# future test introduces a second-bucket factory fixture, raise the pool
# size accordingly: the modulo in `_leased_bucket` would otherwise let two
# concurrent leases collide on the same data dir.
_bucket_counter = 0


def _wipe_bucket_contents(data_dir: Path) -> None:
    """Empty a bucket's data dir (preserve the dir itself)."""
    if not data_dir.exists():
        data_dir.mkdir(parents=True)
        return
    for child in data_dir.iterdir():
        if child.is_dir() and not child.is_symlink():
            shutil.rmtree(child)
        else:
            # Restore mode in case a prior test chmod'd it 0o000 — unlink
            # only needs write on the parent, but symlinks et al. don't
            # need any mode change. Best-effort.
            try:
                child.chmod(0o644)
            except (OSError, NotImplementedError):
                pass
            child.unlink()


@pytest.fixture
def _leased_bucket(request, proxy_harness) -> tuple[str, BackendFs]:
    """Lease one bucket from the pool, wipe its *contents*, return (name, fs).

    The data dir itself is preserved (it was created at session start by
    `add_bucket`); only the children are removed so the next test starts
    with an empty bucket. Cleanup-before-yield (not after) lets a failed
    test leave debris on disk for inspection while still giving the next
    test a clean slate. Tests should depend on `bucket` and/or `bucket_fs`
    rather than this fixture directly.

    Capability-aware: when the active test is parametrized over a client
    that advertises `Capability.DIRECTORY_BUCKET`, the lease comes from
    the parallel `test-dirbucket-NNN--use1-az4--x-s3` pool — botocore's
    endpoint ruleset only activates the S3 Express data plane for names
    ending in `--x-s3`. Raw-SigV4 tests (test_session.py, test_rename.py,
    test_append.py) don't parametrize over `_client_cls`, so the lookup
    returns None and they fall through to the legacy pool unchanged.
    """
    global _bucket_counter
    idx = _bucket_counter % BUCKET_POOL_SIZE
    _bucket_counter += 1

    # Inspect the parametrized `_client_cls` via `callspec.params`,
    # which is set at *collection time* — before any fixture runs.
    # `request.node.funcargs` is populated later in the test phase and
    # would still be empty here. Raw-SigV4 tests don't parametrize over
    # `_client_cls` and have no callspec, so the lookup falls back to
    # the legacy pool.
    callspec = getattr(request.node, "callspec", None)
    cls = callspec.params.get("_client_cls") if callspec is not None else None
    use_directory = (
        cls is not None
        and Capability.DIRECTORY_BUCKET in cls.capabilities
    )
    name = (
        f"test-dirbucket-{idx:03d}--use1-az4--x-s3"
        if use_directory
        else f"test-bucket-{idx:03d}"
    )

    data_dir = proxy_harness.session_dir / "buckets" / name
    _wipe_bucket_contents(data_dir)
    return name, BackendFs(root=data_dir)


@pytest.fixture
def bucket(_leased_bucket) -> str:
    """The S3 bucket name for this test."""
    return _leased_bucket[0]


@pytest.fixture
def bucket_fs(_leased_bucket) -> BackendFs:
    """Direct POSIX access to the same bucket's backing data dir.

    Use for interop tests that need to write/read/symlink/chmod on disk and
    then assert what S3 sees (or vice versa). Both `bucket` and `bucket_fs`
    refer to the *same* lease in a given test — pytest shares the
    `_leased_bucket` instance across them.
    """
    return _leased_bucket[1]


# ----------------------------------------------------------------- ACL fixtures


@pytest.fixture(scope="session")
def primary_creds() -> UserCreds:
    """Same identity boto3/aws-cli use by default (TEST_*)."""
    return UserCreds(TEST_ACCESS_KEY, TEST_SECRET_KEY)


@pytest.fixture(scope="session")
def secondary_creds() -> UserCreds:
    """A second access key for the same uid — used by ACL tests that
    need a non-primary identity (e.g. acl-noaccess from primary's POV)."""
    return UserCreds(SECONDARY_ACCESS_KEY, SECONDARY_SECRET_KEY)


@pytest.fixture(scope="session")
def tertiary_creds() -> UserCreds:
    """A third access key with no grants on any bucket — useful for
    asserting "totally unknown user" behavior."""
    return UserCreds(TERTIARY_ACCESS_KEY, TERTIARY_SECRET_KEY)


@pytest.fixture
def client_factory(_client_cls, _client_addressing, endpoint, request):
    """Build a client that shares the matrix's adapter+addressing but
    uses caller-supplied credentials. Honors `requires_capability` markers
    the same way the regular `client` fixture does — so an ACL test marked
    `requires_capability(X)` skips clients lacking X even when they're
    constructed via this factory.
    """
    def make(creds: UserCreds) -> S3Client:
        ep = Endpoint(
            base_url=endpoint.base_url,
            region=endpoint.region,
            access_key=creds.access_key,
            secret_key=creds.secret_key,
            virtual_hosted_suffix=endpoint.virtual_hosted_suffix,
        )
        inst = _client_cls(ep, addressing=_client_addressing)
        for marker in request.node.iter_markers("requires_capability"):
            cap: Capability = marker.args[0]
            if not inst.supports(cap):
                pytest.skip(f"{inst.name} lacks capability {cap.name}")
        return inst
    return make


@pytest.fixture
def boto3_raw(endpoint):
    """Raw boto3 S3 client for ops the `S3Client` matrix abstraction
    doesn't expose (versioning/object-lock/bucket-admin). Shared with
    `test_not_implemented.py` and `test_aws_compat.py`. Both files test
    *proxy routing* rather than client behavior, so a single SDK is
    enough — the request URL/verb is identical across SDKs.

    Configured for path-style addressing with one-shot retries so a
    routing-time NotImplemented surfaces immediately as a `ClientError`
    instead of looping.
    """
    import boto3
    from botocore.client import Config
    return boto3.client(
        "s3",
        endpoint_url=endpoint.base_url,
        region_name=endpoint.region,
        aws_access_key_id=endpoint.access_key,
        aws_secret_access_key=endpoint.secret_key,
        config=Config(
            signature_version="s3v4",
            s3={"addressing_style": "path"},
            retries={"max_attempts": 1, "mode": "standard"},
        ),
    )


@pytest.fixture
def acl_bucket(proxy_harness):
    """Factory for the pre-declared ACL test buckets.

    Usage: `name, fs = acl_bucket("readonly")` — returns the canonical
    bucket name (`acl-readonly` etc.) and a BackendFs scoped to its data
    dir. Contents are wiped before yielding (same cleanup-before-yield
    pattern as the regular bucket pool). The grants are fixed at session
    start; see `acl_scenarios` in proxy_harness.
    """
    def lease(scenario: str) -> tuple[str, BackendFs]:
        name = f"acl-{scenario}"
        data_dir = proxy_harness.session_dir / "buckets" / name
        _wipe_bucket_contents(data_dir)
        return name, BackendFs(root=data_dir)
    return lease


# ------------------------------------------------------------------- OpenBao
#
# Session-scoped and shared: the OpenBao backend tests and the `s32p-admind`
# authentication tests both need a directory, and a dev server per module would
# only add startup time. Each consumer isolates itself with its own KV prefix.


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


# ------------------------------------------------------------------- TLS harness
#
# A second, minimal proxy with `public_scheme: https`. It exists because the
# checksum shape an AWS SDK puts on the wire depends on the endpoint scheme:
# over https botocore moves the default CRC32 checksum into an aws-chunked
# trailer and drops Content-Length entirely
# (botocore/httpchecksum.py::resolve_request_checksum_algorithm). The main
# harness is plain HTTP, so no client in the matrix can produce that shape.
#
# Deliberately separate from `proxy_harness` rather than a flag on it: only
# boto3 is wired for CA trust, and the CLI/FUSE adapters would fail against a
# TLS listener until they grow a `--cacert` equivalent.

TLS_BUCKET = "tls-bucket"


@pytest.fixture(scope="session")
def tls_pki(tmp_path_factory) -> Pki:
    """A test CA and the server certificate it signed (`s32p_test.tls`).

    The SANs cover both addressing styles — the loopback IP for path-style,
    the nip.io wildcard for virtual-hosted. A wildcard matches one label
    only, so a bucket name containing a dot would not verify under virtual
    addressing.
    """
    try:
        return make_pki(
            tmp_path_factory.mktemp("tls"),
            sans=(
                "IP:127.0.0.1",
                "DNS:localhost",
                f"DNS:{VIRTUAL_HOSTED_SUFFIX}",
                f"DNS:*.{VIRTUAL_HOSTED_SUFFIX}",
            ),
        )
    except PkiUnavailable as e:
        pytest.skip(f"cannot generate TLS material: {e}")


@pytest.fixture(scope="session")
def tls_material(tls_pki) -> tuple[Path, Path]:
    """Certificate chain + key for a TLS listener. The chain holds the CA, so
    a Python or curl client can trust the certificate file as it is."""
    return tls_pki.cert, tls_pki.key


@pytest.fixture(scope="session")
def tls_ca(tls_pki) -> Path:
    """The CA alone, for a client that pins one — `s32p --ca-file`."""
    return tls_pki.ca


@pytest.fixture(scope="session")
def tls_proxy_harness(tmp_path_factory, request, tls_material) -> ProxyHarness:
    """Session-scoped TLS proxy: one user, one bucket. Only created when a
    test actually asks for it."""
    if request.config.getoption("--proxy-url"):
        pytest.skip("--proxy-url targets an external endpoint; no local TLS proxy")

    _skip_without_io_uring()

    cert, key = tls_material
    session_dir = tmp_path_factory.mktemp("s32p-tls")
    me = pwd.getpwuid(os.getuid())

    harness = ProxyHarness(
        session_dir=session_dir,
        public_scheme="https",
        tls_cert_path=cert,
        tls_key_path=key,
    )
    harness.directory.add_user(User(
        access_key=TEST_ACCESS_KEY,
        secret_key=TEST_SECRET_KEY,
        username=me.pw_name,
        uid=me.pw_uid,
        gid=me.pw_gid,
    ))
    harness.directory.add_bucket(Bucket(
        name=TLS_BUCKET,
        data_path=session_dir / "buckets" / TLS_BUCKET,
        grants=(Grant("ak", TEST_ACCESS_KEY, "read_write"),),
        bucket_id="bkt-tls",
    ))

    harness.start()
    request.session._s32p_tls_harness = harness
    try:
        yield harness
    finally:
        harness.stop()


@pytest.fixture(scope="session")
def tls_endpoint(tls_proxy_harness, tls_material) -> Endpoint:
    """Endpoint for the TLS proxy, carrying the CA bundle to trust."""
    cert, _ = tls_material
    return Endpoint(
        base_url=tls_proxy_harness.base_url,
        region=tls_proxy_harness.region,
        access_key=TEST_ACCESS_KEY,
        secret_key=TEST_SECRET_KEY,
        ca_bundle=str(cert),
    )


@pytest.fixture
def tls_bucket(tls_proxy_harness) -> str:
    """The TLS harness owns a single bucket; wiped before each test rather
    than leased from a pool."""
    _wipe_bucket_contents(tls_proxy_harness.session_dir / "buckets" / TLS_BUCKET)
    return TLS_BUCKET


@pytest.fixture
def tls_bucket_fs(tls_proxy_harness, tls_bucket) -> BackendFs:
    return BackendFs(root=tls_proxy_harness.session_dir / "buckets" / tls_bucket)


# --------------------------------------------------------------- the browser
#
# Two overrides of `pytest-playwright`'s own fixtures, which is where that
# plugin means a suite to say how its browser is obtained and what a page may
# do. They apply only to a test that asks for a browser fixture; nothing else
# in the suite notices them.


@pytest.fixture(scope="session")
def browser_type_launch_args(browser_type_launch_args: dict) -> dict:
    """Playwright drives the browser that is already installed here.

    Its own browsers are a download into a cache outside `pixi.lock`, and this
    suite pins everything it drives. Where there is no Chromium there is
    nothing to drive, and the tests skip — as they do without Lustre or
    OpenBao. See `s32p_test.browser` for why the family is Chromium's.
    """
    chromium = system_chromium()
    if chromium is None:
        pytest.skip(
            "no Chromium-family browser on PATH; install one, or set S32P_BROWSER "
            "to a browser executable (Playwright's own, say)"
        )
    return {
        **browser_type_launch_args,
        "executable_path": chromium,
        "args": [*browser_type_launch_args.get("args", []), *launch_arguments()],
    }


@pytest.fixture(scope="session")
def browser_context_args(browser_context_args: dict) -> dict:
    """A page that trusts this stack's certificate and speaks English.

    `ignore_https_errors`, because the stack signs its own certificate with a
    CA made per run and Chromium has no per-context trust store to put it in;
    the TLS itself is covered by `test_webui.py`, which does verify that CA.

    The locale is pinned because it chooses the language the portal renders in
    (§6.3: the `lang` cookie, then the browser's own languages, then English),
    and a test that asserts a sentence must not depend on the runner's.
    """
    return {**browser_context_args, "ignore_https_errors": True, "locale": "en-GB"}

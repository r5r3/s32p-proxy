# s32p integration tests

Real-binary integration tests for `s32p-proxy`. The harness spawns the actual
`s32p-proxy` + `s32p-gateway` + `restricted-exec` binaries, seeds directory
state via `s32p-ctl`, and drives them through a matrix of S3 clients.

Two things this suite is built for:

1. **Multi-client matrix.** Every test runs once per registered S3 client
   (today: `boto3`, `aws-cli`). Adding a client = one file in
   `s32p_test/clients/`. Tests do not import any SDK — they go through the
   abstract `S3Client` interface.
2. **POSIX <-> S3 interop.** Tests can write to a bucket's backing data
   directory directly (via `bucket_fs`) and assert what S3 sees, or vice
   versa. The bidirectional contract — files written from one side must be
   visible byte-identically from the other — is the unique value of this
   suite versus a generic S3 conformance run.

## Quick start

```bash
pixi run test               # build binaries + run full suite
pixi run test-fast          # skip slow / lustre / openbao / multi-uid
pixi run test --clients=boto3      # filter clients
pixi run test -k symlink           # standard pytest -k expr
pixi run test --addressing=both    # path-style and virtual-hosted
```

`pixi run test` shells out to `cargo build` from the repo root before pytest;
a no-op rebuild is fast enough that the dependency is always on.

## Running the system, not the tests

```bash
pixi run stack                      # OpenBao + proxy + admind + portal, seeded, until Ctrl-C
pixi run stack -- --level login     # admind + portal; no `bao` needed, ~3 seconds
pixi run stack -- --no-webui        # only the services behind the portal
pixi run stack -- --no-public       # proxy runs with public_sharing.enabled: false (§17.7)
pixi run stack -- --theme-dir ~/site-theme   # serve a site theme (§6.2)
pixi run stack -- --dir /tmp/mine   # where it lives (default /tmp/s32p-dev-$USER)
```

A site theme is never in this repository. Keep the directory outside the
checkout and name it in `dev-stack.env` (`S32P_DEV_THEME_DIR`), which is
gitignored, or pass `--theme-dir`; the banner and `stack.json` say which theme
is in use. `crates/s32p-webui/tests/fixtures/theme/` is the deliberately
synthetic one the tests use, and it is the shape a real one takes.

`s32p_test/stack.py` composes the same pieces the fixtures do and keeps them
up, so the system somebody develops the web UI against is the system the suite
exercises. It prints the portal's URL — the thing to open — the admind URL and
CA, the login it made for you, the S3 key and the web UI backend's service
credential, and writes three files into its directory: `client.yaml` (for
`s32p --config`), `webui.env`, and `stack.json`.

Three levels: `login` (admind and the portal — the login form and the pages
behind it), `directory` (+ OpenBao, seeded with buckets, a share, a name
conflict and the browse roots — one yours, one everybody's, one your group's),
`full` (+ the proxy, its workers and the channel — S3 and browsing really
work). `tests/test_dev_stack.py` starts the first two, and
`tests/test_webui.py` signs in through the portal, so neither the harness nor
the login path can rot unnoticed.

Two things about the portal specifically. Its certificate comes from the CA the
stack generates per run, so a browser warns the first time — the CA file is
printed, for whoever would rather trust it than click through. And the SPA is
embedded in the binary at build time: run `pixi run webui-build` (in the
repository root) before `pixi run stack`, or every page answers with a note
saying the frontend is not built. Working on the frontend itself is the one
case for two terminals: leave the stack running and put `pixi run webui-dev` in
front of it, which proxies `/api` and `/theme` to the portal the stack started.

For a frontend dev server pointed at a running stack, take the portal's URL
from `stack.json` (`webui_url`):

```bash
export S32P_WEBUI_DEV_BACKEND=$(jq -r .webui_url /tmp/s32p-dev-$USER/stack.json)
export NODE_EXTRA_CA_CERTS=/tmp/s32p-dev-$USER/tls/ca.pem   # the stack's own CA
pixi run webui-dev
```

**Who can log in.** By default the static provider, holding one user — you,
with a password the stack makes up and prints. Put a site LDAP in
`dev-stack.env` at the repository root (see `dev-stack.env.example`, and note
that the file is not in version control) and you log in as yourself with your
real password instead.

**Who else exists** is NSS's answer, not the harness's: `admind` resolves a
share's recipient and a group through `getpwnam`/`getgrnam` on the host. Where
the host is joined to a directory service that is every colleague; on a laptop
it is you. Nothing is faked, which is why a share made here is one that would
work.

## Driving the portal in a browser

`tests/test_webui_browser.py` opens the portal in a real browser and signs in
through the form. It is deliberately small: everything about the portal that
exists before a browser has run anything is checked over HTTP in
`tests/test_webui.py`, and what is left — whether a page is on the screen, and
whether it is still on the screen after a sign-out — is what only a browser can
answer. The bug it was written for was exactly that: the key list stayed up
after signing out, and every HTTP test passed.

**No browser is downloaded.** Playwright would normally fetch its own into a
cache of its own, outside anything pixi provisions; instead the fixtures in
`conftest.py` hand it the Chromium already on this machine
(`s32p_test/browser.py` does the finding). Where there is none, the tests
skip.

```bash
pixi run test -k webui_browser                  # the browser layer alone
S32P_BROWSER=/usr/bin/google-chrome pixi run test -k webui_browser
pixi run test -k webui_browser -- --headed --slowmo 300   # watch it happen
pixi run test -k webui_browser -- --tracing=retain-on-failure  # trace for a failure
```

Chromium family only, and that is Playwright's rule rather than a choice: it
drives Firefox and WebKit through patched builds of its own, so a system
Firefox cannot be used at all. These tests are about our pages, not about
browser compatibility, so one engine is the right number.

The SPA is embedded in the binary, so `pixi run webui-build` (in the repository
root) has to have run before the binaries were built — otherwise the portal
serves a placeholder and these tests skip saying so.

## Test modes

| Knob | Default | Effect |
|---|---|---|
| `--mode=single-uid` | yes | Workers run as the test runner's uid. No sudo. CI-friendly. |
| `--mode=multi-uid` | — | Requires root + a second test uid; exercises real uid switching via `restricted-exec --user`. Not yet wired into a fixture. |
| `--clients=A,B` | all registered | Only run the listed adapters. |
| `--addressing=path|virtual|both` | `path` | Bucket addressing style. `both` parametrizes each test over both. |
| `--proxy-url=URL` | — | Skip spawning a local proxy; target this URL. Requires env `S32P_ACCESS_KEY`, `S32P_SECRET_KEY`, optional `S32P_REGION`, `S32P_VHOST_SUFFIX`. |
| `S32P_CARGO_PROFILE=release` | `debug` | Look for binaries under `target/release/` instead. |
| `S32P_REPO_ROOT=/path` | derived | Override workspace root discovery. |

## Layout

```
tests-integration/
├── pixi.toml                       # env + tasks
├── pixi.lock
├── pytest.ini                      # marker registry + defaults
├── conftest.py                     # CLI options, matrix, harness fixtures
│
├── s32p_test/                      # the harness package
│   ├── paths.py                    # locate the required binaries
│   ├── proxy.py                    # ProxyHarness — config gen, spawn, teardown
│   ├── admind.py                   # AdmindHarness + send_signed for the admin API
│   ├── tls.py                      # per-run test CA and server certificate
│   ├── fake_ldap.py                # FakeLdapServer — records binds and searches (ldaptor)
│   ├── groups.py                   # a real group of the runner's, without enumerating
│   ├── directory.py                # Yaml/OpenBaoDirectory — wrap `s32p-ctl --backend …`
│   ├── openbao.py                  # OpenBaoServer — ephemeral `bao server -dev`
│   ├── backend_fs.py               # BackendFs — direct POSIX ops on a bucket
│   ├── browser.py                  # find the system's Chromium for the portal tests
│   └── clients/
│       ├── base.py                 # S3Client ABC + dataclasses + S3Error
│       ├── capabilities.py         # Capability enum
│       ├── boto3_client.py
│       └── aws_cli_client.py
│
└── tests/
    ├── test_get_put_delete.py      # smoke round-trip + metadata xfail
    ├── test_openbao.py             # OpenBao directory backend smoke (auto-spawned bao)
    ├── test_mountpoint.py          # FUSE mount tests (mount-s3 + rclone)
    ├── test_restic.py              # restic backup tool: init/backup/restore/check
    └── interop/                    # POSIX <-> S3 contracts
        ├── test_basic.py           # write/read both ways, rename, listing
        ├── test_symlinks.py        # live + broken symlink behavior
        └── test_advanced.py        # reserved .s32p-mpu, no LIST-GC, perms, copy
```

`test_mountpoint.py` parametrizes its data-plane tests over both FUSE
mount clients (mount-s3 and rclone) via the `mount_backend` fixture, so
each generic test (write/read/list/delete/roundtrip/read-only) runs
once per backend. Client-specific tests — the mount-s3 directory-bucket
personality marker, `--incremental-upload`, the `If-None-Match`
collision path, and the `RenameObject` walk — stay pinned to mount-s3
with `@pytest.mark.parametrize("mount_backend", ["mount-s3"],
indirect=True)`. Per-backend availability is checked inside the `mount`
fixture, so a one-binary-missing host still runs the other half of the
matrix instead of skipping the whole file.

`test_restic.py` drives the [restic](https://restic.net) backup tool —
another "point a real application at the proxy" probe, complementary to
the FUSE mounts. It initializes an encrypted repository on a bucket,
backs up a directory tree, restores it, and runs `restic check
--read-data`, asserting both the byte-for-byte roundtrip and that the
repo layout (`config`, `data/`, `index/`, `snapshots/`, `keys/`) lands on
the POSIX backend. restic's S3 client (minio-go) is driven via
`s32p_test/restic.py`. The whole file is marked `slow` (init + backup +
restore + check exceeds the 5s bar) and skipped when `restic` isn't on
PATH.

## Adding a test

```python
def test_something(client, bucket, bucket_fs):
    client.put_object(bucket, "key", b"data")          # via S3
    assert bucket_fs.read("key") == b"data"            # via POSIX
```

Three fixtures cover most cases:

- `client` — abstract `S3Client`, parametrized over the matrix. Capability-gated tests use `@pytest.mark.requires_capability(Capability.X)` to skip clients that lack `X`.
- `bucket` — string, the S3 bucket name for this test. Pre-cleaned data dir before yield (debris from a failed test stays for inspection).
- `bucket_fs` — `BackendFs` scoped to the same bucket's `data_path`. Methods: `write/read/mkdir/rename/symlink/chmod/listdir/rm/rmtree/exists/stat`. Both `bucket` and `bucket_fs` refer to the same lease.

## Adding a client adapter

1. Drop `s32p_test/clients/<name>_client.py`.
2. Subclass `S3Client`, set `name` (used in test ids and `--clients` filter), set `capabilities` (which capability flags this client honestly supports).
3. Implement the abstract methods (`list_buckets`, `head_bucket`, `put_object`, `get_object`, `head_object`, `delete_object`, `list_objects`); override the capability-gated methods you advertise.
4. Map errors onto `S3Error(code, status, message)`. Botocore exceptions, stderr regex, parsed JSON — whatever your client emits.

The auto-discovery in `clients/__init__.py` will pick the file up on next collection. No central registry to edit.

## Markers

Defined in `pytest.ini`:

| Marker | Meaning |
|---|---|
| `slow` | Takes >5s; excluded from `pixi run test-fast`. |
| `requires_lustre` | Needs Lustre + gateway built with `--features lustre`. |
| `requires_openbao` | Covers the OpenBao directory backend. Auto-spawns its own `bao server -dev`; needs the `bao` binary on PATH (`S32P_BAO_BIN` to override), else skips. |
| `requires_ldap` | Covers the LDAP login provider against a fake directory that records what `s32p-admind` sends (`s32p_test/fake_ldap.py`); skips without `ldaptor`. |
| `requires_browser` | Drives the portal in a real browser. Needs a Chromium-family browser on PATH (`S32P_BROWSER` to override), else skips. |
| `requires_root` | Needs to run as root (CAP_SETUID for `restricted-exec --user`). |
| `multi_uid_only` | Skipped unless `--mode=multi-uid`. |
| `single_uid_only` | Skipped unless `--mode=single-uid`. |
| `requires_capability(cap)` | Per-client skip when the adapter doesn't advertise `cap`. |

## Pixi tasks

| Task | What it does |
|---|---|
| `pixi run build` | `cargo build` for `s32p-proxy`, `s32p-gateway`, `s32p-ctl`, `s32p-admind`, `s32p`, `restricted-exec` (cwd is repo root). `s32p-admind` is built with the `static-auth` feature, for the login tests; a release build leaves it out. |
| `pixi run test` | `build` + full pytest. |
| `pixi run test-fast` | `build` + pytest minus slow/lustre/openbao/multi-uid. |
| `pixi run test-multi-uid` | `build` + `pytest --mode=multi-uid`. |
| `pixi run test-openbao` | `build` + `pytest -m requires_openbao`. |
| `pixi run stack` | `build` + the whole system, running, until Ctrl-C (see above). |
| `pixi run lint` | `ruff check . && mypy s32p_test` (in `dev` env: `pixi run -e dev lint`). |
| `pixi run format` | `ruff format .`. |

## Harness internals (cliff notes)

`ProxyHarness` (in `s32p_test/proxy.py`) per session:

- Writes a fresh `s32p-proxy.yaml` to a per-session tempdir.
- Picks a free TCP port for the listen address (`bind` to port 0, read assigned, close).
- Uses UDS for the worker upstream (`<session>/uds/<uid>-<instance>/<profile>.sock`) — no port collisions.
- Routes `read/write/multipart/other` to the gateway profile, `versioning/object_lock` to `aws_compat` (AWS-shaped feature-disabled responses per op, falling back to 501 where AWS has no equivalent), and `bucket_admin` to `not_implemented` (matches production intent — bucket admin is `s32p-ctl`-only).
- Disables landlock and `pass_user_flag_if_root` for single-uid mode.
- Pre-declares 8 buckets at session start; the `bucket` fixture leases one per test.
- Captures stdout+stderr to `<session>/proxy.log` and dumps the tail in any startup-failure exception.

Under xdist (`pytest -n N`), each worker is a separate Python process, so each gets its own `ProxyHarness`, session_dir, port, and bucket pool — the suite is parallel-safe by construction.

### Directory backends

Most of the suite drives the **YAML** backend (`YamlDirectory`, the default
when `ProxyHarness.auth_config` is unset). `tests/test_openbao.py` covers the
**OpenBao** backend instead: it spins up an ephemeral `bao server -dev`
(`OpenBaoServer`), runs `s32p-ctl … setup` to bootstrap the proxy/admin
AppRoles, seeds users/buckets through an `OpenBaoDirectory` authed as the
admin AppRole, and points the proxy at the proxy AppRole via
`ProxyHarness(auth_config={"backend": "openbao", …})`. This exercises both the
`s32p-ctl` KV write path and the proxy's runtime KV read path; it skips when
`bao` isn't installed. Both backends share the same `s32p-ctl` command surface
(`_CtlDirectory`), so seeding is identical — only the backend-selection flags
and bootstrap differ.

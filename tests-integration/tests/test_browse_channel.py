"""Browsing through the proxy: the admind channel and the browse workers.

`admind` asks the proxy over its channel socket to list or stat *as a uid*; the
proxy checks the uid's browse-root grants and has that uid's browse worker do
the reading, under `restricted-exec --list`. These tests stand in for `admind`
and call the socket directly.

Covered:

* a granted root is listed and stat'ed through the uid's worker, with the
  worker's own answers (a link inside the root followed, one leaving it not);
* an entry's uid and gid carry their names, which the worker cannot resolve
  itself — it has no `/etc/passwd` under `--list`, so they came from the
  proxy's NSS lookup socket;
* a root the uid holds no grant on, a root whose path is missing, a uid
  without a passwd entry and uid 0 are refused by the proxy;
* the socket is mode 0660, and malformed calls are refused;
* one worker serves a uid, started with an environment holding no credential;
* at `max_active` another uid is refused until a worker idles out;
* a call hung up while the uid's worker starts leaves that worker to the next
  call;
* the channel's other two calls, invalidation and the usage counts, answer here
  too (what they do to a data worker is `test_channel_invalidate_usage.py`);
* on OpenBao, where grants change while the proxy runs, a new grant is
  browsable and a withdrawn one refused within the cache TTL, the running
  worker being replaced.
"""

from __future__ import annotations

import grp
import http.client
import json
import os
import pwd
import re
import socket
import stat
import subprocess
import time
import uuid
from pathlib import Path

import pytest

from s32p_test.directory import OpenBaoDirectory, openbao_setup
from s32p_test.paths import restricted_exec_binary
from s32p_test.proxy import ProxyHarness

ME = os.getuid()
# No passwd entry on any sane host.
NO_PASSWD_UID = 3_999_999_999
# Granted a root in the directory, and also without a passwd entry.
OTHER_UID = 424242
NOBODY = 65534


class _UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, path: Path, timeout: float = 30.0):
        super().__init__("localhost", timeout=timeout)
        self._unix_path = str(path)

    def connect(self):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._unix_path)
        self.sock = sock


def _call(sock: Path, method: str, path: str, body=None, *, raw: bytes | None = None):
    conn = _UnixHTTPConnection(sock)
    data = raw if raw is not None else (None if body is None else json.dumps(body).encode())
    try:
        conn.request(method, path, body=data, headers={"content-type": "application/json"})
        resp = conn.getresponse()
        return resp.status, json.loads(resp.read())
    finally:
        conn.close()


def _list(sock: Path, uid: int, root: str, **fields):
    return _call(sock, "POST", "/v1/browse/list", {"uid": uid, "root": root, **fields})


def _stat(sock: Path, uid: int, root: str, path: str = "", **fields):
    body = {"uid": uid, "root": root, "path": path, **fields}
    return _call(sock, "POST", "/v1/browse/stat", body)


def _names(answer) -> list[str]:
    return [e["name"] for e in answer["entries"]]


def _tree(base: Path) -> dict[str, Path]:
    data = base / "data"
    (data / "a" / "sub").mkdir(parents=True)
    (data / "a" / "file.txt").write_bytes(b"12345")
    (base / "outside").mkdir()
    (data / "rel-dir").symlink_to("a")
    (data / "out").symlink_to(base / "outside")
    (base / "other").mkdir()
    # A root reached through a symlink, as `/scratch -> /mnt/lustre/scratch` is
    # on a real cluster.
    (base / "alias").symlink_to(data)
    return {
        "data": data,
        "alias": base / "alias",
        "other": base / "other",
        "missing": base / "missing",
    }


def _skip_without_landlock() -> None:
    probe = subprocess.run(
        [str(restricted_exec_binary()), "--rox", "/", "--", "true"],
        capture_output=True,
        timeout=20,
    )
    if probe.returncode != 0:
        pytest.skip(f"Landlock is not enforced here: {probe.stdout!r}")


def _harness(tmp_path_factory, name: str, **kwargs) -> ProxyHarness:
    _skip_without_landlock()
    return ProxyHarness(tmp_path_factory.mktemp(name), browse_enabled=True, **kwargs)


def _eventually(check, timeout: float = 15.0, interval: float = 0.25):
    """Call `check` until it returns a truthy value or `timeout` passes; return
    its last value."""
    deadline = time.monotonic() + timeout
    while True:
        result = check()
        if result or time.monotonic() > deadline:
            return result
        time.sleep(interval)


def _log(h: ProxyHarness) -> str:
    return re.sub(r"\x1b\[[0-9;]*m", "", h.log_path.read_text(errors="replace"))


def _worker_environs(h: ProxyHarness) -> list[dict[str, str]]:
    """The environments of this harness's browse workers, read from /proc."""
    found = []
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            raw = (entry / "environ").read_bytes()
        except OSError:
            continue
        env = dict(kv.split("=", 1) for kv in raw.decode(errors="replace").split("\0") if "=" in kv)
        if env.get("S32P_BROWSE_ONLY") == "1" and env.get("S32P_POSIX_ROOT", "").startswith(
            str(h.posix_root)
        ):
            found.append(env)
    return found


@pytest.fixture(scope="module")
def browsing(tmp_path_factory):
    h = _harness(tmp_path_factory, "browse")
    paths = _tree(h.session_dir / "tree")
    h.directory.add_browse_root("data", paths["data"], grants=(f"uid:{ME}:browse",))
    # The same directory, granted the wider of the two rights (§9.3), so the
    # grant is the only difference between the two roots.
    h.directory.add_browse_root("mine", paths["data"], grants=(f"uid:{ME}:browse_register",))
    h.directory.add_browse_root("aliased", paths["alias"], grants=(f"uid:{ME}:browse_register",))
    h.directory.add_browse_root("other", paths["other"], grants=(f"uid:{OTHER_UID}:browse",))
    h.directory.add_browse_root("missing", paths["missing"], grants=(f"uid:{ME}:browse",))
    h.start()
    yield h, paths
    h.stop()


def test_a_granted_root_is_listed_through_the_uids_worker(browsing):
    h, _ = browsing
    status, answer = _list(h.channel_socket, ME, "data")
    assert status == 200, answer
    assert _names(answer) == ["a", "out", "rel-dir"]
    entries = {e["name"]: e for e in answer["entries"]}
    assert entries["a"]["meta"]["uid"] == ME
    assert entries["rel-dir"]["symlink"] and entries["rel-dir"]["meta"]["is_dir"]
    assert entries["out"] == {"name": "out", "symlink": True}

    status, page = _list(h.channel_socket, ME, "data", path="rel-dir", limit=1)
    assert (status, _names(page), page.get("next")) == (200, ["file.txt"], "file.txt")


def test_entries_carry_names_the_worker_could_not_have_resolved_itself(browsing):
    """The worker runs under `restricted-exec --list` with no `--allow-nss`, so
    it has neither `/etc/passwd` nor `/etc/group`: a name in its answer can only
    have come from the proxy over the NSS lookup socket."""
    h, paths = browsing
    me = pwd.getpwuid(ME).pw_name

    status, answer = _list(h.channel_socket, ME, "data")
    assert status == 200, answer
    entries = {e["name"]: e for e in answer["entries"]}
    a = entries["a"]["meta"]
    assert a["owner"] == me
    assert a["group"] == grp.getgrgid(os.stat(paths["data"] / "a").st_gid).gr_name
    # A link leading out of the root says nothing at all, names included.
    assert entries["out"] == {"name": "out", "symlink": True}

    status, stated = _stat(h.channel_socket, ME, "data", "a/file.txt")
    assert status == 200, stated
    assert stated["owner"] == me
    assert stated["group"] == grp.getgrgid(stated["gid"]).gr_name


def test_a_path_is_stated_as_the_uid_and_a_link_refused(browsing):
    h, paths = browsing
    status, answer = _stat(h.channel_socket, ME, "data", "a/file.txt")
    assert status == 200, answer
    st = os.stat(paths["data"] / "a" / "file.txt")
    assert (answer["ino"], answer["uid"], answer["is_dir"]) == (st.st_ino, st.st_uid, False)

    status, answer = _stat(h.channel_socket, ME, "data", "rel-dir")
    assert (status, answer["code"]) == (409, "symlink")


def test_a_registration_stat_needs_the_register_grant(browsing):
    """The proxy checks the grant against its own read of the directory, not
    only `admind`'s: browsing a root and registering in it are separate rights,
    and the side that may act as the person is the one that has to enforce it."""
    h, _ = browsing

    # `data` is granted `browse`. It may be shown — a listing reports the same
    # fields for every entry anyway — and not registered in.
    status, shown = _stat(h.channel_socket, ME, "data", "a")
    assert status == 200, shown
    status, answer = _stat(h.channel_socket, ME, "data", "a", purpose="register")
    assert (status, answer["code"]) == (403, "no_register_grant"), answer

    # `mine` is that same directory granted `browse_register`.
    status, proof = _stat(h.channel_socket, ME, "mine", "a", purpose="register")
    assert status == 200, proof
    assert (proof["is_dir"], proof["uid"]) == (True, ME)
    assert (proof["ino"], proof["dev"]) == (shown["ino"], shown["dev"])


def test_a_stat_names_the_absolute_path_it_was_taken_on(browsing):
    """What a registration stores. The proxy composes it from the root's
    *resolved* path, so a root reached through a symlink still names the real
    directory — the one whose ownership was just proven (§7.2), and the one a
    data worker's ruleset is built on later (§7.3)."""
    h, paths = browsing
    real = str((paths["data"] / "a").resolve())

    status, answer = _stat(h.channel_socket, ME, "aliased", "a", purpose="register")
    assert status == 200, answer
    assert answer["data_path"] == real, answer
    assert answer["ino"] == os.stat(paths["data"] / "a").st_ino

    # The same directory through a root that spells it directly, and the root
    # itself, which is the root's own path and no trailing slash.
    status, direct = _stat(h.channel_socket, ME, "mine", "a")
    assert (status, direct["data_path"]) == (200, real)
    status, top = _stat(h.channel_socket, ME, "aliased")
    assert (status, top["data_path"]) == (200, str(paths["data"].resolve()))


@pytest.mark.parametrize(
    ("uid", "root", "want"),
    [
        pytest.param(ME, "other", (404, "no_such_root"), id="granted-to-another-uid"),
        pytest.param(ME, "missing", (404, "no_such_root"), id="path-missing"),
        pytest.param(ME, "nope", (404, "no_such_root"), id="no-such-root"),
        pytest.param(OTHER_UID, "other", (404, "unknown_user"), id="no-passwd-entry"),
        pytest.param(NO_PASSWD_UID, "data", (404, "unknown_user"), id="unknown-uid"),
        pytest.param(0, "data", (403, "forbidden"), id="uid-0"),
    ],
)
def test_the_proxy_refuses_what_the_uid_may_not_browse(browsing, uid, root, want):
    h, _ = browsing
    status, answer = _list(h.channel_socket, uid, root)
    assert (status, answer["code"]) == want, answer


def test_a_uid_without_a_grant_is_refused_without_starting_a_worker(browsing):
    """The worker would refuse a root it was not staged with too; this shows
    the proxy refuses first, so a uid holding no grant costs no worker."""
    try:
        pwd.getpwuid(NOBODY)
    except KeyError:
        pytest.skip(f"no passwd entry for uid {NOBODY}")
    h, _ = browsing
    status, answer = _list(h.channel_socket, NOBODY, "data")
    assert (status, answer["code"]) == (404, "no_such_root"), answer
    assert not re.search(rf"browse worker started.*uid={NOBODY}\b", _log(h))


def test_malformed_calls_are_refused(browsing):
    h, _ = browsing
    sock = h.channel_socket
    status, answer = _call(sock, "GET", "/v1/browse/list")
    assert (status, answer["code"]) == (405, "method_not_allowed")
    status, answer = _call(sock, "POST", "/v1/buckets", {"uid": ME})
    assert (status, answer["code"]) == (404, "not_found")
    status, answer = _list(sock, ME, "data", act_as=0)
    assert (status, answer["code"]) == (400, "bad_request")
    status, answer = _call(sock, "POST", "/v1/browse/stat", raw=b"{not json")
    assert (status, answer["code"]) == (400, "bad_request")
    # A purpose this proxy does not know is refused rather than taken for a
    # plain stat: the grant to require would be a guess.
    status, answer = _stat(sock, ME, "data", purpose="share")
    assert (status, answer["code"]) == (400, "bad_request")


def test_the_channel_also_answers_invalidation_and_usage(browsing):
    """Both reach the proxy over the same socket. Browsing is not S3 traffic,
    so it is not counted, and no data worker runs here to be retired."""
    h, _ = browsing
    assert _list(h.channel_socket, ME, "data")[0] == 200

    status, report = _call(h.channel_socket, "POST", "/v1/usage")
    assert (status, report) == (200, {"keys": [], "dropped": 0}), report

    status, answer = _call(
        h.channel_socket, "POST", "/v1/invalidate", {"access_key": "NOSUCHKEY"}
    )
    assert (status, answer) == (200, {"workers_retired": 0}), answer


def test_the_channel_socket_is_group_only(browsing):
    h, _ = browsing
    st = os.stat(h.channel_socket)
    assert stat.S_ISSOCK(st.st_mode)
    assert stat.S_IMODE(st.st_mode) == 0o660


def test_one_worker_serves_the_uid_and_holds_no_credential(browsing):
    h, _ = browsing
    for _ in range(3):
        assert _list(h.channel_socket, ME, "data")[0] == 200

    environs = _worker_environs(h)
    assert len(environs) == 1, environs
    env = environs[0]
    assert env["S32P_CONTROL_PEER_UID"] == str(os.geteuid())
    assert all(key.startswith("S32P_") for key in env), sorted(env)
    assert len(re.findall(rf"browse worker started.*uid={ME}\b", _log(h))) == 1


def test_another_uid_is_refused_at_the_cap_until_a_worker_idles_out(tmp_path_factory):
    try:
        pwd.getpwuid(NOBODY)
    except KeyError:
        pytest.skip(f"no passwd entry for uid {NOBODY}")
    if ME == NOBODY:
        pytest.skip(f"the tests run as uid {NOBODY}")
    h = _harness(
        tmp_path_factory,
        "browse-cap",
        browse_max_active=1,
        browse_idle_timeout_secs=2,
        sweep_interval_secs=1,
    )
    paths = _tree(h.session_dir / "tree")
    h.directory.add_browse_root(
        "data", paths["data"], grants=(f"uid:{ME}:browse", f"uid:{NOBODY}:browse")
    )
    h.start()
    try:
        assert _list(h.channel_socket, ME, "data")[0] == 200
        status, answer = _list(h.channel_socket, NOBODY, "data")
        assert (status, answer["code"]) == (503, "busy"), answer

        deadline = time.monotonic() + 20
        while status != 200 and time.monotonic() < deadline:
            time.sleep(0.5)
            status, answer = _list(h.channel_socket, NOBODY, "data")
        assert status == 200, answer
        assert "browse worker idle; stopping it" in _log(h)
    finally:
        h.stop()


def test_a_call_hung_up_while_the_worker_starts_leaves_it_to_the_next_call(tmp_path_factory):
    """hyper drops a call whose client hangs up. The start it began must still
    finish and serve the next call, not leave the uid waiting for good."""
    h = _harness(tmp_path_factory, "browse-hangup")
    paths = _tree(h.session_dir / "tree")
    h.directory.add_browse_root("data", paths["data"], grants=(f"uid:{ME}:browse",))
    # The same directory, granted the wider of the two rights (§9.3), so the
    # grant is the only difference between the two roots.
    h.directory.add_browse_root("mine", paths["data"], grants=(f"uid:{ME}:browse_register",))
    h.directory.add_browse_root("aliased", paths["alias"], grants=(f"uid:{ME}:browse_register",))
    h.start()
    try:
        body = json.dumps({"uid": ME, "root": "data"}).encode()
        request = (
            b"POST /v1/browse/list HTTP/1.1\r\nHost: localhost\r\n"
            b"Content-Type: application/json\r\n"
            + f"Content-Length: {len(body)}\r\n\r\n".encode()
            + body
        )
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.connect(str(h.channel_socket))
            sock.sendall(request)
            # Hang up once the worker's process exists, before it is ready.
            assert _eventually(lambda: _worker_environs(h), timeout=10, interval=0.005)
            assert "browse worker started" not in _log(h), "the start finished before the hang-up"

        status, answer = _list(h.channel_socket, ME, "data")
        assert status == 200, answer
        assert len(re.findall(rf"browse worker started.*uid={ME}\b", _log(h))) == 1
        assert len(_worker_environs(h)) == 1
    finally:
        h.stop()


@pytest.mark.requires_openbao
def test_a_changed_grant_reaches_a_running_worker_within_the_cache_ttl(
    openbao_server, tmp_path_factory
):
    _skip_without_landlock()
    session_dir = tmp_path_factory.mktemp("browse-openbao")
    creds = session_dir / "creds"
    prefix = f"browse-channel-{uuid.uuid4().hex[:8]}"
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
    paths = _tree(session_dir / "tree")
    data_id = directory.add_browse_root("data", paths["data"], grants=(f"uid:{ME}:browse",))
    other_id = directory.add_browse_root("other", paths["other"])

    h = ProxyHarness(
        session_dir,
        browse_enabled=True,
        auth_config={
            "backend": "openbao",
            "openbao": {
                "address": openbao_server.address,
                "approle_mount": "approle",
                "role_id_file": str(creds / "proxy-role-id"),
                "secret_id_file": str(creds / "proxy-secret-id"),
                "kv_mount": "secret",
                "prefix": prefix,
            },
            "cache": {
                "enabled": True,
                "user_ttl_secs": 1,
                "buckets_ttl_secs": 1,
                "negative_ttl_secs": 1,
            },
        },
    )
    h.start()
    sock = h.channel_socket
    try:
        assert _list(sock, ME, "data")[0] == 200
        status, answer = _list(sock, ME, "other")
        assert (status, answer["code"]) == (404, "no_such_root")

        directory.grant_browse_root(other_id, uid=ME)
        assert _eventually(lambda: _list(sock, ME, "other")[0] == 200), _list(sock, ME, "other")
        log = _log(h)
        assert "browse worker exited or its roots changed; replacing it" in log
        assert len(re.findall(rf"browse worker started.*uid={ME}\b", log)) == 2
        assert len(_worker_environs(h)) == 1

        directory.revoke_browse_root(data_id, uid=ME)
        assert _eventually(lambda: _list(sock, ME, "data")[1].get("code") == "no_such_root")
    finally:
        h.stop()

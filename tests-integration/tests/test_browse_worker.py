"""The browse worker: a gateway started with `S32P_BROWSE_ONLY=1`.

The gateway is started directly here, not by the proxy, whose `gateway-browse`
profile is a later step. Each worker runs under `restricted-exec --list <root>`,
as that profile will run it, so these calls also show the control API working
while Landlock grants directory listing and nothing else beneath the root.

Covered:

* every S3 request is refused, whatever it carries;
* a control call needs the proxy's uid on the socket and the worker token;
* `/_ctl/list` pages one level, follows links that stay inside the root and
  says nothing about the others; `/_ctl/stat` follows no link;
* a browse worker refuses to start without its socket or the proxy's uid.
"""

from __future__ import annotations

import http.client
import json
import os
import shutil
import socket
import subprocess
import tempfile
import time
from pathlib import Path

import pytest

from s32p_test.paths import gateway_binary, restricted_exec_binary

TOKEN = "browse-test-token"


class _UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, path: Path, timeout: float = 10.0):
        super().__init__("localhost", timeout=timeout)
        self._unix_path = str(path)

    def connect(self):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._unix_path)
        self.sock = sock


def _call(sock: Path, method: str, path: str, body=None, token: str | None = TOKEN):
    conn = _UnixHTTPConnection(sock)
    headers = {"content-type": "application/json"}
    if token is not None:
        headers["x-s32p-validated"] = token
    data = None if body is None else json.dumps(body).encode()
    try:
        conn.request(method, path, body=data, headers=headers)
        resp = conn.getresponse()
        return resp.status, resp.read()
    finally:
        conn.close()


def _ctl(sock: Path, path: str, body, token: str | None = TOKEN):
    status, raw = _call(sock, "POST", path, body, token)
    return status, json.loads(raw)


def _names(answer) -> list[str]:
    return [e["name"] for e in answer["entries"]]


def _entry(answer, name: str):
    return next(e for e in answer["entries"] if e["name"] == name)


def _skip_unless_runnable() -> None:
    # No io_uring gate here, unlike the S3 worker's tests: a browse-only
    # gateway builds no io_uring at all (and no buffer pool), so it starts on a
    # host where `kernel.io_uring_disabled` forbids it.
    probe = subprocess.run(
        [str(restricted_exec_binary()), "--rox", "/", "--", "true"],
        capture_output=True,
        timeout=20,
    )
    if probe.returncode != 0:
        pytest.skip(f"Landlock is not enforced here: {probe.stdout!r} {probe.stderr!r}")


def _worker_env(base: Path, sock: Path, peer_uid: int) -> dict[str, str]:
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "S32P_BROWSE_ONLY": "1",
        "S32P_BIND_UDS": str(sock),
        "S32P_POSIX_ROOT": str(base / "staged"),
        "S32P_WORKER_TOKEN": TOKEN,
        "S32P_CONTROL_PEER_UID": str(peer_uid),
        "S32P_LOG_UTC_OFFSET_SECS": "0",
        "S32P_LOG_LEVEL": "debug",
    }


class _Worker:
    def __init__(self, base: Path, name: str, peer_uid: int):
        self.sock = base / "run" / f"{name}.sock"
        self.log_path = base / f"{name}.log"
        cmd = [
            str(restricted_exec_binary()),
            "--list", str(base / "data"),
            "--rw", str(base / "run"),
            "--resolve-libs",
            "--",
            str(gateway_binary()),
        ]
        with open(self.log_path, "wb") as log:
            self.proc = subprocess.Popen(
                cmd,
                env=_worker_env(base, self.sock, peer_uid),
                stdout=log,
                stderr=subprocess.STDOUT,
            )
        deadline = time.monotonic() + 20
        while not self.sock.exists():
            if self.proc.poll() is not None or time.monotonic() > deadline:
                self.stop()
                pytest.fail(f"browse worker did not come up:\n{self.log_path.read_text()}")
            time.sleep(0.05)

    def stop(self) -> None:
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()


@pytest.fixture
def tree():
    """`staged/data` links to the root `data/`; `outside/` sits beside it."""
    _skip_unless_runnable()
    # A short base: a Unix socket's path is limited to 108 bytes.
    base = Path(tempfile.mkdtemp(prefix="s32p-bw-")).resolve()
    root = base / "data"
    (root / "a" / "sub").mkdir(parents=True)
    (root / "a" / "file.txt").write_bytes(b"12345")
    (root / ".s32p-mpu").mkdir()
    (base / "outside").mkdir()
    (base / "outside" / "secret").write_bytes(b"secret")
    (root / "rel-dir").symlink_to("a")
    (root / "abs-dir").symlink_to(root / "a")
    (root / "out").symlink_to(base / "outside")
    (root / "out-file").symlink_to(base / "outside" / "secret")
    (base / "staged").mkdir()
    (base / "staged" / "data").symlink_to(root)
    (base / "run").mkdir()
    yield base
    shutil.rmtree(base, ignore_errors=True)


@pytest.fixture
def worker(tree):
    w = _Worker(tree, "proxy-uid", os.getuid())
    yield w
    w.stop()


def test_every_s3_request_is_refused(worker):
    for method, path in [("GET", "/"), ("GET", "/data/a/file.txt"), ("PUT", "/data/new")]:
        status, raw = _call(worker.sock, method, path)
        assert status == 403, (method, path, raw)
        assert b"AccessDenied" in raw, raw

    status, raw = _call(worker.sock, "GET", "/_ctl/list")
    assert status == 405, raw
    assert json.loads(raw)["code"] == "method_not_allowed"


def test_a_control_call_needs_the_token(worker):
    for token in [None, "wrong", ""]:
        status, answer = _ctl(worker.sock, "/_ctl/list", {"root": "data"}, token=token)
        assert (status, answer["code"]) == (403, "forbidden"), token


def test_a_control_call_needs_the_proxy_uid(tree):
    w = _Worker(tree, "other-uid", os.getuid() + 1)
    try:
        status, answer = _ctl(w.sock, "/_ctl/list", {"root": "data"})
        assert (status, answer["code"]) == (403, "forbidden")
        assert "socket peer is not the proxy's uid" in w.log_path.read_text()
    finally:
        w.stop()


def test_list_shows_links_inside_the_root_and_nothing_about_the_others(worker):
    status, answer = _ctl(worker.sock, "/_ctl/list", {"root": "data"})
    assert status == 200, answer
    assert _names(answer) == ["a", "abs-dir", "out", "out-file", "rel-dir"]
    assert "next" not in answer

    a = _entry(answer, "a")
    assert not a["symlink"] and a["meta"]["is_dir"]
    assert a["meta"]["uid"] == os.getuid()
    # No proxy here, so no NSS lookup socket, and Landlock without
    # `--allow-nss` leaves no /etc/passwd to read: the ids come back without
    # names rather than the call failing or stalling.
    assert "owner" not in a["meta"] and "group" not in a["meta"]
    for name in ["rel-dir", "abs-dir"]:
        e = _entry(answer, name)
        assert e["symlink"] and e["meta"]["is_dir"], e
    for name in ["out", "out-file"]:
        assert _entry(answer, name) == {"name": name, "symlink": True}


def test_list_pages_a_level_reached_through_a_link_inside_the_root(worker):
    req = {"root": "data", "path": "rel-dir", "limit": 1}
    status, first = _ctl(worker.sock, "/_ctl/list", req)
    assert status == 200, first
    assert (_names(first), first["next"]) == (["file.txt"], "file.txt")
    assert _entry(first, "file.txt")["meta"]["size"] == 5

    status, second = _ctl(worker.sock, "/_ctl/list", {**req, "after": first["next"]})
    assert (_names(second), second.get("next")) == (["sub"], None)

    for body, want in [
        ({"root": "data", "path": "out"}, (409, "outside_root")),
        ({"root": "data", "path": "a/file.txt"}, (409, "not_a_directory")),
        ({"root": "data", "path": "../outside"}, (400, "bad_request")),
        ({"root": "nope"}, (404, "no_such_root")),
        ({"root": "data", "recursive": True}, (400, "bad_request")),
    ]:
        status, answer = _ctl(worker.sock, "/_ctl/list", body)
        assert (status, answer["code"]) == want, (body, answer)


def test_stat_reports_identity_and_follows_no_link(worker, tree):
    status, answer = _ctl(worker.sock, "/_ctl/stat", {"root": "data", "path": "a/file.txt"})
    assert status == 200, answer
    st = os.stat(tree / "data" / "a" / "file.txt")
    assert (answer["dev"], answer["ino"], answer["uid"]) == (st.st_dev, st.st_ino, st.st_uid)
    assert answer["is_dir"] is False

    status, answer = _ctl(worker.sock, "/_ctl/stat", {"root": "data"})
    assert (status, answer["is_dir"]) == (200, True)

    for path in ["rel-dir", "rel-dir/file.txt", "out-file"]:
        status, answer = _ctl(worker.sock, "/_ctl/stat", {"root": "data", "path": path})
        assert (status, answer["code"]) == (409, "symlink"), (path, answer)


@pytest.mark.parametrize("missing", ["S32P_BIND_UDS", "S32P_CONTROL_PEER_UID", "S32P_WORKER_TOKEN"])
def test_a_browse_worker_refuses_to_start_without_its_guards(tree, missing):
    env = _worker_env(tree, tree / "run" / "refused.sock", os.getuid())
    del env[missing]
    try:
        out = subprocess.run(
            [str(gateway_binary())], env=env, capture_output=True, timeout=20
        )
    except subprocess.TimeoutExpired:
        pytest.fail(f"a browse worker without {missing} started")
    assert out.returncode != 0
    assert missing.encode() in out.stdout + out.stderr, out

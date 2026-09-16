"""`admind`'s side of the proxy's channel: invalidation and `last_used_at`.

A fake proxy stands in for the real one here. What matters on this side is that
`admind` calls the socket after every credential write, and that it turns the
counts it polls into `last_used_at`, at most once per key per hour. What the
proxy does with either call is `test_channel_invalidate_usage.py`.
"""

from __future__ import annotations

import grp
import http.server
import json
import os
import pwd
import socket
import socketserver
import threading
import time
import uuid
from pathlib import Path

import pytest
import requests
import yaml

from s32p_test.admind import AdmindHarness, send_signed
from s32p_test.directory import OpenBaoDirectory, User, openbao_setup

pytestmark = pytest.mark.requires_openbao

ME = pwd.getpwuid(os.getuid())
GROUP = grp.getgrgid(ME.pw_gid).gr_name
PASSWORD = "the-right-password"  # a test fixture, not a real secret
SEED = ("CHANNELSEEDKEY", "channel-seed-secret")  # a test fixture, not a real secret
POLL_SECS = 1


class FakeProxy:
    """The proxy's channel socket, as far as `admind` can tell: it records what
    it is told to forget and serves whatever counts the test has set."""

    def __init__(self, socket_path: Path):
        self.socket_path = socket_path
        self.invalidated: list[str] = []
        self.polls = 0
        self._report: dict = {"keys": [], "dropped": 0}
        self._lock = threading.Lock()
        fake = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_POST(self):  # noqa: N802 — the name http.server dispatches to
                raw = self.rfile.read(int(self.headers.get("content-length") or 0))
                if self.path == "/v1/invalidate":
                    with fake._lock:
                        fake.invalidated.append(json.loads(raw)["access_key"])
                    answer = {"workers_retired": 0}
                elif self.path == "/v1/usage":
                    with fake._lock:
                        fake.polls += 1
                        # Draining, as the proxy's own call does.
                        answer = fake._report
                        fake._report = {"keys": [], "dropped": 0}
                else:
                    self.send_error(404)
                    return
                body = json.dumps(answer).encode()
                self.send_response(200)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def address_string(self):
                return "unix"

            def log_message(self, *_args):
                pass

        class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
            address_family = socket.AF_UNIX
            daemon_threads = True

            def server_bind(self):
                socketserver.TCPServer.server_bind(self)
                self.server_name, self.server_port = "localhost", 0

        self._server = Server(str(socket_path), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def serve_usage(self, access_key: str, last_used_at: int, requests_served: int = 3) -> None:
        with self._lock:
            self._report = {
                "keys": [
                    {
                        "access_key": access_key,
                        "requests": requests_served,
                        "last_used_at": last_used_at,
                    }
                ],
                "dropped": 0,
            }

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self.socket_path.unlink(missing_ok=True)


def _eventually(check, timeout: float = 20.0, interval: float = 0.2):
    deadline = time.monotonic() + timeout
    while True:
        result = check()
        if result or time.monotonic() > deadline:
            return result
        time.sleep(interval)


@pytest.fixture
def world(openbao_server, tmp_path, tls_material):
    """`admind` over a directory holding one key, talking to a fake proxy."""
    cert, key = tls_material
    creds = tmp_path / "openbao-creds"
    prefix = f"channel-{uuid.uuid4().hex[:8]}"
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
    directory.add_user(
        User(
            access_key=SEED[0],
            secret_key=SEED[1],
            username=ME.pw_name,
            uid=ME.pw_uid,
            gid=ME.pw_gid,
        )
    )

    users = tmp_path / "users.yaml"
    users.write_text(
        yaml.safe_dump(
            {
                "users": [
                    {
                        "username": ME.pw_name,
                        "password": PASSWORD,
                        "uid": ME.pw_uid,
                        "groups": [GROUP],
                    }
                ]
            }
        )
    )
    users.chmod(0o600)

    proxy = FakeProxy(tmp_path / "admind.sock")
    session = tmp_path / "admind"
    session.mkdir()
    h = AdmindHarness(
        session_dir=session,
        cert=cert,
        key=key,
        openbao_address=openbao_server.address,
        openbao_prefix=prefix,
        role_id_file=creds / "admin-role-id",
        secret_id_file=creds / "admin-secret-id",
        extra_config={
            "auth": {"required_group": GROUP, "static_users": str(users)},
            "proxy_channel": {
                "socket": str(proxy.socket_path),
                "usage_poll_interval_secs": POLL_SECS,
            },
        },
    )
    h.start()
    try:
        yield h, cert, proxy
    finally:
        h.stop()
        proxy.stop()


def _token(h: AdmindHarness, cert: Path) -> tuple[str, str]:
    r = requests.post(
        f"{h.base_url}/v1/auth/login",
        json={"username": ME.pw_name, "password": PASSWORD},
        verify=str(cert),
        timeout=30,
    )
    assert r.status_code == 200, r.text
    return r.json()["access_key"], r.json()["secret_key"]


def _keys(h: AdmindHarness, cert: Path, signer) -> list[dict]:
    r = send_signed(
        h, cert, "GET", "/v1/credentials/self", access_key=signer[0], secret_key=signer[1]
    )
    assert r.status_code == 200, r.text
    return r.json()["keys"]


def test_a_credential_change_tells_the_proxy_to_forget_the_key(world):
    h, cert, proxy = world
    signer = _token(h, cert)

    r = send_signed(
        h,
        cert,
        "POST",
        f"/v1/credentials/{SEED[0]}/rotate",
        access_key=signer[0],
        secret_key=signer[1],
        body=json.dumps({"password": PASSWORD}).encode(),
    )
    assert r.status_code == 200, r.text
    assert proxy.invalidated == [SEED[0]], proxy.invalidated


def test_the_polled_counts_become_last_used_at_at_most_hourly(world):
    h, cert, proxy = world
    signer = _token(h, cert)
    assert _keys(h, cert, signer)[0].get("last_used_at_epoch_secs") is None

    used = int(time.time())
    proxy.serve_usage(SEED[0], used)
    written = _eventually(
        lambda: _keys(h, cert, signer)[0].get("last_used_at_epoch_secs") is not None
    )
    assert written, "the poller never wrote last_used_at"
    assert _keys(h, cert, signer)[0]["last_used_at_epoch_secs"] == used

    # Used again a minute later: inside the hour, so the stored value stands.
    polls = proxy.polls
    proxy.serve_usage(SEED[0], used + 60)
    assert _eventually(lambda: proxy.polls > polls + 1), "the poller stopped polling"
    assert _keys(h, cert, signer)[0]["last_used_at_epoch_secs"] == used


def test_admind_serves_on_without_the_proxy(world):
    """The channel is best effort: with the proxy gone, a rotation still
    succeeds and says nothing about it."""
    h, cert, proxy = world
    proxy.stop()
    signer = _token(h, cert)

    r = send_signed(
        h,
        cert,
        "POST",
        f"/v1/credentials/{SEED[0]}/rotate",
        access_key=signer[0],
        secret_key=signer[1],
        body=json.dumps({"password": PASSWORD}).encode(),
    )
    assert r.status_code == 200, r.text
    assert "proxy" not in r.text.lower()
    assert "could not be told about a credential change" in h.log_path.read_text()

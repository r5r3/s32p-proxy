"""`s32p-admind`: the listener and the startup refusals.

Phase 2.1 serves no routes yet, deliberately — what there is to check is that
the process stands up exactly one kind of listener and refuses to start at all
when its own preconditions are not met. Both are security properties rather than
conveniences:

* **TLS only** (companion §8.1). Passwords cross this link (§8.5) and the web UI
  and login nodes are on other hosts, so there is no plaintext listener and no
  flag that asks for one.
* **Secrets must not be group- or world-readable**, checked at startup rather
  than on first use, so a bad deployment fails visibly instead of at 3am.

Nothing here needs a directory: every request in this file is refused on its
shape before a lookup would happen. Signed requests, which do reach OpenBao,
are in `test_admind_auth.py`.
"""

from __future__ import annotations

import datetime
import http.client
import json
import re
import selectors
import socket
import ssl
import time

import pytest
import yaml

from s32p_test.admind import AdmindHarness

# `server::MAX_CONNECTIONS`, and the handshake, header and body timeouts, which
# are all this value.
MAX_CONNECTIONS = 256
SLOW_CLIENT_TIMEOUT_SECS = 10
# `auth::MAX_CONCURRENT_LOOKUPS` and `auth::LOOKUP_WAIT`.
MAX_CONCURRENT_LOOKUPS = 16
LOOKUP_WAIT_SECS = 2


@pytest.fixture
def admind(tmp_path_factory, tls_material) -> AdmindHarness:
    cert, key = tls_material
    h = AdmindHarness(session_dir=tmp_path_factory.mktemp("admind"), cert=cert, key=key)
    h.start()
    try:
        yield h
    finally:
        h.stop()


def _get(
    harness: AdmindHarness, path: str, *, cert: str, headers: dict[str, str] | None = None
) -> tuple[int, bytes]:
    """One HTTPS GET, verifying against the harness CA."""
    ctx = ssl.create_default_context(cafile=cert)
    conn = http.client.HTTPSConnection(harness.host, harness.port, context=ctx, timeout=10)
    try:
        conn.request("GET", path, headers=headers or {})
        r = conn.getresponse()
        return r.status, r.read()
    finally:
        conn.close()


def test_an_unsigned_request_is_refused_with_the_error_contract(admind, tls_material):
    """Every response body on this service is a code, never prose: the SPA owns
    all user-visible text (web UI design §6.3). And an unauthenticated caller is
    told only that — not whether the path it asked for exists."""
    cert, _ = tls_material
    status, body = _get(admind, "/v1/nope", cert=str(cert))
    assert status == 401
    assert json.loads(body) == {"error": "invalid_credentials"}


def test_the_request_log_names_the_peer(admind, tls_material):
    """The source address is logged per request, and it comes from the accepted
    socket rather than from a header.

    §8.1 requires the real peer address because the source filter (2.2) is built
    on it — a filter on a client-supplied `X-Forwarded-For` would filter nothing.
    Logging it is also what makes a rejected request traceable at all: the line
    is written before any authentication has happened, so it is the only record
    of a request that never got an identity.
    """
    cert, _ = tls_material
    status, _ = _get(admind, "/v1/nope", cert=str(cert), headers={"X-Forwarded-For": "10.9.9.9"})
    assert status == 401

    log = admind.log_tail()
    assert "peer=127.0.0.1:" in log, f"the peer address should be logged: {log}"
    assert "path=/v1/nope" in log, log
    assert "status=401" in log, log
    assert "uid=- access_key=-" in log, f"an unauthenticated line names no caller: {log}"
    assert "10.9.9.9" not in log, f"a client-supplied address must never be used: {log}"


def test_a_request_for_another_host_is_refused_before_authentication(admind, tls_material):
    """`server_names` (companion §8.1): a request made for the proxy's S3
    listener, which accepts the same credentials, is not looked at here. Both
    the `Host` header and an absolute-form target count."""
    cert, _ = tls_material
    for headers in [{"Host": "bucket.s3.example"}, {"Host": f"{admind.host}.evil"}]:
        status, body = _get(admind, "/v1/nope", cert=str(cert), headers=headers)
        assert (status, json.loads(body)) == (421, {"error": "misdirected_request"}), headers
    assert "status=421" in admind.log_tail(), "the refusal is in the request log"

    ctx = ssl.create_default_context(cafile=str(cert))
    raw = socket.create_connection((admind.host, admind.port), timeout=10)
    with ctx.wrap_socket(raw, server_hostname=admind.host) as sock:
        sock.sendall(
            b"GET https://bucket.s3.example/v1/nope HTTP/1.1\r\n"
            b"Host: " + admind.host.encode() + b"\r\nConnection: close\r\n\r\n"
        )
        head, body = _read_response(sock)
    assert head.startswith(b"HTTP/1.1 421"), head
    assert json.loads(body) == {"error": "misdirected_request"}

    # The name it is configured with is served: refused only for the signature.
    status, _ = _get(admind, "/v1/nope", cert=str(cert), headers={"Host": admind.host.upper()})
    assert status == 401


def test_server_names_are_required(tmp_path_factory, tls_material):
    cert, key = tls_material
    h = AdmindHarness(session_dir=tmp_path_factory.mktemp("admind-nonames"), cert=cert, key=key)
    h.write_config()
    config = yaml.safe_load(h.config_path.read_text())
    del config["server_names"]
    h.config_path.write_text(yaml.safe_dump(config))
    rc, log = h.run_until_exit(write_config=False)
    assert rc != 0, log
    assert "server_names" in log, log


def test_the_certificate_is_the_configured_one(admind, tls_material):
    """The listener really is TLS, and verification against the configured CA
    succeeds — the CLI pins the site CA, so a cert it cannot verify is a
    deployment that does not work (companion §8.1)."""
    cert, _ = tls_material
    ctx = ssl.create_default_context(cafile=str(cert))
    with (
        socket.create_connection((admind.host, admind.port), timeout=10) as raw,
        ctx.wrap_socket(raw, server_hostname=admind.host) as tls,
    ):
        assert tls.version() in ("TLSv1.2", "TLSv1.3")
        assert tls.getpeercert()  # verified, or wrap_socket would have raised


def test_an_untrusted_certificate_is_not_silently_accepted(admind):
    """The counterpart: verification is real. A client with the wrong trust
    store fails, rather than getting a connection it believes is verified."""
    ctx = ssl.create_default_context()  # system trust store; the harness CA is not in it
    # Connected outside `pytest.raises`, so only the handshake can satisfy it.
    raw = socket.create_connection((admind.host, admind.port), timeout=10)
    with raw, pytest.raises(ssl.SSLCertVerificationError):
        ctx.wrap_socket(raw, server_hostname=admind.host)


def test_a_plaintext_request_is_not_served(admind):
    """There is no plaintext listener on this port. A plaintext HTTP request
    must not be answered — not with a redirect, not with an error page."""
    conn = http.client.HTTPConnection(admind.host, admind.port, timeout=10)
    try:
        conn.request("GET", "/v1/nope")
        with pytest.raises((http.client.HTTPException, OSError, ssl.SSLError)):
            conn.getresponse()
    finally:
        conn.close()


def test_a_source_outside_the_allowed_networks_gets_no_handshake(tmp_path_factory, tls_material):
    """`allowed_source_cidrs` is enforced before the TLS handshake.

    Not a 403: a response would make a refused source pay for a handshake first,
    and its status would tell a scanner it was refused by address rather than by
    credential. The connection simply closes, and no request is logged because
    there never was one.
    """
    cert, key = tls_material
    h = AdmindHarness(
        session_dir=tmp_path_factory.mktemp("admind-cidr-refused"),
        cert=cert,
        key=key,
        allowed_source_cidrs=("192.0.2.0/24",),  # TEST-NET-1: never loopback
    )
    h.start()
    try:
        ctx = ssl.create_default_context(cafile=str(cert))
        # Connected outside `pytest.raises`: a refused connection is an `OSError`
        # too, and a listener that is not there must not pass for a filter.
        raw = socket.create_connection((h.host, h.port), timeout=10)
        with raw, pytest.raises((ssl.SSLError, OSError)):
            ctx.wrap_socket(raw, server_hostname=h.host)
        assert "path=" not in h.log_tail(), f"no request should have been served: {h.log_tail()}"
    finally:
        h.stop()


def test_a_source_inside_the_allowed_networks_is_served(tmp_path_factory, tls_material):
    """The counterpart, so the refusal above is the filter and not a broken
    listener."""
    cert, key = tls_material
    h = AdmindHarness(
        session_dir=tmp_path_factory.mktemp("admind-cidr-allowed"),
        cert=cert,
        key=key,
        allowed_source_cidrs=("127.0.0.0/8",),
    )
    h.start()
    try:
        status, body = _get(h, "/v1/nope", cert=str(cert))
        assert status == 401
        assert json.loads(body) == {"error": "invalid_credentials"}
    finally:
        h.stop()


def _wait_for(condition, timeout: float) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if condition():
            return True
        time.sleep(0.05)
    return condition()


def test_running_out_of_descriptors_does_not_stop_the_service(tmp_path_factory, tls_material):
    """An accept error is survived, and the service recovers once descriptors
    are free again.

    An error from `accept` used to end the accept loop, and the process with it,
    so opening enough idle connections was a way to stop the service — under
    systemd, until the restart, and then again. The limit here is set low enough
    for a test to reach; the connection cap is deliberately above it.
    """
    cert, key = tls_material
    h = AdmindHarness(
        session_dir=tmp_path_factory.mktemp("admind-nofile"), cert=cert, key=key, nofile=64
    )
    h.start()
    held: list[socket.socket] = []
    try:
        # The kernel queues these whether or not admind can accept them — for
        # as long as something is listening.
        for _ in range(100):
            try:
                held.append(socket.create_connection((h.host, h.port), timeout=5))
            except ConnectionRefusedError:
                break  # nothing listens any more; reported below
        _wait_for(lambda: "accept failed" in h.log_tail(200) or not h.running, 10)
        assert h.running, f"admind exited when it ran out of descriptors:\n{h.log_tail()}"
        assert "accept failed" in h.log_tail(200), (
            f"the descriptor limit was never reached:\n{h.log_tail()}"
        )

        for s in held:
            s.close()
        held = []
        status, body = _get(h, "/v1/nope", cert=str(cert))
        assert (status, json.loads(body)) == (401, {"error": "invalid_credentials"})
    finally:
        for s in held:
            s.close()
        h.stop()


def test_connections_beyond_the_cap_wait_for_a_slot(admind, tls_material):
    """At `MAX_CONNECTIONS`, a further connection is not served until one ends —
    so a flood reaches the cap rather than the descriptor limit."""
    cert, _ = tls_material
    held = [
        socket.create_connection((admind.host, admind.port), timeout=5)
        for _ in range(MAX_CONNECTIONS)
    ]
    try:
        time.sleep(0.5)  # for the accept loop to take every one of them
        ctx = ssl.create_default_context(cafile=str(cert))
        # Connected outside `pytest.raises`: the kernel queues the connection,
        # so only the handshake can time out here.
        raw = socket.create_connection((admind.host, admind.port), timeout=2)
        with raw, pytest.raises(TimeoutError):
            ctx.wrap_socket(raw, server_hostname=admind.host)
    finally:
        for s in held:
            s.close()

    status, _ = _get(admind, "/v1/nope", cert=str(cert))
    assert status == 401, "a slot should be free again once the held connections end"


def _read_response(sock: ssl.SSLSocket) -> tuple[bytes, bytes]:
    """One complete response from a blocking socket, as `(head, body)`."""
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        assert chunk, f"connection closed mid-response: {buf!r}"
        buf += chunk
    head, _, rest = buf.partition(b"\r\n\r\n")
    length = int(re.search(rb"(?i)content-length:\s*(\d+)", head).group(1))
    while len(rest) < length:
        chunk = sock.recv(4096)
        assert chunk, f"connection closed mid-body: {buf!r}"
        rest += chunk
    return head, rest


def _shaped_request(host: str, *, content_length: int) -> bytes:
    """The head of a request shaped well enough to pass every check made before
    the directory lookup, reading the body it declares included. The signature
    is wrong, which does not matter: it is checked after both."""
    stamp = datetime.datetime.now(datetime.UTC).strftime("%Y%m%dT%H%M%SZ")
    auth = (
        f"AWS4-HMAC-SHA256 Credential=ANYKEY/{stamp[:8]}/us-east-1/s3/aws4_request, "
        f"SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature={'0' * 64}"
    )
    return (
        "POST /v1/nope HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        f"Authorization: {auth}\r\n"
        f"X-Amz-Date: {stamp}\r\n"
        f"X-Amz-Content-SHA256: {'0' * 64}\r\n"
        f"Content-Length: {content_length}\r\n\r\n"
    ).encode()


@pytest.mark.slow
def test_a_client_that_stops_sending_is_disconnected(admind, tls_material):
    """Every way of holding a connection without finishing a request is cut off.

    Four probes, opened together and watched together, so each one's closing
    time is its own: no handshake; half a request head; a completed request
    followed by silence on the kept-alive connection; and a body declared and
    never finished, which is answered `malformed_request` before the close.
    """
    cert, _ = tls_material
    ctx = ssl.create_default_context(cafile=str(cert))

    def tls() -> ssl.SSLSocket:
        raw = socket.create_connection((admind.host, admind.port), timeout=30)
        return ctx.wrap_socket(raw, server_hostname=admind.host)

    started = time.monotonic()
    probes: dict[str, socket.socket] = {}
    probes["handshake"] = socket.create_connection((admind.host, admind.port), timeout=30)

    host = admind.host.encode()
    probes["header"] = tls()
    probes["header"].sendall(b"GET /v1/nope HTTP/1.1\r\nHost: " + host + b"\r\n")

    probes["keep-alive"] = tls()
    probes["keep-alive"].sendall(b"GET /v1/nope HTTP/1.1\r\nHost: " + host + b"\r\n\r\n")
    assert _read_response(probes["keep-alive"])[0].startswith(b"HTTP/1.1 401")

    probes["body"] = tls()
    probes["body"].sendall(_shaped_request(admind.host, content_length=100) + b"x" * 10)

    closed_at: dict[str, float] = {}
    received: dict[str, bytes] = {name: b"" for name in probes}
    sel = selectors.DefaultSelector()
    for name, sock in probes.items():
        sock.setblocking(False)
        sel.register(sock, selectors.EVENT_READ, name)
    try:
        give_up = started + 2 * SLOW_CLIENT_TIMEOUT_SECS + 5
        while len(closed_at) < len(probes) and time.monotonic() < give_up:
            for key, _ in sel.select(timeout=0.5):
                name = key.data
                try:
                    chunk = key.fileobj.recv(4096)
                except (ssl.SSLWantReadError, BlockingIOError):
                    continue
                except OSError:  # a reset, or a TLS alert on close
                    chunk = b""
                if chunk:
                    received[name] += chunk
                    continue
                closed_at[name] = time.monotonic() - started
                sel.unregister(key.fileobj)
    finally:
        sel.close()
        for sock in probes.values():
            sock.close()

    for name in probes:
        assert name in closed_at, f"{name}: still open after {time.monotonic() - started:.0f}s"
        assert closed_at[name] >= SLOW_CLIENT_TIMEOUT_SECS / 2, (
            f"{name}: closed after {closed_at[name]:.1f}s, too soon to be the timeout"
        )
    assert received["body"].startswith(b"HTTP/1.1 400"), received["body"]
    assert b'{"error":"malformed_request"}' in received["body"], received["body"]


def test_lookups_beyond_the_cap_are_refused_as_overloaded(tmp_path_factory, tls_material):
    """At most `MAX_CONCURRENT_LOOKUPS` authentication lookups reach the
    directory at once; the next request waits `LOOKUP_WAIT` and is refused.

    None of these requests carries a valid credential, and that is the point:
    authentication reads the key's document before it can check a signature, so
    nothing keyed on the caller could bound them. The directory accepts
    connections and never answers, like an OpenBao that has stalled.
    """
    cert, key = tls_material
    # Listening, never accepting: the kernel completes the connection and the
    # TLS handshake to OpenBao waits for a reply that does not come.
    stalled_openbao = socket.create_server(("127.0.0.1", 0))
    h = AdmindHarness(
        session_dir=tmp_path_factory.mktemp("admind-lookup-cap"),
        cert=cert,
        key=key,
        openbao_address=f"https://127.0.0.1:{stalled_openbao.getsockname()[1]}",
    )
    h.start()
    ctx = ssl.create_default_context(cafile=str(cert))
    held: list[ssl.SSLSocket] = []

    def send() -> ssl.SSLSocket:
        raw = socket.create_connection((h.host, h.port), timeout=15)
        s = ctx.wrap_socket(raw, server_hostname=h.host)
        s.sendall(_shaped_request(h.host, content_length=0))
        held.append(s)
        return s

    try:
        for _ in range(MAX_CONCURRENT_LOOKUPS):
            send()
        time.sleep(0.5)  # for every one of them to be waiting on the directory

        started = time.monotonic()
        head, body = _read_response(send())
        waited = time.monotonic() - started

        assert head.startswith(b"HTTP/1.1 503"), head
        assert json.loads(body) == {"error": "overloaded"}
        assert LOOKUP_WAIT_SECS * 0.75 <= waited < LOOKUP_WAIT_SECS + 3, (
            f"refused after {waited:.1f}s; expected about {LOOKUP_WAIT_SECS}s"
        )
    finally:
        for s in held:
            s.close()
        h.stop()
        stalled_openbao.close()


def test_a_group_readable_tls_key_is_refused(tmp_path_factory, tls_material):
    """The key is held to the project's secret-file rule, at startup.

    Checked here rather than trusted to deployment: a private key readable by
    every user on the host is exactly the finding that goes unnoticed.
    """
    cert, key = tls_material
    session = tmp_path_factory.mktemp("admind-badkey")
    loose = session / "key.pem"
    loose.write_bytes(key.read_bytes())
    loose.chmod(0o640)

    h = AdmindHarness(session_dir=session, cert=cert, key=loose)
    rc, log = h.run_until_exit()
    assert rc != 0, f"admind must refuse a group-readable key; it exited 0:\n{log}"
    assert "tls.key" in log, f"the error should name the setting: {log}"


def test_a_group_readable_approle_secret_is_refused(tmp_path_factory, tls_material):
    """Same rule, the other secret. Refused before the socket opens."""
    cert, key = tls_material
    session = tmp_path_factory.mktemp("admind-badsecret")
    h = AdmindHarness(session_dir=session, cert=cert, key=key)
    h.write_config()
    (session / "creds" / "secret-id").chmod(0o644)

    # Not rewritten: `write_config` would restore the mode it just broke.
    rc, log = h.run_until_exit(write_config=False)
    assert rc != 0, f"admind must refuse a world-readable secret id; it exited 0:\n{log}"
    assert "secret_id_file" in log, f"the error should name the setting: {log}"


def test_an_unknown_config_key_is_refused(tmp_path_factory, tls_material):
    """`deny_unknown_fields`, and the reason for it: this file will carry
    settings whose purpose is to restrict something, and one that is silently
    ignored is a restriction the operator believes is in force."""
    cert, key = tls_material
    h = AdmindHarness(
        session_dir=tmp_path_factory.mktemp("admind-badkeyname"),
        cert=cert,
        key=key,
        # A restriction this build does not implement: the group-size bound the
        # design dropped (§4.4). An operator who sets it believes group shares
        # are bounded by it. (`registration` and then `sharing` were this key
        # until phases 4.5 and 5.1 implemented them — which is the point: a
        # build that knows a key accepts it, and one that does not must refuse
        # it rather than ignore it.)
        extra_config={"sharing": {"max_group_size": 500}},
    )
    rc, log = h.run_until_exit()
    assert rc != 0, f"admind must refuse an unknown config key; it exited 0:\n{log}"
    assert "unknown field" in log, f"the error should say the key is unknown: {log}"

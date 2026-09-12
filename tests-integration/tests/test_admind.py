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

The route table arrives in 2.3; until then every path answers the shared error
contract's `not_found`, which is also what an unknown path answers afterwards.
"""

from __future__ import annotations

import http.client
import json
import socket
import ssl

import pytest

from s32p_test.admind import AdmindHarness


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


def test_an_unknown_path_answers_the_error_contract(admind, tls_material):
    """Every response body on this service is a code, never prose: the SPA owns
    all user-visible text (web UI design §6.3)."""
    cert, _ = tls_material
    status, body = _get(admind, "/v1/nope", cert=str(cert))
    assert status == 404
    assert json.loads(body) == {"error": "not_found"}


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
    assert status == 404

    log = admind.log_tail()
    assert "peer=127.0.0.1:" in log, f"the peer address should be logged: {log}"
    assert "path=/v1/nope" in log, log
    assert "status=404" in log, log
    assert "10.9.9.9" not in log, f"a client-supplied address must never be used: {log}"


def test_the_certificate_is_the_configured_one(admind, tls_material):
    """The listener really is TLS, and verification against the configured CA
    succeeds — the CLI pins the site CA, so a cert it cannot verify is a
    deployment that does not work (companion §8.1)."""
    cert, _ = tls_material
    ctx = ssl.create_default_context(cafile=str(cert))
    with socket.create_connection((admind.host, admind.port), timeout=10) as raw:
        with ctx.wrap_socket(raw, server_hostname=admind.host) as tls:
            assert tls.version() in ("TLSv1.2", "TLSv1.3")
            assert tls.getpeercert()  # verified, or wrap_socket would have raised


def test_an_untrusted_certificate_is_not_silently_accepted(admind):
    """The counterpart: verification is real. A client with the wrong trust
    store fails, rather than getting a connection it believes is verified."""
    ctx = ssl.create_default_context()  # system trust store; the harness cert is self-signed
    with socket.create_connection((admind.host, admind.port), timeout=10) as raw:
        with pytest.raises(ssl.SSLCertVerificationError):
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
        extra_config={"auth": {"required_group": "s3-users"}},
    )
    rc, log = h.run_until_exit()
    assert rc != 0, f"admind must refuse an unknown config key; it exited 0:\n{log}"
    assert "unknown field" in log, f"the error should say the key is unknown: {log}"

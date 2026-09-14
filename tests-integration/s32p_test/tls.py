"""TLS material for a test run: a CA, and a server certificate it signed.

Generated per run rather than checked in: a committed certificate expires, and
its key would be a private key living in the repo. `openssl` ships in the pixi
env, so this costs no extra dependency.

A CA and a leaf rather than one self-signed certificate: `openssl req -x509`
marks its certificate as a CA, and rustls — the client in `s32p` — refuses a CA
certificate as a server's own. Python, curl and the S3 clients accept either.
"""

from __future__ import annotations

import subprocess
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path


class PkiUnavailable(RuntimeError):
    """openssl is missing or refused; carries its message."""


@dataclass(frozen=True, slots=True)
class Pki:
    # The CA alone: what a client pins.
    ca: Path
    # The server's certificate followed by the CA: what a server presents, and a
    # bundle a client can trust as it is, since it holds the root.
    cert: Path
    key: Path


def make_pki(directory: Path, *, sans: Sequence[str]) -> Pki:
    """A CA and a server certificate for `sans` (`IP:…`, `DNS:…`), in `directory`.

    Keys are written owner-only: the proxy and `admind` refuse a TLS key anyone
    else can read.
    """
    directory.mkdir(parents=True, exist_ok=True)
    ca, ca_key = directory / "ca.pem", directory / "ca-key.pem"
    leaf, key, csr = directory / "leaf.pem", directory / "key.pem", directory / "leaf.csr"
    ext = directory / "leaf.ext"
    # Every extension a strict verifier asks for — Python's default context sets
    # X509_STRICT, which refuses a CA without key usage — so no client is lenient
    # on the test's behalf.
    ext.write_text(
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\n"
        "subjectKeyIdentifier=hash\n"
        "authorityKeyIdentifier=keyid\n"
        f"subjectAltName={','.join(sans)}\n"
    )
    steps = [
        ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(ca_key),
         "-out", str(ca), "-days", "30", "-subj", "/CN=s32p-test-ca",
         "-addext", "keyUsage=critical,keyCertSign,cRLSign"],
        ["req", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key),
         "-out", str(csr), "-subj", "/CN=s32p-test"],
        ["x509", "-req", "-in", str(csr), "-CA", str(ca), "-CAkey", str(ca_key),
         "-CAcreateserial", "-out", str(leaf), "-days", "30", "-extfile", str(ext)],
    ]  # fmt: skip
    for args in steps:
        try:
            proc = subprocess.run(
                ["openssl", *args], capture_output=True, text=True, cwd=directory, check=False
            )
        except FileNotFoundError as e:
            raise PkiUnavailable("openssl not on PATH") from e
        if proc.returncode != 0:
            raise PkiUnavailable(f"openssl {args[0]}: {proc.stderr.strip()}")

    for secret in (ca_key, key):
        secret.chmod(0o600)
    cert = directory / "cert.pem"
    cert.write_text(leaf.read_text() + ca.read_text())
    return Pki(ca=ca, cert=cert, key=key)

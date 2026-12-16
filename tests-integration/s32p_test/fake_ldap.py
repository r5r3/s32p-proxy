"""A fake LDAP server for the login tests.

ldaptor's wire format, handling of its own, and a record of every request it
received. Better than a real directory here (web UI design §5.4): the record
shows what `admind` put on the wire, which is the only way to see two of §8.5's
pitfalls closed — that an empty password is never sent at all, and which DN a
username became.

It is as permissive as real directories are, so that `admind`, not the server,
has to be the one saying no. A bind with a DN and an empty password succeeds,
as an RFC 4513 unauthenticated bind does on many servers; a locked account's
password is accepted, with a password-policy control saying it is locked; DNs
compare case-insensitively.

`FakeLdapServer` runs it for a test, as `python -m s32p_test.fake_ldap CONFIG`.
Twisted and ldaptor are imported only in that process, so this module imports
without them.
"""

from __future__ import annotations

import importlib.util
import json
import os
import socket
import subprocess
import sys
import time
from contextlib import closing
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import IO, Any

PASSWORD_POLICY_OID = "1.3.6.1.4.1.42.2.27.8.5.1"
START_TLS_OID = "1.3.6.1.4.1.1466.20037"
#: RFC 4511's `wholeSubtree`, which a suggestion search uses and login does not.
SCOPE_SUBTREE = 2

READY_MARKER = "fake-ldap ready"


def ldaptor_available() -> bool:
    return importlib.util.find_spec("ldaptor") is not None


@dataclass
class Entry:
    dn: str
    password: str
    # passwordExpired (0), accountLocked (1) or changeAfterReset (2): sent with a
    # successful bind, as a password-policy control, if the bind asks for one.
    policy_error: int | None = None
    attributes: dict[str, list[str]] = field(default_factory=dict)


class FakeLdapServer:
    """One fake directory on a loopback port: LDAPS, or plain LDAP that offers
    StartTLS. `rsa_key_exchange_only` is eDirectory with its default ciphers:
    TLS 1.2, and no key exchange with forward secrecy."""

    def __init__(
        self,
        work_dir: Path,
        *,
        cert: Path,
        key: Path,
        entries: list[Entry],
        starttls: bool = False,
        rsa_key_exchange_only: bool = False,
    ):
        self.work_dir = Path(work_dir)
        self.work_dir.mkdir(parents=True, exist_ok=True)
        self.starttls = starttls
        with closing(socket.socket(socket.AF_INET, socket.SOCK_STREAM)) as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        self.record_path = self.work_dir / "requests.jsonl"
        self.log_path = self.work_dir / "fake-ldap.log"
        self.config_path = self.work_dir / "fake-ldap.json"
        self.config_path.write_text(json.dumps({
            "port": self.port,
            "starttls": starttls,
            "rsa_key_exchange_only": rsa_key_exchange_only,
            "cert": str(cert),
            "key": str(key),
            "record": str(self.record_path),
            "entries": [asdict(e) for e in entries],
        }))
        self._proc: subprocess.Popen | None = None
        self._log: IO[bytes] | None = None

    @property
    def url(self) -> str:
        scheme = "ldap" if self.starttls else "ldaps"
        return f"{scheme}://127.0.0.1:{self.port}"

    def start(self, timeout: float = 15.0) -> None:
        self._log = self.log_path.open("wb")
        self._proc = subprocess.Popen(
            [sys.executable, "-m", "s32p_test.fake_ldap", str(self.config_path)],
            cwd=Path(__file__).resolve().parents[1],
            stdout=self._log,
            stderr=subprocess.STDOUT,
            env={**os.environ, "PYTHONUNBUFFERED": "1"},
        )
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self._proc.poll() is not None:
                raise RuntimeError(f"the fake LDAP server exited:\n{self.log_tail()}")
            if READY_MARKER in self.log_tail():
                return
            time.sleep(0.05)
        self.stop()
        raise TimeoutError(f"the fake LDAP server did not start:\n{self.log_tail()}")

    def stop(self) -> None:
        if self._proc is not None:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self._proc.kill()
                self._proc.wait()
            self._proc = None
        if self._log is not None:
            self._log.close()
            self._log = None

    def log_tail(self) -> str:
        try:
            return self.log_path.read_text(errors="replace")[-4000:]
        except OSError:
            return "(no log)"

    def requests(self) -> list[dict]:
        """Every request received so far, in order."""
        if not self.record_path.exists():
            return []
        return [json.loads(line) for line in self.record_path.read_text().splitlines()]

    def binds(self) -> list[dict]:
        return [r for r in self.requests() if r["op"] == "bind"]


def _serve(config_path: str) -> None:
    config = json.loads(Path(config_path).read_text())
    with Path(config["record"]).open("a", buffering=1) as record:
        _run(config, record)


def _run(config: dict, record: IO[str]) -> None:
    from ldaptor.protocols import pureldap  # type: ignore[import-untyped]
    from ldaptor.protocols.ldap import ldapserver  # type: ignore[import-untyped]
    from twisted.internet import protocol, ssl
    from twisted.internet import reactor as twisted_reactor

    reactor: Any = twisted_reactor
    chain = Path(config["cert"]).read_bytes()
    leaf = chain.split(b"-----END CERTIFICATE-----")[0] + b"-----END CERTIFICATE-----\n"
    tls = ssl.PrivateCertificate.loadPEM(leaf + Path(config["key"]).read_bytes()).options()
    if config["rsa_key_exchange_only"]:
        context = tls.getContext()
        context.set_max_proto_version(0x0303)  # TLS 1.2; 1.3 has no RSA key exchange
        context.set_cipher_list(b"AES256-GCM-SHA384")
    entries = {e["dn"].lower(): e for e in config["entries"]}

    def note(**fields) -> None:
        record.write(json.dumps(fields) + "\n")

    def text(value) -> str:
        return value.decode() if isinstance(value, bytes) else (value or "")

    def _substrings_match(value: str, parts) -> bool:
        """`(uid=mm*ler)` against one value: an `initial`, any number of `any`
        pieces and a `final`, each found in order."""
        rest = value
        for part in parts:
            piece = text(part.value).lower()
            if isinstance(part, pureldap.LDAPFilter_substrings_initial):
                if not rest.startswith(piece):
                    return False
                rest = rest[len(piece):]
            elif isinstance(part, pureldap.LDAPFilter_substrings_final):
                if not rest.endswith(piece):
                    return False
                rest = rest[: len(rest) - len(piece)]
            else:
                at = rest.find(piece)
                if at < 0:
                    return False
                rest = rest[at + len(piece):]
        return True

    def matches(entry: dict, filter) -> bool:
        """The filter shapes an `account_filter` is written in, compared as
        directories compare them: names and values without regard to case.
        ldaptor's own matching mixes bytes and str on these."""
        attributes = {
            name.lower(): [v.lower() for v in values]
            for name, values in entry["attributes"].items()
        }
        if isinstance(filter, pureldap.LDAPFilter_not):
            return not matches(entry, filter.value)
        if isinstance(filter, pureldap.LDAPFilter_and):
            return all(matches(entry, f) for f in filter)
        if isinstance(filter, pureldap.LDAPFilter_or):
            return any(matches(entry, f) for f in filter)
        if isinstance(filter, pureldap.LDAPFilter_present):
            name = text(filter.value).lower()
            return name == "objectclass" or name in attributes
        if isinstance(filter, pureldap.LDAPFilter_equalityMatch):
            name = text(filter.attributeDesc.value).lower()
            return text(filter.assertionValue.value).lower() in attributes.get(name, [])
        if isinstance(filter, pureldap.LDAPFilter_substrings):
            # `(uid=mmu*)` — the shape a suggestion search is written in.
            name = text(filter.type).lower()
            return any(_substrings_match(v, filter.substrings) for v in attributes.get(name, []))
        raise ValueError(f"the fake directory cannot match {type(filter).__name__}")

    class Handler(ldapserver.BaseLDAPServer):
        bound = None

        def send(self, id, response, controls=None):
            message = pureldap.LDAPMessage(response, controls=controls, id=id)
            self.transport.write(message.toWire())

        def handle(self, msg):
            request = msg.value
            controls = [text(c[0]) for c in (msg.controls or [])]
            if isinstance(request, pureldap.LDAPBindRequest):
                self.bind(msg.id, request, controls)
            elif isinstance(request, pureldap.LDAPExtendedRequest):
                name = text(request.requestName)
                if name == START_TLS_OID and config["starttls"]:
                    note(op="starttls")
                    self.send(msg.id, pureldap.LDAPExtendedResponse(
                        resultCode=0, responseName=START_TLS_OID.encode()
                    ))
                    self.transport.startTLS(tls)
                else:
                    self.send(msg.id, pureldap.LDAPExtendedResponse(
                        resultCode=2, responseName=name.encode(), errorMessage=b"unsupported"
                    ))
            elif isinstance(request, pureldap.LDAPSearchRequest):
                self.search(msg.id, request)
            elif isinstance(request, pureldap.LDAPUnbindRequest):
                self.transport.loseConnection()

        def bind(self, id, request, controls):
            dn = text(request.dn)
            password = request.auth if isinstance(request.auth, bytes) else b""
            note(op="bind", dn=dn, empty_password=password == b"", controls=controls)
            if not dn and password == b"":
                # RFC 4513's anonymous bind. What a suggestion search opens
                # with, and the recording above is how a test asserts that it
                # carried no credential at all.
                self.bound = None
                return self.send(id, pureldap.LDAPBindResponse(resultCode=0))
            if dn and password == b"":
                # RFC 4513's unauthenticated bind, which many servers accept.
                self.bound = None
                return self.send(id, pureldap.LDAPBindResponse(resultCode=0))
            entry = entries.get(dn.lower())
            if entry is None or password != entry["password"].encode():
                return self.send(id, pureldap.LDAPBindResponse(resultCode=49))
            self.bound = entry
            response_controls = None
            if entry["policy_error"] is not None and PASSWORD_POLICY_OID in controls:
                value = bytes([0x30, 0x03, 0x81, 0x01, entry["policy_error"]])
                response_controls = [(PASSWORD_POLICY_OID.encode(), None, value)]
            self.send(id, pureldap.LDAPBindResponse(resultCode=0), response_controls)

        def search(self, id, request):
            base = text(request.baseObject)
            subtree = int(request.scope) == SCOPE_SUBTREE
            note(op="search", base=base, subtree=subtree, anonymous=self.bound is None)
            if subtree:
                return self.subtree(id, request, base)
            entry = entries.get(base.lower())
            # A base search is the one login makes of the entry it just bound
            # as: a user may read their own and no other.
            if entry is None or entry is not self.bound:
                return self.send(id, pureldap.LDAPSearchResultDone(resultCode=32))
            if matches(entry, request.filter):
                self.found(id, entry, request)
            self.send(id, pureldap.LDAPSearchResultDone(resultCode=0))

        def subtree(self, id, request, base):
            """Every entry under `base` that matches — what a suggestion search
            makes, anonymously and over entries that are nobody's own."""
            under = [
                entry
                for dn, entry in entries.items()
                if dn.endswith(base.lower()) and dn != base.lower()
            ]
            sent = 0
            for entry in sorted(under, key=lambda e: e["dn"].lower()):
                if not matches(entry, request.filter):
                    continue
                # `sizeLimitExceeded` beside the entries already sent, which is
                # what a real directory does and what the client must handle.
                if request.sizeLimit and sent >= request.sizeLimit:
                    return self.send(id, pureldap.LDAPSearchResultDone(resultCode=4))
                self.found(id, entry, request)
                sent += 1
            self.send(id, pureldap.LDAPSearchResultDone(resultCode=0))

        def found(self, id, entry, request):
            """One entry, carrying the attributes the search asked for."""
            wanted = {text(a).lower() for a in request.attributes}
            attributes = [
                (name.encode(), [v.encode() for v in values])
                for name, values in entry["attributes"].items()
                if name.lower() in wanted
            ]
            self.send(id, pureldap.LDAPSearchResultEntry(
                objectName=entry["dn"], attributes=attributes
            ))

    factory = protocol.ServerFactory()
    factory.protocol = Handler
    if config["starttls"]:
        reactor.listenTCP(config["port"], factory, interface="127.0.0.1")
    else:
        reactor.listenSSL(config["port"], factory, tls, interface="127.0.0.1")
    print(READY_MARKER, flush=True)
    reactor.run()


if __name__ == "__main__":
    _serve(sys.argv[1])

"""Run `s32p-admind` for a test.

Deliberately thin. `admind` is a plain TLS HTTP service with its own config
file, so unlike `ProxyHarness` there is no worker launcher, no NSS socket and
no uid switching to arrange — a temp directory, a YAML file and a process.
"""

from __future__ import annotations

import hashlib
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

import botocore.auth  # type: ignore[import-untyped]
import botocore.awsrequest  # type: ignore[import-untyped]
import botocore.credentials  # type: ignore[import-untyped]
import requests
import yaml

from .paths import admind_binary

# Written after the socket is bound, so seeing it means the port accepts.
# Readiness is read from the log rather than probed with a connection because a
# source filter may, correctly, refuse the probe.
READY_MARKER = "s32p-admind listening"


class AdmindStartupFailed(RuntimeError):
    """`admind` exited before it was listening. Carries its log."""

    def __init__(self, rc: int, log: str):
        super().__init__(f"s32p-admind exited with {rc} before listening:\n{log.strip()}")
        self.rc = rc
        self.log = log


@dataclass
class AdmindHarness:
    session_dir: Path
    cert: Path
    key: Path
    # A real directory is only needed by requests that get as far as a lookup;
    # the defaults describe one that is never contacted.
    openbao_address: str = "https://127.0.0.1:1"
    openbao_prefix: str = "s32p"
    role_id_file: Path | None = None
    secret_id_file: Path | None = None
    allowed_source_cidrs: tuple[str, ...] = ()
    extra_config: dict | None = None
    host: str = "127.0.0.1"
    # Descriptor limit for the process, for a test that exhausts it on purpose.
    nofile: int | None = None

    def __post_init__(self) -> None:
        import socket
        from contextlib import closing

        with closing(socket.socket(socket.AF_INET, socket.SOCK_STREAM)) as s:
            s.bind((self.host, 0))
            self.port = s.getsockname()[1]
        self.proc: subprocess.Popen | None = None
        self.config_path = self.session_dir / "admind.yaml"
        self.log_path = self.session_dir / "admind.log"

    @property
    def base_url(self) -> str:
        return f"https://{self.host}:{self.port}"

    def write_config(self) -> Path:
        """Write the config. Without real AppRole files, writes placeholders at
        mode 0600, since `admind` checks the files exist and are private."""
        role_id, secret_id = self.role_id_file, self.secret_id_file
        if role_id is None or secret_id is None:
            creds = self.session_dir / "creds"
            creds.mkdir(parents=True, exist_ok=True)
            role_id, secret_id = creds / "role-id", creds / "secret-id"
            for f, text in ((role_id, "test-role-id"), (secret_id, "test-secret-id")):
                f.write_text(text)
                f.chmod(0o600)

        cfg: dict = {
            "bind": f"{self.host}:{self.port}",
            "tls": {"cert": str(self.cert), "key": str(self.key)},
            # The name `base_url` reaches it by; `extra_config` may replace it.
            "server_names": [self.host],
            "openbao": {
                "address": self.openbao_address,
                "role_id_file": str(role_id),
                "secret_id_file": str(secret_id),
                "kv_mount": "secret",
                "prefix": self.openbao_prefix,
            },
        }
        if self.allowed_source_cidrs:
            cfg["allowed_source_cidrs"] = list(self.allowed_source_cidrs)
        if self.extra_config:
            cfg.update(self.extra_config)

        self.config_path.write_text(yaml.safe_dump(cfg))
        return self.config_path

    def start(self, timeout: float = 10.0) -> None:
        self.write_config()
        log = self.log_path.open("wb")
        # `prlimit` execs the binary in place, so `proc` is still admind itself.
        limit = [] if self.nofile is None else ["prlimit", f"--nofile={self.nofile}", "--"]
        self.proc = subprocess.Popen(
            [*limit, str(admind_binary()), "--config", str(self.config_path)],
            stdout=log,
            stderr=subprocess.STDOUT,
        )

        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                raise AdmindStartupFailed(self.proc.returncode, self.log_tail())
            if READY_MARKER in self.log_tail(lines=200):
                return
            time.sleep(0.05)

        self.stop()
        raise TimeoutError(
            f"s32p-admind did not listen on {self.port} within {timeout}s:\n{self.log_tail()}"
        )

    def run_until_exit(
        self, timeout: float = 10.0, *, write_config: bool = True
    ) -> tuple[int, str]:
        """Start and expect a refusal: `(exit_code, log)`.

        For the startup checks — a config `admind` must reject — where the
        interesting outcome is that it never listens.

        `write_config=False` keeps whatever is on disk, for a test that has
        already written the config and then broken something about it. Rewriting
        would undo the change, since `write_config` also (re)creates placeholder
        AppRole files at mode 0600.
        """
        if write_config:
            self.write_config()
        proc = subprocess.run(
            [str(admind_binary()), "--config", str(self.config_path)],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,  # a non-zero exit is the outcome under test
        )
        return proc.returncode, proc.stdout + proc.stderr

    @property
    def running(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def log_tail(self, lines: int = 40) -> str:
        if not self.log_path.exists():
            return "(no log)"
        return "\n".join(self.log_path.read_text(errors="replace").splitlines()[-lines:])

    def stop(self, timeout: float = 5.0) -> None:
        if self.proc is None:
            return
        self.proc.terminate()
        try:
            self.proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(timeout=timeout)
        self.proc = None


def send_signed(
    harness: AdmindHarness,
    cert: Path,
    method: str,
    path: str,
    *,
    access_key: str,
    secret_key: str,
    body: bytes = b"",
    send: bytes | None = None,
    service: str = "s3",
    payload_hash: str | None = None,
) -> requests.Response:
    """Sign a request the way `s32p-ctl` and the web UI backend do — an S3
    credential, service `s3`, the payload hash as a signed header (companion
    §8.1) — and send it.

    `send` replaces the body after signing, and `payload_hash` the declared
    digest, for tests that need a request the signature does not match.
    """
    url = f"{harness.base_url}{path}"
    digest = payload_hash if payload_hash is not None else hashlib.sha256(body).hexdigest()
    req = botocore.awsrequest.AWSRequest(
        method=method, url=url, data=body, headers={"X-Amz-Content-SHA256": digest}
    )
    botocore.auth.SigV4Auth(
        botocore.credentials.Credentials(access_key, secret_key), service, "us-east-1"
    ).add_auth(req)
    return requests.request(
        method,
        url,
        data=body if send is None else send,
        headers=dict(req.headers.items()),
        verify=str(cert),
        timeout=10,
    )

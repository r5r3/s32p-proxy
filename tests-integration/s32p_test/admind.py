"""Run `s32p-admind` for a test.

Deliberately thin. `admind` is a plain TLS HTTP service with its own config
file, so unlike `ProxyHarness` there is no worker launcher, no NSS socket and
no uid switching to arrange — a temp directory, a YAML file and a process.
"""

from __future__ import annotations

import socket
import ssl
import subprocess
import time
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path

import yaml

from .paths import admind_binary


def _alloc_port(host: str = "127.0.0.1") -> int:
    with closing(socket.socket(socket.AF_INET, socket.SOCK_STREAM)) as s:
        s.bind((host, 0))
        return s.getsockname()[1]


def _tls_port_open(host: str, port: int, timeout: float = 0.25) -> bool:
    """Liveness probe that completes a handshake.

    A bare TCP connect against a TLS listener is accepted and then hits EOF
    mid-handshake, which the server logs — noise that reads like a fault in
    every failed test's log tail.
    """
    try:
        with closing(socket.create_connection((host, port), timeout=timeout)) as raw:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            tls = ctx.wrap_socket(raw, server_hostname=host)
            try:
                tls.unwrap()
            except OSError:
                pass
            finally:
                tls.close()
        return True
    except OSError:
        return False


class AdmindStartupFailed(RuntimeError):
    """`admind` exited before it was listening. Carries its stderr."""

    def __init__(self, rc: int, stderr: str):
        super().__init__(f"s32p-admind exited with {rc} before listening:\n{stderr.strip()}")
        self.rc = rc
        self.stderr = stderr


@dataclass
class AdmindHarness:
    session_dir: Path
    cert: Path
    key: Path
    openbao_address: str = "https://127.0.0.1:1"  # unused until phase 2.3
    allowed_source_cidrs: tuple[str, ...] = ()
    extra_config: dict | None = None
    host: str = "127.0.0.1"

    def __post_init__(self) -> None:
        self.port = _alloc_port(self.host)
        self.proc: subprocess.Popen | None = None
        self.config_path = self.session_dir / "admind.yaml"
        self.log_path = self.session_dir / "admind.log"

    @property
    def base_url(self) -> str:
        return f"https://{self.host}:{self.port}"

    def write_config(self) -> Path:
        """Write the config and the AppRole files it insists on at startup."""
        creds = self.session_dir / "creds"
        creds.mkdir(parents=True, exist_ok=True)
        role_id, secret_id = creds / "role-id", creds / "secret-id"
        for f, text in ((role_id, "test-role-id"), (secret_id, "test-secret-id")):
            f.write_text(text)
            f.chmod(0o600)

        cfg: dict = {
            "bind": f"{self.host}:{self.port}",
            "tls": {"cert": str(self.cert), "key": str(self.key)},
            "openbao": {
                "address": self.openbao_address,
                "role_id_file": str(role_id),
                "secret_id_file": str(secret_id),
                "kv_mount": "secret",
                "prefix": "s32p",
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
        self.proc = subprocess.Popen(
            [str(admind_binary()), "--config", str(self.config_path)],
            stdout=log,
            stderr=subprocess.STDOUT,
        )

        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                raise AdmindStartupFailed(self.proc.returncode, self.log_tail())
            if _tls_port_open(self.host, self.port):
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
        would undo the change, since `write_config` also (re)creates the AppRole
        files at mode 0600.
        """
        if write_config:
            self.write_config()
        proc = subprocess.run(
            [str(admind_binary()), "--config", str(self.config_path)],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return proc.returncode, proc.stdout + proc.stderr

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

"""Run `s32p-webui` for a test, or for the dev stack.

As thin as `AdmindHarness`, and for the same reason: the portal is a TLS HTTP
service with a config file. What it needs beyond that is somewhere to reach
`admind`, and — where the stack has a directory to hold one — a service
credential to sign the login relay with.
"""

from __future__ import annotations

import socket
import subprocess
import time
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path

import yaml

from .paths import webui_binary

# Written once the socket is bound, so seeing it means the port accepts.
READY_MARKER = "s32p-webui listening"


class WebuiStartupFailed(RuntimeError):
    """`s32p-webui` exited before it was listening. Carries its log."""

    def __init__(self, rc: int, log: str):
        super().__init__(f"s32p-webui exited with {rc} before listening:\n{log.strip()}")
        self.rc = rc
        self.log = log


@dataclass
class WebuiHarness:
    session_dir: Path
    cert: Path
    key: Path
    admin_url: str
    ca_file: Path
    #: The service credential, as two files. Optional: without it the login is
    #: relayed unsigned, which is what the `login` level does — it has no
    #: directory, so there is no credential for `admind` to verify.
    access_key_file: Path | None = None
    secret_key_file: Path | None = None
    #: A site theme, served with per-file fallback to the built-in one.
    theme_dir: Path | None = None
    extra_config: dict | None = None
    host: str = "127.0.0.1"
    #: The port to listen on. None takes a free one; a number is checked now,
    #: so a conflict fails here with a clear cause instead of as a startup
    #: failure whose only clue is a log tail.
    port: int | None = None

    def __post_init__(self) -> None:
        with closing(socket.socket(socket.AF_INET, socket.SOCK_STREAM)) as s:
            if self.port is None:
                s.bind((self.host, 0))
                self.port = s.getsockname()[1]
            else:
                try:
                    s.bind((self.host, self.port))
                except OSError:
                    raise RuntimeError(f"port {self.port} on {self.host} is not free")
        self.proc: subprocess.Popen | None = None
        self.session_dir.mkdir(parents=True, exist_ok=True)
        self.config_path = self.session_dir / "webui.yaml"
        self.log_path = self.session_dir / "webui.log"

    @property
    def base_url(self) -> str:
        return f"https://{self.host}:{self.port}"

    def write_config(self) -> Path:
        cfg: dict = {
            "server": {
                "bind": f"{self.host}:{self.port}",
                "tls": {"cert": str(self.cert), "key": str(self.key)},
            },
            "admin_api": {"url": self.admin_url, "ca_file": str(self.ca_file)},
        }
        if self.access_key_file is not None and self.secret_key_file is not None:
            cfg["admin_api"]["access_key_file"] = str(self.access_key_file)
            cfg["admin_api"]["secret_key_file"] = str(self.secret_key_file)
        if self.theme_dir is not None:
            cfg["theme"] = {"dir": str(self.theme_dir)}
        if self.extra_config:
            cfg.update(self.extra_config)
        self.config_path.write_text(yaml.safe_dump(cfg))
        return self.config_path

    def start(self, timeout: float = 10.0) -> None:
        self.write_config()
        log = self.log_path.open("wb")
        self.proc = subprocess.Popen(
            [str(webui_binary()), "--config", str(self.config_path)],
            stdout=log,
            stderr=subprocess.STDOUT,
        )
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                raise WebuiStartupFailed(self.proc.returncode, self.log_tail())
            if READY_MARKER in self.log_tail(lines=200):
                return
            time.sleep(0.05)
        self.stop()
        raise TimeoutError(
            f"s32p-webui did not listen on {self.port} within {timeout}s:\n{self.log_tail()}"
        )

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
        finally:
            self.proc = None

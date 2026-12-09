"""Directory state for tests, driven through the real `s32p-ctl` binary.

Tests construct typed Python values (User, Bucket, Grant) and this module
translates them to `s32p-ctl --backend <yaml|openbao> …` invocations. Two
reasons for going through the CLI rather than writing the backing store
directly: it avoids duplicating the schema across two languages, and every
test setup ends up exercising the operator code path for free.

Two backends share the same command surface via `_CtlDirectory`:
`YamlDirectory` (the default for the bulk of the suite) and
`OpenBaoDirectory` (used by `tests/test_openbao.py` to cover the Vault/KV
read+write paths). They differ only in the backend-selection flags and in
how `setup` bootstraps; the user/bucket/ACL commands are identical.

For deliberately-malformed-directory negative tests, bypass this wrapper
and write the YAML by hand — call that out in a comment so it's clear the
bypass is intentional.
"""

from __future__ import annotations

import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from .paths import s32p_ctl_binary

AccessLevel = Literal["read_only", "read_write"]
PrincipalType = Literal["ak", "uid", "group"]


@dataclass(slots=True, frozen=True)
class User:
    access_key: str
    secret_key: str
    username: str
    uid: int
    gid: int


@dataclass(slots=True, frozen=True)
class Grant:
    """A `--grant` value for s32p-ctl. Canonical form `ak:KEY:read_write` /
    `uid:1000:read_only` / `group:NAME:read_only`, with an optional fourth
    field naming the bucket for the recipient (`share_as`)."""
    principal_type: PrincipalType
    principal: str
    access: AccessLevel
    share_as: str | None = None

    def __str__(self) -> str:
        base = f"{self.principal_type}:{self.principal}:{self.access}"
        return f"{base}:{self.share_as}" if self.share_as else base


@dataclass(slots=True, frozen=True)
class Bucket:
    name: str
    data_path: Path
    grants: tuple[Grant, ...] = ()
    bucket_id: str | None = None  # auto-generated UUID if None
    # `bucket add` always creates an unowned bucket, so `add_bucket` follows up
    # with `bucket set-owner`. Unowned is a first-class state, not just a
    # pre-migration one: group-managed data, service-account-owned data and
    # browse roots all have no owner.
    owner_uid: int | None = None


class CtlError(RuntimeError):
    """Raised when s32p-ctl exits non-zero. Carries the captured stderr."""

    def __init__(self, args: list[str], rc: int, stderr: str):
        super().__init__(
            f"s32p-ctl {' '.join(args)} failed (rc={rc}): {stderr.strip()}"
        )
        self.args = args
        self.rc = rc
        self.stderr = stderr


class _CtlDirectory:
    """Backend-agnostic `s32p-ctl` command surface.

    Subclasses supply `_backend_args()` (the `--backend …` selection flags
    that precede every subcommand) and their own `setup()` bootstrap. The
    user/bucket/ACL commands below are identical across backends.
    """

    # ----- backend selection (subclass responsibility) -----

    def _backend_args(self) -> list[str]:
        raise NotImplementedError

    # ----- raw CLI access -----

    def _run(self, *args: str) -> subprocess.CompletedProcess:
        cmd = [
            str(s32p_ctl_binary()),
            *self._backend_args(),
            *args,
        ]
        result = subprocess.run(cmd, capture_output=True, text=True)
        if result.returncode != 0:
            raise CtlError(list(args), result.returncode, result.stderr)
        return result

    # ----- users -----

    def disable_user(self, access_key: str) -> None:
        """`user disable`. What the deprovisioning sweep does to a leaving
        person's keys for the length of their grace period, and what an
        operator can do by hand. The proxy refuses a disabled key, and
        `GET /v1/credentials/self` reports it as the key's status."""
        self._run("user", "disable", "--access-key", access_key)

    def enable_user(self, access_key: str) -> None:
        """`user enable`: clear the stamp again."""
        self._run("user", "enable", "--access-key", access_key)

    def add_user(self, user: User, *, service: bool = False) -> User:
        """`user add`. `service=True` makes it a service credential (companion
        §10.1): its uid's person can neither list nor manage it, which is what
        the web UI backend's own credential has to be."""
        self._run(
            "user", "add",
            "--access-key", user.access_key,
            "--secret-key", user.secret_key,
            "--username", user.username,
            "--uid", str(user.uid),
            "--gid", str(user.gid),
            *(["--service"] if service else []),
        )
        return user

    def disable_user(self, access_key: str) -> None:
        """`user disable`: the stamp the deprovisioning sweep sets (§10.9). The
        proxy and `s32p-admind` both refuse the key, and the document stays."""
        self._run("user", "disable", "--access-key", access_key)

    def enable_user(self, access_key: str) -> None:
        """`user enable`: clear that stamp. Nothing else clears it."""
        self._run("user", "enable", "--access-key", access_key)

    def rm_user(self, access_key: str, *, cleanup_acls: bool = True) -> None:
        self._run(
            "user", "rm",
            "--access-key", access_key,
            "--cleanup-acls", "true" if cleanup_acls else "false",
        )

    def list_users(self) -> str:
        """Returns the raw `user ls` output. Tests usually don't need this;
        prefer asserting via the Directory API or via S3 ListBuckets."""
        return self._run("user", "ls").stdout

    # ----- buckets -----

    def add_bucket(self, bucket: Bucket) -> Bucket:
        bucket.data_path.mkdir(parents=True, exist_ok=True)
        args = [
            "bucket", "add",
            "--name", bucket.name,
            "--data-path", str(bucket.data_path),
        ]
        if bucket.bucket_id is not None:
            args += ["--bucket-id", bucket.bucket_id]
        for g in bucket.grants:
            args += ["--grant", str(g)]
        self._run(*args)
        if bucket.owner_uid is not None:
            if bucket.bucket_id is None:
                raise ValueError(
                    "owner_uid needs an explicit bucket_id: `bucket add` prints the "
                    "generated id but this helper does not capture it"
                )
            self.set_owner(bucket.bucket_id, bucket.owner_uid)
        return bucket

    def set_owner(self, bucket_id: str, owner_uid: int | None) -> None:
        """Ownership decides naming, not access. `None` makes the bucket
        operator-managed and moves its name into the shared `_operator`
        namespace."""
        args = ["bucket", "set-owner", "--bucket-id", bucket_id]
        args += ["--none"] if owner_uid is None else ["--uid", str(owner_uid)]
        self._run(*args)

    @staticmethod
    def _recipient(uid: int | None, group: str | None) -> list[str]:
        if (uid is None) == (group is None):
            raise ValueError("name exactly one of uid= and group=")
        return ["--to-uid", str(uid)] if group is None else ["--to-group", group]

    def share(
        self,
        bucket_id: str,
        uid: int | None = None,
        access: AccessLevel = "read_only",
        share_as: str | None = None,
        *,
        group: str | None = None,
    ) -> None:
        """Grant one person (by uid) or one group access, optionally under a
        name of the sharer's choosing. Add-or-replace on that principal only."""
        args = [
            "bucket", "share",
            "--bucket-id", bucket_id,
            *self._recipient(uid, group),
            "--access", access,
        ]
        if share_as is not None:
            args += ["--share-as", share_as]
        self._run(*args)

    def unshare(self, bucket_id: str, uid: int | None = None, *, group: str | None = None) -> None:
        self._run(
            "bucket", "unshare", "--bucket-id", bucket_id, *self._recipient(uid, group)
        )

    def alias_set(self, uid: int, bucket_id: str, name: str) -> None:
        """A recipient's own name for a bucket. Outranks anything the sharer
        chose; refused on a bucket the user owns."""
        self._run(
            "alias", "set",
            "--uid", str(uid),
            "--bucket-id", bucket_id,
            "--name", name,
        )

    def alias_rm(self, uid: int, bucket_id: str) -> None:
        self._run("alias", "rm", "--uid", str(uid), "--bucket-id", bucket_id)

    def alias_ls(self, uid: int) -> str:
        return self._run("alias", "ls", "--uid", str(uid)).stdout

    def reindex_names(
        self, *, write: bool = False, min_age_secs: int | None = None
    ) -> tuple[int, str]:
        """`(exit_code, stdout)`. Exit 2 means "unrepaired findings", which is a
        finding rather than a failure — the same convention `user verify` uses —
        so this does not raise on it.

        `min_age_secs=0` switches off the grace period that keeps a claim made
        seconds ago from being mistaken for a leaked one.
        """
        args = ["reindex-names"] + (["--write"] if write else [])
        if min_age_secs is not None:
            args += ["--min-age-secs", str(min_age_secs)]
        cmd = [str(s32p_ctl_binary()), *self._backend_args(), *args]
        result = subprocess.run(cmd, capture_output=True, text=True)
        if result.returncode not in (0, 2):
            raise CtlError(args, result.returncode, result.stderr)
        return result.returncode, result.stdout

    def reindex_keys(
        self, *, write: bool = False, min_age_secs: int | None = None
    ) -> tuple[int, str]:
        """`(exit_code, stdout)` of `reindex-keys`, with `reindex_names`'s
        conventions: exit 2 is a finding, and `min_age_secs=0` switches off the
        grace period for a key being created."""
        args = ["reindex-keys"] + (["--write"] if write else [])
        if min_age_secs is not None:
            args += ["--min-age-secs", str(min_age_secs)]
        cmd = [str(s32p_ctl_binary()), *self._backend_args(), *args]
        result = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if result.returncode not in (0, 2):
            raise CtlError(args, result.returncode, result.stderr)
        return result.returncode, result.stdout

    def convert_key_grants(self, *, write: bool = False) -> tuple[int, str]:
        """`(exit_code, stdout)`. Exit 2 means access-key grants remain — a
        finding, as with `reindex_names`, so this does not raise on it."""
        args = ["convert-key-grants"] + (["--write"] if write else [])
        cmd = [str(s32p_ctl_binary()), *self._backend_args(), *args]
        result = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if result.returncode not in (0, 2):
            raise CtlError(args, result.returncode, result.stderr)
        return result.returncode, result.stdout

    def publish(
        self,
        bucket_id: str,
        name: str,
        *,
        listable: bool | None = None,
        by: str | None = None,
    ) -> subprocess.CompletedProcess:
        """Publish under an operator-assigned name, without the random prefix
        (design note 2026-12-09). The result carries the name on stdout and
        the operator notes on stderr."""
        args = ["bucket", "publish", "--bucket-id", bucket_id, "--name", name]
        if listable is not None:
            args.append("--listable" if listable else "--no-listable")
        if by is not None:
            args += ["--by", by]
        return self._run(*args)

    def unpublish(self, bucket_id: str) -> subprocess.CompletedProcess:
        return self._run("bucket", "unpublish", "--bucket-id", bucket_id)

    def list_public(self) -> list[list[str]]:
        """`bucket ls --public`, one row of tab-separated columns per bucket."""
        out = self._run("bucket", "ls", "--public").stdout
        return [line.split("\t") for line in out.splitlines() if line]

    def rm_bucket(self, bucket_id: str) -> None:
        self._run("bucket", "rm", "--bucket-id", bucket_id)

    def acl_set(self, bucket_id: str, grants: list[Grant]) -> None:
        args = ["bucket", "acl-set", "--bucket-id", bucket_id]
        for g in grants:
            args += ["--grant", str(g)]
        self._run(*args)

    def list_buckets(self) -> str:
        return self._run("bucket", "ls").stdout

    # ----- browse roots -----

    def add_browse_root(
        self,
        name: str,
        path: Path | str,
        *,
        root_id: str | None = None,
        grants: tuple[str, ...] = (),
    ) -> str:
        """`browse-root add`, returning the root id it prints. A grant is
        `group:NAME:browse` or `uid:N:browse_register`."""
        args = ["browse-root", "add", "--name", name, "--path", str(path)]
        if root_id is not None:
            args += ["--root-id", root_id]
        for g in grants:
            args += ["--grant", g]
        return self._run(*args).stdout.strip()

    def rm_browse_root(self, root_id: str) -> str:
        """`ok`, or `no such browse root`."""
        return self._run("browse-root", "rm", "--root-id", root_id).stdout.strip()

    def list_browse_roots(self) -> list[list[str]]:
        """`browse-root ls` as `[id, name, path, grants]` rows, grants written
        `group:NAME=browse,uid:N=browse_register` or `-`."""
        out = self._run("browse-root", "ls").stdout
        return [line.split("\t") for line in out.splitlines()]

    @staticmethod
    def _browse_principal(group: str | None, uid: int | None) -> list[str]:
        if (group is None) == (uid is None):
            raise ValueError("name exactly one of group= and uid=")
        return ["--group", group] if group is not None else ["--uid", str(uid)]

    def grant_browse_root(
        self,
        root_id: str,
        *,
        group: str | None = None,
        uid: int | None = None,
        grant: str = "browse",
    ) -> None:
        self._run(
            "browse-root", "grant", "--root-id", root_id,
            *self._browse_principal(group, uid), "--grant", grant,
        )

    def revoke_browse_root(
        self, root_id: str, *, group: str | None = None, uid: int | None = None
    ) -> str:
        """`ok`, or `no such grant`."""
        return self._run(
            "browse-root", "revoke", "--root-id", root_id, *self._browse_principal(group, uid)
        ).stdout.strip()

    # ----- import / export -----

    def import_yaml(self, path: Path, *, replace: bool = True) -> None:
        """`--replace` is the default and cannot be switched off, so the merge
        mode is selected with `--merge`."""
        args = ["import-yaml", "--yaml", str(path)]
        args.append("--replace" if replace else "--merge")
        self._run(*args)

    def export_yaml(self, path: Path) -> None:
        self._run("export-yaml", "--yaml", str(path))


class YamlDirectory(_CtlDirectory):
    """Wrapper around `s32p-ctl --backend yaml --yaml-path <path>`.

    The backing file is created lazily on construction via `setup`;
    explicit `setup()` calls are also fine and idempotent.
    """

    def __init__(self, path: Path):
        self.path = path
        if not path.exists():
            self.setup()

    def _backend_args(self) -> list[str]:
        return ["--backend", "yaml", "--yaml-path", str(self.path)]

    def setup(self) -> None:
        """Create an empty directory file if missing."""
        self._run("setup")


class OpenBaoDirectory(_CtlDirectory):
    """Wrapper around `s32p-ctl --backend openbao …`.

    Authenticates either with a root/admin `token` or with an AppRole
    `role_id_file`/`secret_id_file` pair (mutually exclusive — token wins
    if both are given, mirroring `s32p-ctl`'s own precedence). The KV mount
    and prefix default to the same values the proxy and `s32p-ctl` use, so
    a dev OpenBao plus `openbao_setup()` is all that's needed.

    Unlike the YAML backend there is no per-instance file to create, so
    `setup()` is a no-op here: AppRole/policy bootstrap is a one-shot
    root-token operation handled by `openbao_setup()` before any directory
    wrapper is built.
    """

    def __init__(
        self,
        address: str,
        *,
        token: str | None = None,
        role_id_file: Path | None = None,
        secret_id_file: Path | None = None,
        kv_mount: str = "secret",
        prefix: str = "s32p",
        approle_mount: str = "approle",
    ):
        if token is None and (role_id_file is None or secret_id_file is None):
            raise ValueError(
                "OpenBaoDirectory needs either token= or "
                "both role_id_file= and secret_id_file="
            )
        self.address = address
        self.token = token
        self.role_id_file = role_id_file
        self.secret_id_file = secret_id_file
        self.kv_mount = kv_mount
        self.prefix = prefix
        self.approle_mount = approle_mount

    def _backend_args(self) -> list[str]:
        args = [
            "--backend", "openbao",
            "--address", self.address,
            "--kv-mount", self.kv_mount,
            "--prefix", self.prefix,
        ]
        if self.token is not None:
            args += ["--token", self.token]
        else:
            args += [
                "--approle-mount", self.approle_mount,
                "--role-id-file", str(self.role_id_file),
                "--secret-id-file", str(self.secret_id_file),
            ]
        return args

    def setup(self) -> None:
        """No-op: OpenBao bootstrap is done once via `openbao_setup()`."""


def openbao_setup(
    *,
    address: str,
    token: str,
    proxy_role_id_file: Path,
    proxy_secret_id_file: Path,
    admin_role_id_file: Path,
    admin_secret_id_file: Path,
    kv_mount: str = "secret",
    prefix: str = "s32p",
    approle_mount: str = "approle",
) -> None:
    """Run `s32p-ctl --backend openbao … setup` against a dev OpenBao.

    Creates the proxy/admin AppRoles + policies and writes their role_id /
    secret_id to the four files (mode 0600, created by s32p-ctl). The proxy
    consumes the proxy_* pair; the admin_* pair authenticates the
    `OpenBaoDirectory` used to seed users/buckets. Requires a root/admin
    `token` (the dev server's `-dev-root-token-id`).
    """
    for p in (proxy_role_id_file, proxy_secret_id_file,
              admin_role_id_file, admin_secret_id_file):
        p.parent.mkdir(parents=True, exist_ok=True)
    cmd = [
        str(s32p_ctl_binary()),
        "--backend", "openbao",
        "--address", address,
        "--token", token,
        "--kv-mount", kv_mount,
        "--prefix", prefix,
        "--approle-mount", approle_mount,
        "setup",
        "--proxy-role-id-file", str(proxy_role_id_file),
        "--proxy-secret-id-file", str(proxy_secret_id_file),
        "--admin-role-id-file", str(admin_role_id_file),
        "--admin-secret-id-file", str(admin_secret_id_file),
    ]
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        raise CtlError(["setup"], result.returncode, result.stderr)

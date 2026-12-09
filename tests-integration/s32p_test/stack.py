"""The whole system, running locally: `pixi run stack`.

One composer for a complete s32p — OpenBao, the proxy with its workers and the
channel, `s32p-admind` over TLS, and a directory with something in it — usable
two ways:

* by hand, `pixi run stack`, which starts it, prints how to reach it and stays
  up until Ctrl-C. This is what the web UI is developed against.
* from a test, `Stack(...)` as a fixture, so the stack somebody debugs against
  and the stack the suite exercises are the same code rather than two
  descriptions of one system that drift.

**Levels.** Each costs what it needs, and no more:

| `--level`   | What runs                        | For |
| ----------- | -------------------------------- | --- |
| `login`     | `admind` alone                   | the login, logout and not-entitled pages — no `bao`, three seconds |
| `directory` | + OpenBao, seeded                | keys, buckets, shares, aliases |
| `full`      | + the proxy, workers and channel | S3 itself, browse, and propagation that is really immediate |

**Public buckets** are on at `full` (`public_sharing.enabled: true` in the
generated proxy config, §17.7); `--no-public` runs the stack with the switch
off, which is also what the portal shows — it learns the switch from the proxy
over the channel and hides the publish controls.

**Who can log in.** Two providers, and the choice is made by whether an LDAP
URL is configured (`dev-stack.env`, see `ldap_from_env`):

* **the static provider**, the default, which holds one user: *you*, with a
  password this harness makes up and prints. It is a build feature that is off
  in a release binary (`s32p-admind/static-auth`).
* **your site's LDAP**, when `dev-stack.env` names one — then you log in as
  yourself with your real password, and so can anybody else on the host.

**Who else exists** is NSS's answer, not this harness's: `admind` resolves a
share's recipient, a group and a uid through `getpwnam`/`getgrnam` on the
machine it runs on (companion §4.4). On a host joined to a directory service
that is every colleague; on a laptop it is you and the system accounts. Nothing
here fakes it, which is why a share made against this stack is a share that
would work.
"""

from __future__ import annotations

import argparse
import grp
import json
import os
import pwd
import shutil
import signal
import sys
import uuid
from dataclasses import dataclass, field
from pathlib import Path

import requests
import yaml

from .admind import AdmindHarness
from .directory import Bucket, Grant, OpenBaoDirectory, User, openbao_setup
from .fake_ldap import Entry, FakeLdapServer, ldaptor_available
from .groups import other_group, real_groups
from .openbao import OpenBaoServer
from .proxy import ProxyHarness
from .tls import make_pki
from .webui import WebuiHarness

LEVELS = ("login", "directory", "full")

#: What the seeded directory holds. Named so that every page of the web UI has
#: something to render: two buckets of your own, one shared with you, one whose
#: name collides with a bucket you own (the conflicts page), and up to three
#: browse roots — one of your own to register from, one an operator put there
#: for everybody, and one you hold through a group — so the page that says
#: *why* a root is yours has every answer to give. The third needs a host that
#: puts you in more than one group.
OWN_BUCKETS = ("data", "scratch")
SHARED_BUCKET = "from-a-colleague"
CONFLICTING_BUCKET = "data"

#: The uid of the fictional colleague whose bucket is shared with you. A number
#: no passwd account has, on purpose: they exist only as an owner in the
#: directory, which is exactly what an operator-handed-over bucket looks like.
COLLEAGUE_UID = 777_777

#: The file a site's LDAP details are read from, beside the repository. Not in
#: version control: it names a real directory server, and possibly a CA path.
ENV_FILE = "dev-stack.env"


class StackError(RuntimeError):
    """Something the stack needs is missing, with what to do about it."""


@dataclass(frozen=True, slots=True)
class Ldap:
    """A site LDAP to authenticate against, as `admind` configures one."""

    url: str
    user_dn_templates: tuple[str, ...]
    ca_file: str | None = None
    starttls: bool = False
    account_filter: str | None = None
    verify_uid_attribute: str | None = "uidNumber"

    def config(self) -> dict:
        cfg: dict = {"url": self.url, "user_dn_templates": list(self.user_dn_templates)}
        if self.ca_file:
            cfg["ca_file"] = self.ca_file
        if self.starttls:
            cfg["starttls"] = True
        if self.account_filter:
            cfg["account_filter"] = self.account_filter
        # `null` switches the check off, and is not the same as leaving it out.
        if self.verify_uid_attribute != "uidNumber":
            cfg["verify_uid_attribute"] = self.verify_uid_attribute or None
        return cfg


def read_env_file(path: Path) -> dict[str, str]:
    """`KEY=value` lines, `#` comments, optional quotes. Nothing already in the
    environment is overwritten: an exported variable is the more deliberate of
    the two."""
    found: dict[str, str] = {}
    if not path.exists():
        return found
    for raw in path.read_text().splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        key, sep, value = line.partition("=")
        if not sep:
            raise StackError(f"{path}: {raw!r} is not KEY=value")
        value = value.strip().strip('"').strip("'")
        found[key.strip()] = value
    return {k: v for k, v in found.items() if k not in os.environ}


def ldap_from_env(env: dict[str, str]) -> Ldap | None:
    """The site's LDAP, if `S32P_DEV_LDAP_URL` names one.

    A URL without a DN template is an error rather than a fallback to the
    static provider: it is a half-written `dev-stack.env`, and starting with
    another login provider than the one it asks for would be the wrong
    kindness.
    """

    def get(name: str) -> str | None:
        return os.environ.get(name, env.get(name)) or None

    url = get("S32P_DEV_LDAP_URL")
    if not url:
        return None
    templates = get("S32P_DEV_LDAP_USER_DN_TEMPLATES")
    if not templates:
        raise StackError(
            f"S32P_DEV_LDAP_URL is set but S32P_DEV_LDAP_USER_DN_TEMPLATES is not; "
            f"give at least one DN with {{username}} in it (see {ENV_FILE}.example)"
        )
    verify = get("S32P_DEV_LDAP_VERIFY_UID_ATTRIBUTE")
    return Ldap(
        url=url,
        user_dn_templates=tuple(t.strip() for t in templates.split(";") if t.strip()),
        ca_file=get("S32P_DEV_LDAP_CA_FILE"),
        starttls=(get("S32P_DEV_LDAP_STARTTLS") or "").lower() in ("1", "true", "yes"),
        account_filter=get("S32P_DEV_LDAP_ACCOUNT_FILTER"),
        verify_uid_attribute=None if verify == "none" else (verify or "uidNumber"),
    )


def _bao_binary() -> str:
    bao = shutil.which(os.environ.get("S32P_BAO_BIN", "bao"))
    if bao is None:
        raise StackError(
            "the directory needs an OpenBao: put `bao` on PATH (or set S32P_BAO_BIN), "
            "or run with --level login, which needs none"
        )
    return bao



class FakeSearchDirectory:
    """A directory with names in it for the share dialog to suggest from.

    **Real groups of yours, and made-up people.** The list only offers what a
    share would be accepted for, so the fictional colleagues below are in the
    directory and never suggested — which is the property worth being able to
    watch: the directory search and the operating system are different sources,
    and the OS is the one that decides. Your own groups are there so the
    dialog has something to offer, and they are all it offers: you are in the
    directory too, but a share to yourself is refused, so no person ever is.
    """

    #: People and groups the directory holds and the dialog never offers.
    #: Plainly nobody's: no site has an `ada.lovelace`, and the group names say
    #: what they are.
    PEOPLE = (
        ("ada.lovelace", "Ada Lovelace"),
        ("alan.turing", "Alan Turing"),
        ("grace.hopper", "Grace Hopper"),
        ("katherine.johnson", "Katherine Johnson"),
        ("mmustermann", "Max Mustermann"),
    )
    GROUPS = ("dev-physics", "dev-meteorology", "dev-students", "dev-staff")

    BASE = "dc=dev,dc=s32p,dc=invalid"

    def __init__(self, work_dir: Path, *, pki, me: str, groups: tuple[str, ...] = ()):
        people = f"ou=people,{self.BASE}"
        groups_dn = f"ou=groups,{self.BASE}"
        entries = [
            Entry(
                f"uid={uid},{people}",
                "unused",
                attributes={"uid": [uid], "cn": [name], "objectClass": ["posixAccount"]},
            )
            for uid, name in self.PEOPLE
        ]
        # You — and never suggested either: `admind` refuses a share to the
        # caller themselves, so this is the one real account in the directory
        # and still filtered out. With these entries no person is ever
        # offered; only your groups below are.
        entries.append(
            Entry(
                f"uid={me},{people}",
                "unused",
                attributes={"uid": [me], "cn": ["You, in this stack"],
                            "objectClass": ["posixAccount"]},
            )
        )
        # The made-up ones, which are never offered because no share would be
        # accepted for them, and the runner's real ones, which are.
        entries += [
            Entry(
                f"cn={cn},{groups_dn}",
                "unused",
                attributes={"cn": [cn], "objectClass": ["posixGroup"]},
            )
            for cn in (*self.GROUPS, *dict.fromkeys(groups))
        ]
        self.people_dn = people
        self.groups_dn = groups_dn
        self.ca = pki.ca
        self.server = FakeLdapServer(work_dir, cert=pki.cert, key=pki.key, entries=entries)

    @property
    def url(self) -> str:
        return self.server.url

    def start(self) -> None:
        self.server.start()

    def stop(self) -> None:
        self.server.stop()

    def config(self) -> dict:
        """The `directory_search` block `admind` reads."""
        return {
            "url": self.server.url,
            "ca_file": str(self.ca),
            "users": {
                "base_dn": self.people_dn,
                "filter": "(&(objectClass=posixAccount)(|(uid=*{q}*)(cn=*{q}*)))",
                "name_attribute": "uid",
                "display_attribute": "cn",
            },
            "groups": {
                "base_dn": self.groups_dn,
                "filter": "(&(objectClass=posixGroup)(cn=*{q}*))",
                "name_attribute": "cn",
            },
        }

@dataclass
class Stack:
    """Every process the system is made of, and the directory behind them."""

    root: Path
    level: str = "full"
    ldap: Ldap | None = None
    required_group: str | None = None
    #: The static provider's password for you. Made up per run and printed; it
    #: authenticates nothing but this stack.
    password: str = field(default_factory=lambda: f"dev-{uuid.uuid4().hex[:12]}")
    #: The directory prefix in OpenBao. Fixed, since the store is a dev server
    #: that starts empty.
    prefix: str = "s32p"
    #: Start the portal beside `admind`. Off for a run that only wants the
    #: services — the frontend build is the one part of this that needs Node.
    webui: bool = True
    #: The port the portal listens on. None picks a free one (the default);
    #: a number is checked at start, so a conflict fails there with a clear
    #: cause.
    webui_port: int | None = None
    #: A site theme to develop against. Deliberately a path from outside the
    #: repository (`S32P_DEV_THEME_DIR` in `dev-stack.env`): a corporate theme
    #: must never be in version control, and a directory that is not under the
    #: checkout cannot be committed by accident.
    theme_dir: Path | None = None
    #: Merged into the generated `webui.yaml`, top level by top level. For a
    #: test that needs a setting the dev stack has no reason to change — the
    #: edge rate limit's ceiling, say, which is 30 a minute and would take a
    #: test a minute to reach.
    webui_config: dict | None = None
    #: Merged into the `auth` block of the generated admind config, key by key,
    #: for the same kind of test: the browser tests all run as one uid, in a
    #: burst, and spend the per-uid request rate (120 a minute) a person at a
    #: portal never comes near.
    admind_auth: dict | None = None
    #: `public_sharing.enabled` in the generated proxy config (§17.7): the dev
    #: stack serves published buckets anonymously unless `--no-public` says
    #: otherwise. The portal learns the switch from the proxy over the channel
    #: and hides the publish controls when it is off.
    public_sharing: bool = True

    def __post_init__(self) -> None:
        if self.level not in LEVELS:
            raise StackError(f"--level is one of {', '.join(LEVELS)}, not {self.level!r}")
        self.me = pwd.getpwuid(os.getuid())
        if self.required_group is None:
            self.required_group = grp.getgrgid(self.me.pw_gid).gr_name
        self.root = self.root.resolve()
        self.bao: OpenBaoServer | None = None
        self.proxy: ProxyHarness | None = None
        self.admind: AdmindHarness | None = None
        self.webui_proc: WebuiHarness | None = None
        self.search: FakeSearchDirectory | None = None
        self.directory: OpenBaoDirectory | None = None
        self.service_key = (f"{self.me.pw_name}-webui", f"webui-{uuid.uuid4().hex}")
        self.own_key = (f"{self.me.pw_name}-dev", f"dev-{uuid.uuid4().hex}")

    # ----------------------------------------------------------------- paths

    @property
    def creds(self) -> Path:
        return self.root / "creds"

    @property
    def summary_path(self) -> Path:
        return self.root / "stack.json"

    @property
    def client_config(self) -> Path:
        """A `client.yaml` for `s32p --config`, so the user CLI reaches this
        stack without a site file or a flag for each call."""
        return self.root / "client.yaml"

    @property
    def webui_env(self) -> Path:
        """What the web UI backend needs to talk to `admind`, in the shape its
        own configuration takes."""
        return self.root / "webui.env"

    # ----------------------------------------------------------------- start

    def prepare_root(self) -> None:
        """Make `root` an empty directory of ours.

        A directory holding a previous stack is cleared — it is ours, and its
        OpenBao held nothing that outlived the process anyway. Anything else is
        refused: `--dir` is a path somebody typed, and this is not the program
        to discover what was in it.
        """
        if self.root.exists() and any(self.root.iterdir()):
            if not self.summary_path.exists():
                raise StackError(
                    f"{self.root} is not empty and holds no stack.json, so it is not a "
                    f"previous stack of ours; empty it or give another --dir"
                )
            shutil.rmtree(self.root)
        self.root.mkdir(parents=True, exist_ok=True)

    def start(self) -> None:
        self.prepare_root()
        pki = make_pki(self.root / "tls", sans=["IP:127.0.0.1", "DNS:localhost"])
        self.ca = pki.ca

        if self.level != "login":
            self.start_directory()
        if self.level == "full":
            self.start_proxy()
        self.start_directory_search(pki)
        self.start_admind(pki)
        if self.webui:
            self.start_webui(pki)
        self.write_summary()

    def start_directory(self) -> None:
        self.bao = OpenBaoServer(bao_bin=_bao_binary(), work_dir=self.root / "openbao")
        self.bao.start()
        openbao_setup(
            address=self.bao.address,
            token=self.bao.root_token,
            proxy_role_id_file=self.creds / "proxy-role-id",
            proxy_secret_id_file=self.creds / "proxy-secret-id",
            admin_role_id_file=self.creds / "admin-role-id",
            admin_secret_id_file=self.creds / "admin-secret-id",
            prefix=self.prefix,
        )
        self.directory = OpenBaoDirectory(
            address=self.bao.address,
            role_id_file=self.creds / "admin-role-id",
            secret_id_file=self.creds / "admin-secret-id",
            prefix=self.prefix,
        )
        self.seed(self.directory)

    def seed(self, directory: OpenBaoDirectory) -> None:
        """Enough for every page to have something to show."""
        me = self.me
        directory.add_user(
            User(
                access_key=self.own_key[0],
                secret_key=self.own_key[1],
                username=me.pw_name,
                uid=me.pw_uid,
                gid=me.pw_gid,
            )
        )
        # The web UI backend's own credential: a service key, which is nobody's
        # to list, rotate or delete through the API (companion §10.1).
        directory.add_user(
            User(
                access_key=self.service_key[0],
                secret_key=self.service_key[1],
                username=me.pw_name,
                uid=me.pw_uid,
                gid=me.pw_gid,
            ),
            service=True,
        )

        mine = Grant("uid", str(me.pw_uid), "read_write")
        for name in OWN_BUCKETS:
            path = self.root / "buckets" / name
            directory.add_bucket(
                Bucket(
                    name=name,
                    data_path=path,
                    grants=(mine,),
                    bucket_id=f"bkt-{name}",
                    owner_uid=me.pw_uid,
                )
            )
            # Something to list: an empty bucket is a page that cannot be told
            # from a broken one.
            (path / "readme.txt").write_text(f"{name}, from the dev stack\n")
            (path / "subdirectory").mkdir(exist_ok=True)
            (path / "subdirectory" / "file.txt").write_text("an object in a prefix\n")

        # A colleague's bucket, shared with you read-only.
        directory.add_bucket(
            Bucket(
                name=SHARED_BUCKET,
                data_path=self.root / "buckets" / SHARED_BUCKET,
                grants=(
                    Grant("uid", str(COLLEAGUE_UID), "read_write"),
                    Grant("uid", str(me.pw_uid), "read_only"),
                ),
                bucket_id="bkt-shared",
                owner_uid=COLLEAGUE_UID,
            )
        )
        # And one they share under a name you already use, which your own
        # bucket wins (companion §4.2): the conflicts page.
        directory.add_bucket(
            Bucket(
                name="their-data",
                data_path=self.root / "buckets" / "their-data",
                grants=(
                    Grant("uid", str(COLLEAGUE_UID), "read_write"),
                    Grant("uid", str(me.pw_uid), "read_only", CONFLICTING_BUCKET),
                ),
                bucket_id="bkt-conflict",
                owner_uid=COLLEAGUE_UID,
            )
        )

        # A place to register a directory from (companion §9).
        browse = self.root / "browse"
        for sub in ("projects", "projects/2026", "archive"):
            (browse / sub).mkdir(parents=True, exist_ok=True)
        (browse / "projects" / "2026" / "notes.txt").write_text("a file under a browse root\n")
        self.browse_root_id = directory.add_browse_root(
            "dev-browse",
            browse,
            root_id="root-dev",
            grants=(f"uid:{me.pw_uid}:browse_register",),
        )

        # The other kind of root, and the one a real site has more of: put
        # there by an operator for everybody, and read-only.
        #
        # It is here because the portal now says *why* a root is yours (web UI
        # design §12 Q3), and a stack holding only a root granted by uid can
        # only ever say "available to you alone" — so the two states a developer
        # most needs to look at, an everyone-root and a look-only root, could
        # not be seen at all. There is no "everyone" principal: a root open to
        # everybody is granted to the login group, which is what this does.
        shared = self.root / "shared"
        for sub in ("datasets", "datasets/2026", "reference"):
            (shared / sub).mkdir(parents=True, exist_ok=True)
        (shared / "reference" / "README.txt").write_text("everyone may look in here\n")
        self.shared_root_id = directory.add_browse_root(
            "dev-shared",
            shared,
            root_id="root-shared",
            grants=(f"group:{self.required_group}:browse",),
        )

        # And the third answer the page can give: a group that is yours but is
        # not everybody's. Only where the host gives you a second group — on
        # one that does not there is no group to write a grant to, and seeding
        # a root nobody can see would be worse than leaving it out.
        self.group_root_id = None
        self.browse_group = other_group(self.required_group)
        if self.browse_group is not None:
            group_dir = self.root / "group"
            for sub in ("runs", "runs/latest"):
                (group_dir / sub).mkdir(parents=True, exist_ok=True)
            (group_dir / "runs" / "latest" / "out.nc").write_text("a group's directory\n")
            self.group_root_id = directory.add_browse_root(
                "dev-group",
                group_dir,
                root_id="root-group",
                grants=(f"group:{self.browse_group}:browse_register",),
            )

    def start_proxy(self) -> None:
        assert self.bao is not None
        self.proxy = ProxyHarness(
            session_dir=self.root / "proxy",
            channel_enabled=True,
            browse_enabled=True,
            public_sharing_enabled=self.public_sharing,
            auth_config={
                "backend": "openbao",
                "openbao": {
                    "address": self.bao.address,
                    "approle_mount": "approle",
                    "role_id_file": str(self.creds / "proxy-role-id"),
                    "secret_id_file": str(self.creds / "proxy-secret-id"),
                    "kv_mount": "secret",
                    "prefix": self.prefix,
                },
                # Long enough that a change you see at once came over the
                # channel, and not from an expiry that happened to be due.
                "cache": {
                    "enabled": True,
                    "user_ttl_secs": 600,
                    "buckets_ttl_secs": 600,
                    "negative_ttl_secs": 600,
                },
            },
        )
        self.proxy.start()

    def start_directory_search(self, pki) -> None:
        """A directory to suggest names from, for the share dialog.

        The portal's share dialog offers people and groups from a directory
        search (companion §15 Q8b), and a stack with nowhere to search shows an
        empty dropdown for ever — which looks exactly like a broken feature. So
        the dev stack runs one, with made-up colleagues in it.

        **It is not the login provider**, and this is the clearest illustration
        of why `directory_search` is a block of its own: logins here are checked
        against a file (`auth.static_users`), and names are searched for in
        LDAP. A site can mix them the same way.

        Skipped without `ldaptor`, which is the fake server's one dependency:
        the rest of the stack does not need it.
        """
        if not ldaptor_available():
            tracing = "the share dialog will suggest nothing"
            print(f"  note: ldaptor is not installed, so {tracing}")
            return
        self.search = FakeSearchDirectory(
            self.root / "search",
            pki=pki,
            me=self.me.pw_name,
            # Real ones, so the dialog has something it will actually offer:
            # the list only shows names a share would be accepted for, and the
            # made-up colleagues in there are nobody the OS knows.
            groups=tuple(g for g in real_groups() if g != self.required_group),
        )
        self.search.start()

    def start_admind(self, pki) -> None:
        extra: dict = {"auth": {"required_group": self.required_group}}
        if self.admind_auth:
            extra["auth"].update(self.admind_auth)
        if self.ldap is not None:
            extra["ldap"] = self.ldap.config()
        else:
            users = self.root / "users.yaml"
            users.write_text(
                yaml.safe_dump(
                    {
                        "users": [
                            {
                                "username": self.me.pw_name,
                                "password": self.password,
                                "uid": self.me.pw_uid,
                                "groups": [self.required_group],
                            }
                        ]
                    }
                )
            )
            users.chmod(0o600)
            extra["auth"]["static_users"] = str(users)
        if self.proxy is not None:
            extra["proxy_channel"] = {"socket": str(self.proxy.channel_socket)}
        if self.search is not None:
            extra["directory_search"] = self.search.config()

        admind_dir = self.root / "admind"
        admind_dir.mkdir(exist_ok=True)
        openbao_address = self.bao.address if self.bao else "https://127.0.0.1:1"
        self.admind = AdmindHarness(
            session_dir=admind_dir,
            cert=pki.cert,
            key=pki.key,
            openbao_address=openbao_address,
            openbao_prefix=self.prefix,
            role_id_file=self.creds / "admin-role-id" if self.bao else None,
            secret_id_file=self.creds / "admin-secret-id" if self.bao else None,
            extra_config=extra,
        )
        self.admind.start()

    def start_webui(self, pki) -> None:
        """The portal, beside `admind` and pointed at it.

        It signs the login relay with the service credential where there is a
        directory to hold one, and relays unsigned at the `login` level, where
        there is not — the signature is descriptive on that route (web UI
        design §4.1), so the level that needs no OpenBao still logs in.
        """
        assert self.admind is not None
        access_key_file = secret_key_file = None
        if self.level != "login":
            self.creds.mkdir(parents=True, exist_ok=True)
            access_key_file = self.creds / "webui-access-key"
            secret_key_file = self.creds / "webui-secret-key"
            for path, value in (
                (access_key_file, self.service_key[0]),
                (secret_key_file, self.service_key[1]),
            ):
                path.write_text(value + "\n")
                path.chmod(0o600)
        # Nothing about S3 is configured here any more (web UI §12 Q13): the
        # endpoint, the region and the propagation delay are the proxy's, and
        # `admind` relays them over the channel. At the `full` level that is a
        # real answer; at the others there is no proxy and no channel, so the
        # portal says it does not know — which is the state a deployment that
        # has configured nothing is in, and the case the pages must still read
        # correctly in.
        self.webui_proc = WebuiHarness(
            session_dir=self.root / "webui",
            theme_dir=self.theme_dir,
            cert=pki.cert,
            key=pki.key,
            admin_url=self.admind.base_url,
            ca_file=self.ca,
            access_key_file=access_key_file,
            secret_key_file=secret_key_file,
            extra_config=self.webui_config,
            port=self.webui_port,
        )
        self.webui_proc.start()

    @property
    def frontend_is_built(self) -> bool:
        """Whether the portal that is running carries a built SPA.

        Asked of the running service rather than of `webui-frontend/dist/`,
        because the SPA is embedded at compile time: a frontend built after the
        binary is one the binary does not have, and the directory would say it
        does. A page that is not there answers 503 (`statics::index`).
        """
        if self.webui_proc is None:
            return True
        try:
            answer = requests.get(
                self.webui_proc.base_url + "/", verify=str(self.ca), timeout=5
            )
        except Exception:  # noqa: BLE001 — not a claim worth making from a failed probe
            return True
        return answer.status_code != 503

    # --------------------------------------------------------------- outputs

    def summary(self) -> dict:
        assert self.admind is not None
        return {
            "level": self.level,
            "root": str(self.root),
            "admin_url": self.admind.base_url,
            "ca_file": str(self.ca),
            "login": {
                "provider": "ldap" if self.ldap else "static",
                "username": self.me.pw_name,
                "password": None if self.ldap else self.password,
                "required_group": self.required_group,
            },
            "service_credential": {
                "access_key": self.service_key[0],
                "secret_key": self.service_key[1],
            }
            if self.level != "login"
            else None,
            "own_key": {"access_key": self.own_key[0], "secret_key": self.own_key[1]}
            if self.level != "login"
            else None,
            "webui_url": self.webui_proc.base_url if self.webui_proc else None,
            "theme": str(self.theme_dir) if self.theme_dir else "built-in",
            "proxy_url": self.proxy.base_url if self.proxy else None,
            "public_sharing": self.public_sharing if self.proxy else None,
            "openbao": self.bao.address if self.bao else None,
            "logs": {
                name: str(path)
                for name, path in (
                    ("admind", self.admind.log_path),
                    ("webui", self.webui_proc.log_path if self.webui_proc else None),
                    ("proxy", self.proxy.log_path if self.proxy else None),
                    ("openbao", self.bao.log_path if self.bao else None),
                )
                if path is not None
            },
        }

    def write_summary(self) -> None:
        summary = self.summary()
        self.summary_path.write_text(json.dumps(summary, indent=2) + "\n")
        self.client_config.write_text(
            yaml.safe_dump({"admin_url": summary["admin_url"], "ca_file": str(self.ca)})
        )
        lines = [
            f"S32P_ADMIN_URL={summary['admin_url']}",
            f"S32P_CA_FILE={self.ca}",
        ]
        if summary["service_credential"]:
            lines += [
                f"S32P_SERVICE_ACCESS_KEY={self.service_key[0]}",
                f"S32P_SERVICE_SECRET_KEY={self.service_key[1]}",
            ]
        if summary["proxy_url"]:
            lines.append(f"S32P_PROXY_URL={summary['proxy_url']}")
        self.webui_env.write_text("\n".join(lines) + "\n")
        self.webui_env.chmod(0o600)

    def describe(self) -> str:
        s = self.summary()
        out = [
            "",
            f"  s32p dev stack — level {self.level}",
            "",
            f"    admind      {s['admin_url']}   (CA: {s['ca_file']})",
        ]
        if s["webui_url"]:
            out.append(f"    web UI      {s['webui_url']}   <- open this")
            out.append(f"    theme       {s['theme']}")
        if s["proxy_url"]:
            out.append(f"    proxy       {s['proxy_url']}")
            out.append(
                f"    public buckets  {'served anonymously' if s['public_sharing'] else 'OFF (--no-public)'}"
            )
        if s["openbao"]:
            out.append(f"    openbao     {s['openbao']}")
        out += [
            "",
            f"    log in as   {s['login']['username']}"
            + (
                "   with your directory password (LDAP)"
                if self.ldap
                else f"   password: {s['login']['password']}"
            ),
            f"    group       {s['login']['required_group']}  (required_group)",
        ]
        if s["service_credential"]:
            out += [
                "",
                f"    web UI key  {s['service_credential']['access_key']}"
                f" / {s['service_credential']['secret_key']}",
                f"    your S3 key {s['own_key']['access_key']}"
                f" / {s['own_key']['secret_key']}",
            ]
        if self.webui_proc is not None and not self.frontend_is_built:
            out += [
                "",
                "    The frontend is not built, so every page of the web UI answers with a",
                "    note saying so. Run `pixi run webui-build` and start this again.",
            ]
        out += [
            "",
            f"    s32p        s32p --config {self.client_config} buckets",
            f"    web UI env  {self.webui_env}",
            f"    logs        {self.root}",
            "",
            "  Ctrl-C to stop.",
            "",
        ]
        return "\n".join(out)

    # ----------------------------------------------------------------- stop

    def stop(self) -> None:
        """Stop everything that started, newest first, whatever fails."""
        for name, part in (
            ("webui", self.webui_proc),
            ("admind", self.admind),
            ("directory search", self.search),
            ("proxy", self.proxy),
            ("openbao", self.bao),
        ):
            if part is None:
                continue
            try:
                part.stop()
            except Exception as e:  # noqa: BLE001 — one failure must not strand the rest
                print(f"stopping {name} failed: {e}", file=sys.stderr)

    def __enter__(self) -> Stack:
        self.start()
        return self

    def __exit__(self, *exc) -> None:
        self.stop()


def theme_dir_from(args, env: dict[str, str]) -> Path | None:
    """The site theme to develop against: the flag, then the environment, then
    `dev-stack.env` — and nothing, which serves the built-in theme.

    Checked here rather than at first page load, because a path with a typo in
    it would otherwise look exactly like a site whose theme changes nothing.
    """
    named = (
        args.theme_dir
        or os.environ.get("S32P_DEV_THEME_DIR")
        or env.get("S32P_DEV_THEME_DIR")
    )
    if not named:
        return None
    theme = Path(named).expanduser()
    if not theme.is_dir():
        raise StackError(f"the theme directory {theme} does not exist")
    return theme


def webui_port_from(args, env: dict[str, str]) -> int | None:
    """The port the portal listens on: the flag, then the environment, then
    `dev-stack.env` — and nothing, which takes a free one."""
    named = (
        args.webui_port
        or os.environ.get("S32P_DEV_WEBUI_PORT")
        or env.get("S32P_DEV_WEBUI_PORT")
    )
    if named is None:
        return None
    try:
        port = int(named)
    except (TypeError, ValueError):
        raise StackError(f"the web UI port is not a number: {named!r}")
    if not 0 < port < 65536:
        raise StackError(f"the web UI port must be 1-65535, not {port}")
    return port


def default_root() -> Path:
    """Short, and outside the repository: the proxy's worker sockets live
    under it, and a Unix socket path is bounded (108 bytes) — a stack under a
    checkout in a home directory can exceed it."""
    return Path(f"/tmp/s32p-dev-{pwd.getpwuid(os.getuid()).pw_name}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="stack",
        description="Run s32p locally: OpenBao, the proxy and s32p-admind, with a "
        "directory that has something in it.",
    )
    parser.add_argument("--level", choices=LEVELS, default="full", help="how much to run")
    parser.add_argument("--dir", type=Path, default=None, help="where it lives")
    parser.add_argument(
        "--env-file",
        type=Path,
        default=Path(__file__).resolve().parents[2] / ENV_FILE,
        help=f"site LDAP details, if any (default: <repo>/{ENV_FILE})",
    )
    parser.add_argument(
        "--theme-dir",
        type=Path,
        default=None,
        help="a site theme to serve (default: S32P_DEV_THEME_DIR, else the built-in one)",
    )
    parser.add_argument(
        "--no-webui",
        action="store_true",
        help="do not start the portal, only the services behind it",
    )
    parser.add_argument(
        "--no-public",
        action="store_true",
        help="disable anonymous public bucket sharing (the generated proxy config "
        "sets public_sharing.enabled: false; default: enabled)",
    )
    parser.add_argument(
        "--required-group",
        default=None,
        help="the group a login must be in (default: your primary group)",
    )
    parser.add_argument(
        "--webui-port",
        type=int,
        default=None,
        metavar="PORT",
        help="the port the portal listens on (default: S32P_DEV_WEBUI_PORT, "
        "else a free one)",
    )
    args = parser.parse_args(argv)

    try:
        env = read_env_file(args.env_file)
        stack = Stack(
            root=args.dir or default_root(),
            level=args.level,
            ldap=ldap_from_env(env),
            webui=not args.no_webui,
            public_sharing=not args.no_public,
            webui_port=webui_port_from(args, env),
            theme_dir=theme_dir_from(args, env),
            required_group=args.required_group
            or os.environ.get("S32P_DEV_REQUIRED_GROUP")
            or env.get("S32P_DEV_REQUIRED_GROUP"),
        )
    except StackError as e:
        print(f"stack: {e}", file=sys.stderr)
        return 2

    try:
        stack.start()
    except StackError as e:
        print(f"stack: {e}", file=sys.stderr)
        return 2
    except Exception:
        stack.stop()
        raise

    print(stack.describe(), flush=True)

    stopping = False

    def on_signal(_signum, _frame):
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGINT, on_signal)
    signal.signal(signal.SIGTERM, on_signal)
    try:
        while not stopping:
            signal.pause()
    finally:
        print("stopping…", flush=True)
        stack.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

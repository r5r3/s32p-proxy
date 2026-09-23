"""`s32p_test.stack`: the local system somebody develops against.

It is here rather than only in a `pixi run stack` script for one reason — a
harness nothing exercises is a harness that is broken the next time it is
needed, and it is needed exactly when something else already is. So the suite
starts it the way a person does and asks it the questions the web UI will:
can I log in, and is there anything to show.

Two levels, because they cost differently: `login` needs no OpenBao at all and
is what web UI phase 1 runs against; `directory` seeds a real directory. The
proxy (`full`) is left to the tests that are about the proxy — it needs
io_uring and it is the one part of the stack the rest of this suite already
covers from every angle.
"""

from __future__ import annotations

import json

import pytest
import requests

from s32p_test.admind import send_signed
from s32p_test.stack import Stack, StackError, _bao_binary, ldap_from_env, read_env_file


def _login(stack: Stack) -> tuple[str, str]:
    r = requests.post(
        f"{stack.admind.base_url}/v1/auth/login",
        json={"username": stack.me.pw_name, "password": stack.password},
        verify=str(stack.ca),
        timeout=30,
    )
    assert r.status_code == 200, r.text
    return r.json()["access_key"], r.json()["secret_key"]


def test_the_login_level_runs_admind_and_nothing_else(tmp_path):
    """Web UI phase 1 is a login form and two pages behind it. That must not
    need a key-value store to be running."""
    with Stack(root=tmp_path / "stack", level="login") as stack:
        assert stack.bao is None and stack.proxy is None
        key, secret = _login(stack)

        # The token is a portal token, and it works: an authenticated caller
        # gets `not_found` from a route that does not exist, anyone else
        # `invalid_credentials` (see test_admind_login).
        answer = send_signed(
            stack.admind, stack.ca, "GET", "/v1/nothing", access_key=key, secret_key=secret
        )
        assert answer.status_code == 404, answer.text

        # And what it wrote down is what a client needs to reach it.
        summary = json.loads(stack.summary_path.read_text())
        assert summary["admin_url"] == stack.admind.base_url
        assert summary["login"]["password"] == stack.password
        assert summary["openbao"] is None
        assert "S32P_ADMIN_URL=" in stack.webui_env.read_text()

        # …and the portal is up beside it, which is the thing somebody opens.
        assert summary["webui_url"] == stack.webui_proc.base_url
        page = requests.get(summary["webui_url"], verify=str(stack.ca), timeout=30)
        assert page.headers["content-type"].startswith("text/html")


def test_the_services_can_be_run_without_the_portal(tmp_path):
    """`--no-webui`, for a run that only wants what is behind it."""
    with Stack(root=tmp_path / "stack", level="login", webui=False) as stack:
        assert stack.webui_proc is None
        assert json.loads(stack.summary_path.read_text())["webui_url"] is None
        assert "web UI      " not in stack.describe()


@pytest.mark.requires_openbao
def test_the_directory_level_has_something_on_every_page(tmp_path):
    """Every page of the web UI reads one route (design §7.0). Each of them
    should answer with something, or a page that is merely empty looks exactly
    like a page that is broken."""
    try:
        _bao_binary()
    except StackError as why:
        pytest.skip(str(why))
    with Stack(root=tmp_path / "stack", level="directory") as stack:
        key, secret = _login(stack)

        def get(path: str) -> dict:
            answer = send_signed(
                stack.admind, stack.ca, "GET", path, access_key=key, secret_key=secret
            )
            assert answer.status_code == 200, f"{path}: {answer.text}"
            return answer.json()

        buckets = get("/v1/buckets")["buckets"]
        by_name = {b["name"]: b for b in buckets}
        assert {"data", "scratch", "from-a-colleague"} <= set(by_name)
        assert by_name["data"]["owned"] and by_name["data"]["access"] == "read_write"
        assert not by_name["from-a-colleague"]["owned"]

        # A name two buckets want: yours keeps it, theirs is shown as hidden.
        conflicts = get("/v1/conflicts")["conflicts"]
        assert [(c["name"], c["kept_by"]) for c in conflicts] == [("data", "bkt-data")]

        # The profile page: your own key, and *not* the web UI backend's
        # service credential, which is nobody's to manage (companion §10.1).
        keys = get("/v1/credentials/self")["keys"]
        assert [k["access_key"] for k in keys] == [stack.own_key[0]]

        # A place to register from, one an operator put there for everybody,
        # and — where the host gives the runner a second group — one that is
        # theirs through it. Three roots, three answers to "why is this mine",
        # which is what the page has to render (web UI design §12 Q3).
        roots = get("/v1/browse")["roots"]
        expected = [
            ("dev-browse", "browse_register", {"kind": "you"}),
            ("dev-shared", "browse", {"kind": "everyone"}),
        ]
        if stack.browse_group is not None:
            # Sorted by name, so it comes between the two above.
            expected.insert(
                1,
                (
                    "dev-group",
                    "browse_register",
                    {"kind": "group", "name": stack.browse_group},
                ),
            )
        assert [(r["name"], r["grant"], r["via"]) for r in roots] == expected


def test_a_half_written_env_file_is_an_error_not_a_quiet_fallback(tmp_path):
    """Starting with the static provider because the LDAP details were
    incomplete would hand out a password this harness made up while somebody
    believed they were testing their directory."""
    env = tmp_path / "dev-stack.env"
    env.write_text("# a site\nS32P_DEV_LDAP_URL=ldaps://ldap.example.org\n")
    with pytest.raises(StackError, match="USER_DN_TEMPLATES"):
        ldap_from_env(read_env_file(env))

    env.write_text(
        "S32P_DEV_LDAP_URL=ldaps://ldap.example.org\n"
        'S32P_DEV_LDAP_USER_DN_TEMPLATES="uid={username},ou=a,dc=x;uid={username},ou=b,dc=x"\n'
        "S32P_DEV_LDAP_CA_FILE=/etc/pki/ca.pem\n"
    )
    ldap = ldap_from_env(read_env_file(env))
    assert ldap is not None
    assert ldap.user_dn_templates == (
        "uid={username},ou=a,dc=x",
        "uid={username},ou=b,dc=x",
    )
    assert ldap.config()["ca_file"] == "/etc/pki/ca.pem"
    # Left out unless it is not the default, so a file that says nothing about
    # it gets `admind`'s own answer.
    assert "verify_uid_attribute" not in ldap.config()


def test_a_directory_that_is_not_ours_is_left_alone(tmp_path):
    """`--dir` is a path somebody typed."""
    theirs = tmp_path / "not-ours"
    theirs.mkdir()
    (theirs / "thesis.tex").write_text("years of work\n")
    with pytest.raises(StackError, match="not empty"):
        Stack(root=theirs, level="login").prepare_root()
    assert (theirs / "thesis.tex").exists()

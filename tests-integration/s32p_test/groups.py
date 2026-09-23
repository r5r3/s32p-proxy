"""A group of the running user's, for a test that needs a real one.

Everything in this system resolves a group through the OS, so a test about
groups has to use one the runner is actually in — there is nothing to fake
against.

**Do not reach for `grp.getgrall()` here.** It enumerates the group database,
and a host joined to a directory service commonly runs `sssd` with
`enumerate = false`, where it answers with nothing at all while the user is in
three dozen groups. `os.getgroups()` asks the question the kernel already has
an answer to, and it is the same list NSS gives `s32p-admind`. (This is the
same property that makes a group *search* need LDAP rather than NSS — companion
§15 Q8b.)
"""

from __future__ import annotations

import grp
import os
import re

#: What `s32p-ctl` and `s32p-admind` accept as a group name. A host can hold
#: names outside it — `domain users`, with a space — and those are refused
#: wherever this system takes one, so a test must not pick one.
NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}\Z")


def other_group(login_group: str) -> str | None:
    """A group the runner is in that is **not** `login_group`, or `None`.

    The exclusion is the point wherever a grant to the login group means
    something else: every account that can sign in is in that group, so a grant
    to it is a grant to everybody.
    """
    for gid in os.getgroups():
        try:
            name = grp.getgrgid(gid).gr_name
        except KeyError:
            continue  # a gid with no name is nothing a grant can be written to
        if name != login_group and NAME.fullmatch(name):
            return name
    return None


def real_groups() -> tuple[str, ...]:
    """Every group the runner is in that this system could take a share to.

    Names outside the charset — `domain users`, with a space — are left out:
    nothing here would accept one, so offering it is offering a refusal.
    """
    names = []
    for gid in os.getgroups():
        try:
            name = grp.getgrgid(gid).gr_name
        except KeyError:
            continue
        if NAME.fullmatch(name) and name not in names:
            names.append(name)
    return tuple(names)

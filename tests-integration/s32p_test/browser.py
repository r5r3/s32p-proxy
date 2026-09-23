"""The browser the portal tests drive: the one already on this machine.

Playwright normally downloads its own browsers into a cache of its own, which
is the one thing this suite does not do — every other tool it drives
(`awscli`, `rclone`, `restic`, `mountpoint-s3`) is pinned in `pixi.toml` and
comes from the environment pixi solves. So the browser is the system's
instead, found here and handed to Playwright as `executable_path`.

**Chromium family only, and that is a Playwright rule rather than a choice
made here.** Playwright drives Firefox and WebKit through patched builds of
its own (Firefox needs its Juggler protocol), so a system Firefox cannot be
used at all; a system Chromium can, because Chromium's debugging protocol is
the one Playwright already speaks. Selenium would drive both — at the cost of
`chromedriver`/`geckodriver`, which are themselves not packaged here.

That is enough for what these tests are: a check that *our* pages work, not a
compatibility matrix. Where they find no browser they skip, the way the Lustre
and OpenBao tests skip without what they need.
"""

from __future__ import annotations

import os
import shutil

#: Names a Chromium build goes by, most specific first. `chromium-browser` is
#: the RHEL/Debian name, `chromium` the one most other distributions use, and
#: the Chrome ones are here because a machine with Chrome and no Chromium can
#: still run these — Playwright drives any build of the family.
CANDIDATES = (
    "chromium-browser",
    "chromium",
    "google-chrome-stable",
    "google-chrome",
    "chrome",
    "microsoft-edge",
)

#: An explicit choice, for a machine where the search finds the wrong one — or
#: finds nothing and Playwright's own download is what somebody wants:
#: `S32P_BROWSER=~/.cache/ms-playwright/chromium-*/chrome-linux/chrome`.
ENV_VAR = "S32P_BROWSER"


def system_chromium() -> str | None:
    """The path to a Chromium-family browser, or `None` if there is none.

    `S32P_BROWSER` wins, and is taken as given: a path somebody typed is a
    deliberate one, and silently falling back to another browser would make a
    misspelling look like a passing test against the wrong thing.
    """
    chosen = os.environ.get(ENV_VAR)
    if chosen:
        found = shutil.which(os.path.expanduser(chosen))
        return found if found else None
    for name in CANDIDATES:
        found = shutil.which(name)
        if found:
            return found
    return None


def launch_arguments() -> list[str]:
    """Flags Chromium needs to start here, and nothing else.

    Only one so far: as root — which `--mode=multi-uid` runs as — Chromium
    refuses to start its setuid sandbox and exits. Nobody else gets the flag,
    because the sandbox is worth keeping wherever it works.
    """
    return ["--no-sandbox"] if os.geteuid() == 0 else []

"""The portal, driven the way somebody actually uses it.

`test_webui.py` checks the portal over HTTP: the cookies, the CSRF token, the
headers of §8, the relay to `admind`. All of that is the half of the product
that exists before a browser has run anything. What it cannot reach is the
other half — whether a page is *rendered*, and, harder, whether it is *still*
rendered when it should not be.

The bug that prompted this file was exactly that shape. Signing out from the
key list left the key list on screen: the session was checked by each page as
it loaded, and a page already mounted never asked again. Every HTTP test
passed, because nothing was wrong with the HTTP. The fix moved the question
into the shell (`App.svelte`), and the only way to hold it there is to run it.

So these are few and they are all about that seam: what is on the screen after
an act, and what is no longer on it. They are not a rendering test and not a
browser-compatibility matrix — one Chromium, the one already installed (see
`s32p_test.browser`), and they skip where there is none.
"""

from __future__ import annotations

import json
import re

import pytest
from playwright.sync_api import Page, expect

from s32p_test.directory import Bucket, Grant
from s32p_test.stack import Stack

#: A machine running the whole suite is a busy one, and the default five
#: seconds is a flake waiting for a slow first paint. Nothing here waits this
#: long when it passes.
expect.set_options(timeout=15_000)

pytestmark = pytest.mark.requires_browser

#: Records every `h1` this document has ever held, so a test can ask what was
#: on the screen rather than only what is still on it. Installed before the
#: navigation, because the frame worth asking about is the first one.
#:
#: It observes `document` and not `document.documentElement`: this runs before
#: the parser has made an `<html>`, so the latter is still `null` and the
#: observer would throw where nothing is watching for it.
WATCH_HEADINGS = """
window.__headings = [];
const seen = () => {
  for (const h of document.querySelectorAll('h1')) {
    const text = h.textContent.trim();
    if (text && !window.__headings.includes(text)) window.__headings.push(text);
  }
};
new MutationObserver(seen).observe(document, { childList: true, subtree: true });
"""


@pytest.fixture(scope="module")
def portal(tmp_path_factory):
    """The portal with no directory behind it — the `login` level.

    Enough for everything this file asks: the login, the shell, and which page
    is on the screen. A page whose data needs a directory says so and still
    renders, which is itself the state a test of the shell wants.
    """
    with Stack(
        root=tmp_path_factory.mktemp("portal-browser") / "stack", level="login"
    ) as stack:
        if not stack.frontend_is_built:
            pytest.skip(
                "the portal is serving no SPA: build the frontend and rebuild the binary "
                "(`pixi run webui-build` at the repo root, then the suite's `build` task)"
            )
        yield stack


@pytest.fixture(scope="module")
def stocked(tmp_path_factory):
    """The portal over a real directory, which is what issuing a key needs."""
    root = tmp_path_factory.mktemp("portal-browser-keys") / "stack"
    # Every test here signs in as the same person within seconds; the
    # per-uid rate is not what they are about.
    with Stack(
        root=root,
        level="directory",
        admind_auth={"rate_limit": {"per_uid": {"per_minute": 1200}}},
    ) as stack:
        if not stack.frontend_is_built:
            pytest.skip("the portal is serving no SPA; see the `portal` fixture")
        yield stack


def offerable(stack: Stack) -> str:
    """A name the dev stack's share dialog will really offer.

    Only a real group of the runner's: the list shows what a share would be
    accepted for, and everybody in the stack's fake directory is invented.
    """
    if stack.browse_group is None:
        pytest.skip("the runner is in no group besides the login group")
    return stack.browse_group


def at(stack: Stack, path: str = "/") -> str:
    assert stack.webui_proc is not None
    return stack.webui_proc.base_url + path


def sign_in(page: Page, stack: Stack) -> None:
    """Through the form, as somebody arriving at the address would."""
    page.goto(at(stack))
    expect(page.get_by_role("heading", name="Sign in")).to_be_visible()
    page.fill("#username", stack.me.pw_name)
    page.fill("#password", stack.password)
    page.get_by_role("button", name="Sign in").click()
    expect(page.get_by_role("heading", name="Your buckets")).to_be_visible()


def test_the_form_signs_somebody_in_and_the_way_out_returns_to_it(
    page: Page, portal: Stack
):
    """The round trip, and the nav that only exists between the two."""
    sign_in(page, portal)
    # The header says who this is, which is the one place the portal does.
    expect(page.get_by_text(portal.me.pw_name, exact=True)).to_be_visible()

    page.get_by_role("button", name="Sign out").click()

    expect(page.get_by_role("heading", name="Sign in")).to_be_visible()
    expect(page.get_by_role("button", name="Sign out")).to_have_count(0)
    # And the password was never left in the field for the next person.
    expect(page.locator("#password")).to_have_value("")


def test_signing_out_takes_the_page_behind_the_login_off_the_screen(
    page: Page, portal: Stack
):
    """The reported bug, as a test.

    Signing out from `/profile` used to leave the key list on screen, showing
    what it had loaded while there was still a session. The shell asks the
    question now, so the page goes with the session.
    """
    sign_in(page, portal)
    page.get_by_role("link", name="Your keys").click()
    expect(page).to_have_url(at(portal, "/profile"))
    expect(page.get_by_role("heading", name="Your access keys")).to_be_visible()

    page.get_by_role("button", name="Sign out").click()

    expect(page.get_by_role("heading", name="Your access keys")).to_have_count(0)
    expect(page.get_by_role("heading", name="Sign in")).to_be_visible()
    expect(page).to_have_url(at(portal, "/"))


def test_a_bookmarked_page_is_not_shown_to_a_browser_with_no_session(
    page: Page, portal: Stack
):
    """The same guard from the other side: an address typed or bookmarked."""
    page.goto(at(portal, "/"))
    expect(page.get_by_role("heading", name="Sign in")).to_be_visible()

    # Every heading this document ever holds, not only the one left at the
    # end: the guarded page must not appear even for the frame between the
    # load and the redirect, which is what the shell renders nothing for.
    page.add_init_script(WATCH_HEADINGS)
    page.goto(at(portal, "/profile"))

    expect(page.get_by_role("heading", name="Sign in")).to_be_visible()
    expect(page.get_by_role("heading", name="Your access keys")).to_have_count(0)
    expect(page).to_have_url(at(portal, "/"))

    # Asked of this document, before the navigation below leaves it: `window`
    # goes with it, and the answer would be the next page's.
    assert "Your access keys" not in page.evaluate("window.__headings")

    # `replace`, not `push`: the back button leads to where this browser was
    # before, never back to the address it was just turned away from.
    page.go_back()
    expect(page).not_to_have_url(at(portal, "/profile"))


@pytest.mark.requires_openbao
def test_a_browse_root_says_why_it_is_yours(page: Page, stocked: Stack):
    """§12 Q3: a root carries a reason, and the page says it in words.

    The roots alone need no proxy, so this renders at the `directory` level —
    which is also why the tree below them is not opened here.
    """
    sign_in(page, stocked)
    page.get_by_role("link", name="Browse").click()
    expect(page.get_by_role("heading", name="Browse and register")).to_be_visible()

    # The dev stack has one of each, and each names the audience — which is the
    # only thing the line is for. "Yours" alone would be true of every row on
    # the page.
    expect(page.get_by_text("available to you alone")).to_be_visible()
    expect(page.get_by_text("available to everyone")).to_be_visible()
    # The everyone-root is a grant to the login group underneath, and the page
    # must **not** say so: every account that can sign in is in that group, so
    # naming it would explain nothing.
    expect(
        page.get_by_text(f"available to the group {stocked.required_group}")
    ).to_have_count(0)

    # A group that is not everybody's *is* worth naming, and is the third root
    # wherever the host gives this account a second group.
    if stocked.browse_group is not None:
        expect(
            page.get_by_text(f"available to the group {stocked.browse_group}")
        ).to_be_visible()


@pytest.mark.requires_openbao
def test_the_recipient_list_opens_whenever_there_is_something_to_offer(
    page: Page, stocked: Stack
):
    """The bug that cost the `<datalist>` its job.

    Typing `user:ada` empties the list five times on the way — `use` and `user`
    match nobody, and `user:`, `user:a`, `user:ad` are below the minimum once
    the prefix is stripped. A datalist popup that has closed cannot be reopened
    from script, so the suggestion that finally arrived was in the document and
    invisible. This list opens whenever it has something, which is the whole
    reason it is ours.
    """
    group = offerable(stocked)
    sign_in(page, stocked)
    page.get_by_role("link", name="data", exact=True).first.click()
    page.get_by_role("button", name="Share with somebody").click()

    field = page.locator("#share-to")
    listbox = page.locator("#share-to-listbox")
    field.click()
    # The shape that broke the datalist: a kind prefix, typed a character at a
    # time. `gro`, `grou` and `group` are searches that match nobody, and
    # `group:`, `group:x`, `group:xx` are below the minimum once the prefix is
    # stripped — so the list is empty most of the way and full at the end.
    field.type(f"group:{group[:3]}", delay=120)

    expect(listbox).to_be_visible()
    expect(field).to_have_attribute("aria-expanded", "true")
    expect(listbox.get_by_role("option", name=f"group:{group}")).to_be_visible()

    # The highlight is announced, and the text does not move under the caret
    # while it travels.
    first = listbox.get_by_role("option").first.locator(".name").inner_text()
    field.press("ArrowDown")
    expect(field).to_have_attribute("aria-activedescendant", "share-to-option-0")
    expect(field).to_have_value(f"group:{group[:3]}", timeout=1000)

    # Enter takes the highlighted one — whichever the directory sorted first,
    # not whichever this test was thinking of.
    field.press("Enter")
    expect(field).to_have_value(first)
    expect(listbox).to_have_count(0)


@pytest.mark.requires_openbao
def test_escape_closes_the_list_and_not_the_share_dialog(page: Page, stocked: Stack):
    """The field lives inside a `<dialog>`, whose own Escape would throw away
    everything somebody had filled in. Closing the list is what was meant."""
    typed = offerable(stocked)[:3]
    sign_in(page, stocked)
    page.get_by_role("link", name="data", exact=True).first.click()
    page.get_by_role("button", name="Share with somebody").click()

    field = page.locator("#share-to")
    field.click()
    field.type(typed, delay=60)
    expect(page.locator("#share-to-listbox")).to_be_visible()

    field.press("Escape")
    expect(page.locator("#share-to-listbox")).to_have_count(0)
    expect(page.get_by_role("dialog")).to_be_visible()
    # And nothing somebody typed was thrown away with it.
    expect(field).to_have_value(typed)


@pytest.mark.requires_openbao
def test_the_share_dialog_says_a_name_is_nobody_before_the_password(
    page: Page, stocked: Stack
):
    """The check runs as the field is typed into; its refusal waits for the
    field to be left.

    It used to be discarded — every failure became "no answer", and the hint
    fell through to advice about the *other* field. So somebody could type a
    colleague's name wrong, see nothing, enter their password, and only then be
    told. The field is still free text: the directory search has its own
    `base_dn` and the OS is what decides who exists (§4.2), so a name nobody
    suggested can still be the right one.
    """
    nobody = page.get_by_text("That is not someone this bucket can be shared with")
    sign_in(page, stocked)
    page.get_by_role("link", name="data", exact=True).first.click()
    page.get_by_role("button", name="Share with somebody").click()

    # Nobody. The dev stack's directory suggests this name and the OS has never
    # heard of it, which is the whole point: a suggestion is not authority.
    page.fill("#share-to", "ada.lovelace")

    # **Not while they are still in the field.** Every half-typed name is
    # nobody, so a message at every pause would be noise during the one
    # activity it is about. `fill` leaves the value there without leaving the
    # field, which is the state somebody typing is in.
    page.wait_for_timeout(900)
    expect(nobody).to_have_count(0)

    # Leaving it is what says "this is what I meant".
    page.locator("#share-as").click()
    expect(nobody).to_be_visible()

    # And editing it again goes quiet: the refusal was about what was there.
    page.locator("#share-to").click()
    page.keyboard.type("x")
    expect(nobody).to_have_count(0)

    # A group this account is really in: nothing to refuse, even once left.
    if stocked.browse_group is not None:
        page.fill("#share-to", f"group:{stocked.browse_group}")
        page.locator("#share-as").click()
        expect(nobody).to_have_count(0)
        expect(page.get_by_text("Start typing and pick from the list.")).to_be_visible()


@pytest.mark.requires_openbao
def test_the_publish_checkbox_gives_a_bare_prefix_name(page: Page, stocked: Stack):
    """The "random prefix only" checkbox must reach the service as
    `suffix: ""` (§17.2). It once was dropped on the way, so the bucket's own
    name was appended as the suffix anyway — the checkbox did nothing."""
    sign_in(page, stocked)
    page.get_by_role("link", name="data", exact=True).first.click()
    expect(page.get_by_role("heading", name="Public access")).to_be_visible()
    page.get_by_role("button", name="Make it public").click()

    prompt = page.get_by_role("dialog")
    prompt.get_by_role(
        "checkbox", name="Use only the random prefix, no readable tail"
    ).check()
    # Checked, the suffix field is out of the way.
    expect(prompt.get_by_label("Public name ends with")).to_be_disabled()
    prompt.get_by_label("Password").fill(stocked.password)
    prompt.get_by_role("button", name="Continue").click()

    # The published address is the bare 12-char prefix — no dash, no "data".
    # Shown either as the full URL ending in "/" (with a public endpoint) or as
    # "<name>/<key>" (without one); the public name is the last segment.
    address = page.locator("#public-access code").first
    expect(address).to_be_visible()
    shown = address.text_content().strip()
    bare = re.search(r"([^/]+)/(?:<key>)?$", shown).group(1)
    assert re.fullmatch(r"[a-z0-9]{12}", bare), f"not a bare prefix: {shown!r}"

    # Unchecking the box on the bucket page renames at once — no separate save
    # button to miss: the empty suffix means the bucket's own name, so the same
    # prefix gains "-data" back. It breaks the old address, so it asks first,
    # and a no puts the box back.
    box = page.get_by_role("checkbox", name="Use only the random prefix, no readable tail")
    box.uncheck()
    page.get_by_role("dialog").get_by_role("button", name="Cancel").click()
    expect(page.get_by_role("dialog")).to_have_count(0)
    expect(box).to_be_checked()
    expect(address).to_contain_text(f"{bare}/")

    box.uncheck()
    confirm = page.get_by_role("dialog")
    expect(confirm).to_contain_text(f"{bare}-data/")
    confirm.get_by_role("button", name="Change address", exact=True).click()
    expect(page.get_by_role("dialog")).to_have_count(0)
    expect(address).to_contain_text(f"{bare}-data/")
    # The field shows the suffix as it now stands.
    expect(page.get_by_label("Public name ends with")).to_have_value("data")

    # The publish took the password, so for a few minutes it stands in for the
    # next one (design note 2026-12-09): the header says so, and letting
    # anyone list the names — more reach — asks for a yes without a field.
    expect(page.get_by_text("Confirmed ·")).to_be_visible()
    listing = page.get_by_role("checkbox", name="Let anyone list the object names")
    listing.click()
    asked = page.get_by_role("dialog")
    expect(asked.get_by_text("You entered your password a moment ago")).to_be_visible()
    expect(asked.get_by_label("Password")).to_have_count(0)
    asked.get_by_role("button", name="Continue").click()
    expect(page.get_by_role("dialog")).to_have_count(0)
    expect(listing).to_be_checked()

    # Off again narrows: no prompt at all.
    listing.uncheck()
    expect(page.get_by_role("dialog")).to_have_count(0)
    expect(page.get_by_text("Only the direct address of a known object works.")).to_be_visible()

    # Locked from the header, the password is asked for again; a cancel
    # leaves the box off.
    page.get_by_role("button", name="Lock").click()
    expect(page.get_by_text("Confirmed ·")).to_have_count(0)
    listing.click()
    asked = page.get_by_role("dialog")
    expect(asked.get_by_label("Password")).to_be_visible()
    asked.get_by_role("button", name="Cancel").click()
    expect(page.get_by_role("dialog")).to_have_count(0)
    expect(listing).not_to_be_checked()

    # Leave the fixture as it was.
    page.get_by_role("button", name="Make it private again…").click()
    page.get_by_role("dialog").get_by_role(
        "button", name="Make it private", exact=True
    ).click()
    expect(page.get_by_text("This bucket is private")).to_be_visible()


def test_a_key_is_created_through_the_pages_and_its_secret_shown_once(
    page: Page, stocked: Stack
):
    """§7.4 end to end: the password prompt, the one view a secret appears in,
    the acknowledgement, and the address that shows a sentence afterwards
    rather than the secret again."""
    sign_in(page, stocked)
    page.get_by_role("link", name="Your keys").click()
    expect(page.get_by_role("heading", name="Your access keys")).to_be_visible()

    page.get_by_role("button", name="Create another key").click()
    prompt = page.get_by_role("dialog")
    prompt.get_by_label("Name ending (optional)").fill("browser")
    prompt.get_by_label("Password").fill(stocked.password)
    prompt.get_by_role("button", name="Continue").click()

    name = f"{stocked.me.pw_name}-browser"
    expect(page.get_by_role("heading", name="Your new access key")).to_be_visible()
    expect(page).to_have_url(at(stocked, f"/keys/{name}/secret"))

    # The secret is on the page as real text, and it is the one thing the
    # address does not carry: the access key ID is not a secret, so a pasted
    # URL gives nothing away (§7.4).
    secret = (
        page.locator(".block", has_text="Secret access key")
        .locator("code")
        .inner_text()
    )
    assert secret.strip(), "the view exists to show one"
    assert secret not in page.url

    # The MinIO client's snippet is a whole file of its own, with this key in it.
    page.get_by_text("Ready to paste into a client").click()
    minio = page.locator(".block", has_text="~/.mcli/config.json").locator("code")
    expect(minio).to_be_visible()
    alias = json.loads(minio.inner_text())["aliases"]["s32p"]
    assert (alias["accessKey"], alias["secretKey"]) == (name, secret.strip())

    page.get_by_role("button", name="I have saved this").click()
    expect(page.get_by_role("heading", name="Your buckets")).to_be_visible()

    # Shown once: the same address, reloaded, says what happened.
    page.goto(at(stocked, f"/keys/{name}/secret"))
    expect(page.get_by_role("heading", name="That secret is gone")).to_be_visible()
    assert secret not in page.content()

    # And the key it issued is a key this person holds.
    page.goto(at(stocked, "/profile"))
    expect(page.get_by_role("heading", name=name)).to_be_visible()


def test_an_address_the_operators_assigned_offers_only_a_random_one_instead(
    page: Page, stocked: Stack
):
    """A name from `s32p-ctl bucket publish --name` (design note 2026-12-09)
    has no suffix to edit. The page says the address is guessable, offers no
    suffix form, and its one address change is a random name in its place —
    which then ends in the assigned name and is the owner's to edit."""
    path = stocked.root / "buckets" / "browser-assigned"
    path.mkdir(parents=True, exist_ok=True)
    stocked.directory.add_bucket(
        Bucket(
            name="browser-assigned",
            data_path=path,
            grants=(Grant("uid", str(stocked.me.pw_uid), "read_write"),),
            bucket_id="bkt-browser-assigned",
            owner_uid=stocked.me.pw_uid,
        )
    )
    stocked.directory.publish("bkt-browser-assigned", "open-climate", by="ops")

    sign_in(page, stocked)
    page.goto(at(stocked, "/buckets/bkt-browser-assigned"))
    expect(page.get_by_role("heading", name="Public access")).to_be_visible()
    address = page.locator("#public-access code").first
    expect(address).to_contain_text("open-climate/")
    expect(page.get_by_text("Your site's operators assigned this address")).to_be_visible()
    expect(page.get_by_label("Public name ends with")).to_have_count(0)
    expect(page.get_by_role("button", name="Rotate the prefix…")).to_have_count(0)

    page.get_by_role("button", name="Use a random address…").click()
    confirm = page.get_by_role("dialog")
    expect(confirm.get_by_text("Only your site's operators can give it back")).to_be_visible()
    confirm.get_by_role("button", name="Use a random address", exact=True).click()
    expect(page.get_by_role("dialog")).to_have_count(0)

    expect(address).to_have_text(re.compile(r"[a-z0-9]{12}-open-climate/(?:<key>)?\s*$"))
    expect(page.get_by_text("Your site's operators assigned this address")).to_have_count(0)
    expect(page.get_by_label("Public name ends with")).to_have_value("open-climate")

    page.get_by_role("button", name="Make it private again…").click()
    page.get_by_role("dialog").get_by_role(
        "button", name="Make it private", exact=True
    ).click()
    expect(page.get_by_text("This bucket is private")).to_be_visible()


def test_a_bucket_is_unregistered_through_the_pages_and_says_what_stayed(
    page: Page, stocked: Stack
):
    """The one act on the bucket page that another click cannot undo.

    What is checked here is the screen *after* it. The entry leaves the store
    the moment the list reloads, so without a branch of its own the page falls
    through to *No such bucket* — a 404 shown to the person who has just
    removed it, in place of the two things they are owed: that the files are
    still there, and when S3 stops answering.

    On a bucket of its own, because there is no way back: registering it again
    needs a proxy to prove the directory is theirs, and this stack runs none.
    """
    path = stocked.root / "buckets" / "browser-leaving"
    path.mkdir(parents=True, exist_ok=True)
    (path / "keep.txt").write_text("still here afterwards\n")
    stocked.directory.add_bucket(
        Bucket(
            name="browser-leaving",
            data_path=path,
            grants=(Grant("uid", str(stocked.me.pw_uid), "read_write"),),
            bucket_id="bkt-browser-leaving",
            owner_uid=stocked.me.pw_uid,
        )
    )

    sign_in(page, stocked)
    page.goto(at(stocked, "/buckets/bkt-browser-leaving"))
    expect(page.get_by_role("heading", name="browser-leaving")).to_be_visible()

    page.get_by_role("button", name="Unregister", exact=True).click()
    prompt = page.get_by_role("dialog")
    # What it costs, said before the button does anything — and what it does
    # not cost, which is the whole of §12 Q4.
    expect(
        prompt.get_by_text("The directory and its contents are untouched")
    ).to_be_visible()
    # A yes, not the password: it only takes reach away (design note
    # 2026-12-09). The confirm button names the act.
    expect(prompt.get_by_label("Password")).to_have_count(0)
    prompt.get_by_role("button", name="Unregister", exact=True).click()

    expect(
        page.get_by_role("heading", name="browser-leaving is no longer a bucket")
    ).to_be_visible()
    expect(page.get_by_text("Its files are untouched")).to_be_visible()
    # The path, so nobody has to go looking for what was left behind.
    expect(page.get_by_text(str(path), exact=True)).to_be_visible()

    # And the promise is true of the disk, not only of the sentence.
    assert (path / "keep.txt").read_text() == "still here afterwards\n"
    assert path.is_dir()

    page.get_by_role("link", name="Back to your buckets").click()
    expect(page.get_by_role("heading", name="Your buckets")).to_be_visible()
    expect(page.get_by_text("browser-leaving", exact=True)).to_have_count(0)


@pytest.mark.requires_openbao
def test_a_share_is_changed_in_place_rather_than_withdrawn_and_made_again(
    page: Page, stocked: Stack
):
    """Sharing again with the same recipient replaces their grant, so changing
    a share is the share request with the recipient fixed.

    What is checked is the shape of that on the screen: the dialog opens with
    the share's own values and no recipient field to retype, the answer says
    *changed*, and the list still holds **one** share for that recipient — with
    the new access and the new name — rather than a second one beside it.
    """
    group = offerable(stocked)
    path = stocked.root / "buckets" / "browser-editing"
    path.mkdir(parents=True, exist_ok=True)
    stocked.directory.add_bucket(
        Bucket(
            name="browser-editing",
            data_path=path,
            grants=(Grant("uid", str(stocked.me.pw_uid), "read_write"),),
            bucket_id="bkt-browser-editing",
            owner_uid=stocked.me.pw_uid,
        )
    )

    sign_in(page, stocked)
    page.goto(at(stocked, "/buckets/bkt-browser-editing"))
    expect(page.get_by_role("heading", name="browser-editing")).to_be_visible()

    # Made the ordinary way first: read only, under the default name.
    page.get_by_role("button", name="Share with somebody").click()
    prompt = page.get_by_role("dialog")
    prompt.locator("#share-to").fill(f"group:{group}")
    prompt.get_by_label("Password").fill(stocked.password)
    prompt.get_by_role("button", name="Continue").click()
    expect(page.get_by_role("status").filter(has_text="Shared.")).to_be_visible()

    share = page.get_by_role("listitem").filter(
        has=page.get_by_role("heading", name=f"the group {group}")
    )
    expect(share).to_have_count(1)
    expect(share.get_by_text("Read", exact=True)).to_be_visible()

    # Changed: the dialog is about this share, with its values in it.
    share.get_by_role("button", name="Change").click()
    prompt = page.get_by_role("dialog")
    expect(
        prompt.get_by_role("heading", name=f"Change the share with the group {group}")
    ).to_be_visible()
    expect(prompt.locator("#share-to")).to_have_count(0)
    expect(prompt.get_by_label("Read", exact=True)).to_be_checked()
    expect(prompt.locator("#share-as")).not_to_have_value("")
    # The share a moment ago took the password, so it stands in for this one
    # (design note 2026-12-09): no field, a sentence saying why.
    expect(prompt.get_by_label("Password")).to_have_count(0)
    expect(prompt.get_by_text("You entered your password a moment ago")).to_be_visible()

    prompt.get_by_label("Read and write").check()
    prompt.locator("#share-as").fill("browser-edited")
    prompt.get_by_role("button", name="Continue").click()

    expect(page.get_by_role("status").filter(has_text="Changed.")).to_be_visible()
    expect(share).to_have_count(1)
    expect(share.get_by_text("Read and write", exact=True)).to_be_visible()
    expect(share.get_by_text("as browser-edited")).to_be_visible()

    # And the next new share starts empty, not with the values just changed.
    page.get_by_role("button", name="Share with somebody").click()
    expect(page.get_by_role("dialog").locator("#share-to")).to_have_value("")
    expect(page.get_by_role("dialog").locator("#share-as")).to_have_value("")


def test_the_scrollbar_has_room_reserved_whether_or_not_there_is_one(
    page: Page, stocked: Stack
):
    """Every container in the portal is centred, so the width a scrollbar takes
    is width the centring gives back on one side only: a list that grows past
    the fold moved the whole page — the sticky bar included — by half a
    scrollbar. `scrollbar-gutter: stable` reserves the room either way.

    **This asserts the declaration, not the behaviour, and that is a
    compromise.** The honest test measures the bar in a viewport that scrolls
    against one that does not — but the Chromium this suite drives has overlay
    scrollbars, so `document.documentElement.clientWidth` is the full viewport
    whether the page scrolls or not and the shift cannot be observed here at
    all. What is left worth pinning is that the property does not quietly go
    away, since the platforms where it matters are the ones nobody runs the
    tests on.
    """
    sign_in(page, stocked)
    reserved = page.evaluate(
        "() => getComputedStyle(document.documentElement).scrollbarGutter"
    )
    assert reserved == "stable", "a centred layout shifts when a scrollbar arrives"

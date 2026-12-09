// Who, if anyone, this browser is signed in as.
//
// The portal token itself never reaches the browser (design §3.1): it lives in
// `s32p-webui`'s in-process session, and the browser holds nothing but an
// opaque `HttpOnly` cookie. So this is not a token store — it is the answer to
// "is there a session, and whose", which the backend gives at `/api/session`.

import { forgetConfirmation } from "./confirmation.svelte";
import { CSRF_HEADER, csrfToken } from "./csrf";
import { forget } from "./issued.svelte";
import { forgetS3 } from "./s3.svelte";
import { forgetAll } from "./store.svelte";
import { forgetTree } from "./tree.svelte";

export type Session = { username: string } | null;

export const session = $state<{ user: Session; known: boolean }>({ user: null, known: false });

/**
 * Ask the backend who we are.
 *
 * Anything but a 200 means signed out — including the backend not being
 * reachable, which is the safe way round: showing the login form to somebody
 * who has a session costs them one click, and the reverse costs them a page
 * full of errors.
 */
export async function refresh(): Promise<void> {
  try {
    const answer = await fetch("/api/session", { credentials: "same-origin" });
    session.user = answer.ok ? ((await answer.json()) as { username: string }) : null;
  } catch {
    session.user = null;
  }
  session.known = true;
}

export async function endSession(): Promise<void> {
  try {
    await fetch("/api/logout", {
      method: "POST",
      credentials: "same-origin",
      headers: { [CSRF_HEADER]: csrfToken() },
    });
  } finally {
    session.user = null;
    // Whatever was on the screen goes with the session. A secret that has been
    // issued and not yet acknowledged is the one thing this application holds
    // in memory (§7.4), and signing out is an unambiguous act by the person it
    // belongs to — unlike a network blip, which is why that page is not behind
    // the session guard.
    forget();
    // And the two lists the session was holding (§7.0): a second person
    // signing in on the same tab must not see the first one's, even for the
    // frame before their own arrives.
    forgetAll();
    forgetTree();
    // Not the person's, but the *attempt* was theirs: a second person signing
    // in on this tab must ask again rather than inherit a failed one.
    forgetS3();
    // A recent confirmation is the session's, and ended with it at `admind`.
    forgetConfirmation();
    // And then ask, rather than assert. It costs one request and it is how the
    // page stops guessing: if the logout did not happen, the login form is not
    // what this browser should be looking at.
    await refresh();
  }
}

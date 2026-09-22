// Who, if anyone, this browser is signed in as.
//
// The portal token itself never reaches the browser (design §3.1): it lives in
// `s32p-webui`'s in-process session, and the browser holds nothing but an
// opaque `HttpOnly` cookie. So this is not a token store — it is the answer to
// "is there a session, and whose", which the backend gives at `/api/session`.

import { CSRF_HEADER, csrfToken } from "./csrf";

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
    // And then ask, rather than assert. It costs one request and it is how the
    // page stops guessing: if the logout did not happen, the login form is not
    // what this browser should be looking at.
    await refresh();
  }
}

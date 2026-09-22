// The double-submit CSRF token (design §8).
//
// The backend sets `__Host-s32p_csrf` as a readable cookie; every mutating
// request echoes it in `x-csrf-token`. A form posted from another origin can
// make the browser send the cookie, but it cannot read it, so it cannot send
// the header — which is the whole of the mechanism.
//
// The `__Host-` prefix is the other half: it is a rule the browser enforces on
// whoever sets the cookie, so no neighbouring host under the same domain can
// plant one for this origin to compare against.

import { readCookie } from "./cookies";

const COOKIE = "__Host-s32p_csrf";
export const CSRF_HEADER = "x-csrf-token";

export function csrfToken(): string {
  return readCookie(COOKIE) ?? "";
}

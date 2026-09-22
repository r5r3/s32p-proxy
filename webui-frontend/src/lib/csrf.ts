// The double-submit CSRF token (design §8).
//
// The backend sets `s32p_csrf` as a readable cookie; every mutating request
// echoes it in `x-csrf-token`. A form posted from another origin can make the
// browser send the cookie, but it cannot read it, so it cannot send the
// header — which is the whole of the mechanism.

const COOKIE = "s32p_csrf";
export const CSRF_HEADER = "x-csrf-token";

export function csrfToken(): string {
  for (const part of document.cookie.split(";")) {
    const [key, ...rest] = part.trim().split("=");
    if (key === COOKIE) return decodeURIComponent(rest.join("="));
  }
  return "";
}

// Reading a cookie, which the page does in two places: the CSRF token it has
// to echo, and the language somebody chose.
//
// It is here rather than twice because of the one thing that can go wrong:
// `decodeURIComponent` throws on a malformed escape, and both readers run
// before anything is mounted — the locale is resolved as the i18n module is
// first imported. A stray `lang=%` in a browser would otherwise be a blank
// page with no way out but clearing cookies. A value that will not decode is
// handed back as it was written; the callers both check what they get.

export function readCookie(name: string): string | null {
  for (const part of document.cookie.split(";")) {
    const [key, ...rest] = part.trim().split("=");
    if (key !== name) continue;
    const raw = rest.join("=");
    try {
      return decodeURIComponent(raw);
    } catch {
      return raw;
    }
  }
  return null;
}

// Where an issued secret lives, which is here and nowhere else (design §7.4).
//
// Not in the route, not in a query parameter, not in `sessionStorage`, not in
// a cookie: in memory, for as long as this page is the page it was issued on.
// A reload is meant to lose it — the view says so plainly rather than looking
// broken — because the alternative is a secret that outlives the one moment it
// was ever meant to be visible.

import type { IssuedKey } from "./keys";

export type Issued = { key: IssuedKey; rotated: boolean };

const held = $state<{ issued: Issued | null }>({ issued: null });

/** Keep what was just issued, until the person says they have saved it. */
export function hold(key: IssuedKey, rotated: boolean): void {
  held.issued = { key, rotated };
}

/**
 * What was issued for `accessKey`, if it was issued on this page.
 *
 * Keyed by the access key so that the route — which carries one, because an
 * access key ID is not a secret — cannot show the secret of a different key.
 */
export function issuedFor(accessKey: string): Issued | null {
  return held.issued !== null && held.issued.key.access_key === accessKey ? held.issued : null;
}

/** They have saved it. Nothing shows it again. */
export function forget(): void {
  held.issued = null;
}

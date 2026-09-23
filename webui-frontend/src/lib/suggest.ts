// Names to offer in the share dialog (design §7.2, §12 Q3).
//
// **Why suggestions need a server at all.** The obvious thing — ask the
// operating system which groups exist — does not work: NSS answers "is alice
// in physics" but cannot enumerate, and a host joined to a directory service
// commonly runs sssd with `enumerate = false`, where the list comes back empty
// while the person is in three dozen groups. So the names come from the site's
// directory, searched by `s32p-admind`.
//
// **A suggestion is never authority.** What comes back is offered to pick. The
// share that follows resolves the name through the OS exactly as it resolves
// one nobody suggested — so a suggested name can still be refused, and a name
// that was never suggested can still be typed and shared with. Nothing here
// narrows what a person may do; it only saves them remembering a spelling.
//
// **An empty list is an ordinary answer**, and the page cannot tell a site with
// no directory search from a query that matched nothing. That is on purpose: a
// portal that announced "suggestions are unavailable here" would be
// apologising for a feature the site never bought.

import type { Recipient } from "./recipient";

/** How much has to be typed before anything is asked for.
 *
 *  `s32p-admind` refuses a shorter query and the portal refuses it again, so
 *  this is the first of three checks rather than the only one. It is here so a
 *  keystroke that can only be refused never leaves the browser. */
export const MIN_QUERY_CHARS = 3;

/** One name somebody could share with. */
export type Suggestion = {
  to: Recipient;
  /** Something to tell two similar names apart — a person's full name, a
   *  group's description. Never what the share is made to. */
  display?: string;
};

/**
 * What to search for, given what somebody has typed — or `null` when it is too
 * little to ask about.
 *
 * A typed `group:phy` searches for `phy`: the prefix says which *kind* they
 * mean, not what to look for, and searching for the literal `group:phy` would
 * match nothing at all. The prefix then narrows what is shown, in [`matching`].
 */
export function queryFor(written: string): string | null {
  const trimmed = written.trim();
  const at = trimmed.indexOf(":");
  const bare = at < 0 ? trimmed : trimmed.slice(at + 1);
  return [...bare].length >= MIN_QUERY_CHARS ? bare : null;
}

/**
 * The suggestions worth showing for what was typed.
 *
 * With a `user:` or `group:` prefix, only that kind — somebody who has written
 * `group:` has said what they are looking for, and offering people alongside
 * would be ignoring them. With no prefix, everything: a bare name is a person
 * when it is submitted (`typed`), but somebody halfway through typing has not
 * decided yet.
 */
export function matching(written: string, found: Suggestion[]): Suggestion[] {
  const at = written.trim().indexOf(":");
  if (at < 0) return found;
  const kind = written.trim().slice(0, at);
  return found.filter((suggestion) => suggestion.to.kind === kind);
}

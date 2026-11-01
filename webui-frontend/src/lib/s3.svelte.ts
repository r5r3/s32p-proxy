// What this deployment looks like to an S3 client (design §7.4, §7.7, §12 Q13).
//
// Four facts the **proxy** holds: where clients reach it, what they sign for,
// how long a change takes to arrive, and whether published buckets are served
// anonymously at all (§17.7). They were configured a second time in
// `webui.yaml` until 2026-09-24, where they could drift from the proxy's own —
// a wrong region is the worst of the three, because it fails as a SigV4 error
// that names nothing. `admind` asks the proxy and holds the answer; this asks
// `admind`.
//
// **Not in `site.svelte.ts` and not in the store.** Not the site's, because
// `/api/site` is answered before anybody has signed in and this is not: it
// needs the session's portal token. Not the store's, because the store is
// loaded on every page entry and this would be a third call on every one of
// them (§7.0) for something that cannot change while somebody is signed in.
//
// So: fetched once per session, by the two pages that want it, and never
// again.

import { type Answer, getJson } from "./api";

/** Every field is optional and an empty answer is **ordinary**: no channel to
 *  the proxy, a proxy that has not replied, or an operator who never wrote
 *  `server.public_endpoint`. A page says what it does not know. */
export type S3Facts = {
  endpoint?: string;
  region?: string;
  propagation_secs?: number;
  /** Whether the proxy serves published buckets anonymously
   *  (`public_sharing.enabled`, design §17.7). Absent: the proxy has not
   *  said (no channel), and the page offers the feature as it does today. */
  public_sharing_enabled?: boolean;
};

const held = $state<{ facts: S3Facts; asked: boolean }>({ facts: {}, asked: false });

/** What is known. Empty until [`loadS3`] has answered, which is also what a
 *  deployment that knows nothing looks like — deliberately the same, because
 *  no page can act on the difference. */
export function s3Facts(): S3Facts {
  return held.facts;
}

/**
 * Ask, unless this session already has.
 *
 * A failure is silence: every field has a sentence to fall back on, and a page
 * that refused to render because it could not learn the region would be worse
 * than one that says to ask an operator. It stays "asked" either way — a
 * `$effect` that retried on every render would hammer the service for a fact
 * nobody is waiting on.
 */
export async function loadS3(): Promise<void> {
  if (held.asked) return;
  held.asked = true;
  const answer: Answer<S3Facts> = await getJson<S3Facts>("/api/s3");
  if (answer.ok) held.facts = answer.value;
}

/** Nothing of the person who was signed in stays behind for the next one.
 *  The facts are not theirs, but the *asking* was: a second person signing in
 *  without a reload must ask again rather than inherit a failed attempt. */
export function forgetS3(): void {
  held.facts = {};
  held.asked = false;
}

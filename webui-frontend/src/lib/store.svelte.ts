// The key list and the bucket list, held once for the session (design §7.0).
//
// What this buys is **not freshness**. It is not re-reading a list once per
// component: *My buckets*, *Getting started* and the profile page all want the
// same two answers, and without somewhere to put them each would fetch its own.
//
// **There are other writers, and this does not pretend otherwise.** Bob shares
// a bucket with Alice and her list changes with no action by her — that is the
// normal case, not an edge case, and it is the same mechanism that makes a
// "needs a name" conflict appear unprompted (§7.3). The same person running
// `s32p` on a login node is a second writer for the key list. So this store is
// authoritative for **this session's own mutations** and nothing else;
// everything else is caught by loading on page entry and by the refresh button
// §7.0 asks for. No polling.

import { type BucketsResponse, listBuckets } from "./buckets";
import { type KeyView, type KeysResponse, listKeys } from "./keys";

export const store = $state<{
  keys: KeysResponse | null;
  buckets: BucketsResponse | null;
  /** True while a load is in flight; the pages say so rather than flickering. */
  loading: boolean;
  /** Why the last load did not fully succeed, in the active language. */
  trouble: string | null;
  /** Whether a load has ever finished, so a page can tell "empty" from "not yet". */
  known: boolean;
}>({ keys: null, buckets: null, loading: false, trouble: null, known: false });

/** Fetch both, concurrently: two calls for the page, never one per component. */
export async function load(): Promise<void> {
  store.loading = true;
  const [keys, buckets] = await Promise.all([listKeys(), listBuckets()]);
  if (keys.ok) store.keys = keys.value;
  if (buckets.ok) store.buckets = buckets.value;
  // One message, and the first failure wins: two stacked sentences about the
  // same outage tell nobody anything the first did not.
  store.trouble = !keys.ok
    ? keys.failure.message
    : !buckets.ok
      ? buckets.failure.message
      : null;
  store.loading = false;
  store.known = true;
}

/** A key this session just changed — the scope call answers with the new view. */
export function keyChanged(changed: KeyView): void {
  if (store.keys === null) return;
  store.keys = {
    ...store.keys,
    keys: store.keys.keys.map((key) =>
      key.access_key === changed.access_key ? changed : key,
    ),
  };
}

/** A key this session just deleted. Exact, so it costs no round trip. */
export function keyGone(accessKey: string): void {
  if (store.keys === null) return;
  store.keys = {
    ...store.keys,
    keys: store.keys.keys.filter((key) => key.access_key !== accessKey),
  };
}

/** Nothing of the person who was signed in stays behind for the next one. */
export function forgetAll(): void {
  store.keys = null;
  store.buckets = null;
  store.trouble = null;
  store.known = false;
}

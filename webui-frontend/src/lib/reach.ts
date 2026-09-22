// Which of somebody's keys can see a bucket, and in what order buckets read.
//
// Computed here, from the two lists the store already holds, and never by
// asking per row (design §7.0): "which of my keys can see this bucket" is the
// key list intersected with each key's scope, which is a local join.

import type { BucketEntry } from "./buckets";
import type { KeyView } from "./keys";

/**
 * The keys that reach `bucketId`.
 *
 * A key with no scope reaches every bucket its owner can see — including ones
 * shared with them later (§3.6). A disabled key reaches nothing, whatever its
 * scope says, because S3 refuses it.
 */
export function reaching(keys: KeyView[], bucketId: string): KeyView[] {
  return keys.filter(
    (key) =>
      key.disabled_at_epoch_secs === undefined &&
      (key.scope === undefined || key.scope.includes(bucketId)),
  );
}

/**
 * The buckets, in the order they read: the ones somebody owns first, then the
 * ones shared with them, each alphabetically by the name *they* see.
 *
 * Owned first because that is the list somebody came to look at; alphabetical
 * within each because any other order changes under them for no reason.
 */
export function ordered(buckets: BucketEntry[]): BucketEntry[] {
  return [...buckets].sort((a, b) => {
    if (a.owned !== b.owned) return a.owned ? -1 : 1;
    return a.name.localeCompare(b.name);
  });
}

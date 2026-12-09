// The order a listing is shown in (design §7.1): directories first, because
// they are what this page is for — they open, and they register — then
// everything else. Within each group by name, case ignored and numbers by
// value, so `README.txt` does not lead because of its capital letter and
// `run-10` follows `run-9`.
//
// Only the rows already fetched are ordered: a listing that comes in pages
// (`next`) gains rows at the end, and they take their place when they arrive.

import type { BrowseEntry } from "./browse";

const byName = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });

export function ordered(entries: readonly BrowseEntry[]): BrowseEntry[] {
  const isDir = (entry: BrowseEntry) => entry.meta?.is_dir === true;
  return [...entries].sort(
    (a, b) => Number(isDir(b)) - Number(isDir(a)) || byName.compare(a.name, b.name),
  );
}

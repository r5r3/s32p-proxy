// Whether one listed directory can be registered, and if not, why (design
// §7.1).
//
// Decided here, from what the listing already carries, because the alternative
// is a call per row (§7.0) — and because "why is this greyed out" is a ticket
// somebody opens when the answer is not on the screen.
//
// **This is not the authority.** `admind` and the proxy decide, and they decide
// against the filesystem as it is at that moment. What this gets wrong it gets
// wrong in the cautious direction: it offers the action less often than it
// might, never more.

import type { BrowseEntry, BrowseListing } from "./browse";

export type Reason =
  /** A file, or a link leading out of the root, to nothing, or round a loop. */
  | "notADirectory"
  /** No root here allows registering, whatever the directory is. */
  | "noRootHere"
  /** Somebody else owns it. Only an owner may register a directory. */
  | "notYours"
  /** One of this person's buckets already serves it. */
  | "alreadyRegistered";

/** One of this person's buckets, by the path it serves: what an
 *  already-registered row links to. */
export type Served = { bucket_id: string; name: string };

export type Verdict = { path: string } & ({ can: true } | { can: false; why: Reason });

/** The absolute path of `name` inside the listed directory. */
export function childPath(listing: BrowseListing, name: string): string {
  return listing.data_path.endsWith("/")
    ? `${listing.data_path}${name}`
    : `${listing.data_path}/${name}`;
}

export function registerable(
  entry: BrowseEntry,
  listing: BrowseListing,
  username: string,
  /** The `data_path` of every bucket this person owns — a set, or a map from
   *  path to the bucket, which the page uses to link to it. */
  registered: { has(path: string): boolean },
): Verdict {
  const path = childPath(listing, entry.name);
  if (entry.meta === undefined || !entry.meta.is_dir) {
    return { can: false, why: "notADirectory", path };
  }
  if (listing.register_root === undefined) {
    return { can: false, why: "noRootHere", path };
  }
  // By name, because that is what a listing carries and what this page knows
  // about the person looking at it. A directory owned by a uid with no passwd
  // entry is not theirs either, and falls here.
  if (entry.meta.owner !== username) {
    return { can: false, why: "notYours", path };
  }
  if (registered.has(path)) {
    return { can: false, why: "alreadyRegistered", path };
  }
  return { can: true, path };
}

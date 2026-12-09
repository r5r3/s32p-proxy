// Where this person may look, and what is in the directory they are looking at
// (design §7.1).
//
// One call answers both: the roots are the page's picker and its breadcrumb,
// and a listing comes with them when the query names a directory (§7.0). The
// absolute form — *jump to path* — is resolved by the service, so this page
// does not repeat anybody's prefix matching.

import { type Answer, getJson, postJson } from "./api";

/** `browse` lists; `browse_register` also registers a directory its owner owns. */
export type BrowseGrant = "browse" | "browse_register";

/** Why a root is one of yours — a reason, not a principal.
 *
 *  A root open to everybody is granted to the login group underneath, but only
 *  `admind` knows which group that is, so the service answers the sentence's
 *  subject and this page chooses the words (design §12 Q3). */
export type BrowseVia =
  | { kind: "everyone" }
  | { kind: "group"; name: string }
  | { kind: "you" };

export type BrowseRoot = { name: string; path: string; grant: BrowseGrant; via: BrowseVia };

/** What one `stat` says about an entry — enough to decide locally whether a
 *  directory is registerable, without a call per row (§7.0). */
export type BrowseEntryMeta = {
  is_dir: boolean;
  uid: number;
  gid: number;
  /** Absent when the uid resolves to no passwd entry. */
  owner?: string;
  group?: string;
  mode: number;
  size: number;
  mtime: number;
};

export type BrowseEntry = {
  name: string;
  symlink: boolean;
  /** Absent when nothing may be said: a link out of the root, to nothing, or
   *  round a loop. */
  meta?: BrowseEntryMeta;
};

export type BrowseListing = {
  root: string;
  /** Beneath the root, `/`-separated; empty for the root itself. */
  path: string;
  /** The absolute path of the listed directory. A registration names this. */
  data_path: string;
  /** The root a registration here would be made under — **not always `root`**,
   *  because grants across roots add up. Absent when registering is not
   *  allowed here at all. */
  register_root?: string;
  entries: BrowseEntry[];
  /** Present when entries follow; pass it back as `after`. */
  next?: string;
};

export type BrowseResponse = { roots: BrowseRoot[]; listing?: BrowseListing };

export type BrowseQuery = { root?: string; path?: string; after?: string; limit?: number };

export function browse(query: BrowseQuery = {}): Promise<Answer<BrowseResponse>> {
  const parameters = new URLSearchParams();
  if (query.root !== undefined) parameters.set("root", query.root);
  if (query.path !== undefined) parameters.set("path", query.path);
  if (query.after !== undefined) parameters.set("after", query.after);
  if (query.limit !== undefined) parameters.set("limit", String(query.limit));
  const written = parameters.toString();
  return getJson<BrowseResponse>(written === "" ? "/api/browse" : `/api/browse?${written}`);
}

/** What a registration made. */
export type RegisteredBucket = {
  bucket_id: string;
  name: string;
  /** The path **as stored**, which may be spelled differently from the one the
   *  request named — a root reached through a symbolic link is the ordinary
   *  case. This is the spelling every later check uses. */
  data_path: string;
  root: string;
};

/** No password (design note 2026-12-09): the new bucket is reachable by its
 *  owner's own keys and nobody else's. */
export function register(dataPath: string, name: string): Promise<Answer<RegisteredBucket>> {
  return postJson<RegisteredBucket>("/api/buckets", { data_path: dataPath, name });
}

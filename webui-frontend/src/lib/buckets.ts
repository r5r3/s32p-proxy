// The buckets this person can see (design §7.1).
//
// Phase 2 needs one thing from them: names for the scope editor, because a key
// is confined to bucket *ids* and nobody chooses from a list of ids. Phase 3
// renders the rest.

import { type Answer, deleteJson, getJson } from "./api";

/** The uid is the identity; the name is for display and is absent when the uid
 *  has no passwd entry — normal for a group-managed or service-owned bucket. */
export type UserRef = { uid: number; username?: string };

/** Who an ACL entry names. A tagged union on the wire; phase 5's share dialog
 *  is what reads past the tag. */
export type Principal = { type: string; [field: string]: unknown };

/** Where the name this caller sees came from. */
export type NameSource =
  | { kind: "owner" }
  | { kind: "alias" }
  | { kind: "grant"; principal: Principal }
  | { kind: "public" };

export type BucketEntry = {
  bucket_id: string;
  /** The name *this caller* addresses it by — an alias or a share name may
   *  have replaced the bucket's own. */
  name: string;
  access: string;
  /** Stated by the service, never derived here: only the service knows which
   *  uid the request authenticated as. */
  owned: boolean;
  owner?: UserRef;
  /** Only for a bucket the caller owns. */
  data_path?: string;
  /** The public name, only for a bucket the caller owns and that is published
   *  (design §17.10 Q6) — the list's "public" badge. */
  public?: string;
  /** Whether the publication lets anonymous callers list the keys
   *  (§17.10 Q11); only for a bucket the caller owns, like `public`. */
  public_listable?: boolean;
  /** The operators assigned the public name (`s32p-ctl bucket publish
   *  --name`): guessable, and not editable — only rotated to a random one.
   *  Only for a bucket the caller owns; absent means `false`. */
  public_assigned?: boolean;
  name_source: NameSource;
};

/** A bucket hidden because another already holds the name it would appear
 *  under. Phase 3 renders these; phase 2 only has to carry them. */
export type ConflictEntry = {
  bucket_id: string;
  name: string;
  kept_by: string;
  owner?: UserRef;
  name_source: NameSource;
};

export type BucketsResponse = { buckets: BucketEntry[]; conflicts: ConflictEntry[] };

export function listBuckets(): Promise<Answer<BucketsResponse>> {
  return getJson<BucketsResponse>("/api/buckets");
}

/** What a bucket's removal took with it. `ends_within_secs` is an upper bound
 *  on when S3 stops answering for it — `0` once the proxy has confirmed it
 *  dropped what it held. */
export type UnregisteredBucket = {
  bucket_id: string;
  name: string;
  ends_within_secs: number;
};

/**
 * Take a bucket out of the service (§7.2, design §12 Q4).
 *
 * This ends access for the owner *and* for everybody they shared it with —
 * every grant goes with the bucket — so the page asks for a yes first. No
 * password: it only takes reach away (design note 2026-12-09). It removes
 * nothing from the disk: the directory and its files are exactly where they
 * were, and the page that calls this has to say so.
 */
export function unregisterBucket(bucketId: string): Promise<Answer<UnregisteredBucket>> {
  return deleteJson<UnregisteredBucket>(`/api/buckets/${encodeURIComponent(bucketId)}`, undefined);
}

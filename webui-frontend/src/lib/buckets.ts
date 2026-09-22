// The buckets this person can see (design §7.1).
//
// Phase 2 needs one thing from them: names for the scope editor, because a key
// is confined to bucket *ids* and nobody chooses from a list of ids. Phase 3
// renders the rest.

import { type Answer, getJson } from "./api";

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
  | { kind: "grant"; principal: Principal };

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

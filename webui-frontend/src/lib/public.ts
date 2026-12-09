// Publishing a bucket for anonymous read (design §17): the calls to our own
// backend, which signs them with the session's portal token. The publish
// carries a password — it widens the bucket's reach beyond the cluster — and
// so does turning anonymous listing on.

import { type Answer, deleteJson, postJson, putJson } from "./api";

export type PublicResult = {
  bucket_id: string;
  public_name: string;
  listable: boolean;
  visible_within_secs: number;
};

export type UnpublishedResult = {
  bucket_id: string;
  visible_within_secs: number;
};

/** `PUT /api/buckets/{id}/public`: at least one of `suffix` / `listable`.
 *  `suffix: ""` strips the name down to the bare prefix (§17.2). `password`
 *  only for `listable: true` on a bucket that does not list yet. */
export type PublicUpdate = { suffix?: string; listable?: boolean; password?: string };

const of = (bucketId: string) => `/api/buckets/${encodeURIComponent(bucketId)}`;

/** Publish `bucketId` under `<random prefix>-<suffix>`; asks for the password. */
export function publishBucket(
  bucketId: string,
  suffix: string | undefined,
  listable: boolean,
  /** `null`: a password typed a moment ago stands in (design note 2026-12-09). */
  password: string | null,
): Promise<Answer<PublicResult>> {
  return postJson<PublicResult>(`${of(bucketId)}/public`, {
    // `suffix: ""` is meaningful — it asks for the bare prefix (§17.2) — so it
    // is sent as-is; only an absent suffix is left out.
    ...(suffix === undefined ? {} : { suffix }),
    listable,
    ...(password === null ? {} : { password }),
  });
}

/** Change the owner-chosen suffix and/or the listing flag of a published
 *  bucket. The password only for turning listing on. */
export function updatePublic(
  bucketId: string,
  update: PublicUpdate,
): Promise<Answer<PublicResult>> {
  return putJson<PublicResult>(`${of(bucketId)}/public`, update);
}

/** New random prefix; every URL under the old one stops working. No password. */
export function rotatePublic(bucketId: string): Promise<Answer<PublicResult>> {
  return postJson<PublicResult>(`${of(bucketId)}/public/rotate`, {});
}

/** Unpublish. No password: it only narrows. */
export function unpublish(bucketId: string): Promise<Answer<UnpublishedResult>> {
  return deleteJson<UnpublishedResult>(`${of(bucketId)}/public`, undefined);
}

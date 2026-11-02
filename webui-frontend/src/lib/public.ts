// Publishing a bucket for anonymous read (design §17): the calls to our own
// backend, which signs them with the session's portal token. Only the publish
// carries a password — it widens the bucket's reach beyond the cluster.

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
 *  `suffix: ""` strips the name down to the bare prefix (§17.2). */
export type PublicUpdate = { suffix?: string; listable?: boolean };

/** The random prefix length (§17.2); a public name of exactly this length is
 *  prefix-only. */
export const PREFIX_LEN = 12;

/** Whether a public name is the bare random prefix, with no suffix. */
export function isPrefixOnly(publicName: string): boolean {
  return publicName.length === PREFIX_LEN;
}

const of = (bucketId: string) => `/api/buckets/${encodeURIComponent(bucketId)}`;

/** Publish `bucketId` under `<random prefix>-<suffix>`; asks for the password. */
export function publishBucket(
  bucketId: string,
  suffix: string | undefined,
  listable: boolean,
  password: string,
): Promise<Answer<PublicResult>> {
  return postJson<PublicResult>(`${of(bucketId)}/public`, {
    // `suffix: ""` is meaningful — it asks for the bare prefix (§17.2) — so it
    // is sent as-is; only an absent suffix is left out.
    ...(suffix === undefined ? {} : { suffix }),
    listable,
    password,
  });
}

/** Change the owner-chosen suffix and/or the listing flag of a published
 *  bucket. No password. */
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

/** The public URL of a published bucket, path-style — the form that always
 *  works (design §17.10 Q3); `endpoint` is the proxy's `server.public_endpoint`
 *  when the deployment names one. */
export function publicUrl(endpoint: string | undefined, publicName: string): string {
  const base = endpoint !== undefined && endpoint !== "" ? endpoint.replace(/\/+$/, "") : null;
  return base === null
    ? `${publicName}/<key>`
    : `${base}/${publicName}/<key>`;
}

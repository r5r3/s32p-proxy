// Publishing a bucket for anonymous read (design §17): the calls to our own
// backend, which signs them with the session's portal token. Only the publish
// carries a password — it widens the bucket's reach beyond the cluster.

import { type Answer, deleteJson, postJson, putJson } from "./api";

export type PublicResult = {
  bucket_id: string;
  public_name: string;
  visible_within_secs: number;
};

export type UnpublishedResult = {
  bucket_id: string;
  visible_within_secs: number;
};

const of = (bucketId: string) => `/api/buckets/${encodeURIComponent(bucketId)}`;

/** Publish `bucketId` under `<random prefix>-<suffix>`; asks for the password. */
export function publishBucket(
  bucketId: string,
  suffix: string | undefined,
  password: string,
): Promise<Answer<PublicResult>> {
  return postJson<PublicResult>(`${of(bucketId)}/public`, {
    ...(suffix === undefined || suffix === "" ? {} : { suffix }),
    password,
  });
}

/** Change the owner-chosen suffix of a published bucket. No password. */
export function setPublicSuffix(
  bucketId: string,
  suffix: string,
): Promise<Answer<PublicResult>> {
  return putJson<PublicResult>(`${of(bucketId)}/public`, { suffix });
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

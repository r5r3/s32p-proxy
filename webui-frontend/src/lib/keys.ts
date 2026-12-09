// The caller's long-term S3 keys (design §3.5, §3.6), through our own backend.
//
// The shapes are `s32p-api`'s, which is the wire contract `admind` and the CLI
// share — these are the same fields `s32p keys` prints, so the portal and a
// login node can never disagree about a key.

import { type Answer, deleteJson, getJson, postJson, putJson } from "./api";

export type KeyView = {
  access_key: string;
  created_at_epoch_secs?: number;
  rotated_at_epoch_secs?: number;
  last_used_at_epoch_secs?: number;
  /** Set only when the key has been disabled, and then it is refused by S3. */
  disabled_at_epoch_secs?: number;
  /** The buckets this key is confined to; absent means all of this person's. */
  scope?: string[];
};

export type KeysResponse = { keys: KeyView[]; max_keys: number };

/** A key and its secret: the answer to creating one and to rotating one, and
 *  the only two answers in this product that carry a secret at all (§3.5). */
export type IssuedKey = {
  access_key: string;
  secret_key: string;
  created_at_epoch_secs?: number;
  rotated_at_epoch_secs?: number;
};

export function listKeys(): Promise<Answer<KeysResponse>> {
  return getJson<KeysResponse>("/api/keys");
}

/** `suffix` null names the key like the username; otherwise `<username>-<suffix>`. */
export function createKey(suffix: string | null, password: string): Promise<Answer<IssuedKey>> {
  return postJson<IssuedKey>("/api/keys", suffix === null ? { password } : { suffix, password });
}

export function rotateKey(accessKey: string, password: string): Promise<Answer<IssuedKey>> {
  return postJson<IssuedKey>(`/api/keys/${encodeURIComponent(accessKey)}/rotate`, { password });
}

/** No password: deleting only takes reach away (design note 2026-12-09). */
export function deleteKey(accessKey: string): Promise<Answer<null>> {
  return deleteJson<null>(`/api/keys/${encodeURIComponent(accessKey)}`, undefined);
}

/**
 * Confine a key to `bucketIds`, or give it everything back with `null`.
 *
 * The password only for a widening (`scope.ts`): narrowing a key somebody
 * already holds gains them nothing (design §3.6). `bucket_ids` must be sent
 * either way — a body that forgot it must not unscope a key, which is why
 * this takes `null` rather than `undefined`.
 */
export function setScope(
  accessKey: string,
  bucketIds: string[] | null,
  password: string | null = null,
): Promise<Answer<KeyView>> {
  return putJson<KeyView>(`/api/keys/${encodeURIComponent(accessKey)}/scope`, {
    bucket_ids: bucketIds,
    ...(password === null ? {} : { password }),
  });
}

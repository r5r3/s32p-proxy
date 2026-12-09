// Sharing a bucket, and naming one somebody shared with you (design §7.2,
// §7.3), through our own backend.

import { type Answer, deleteJson, getJson, postJson, putJson, send } from "./api";
import { type Recipient, fromWire, wire } from "./recipient";
import type { Suggestion } from "./suggest";

export type AccessLevel = "read_only" | "read_write";

/** One grant on a bucket, as its owner sees it. The owner's own is not listed:
 *  it is not a share, and withdrawing it would lock them out. */
export type ShareEntry = {
  /** `user:alice`, `group:physics`, and — only in a listing — `uid:4242` or
   *  `key:alice-ci`. */
  to: string;
  access: AccessLevel;
  /** The name the recipient is offered, when one was chosen. */
  share_as?: string;
  created_at?: number;
};

export type SharesResponse = { shares: ShareEntry[] };

/** Whether a share would reach them under that name — never their names. */
export type ShareCheckResponse = {
  /** The name that was checked: the one asked about, or the default. */
  name: string;
  /** Not a reservation: the share checks again when it is made. */
  available: boolean;
  suggestion?: string;
};

/** `visible_within_secs` is an upper bound, not a schedule: `0` when the proxy
 *  confirmed it had dropped what it held, the site's group figure otherwise. */
export type ShareResult = { share: ShareEntry; visible_within_secs: number };
export type RevokedShare = { to: string; visible_within_secs: number };
export type AliasResult = { bucket_id: string; name?: string; visible_within_secs: number };

const of = (bucketId: string) => `/api/buckets/${encodeURIComponent(bucketId)}`;

type SuggestWire = { suggestions: { to: string; display?: string }[] };

/**
 * Names somebody could share with, matching what they have typed.
 *
 * Entries the wire spells in a way this page cannot use are dropped rather
 * than shown. A suggestion that could not become a share is worse than no
 * suggestion at all: somebody would pick it and be refused, having done
 * exactly what the page offered. `suggest.ts` says when this is worth calling.
 */
export async function suggestRecipients(query: string): Promise<Answer<Suggestion[]>> {
  const answer = await getJson<SuggestWire>(`/api/recipients?q=${encodeURIComponent(query)}`);
  if (!answer.ok) return answer;
  const suggestions: Suggestion[] = [];
  for (const entry of answer.value.suggestions) {
    const to = fromWire(entry.to);
    if (to === null || (to.kind !== "user" && to.kind !== "group")) continue;
    suggestions.push({ to, display: entry.display });
  }
  return { ok: true, value: suggestions };
}

export function listShares(bucketId: string): Promise<Answer<SharesResponse>> {
  return getJson<SharesResponse>(`${of(bucketId)}/shares`);
}

export function checkShare(
  bucketId: string,
  to: Recipient,
  name?: string,
): Promise<Answer<ShareCheckResponse>> {
  const parameters = new URLSearchParams({ to: wire(to) });
  if (name !== undefined && name !== "") parameters.set("name", name);
  return getJson<ShareCheckResponse>(`${of(bucketId)}/shares/check?${parameters}`);
}

export function shareBucket(
  bucketId: string,
  to: Recipient,
  access: AccessLevel,
  shareAs: string | undefined,
  /** `null`: a password typed a moment ago stands in (design note 2026-12-09). */
  password: string | null,
): Promise<Answer<ShareResult>> {
  return postJson<ShareResult>(`${of(bucketId)}/shares`, {
    to: wire(to),
    access,
    ...(shareAs === undefined || shareAs === "" ? {} : { share_as: shareAs }),
    ...(password === null ? {} : { password }),
  });
}

/** No password: sharing widens a bucket's reach, withdrawing narrows it. */
export function revokeShare(bucketId: string, to: string): Promise<Answer<RevokedShare>> {
  return send<RevokedShare>(
    "DELETE",
    `${of(bucketId)}/shares/${encodeURIComponent(to)}`,
  );
}

/** Your own name for a bucket somebody shared with you (§7.3). */
export function setAlias(bucketId: string, name: string): Promise<Answer<AliasResult>> {
  return putJson<AliasResult>(`/api/aliases/${encodeURIComponent(bucketId)}`, { name });
}

export function removeAlias(bucketId: string): Promise<Answer<AliasResult>> {
  return deleteJson<AliasResult>(`/api/aliases/${encodeURIComponent(bucketId)}`, undefined);
}

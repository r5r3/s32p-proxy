// Talking to our own backend, which is the only thing this page talks to.
//
// There is no admin API here and no SigV4: the browser holds no credential
// (design §6.1). It posts to `s32p-webui`, which holds the portal token in the
// server-side session and signs on the page's behalf (§3.1, §4.1).

import { CSRF_HEADER, csrfToken } from "./csrf";
import { t } from "./i18n.svelte";

/** What the backend answers with when something went wrong. */
export type Failure = {
  /** The API's error code, when the answer carried one. */
  code: string | null;
  /** The HTTP status, or 0 when the request never arrived. */
  status: number;
  /** A sentence to show, already in the active language. */
  message: string;
  /** Seconds to wait, from `Retry-After`, when the answer gave one. */
  retryAfter: number | null;
};

export type Answer<T> = { ok: true; value: T } | { ok: false; failure: Failure };

export async function postJson<T>(path: string, body: unknown): Promise<Answer<T>> {
  let answer: Response;
  try {
    answer = await fetch(path, {
      method: "POST",
      headers: { "content-type": "application/json", [CSRF_HEADER]: csrfToken() },
      body: JSON.stringify(body),
      // The session cookie, and nothing else: `SameSite=Strict` already, but
      // being explicit here is what keeps a future cross-origin dev setup from
      // silently sending none.
      credentials: "same-origin",
    });
  } catch {
    return { ok: false, failure: { code: null, status: 0, message: t("problem.network"), retryAfter: null } };
  }
  return answer.ok ? { ok: true, value: (await json(answer)) as T } : { ok: false, failure: await failure(answer) };
}

async function failure(answer: Response): Promise<Failure> {
  const body = (await json(answer)) as { error?: unknown } | null;
  const code = body !== null && typeof body.error === "string" ? body.error : null;
  const header = answer.headers.get("retry-after");
  const retryAfter = header !== null && /^\d+$/.test(header) ? Number(header) : null;
  // `too_many_attempts` and `too_many_requests` name a number of seconds, and
  // the service only sometimes knows it — a refusal relayed from `admind`
  // arrives without its `Retry-After`. Without the number, a sentence that
  // does not promise one.
  const waiting = code === "too_many_attempts" || code === "too_many_requests";
  const message =
    code === null
      ? t("problem.unexpected")
      : waiting && retryAfter === null
        ? t("problem.retryLater")
        : t(`error.${code}`, { seconds: retryAfter ?? 0 });
  return { code, status: answer.status, message, retryAfter };
}

async function json(answer: Response): Promise<unknown> {
  try {
    return await answer.json();
  } catch {
    return null;
  }
}

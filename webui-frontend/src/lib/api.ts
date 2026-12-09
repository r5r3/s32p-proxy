// Talking to our own backend, which is the only thing this page talks to.
//
// There is no admin API here and no SigV4: the browser holds no credential
// (design §6.1). It calls `s32p-webui`, which holds the portal token in the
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

/**
 * One request to our backend.
 *
 * Every mutating call echoes the CSRF cookie in a header, and a `204` answers
 * with `null` — the callers that expect nothing ignore the value.
 */
/** What `send` reports about a request that needed — or might have needed —
 *  the password, for `confirmation.svelte.ts`. */
export type PasswordOutcome = { carriedPassword: boolean; ok: boolean; code: string | null };

let observer: ((outcome: PasswordOutcome) => void) | null = null;

/**
 * Be told about every request that carried a password, and every refusal
 * that asked for one (design note 2026-12-09).
 *
 * A hook rather than an import: the confirmation store asks the backend
 * through this module, and this module must not depend on it in turn. Every
 * page then keeps the window right without each having to remember to.
 */
export function onPasswordOutcome(observe: (outcome: PasswordOutcome) => void): void {
  observer = observe;
}

function carriesPassword(body: unknown): boolean {
  return (
    typeof body === "object" &&
    body !== null &&
    "password" in body &&
    typeof (body as { password: unknown }).password === "string"
  );
}

export async function send<T>(method: string, path: string, body?: unknown): Promise<Answer<T>> {
  const answer = await request<T>(method, path, body);
  const carriedPassword = carriesPassword(body);
  const code = answer.ok ? null : answer.failure.code;
  if (observer !== null && (carriedPassword || code === "password_required")) {
    observer({ carriedPassword, ok: answer.ok, code });
  }
  return answer;
}

async function request<T>(method: string, path: string, body?: unknown): Promise<Answer<T>> {
  let answer: Response;
  try {
    answer = await fetch(path, {
      method,
      headers: {
        [CSRF_HEADER]: csrfToken(),
        ...(body === undefined ? {} : { "content-type": "application/json" }),
      },
      body: body === undefined ? undefined : JSON.stringify(body),
      // The session cookie, and nothing else: `SameSite=Strict` already, but
      // being explicit here is what keeps a future cross-origin dev setup from
      // silently sending none.
      credentials: "same-origin",
    });
  } catch {
    return {
      ok: false,
      failure: { code: null, status: 0, message: t("problem.network"), retryAfter: null },
    };
  }
  return answer.ok
    ? { ok: true, value: (await json(answer)) as T }
    : { ok: false, failure: await failure(answer) };
}

export const getJson = <T>(path: string): Promise<Answer<T>> => send<T>("GET", path);
export const postJson = <T>(path: string, body: unknown): Promise<Answer<T>> =>
  send<T>("POST", path, body);
export const putJson = <T>(path: string, body: unknown): Promise<Answer<T>> =>
  send<T>("PUT", path, body);
export const deleteJson = <T>(path: string, body?: unknown): Promise<Answer<T>> =>
  send<T>("DELETE", path, body);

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

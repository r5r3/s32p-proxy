// "Recently confirmed" (design note 2026-12-09): for a few minutes after the
// password was typed in this session, a share, a publish, turning listing on
// or widening a key's scope does not ask for it again. Creating or rotating a
// key always does.
//
// `admind` holds the window, on the session's token, and decides; this only
// mirrors it so a dialog knows whether to show a password field at all. It
// can be wrong in one direction only — the window closed at the far end and
// not here yet — and then the request is refused `password_required`, which
// closes it here too (`api.ts` reports it) and the dialog asks after all.

import { type PasswordOutcome, deleteJson, getJson, onPasswordOutcome } from "./api";

type Wire = { confirmed_until_epoch_secs?: number; window_secs: number };

const held = $state<{ until: number | null; now: number }>({ until: null, now: Date.now() });

let ticking: ReturnType<typeof setInterval> | null = null;

function take(wire: Wire): void {
  held.until =
    wire.confirmed_until_epoch_secs === undefined ? null : wire.confirmed_until_epoch_secs * 1000;
  held.now = Date.now();
  // A clock only while there is something to count down: an idle tab runs no
  // timer.
  if (held.until !== null && ticking === null) {
    ticking = setInterval(() => {
      held.now = Date.now();
      if (held.until === null || held.until <= held.now) forgetConfirmation();
    }, 10_000);
  }
}

/** Ask the backend. A failure is silence: the dialogs then ask for the
 *  password, which is always right. */
export async function loadConfirmation(): Promise<void> {
  const answer = await getJson<Wire>("/api/confirmation");
  if (answer.ok) take(answer.value);
  else forgetConfirmation();
}

/** The *lock* button: from now on, ask again. */
export async function lockConfirmation(): Promise<void> {
  forgetConfirmation();
  const answer = await deleteJson<Wire>("/api/confirmation", undefined);
  if (answer.ok) take(answer.value);
}

/** Closed here: signed out, run out, or refused at the far end. */
export function forgetConfirmation(): void {
  held.until = null;
  if (ticking !== null) {
    clearInterval(ticking);
    ticking = null;
  }
}

/** How long the window is still open, in milliseconds; 0 when it is closed. */
export function confirmedFor(): number {
  return held.until === null ? 0 : Math.max(0, held.until - held.now);
}

/** Whole minutes left, rounded up, for a sentence. */
export function minutesLeft(): number {
  return Math.ceil(confirmedFor() / 60_000);
}

onPasswordOutcome((outcome: PasswordOutcome) => {
  if (outcome.code === "password_required") forgetConfirmation();
  // A password that went through may have opened the window, or moved it on.
  else if (outcome.carriedPassword && outcome.ok) void loadConfirmation();
});

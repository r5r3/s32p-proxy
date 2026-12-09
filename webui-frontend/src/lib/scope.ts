// Whether a change to a key's scope widens it (design note 2026-12-09): the
// one case the scope editor asks for the password. The service decides the
// same way and refuses a widening without one (`password_required`); this is
// so the page can ask *before* the save rather than after a refusal.

/** `null` is every bucket the person sees: nothing is wider than that, and
 *  anything else from there is narrower or the same. */
export function widens(from: readonly string[] | null, to: readonly string[] | null): boolean {
  if (from === null) return false;
  if (to === null) return true;
  return to.some((id) => !from.includes(id));
}

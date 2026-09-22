// Whom a share is for, as somebody types it and as the wire spells it
// (design §7.2).
//
// The wire wants `user:<name>` or `group:<name>`; a person typing into a box
// wants to write `alice`. This turns one into the other, and holds the value to
// the same character set `s32p-directory` does — a rule that is not cosmetic:
// a recipient goes into a **signed URL path** (`DELETE …/shares/{recipient}`)
// and a signed query, so a value holding `?` or `/` would address a different
// grant or a different route. The portal checks it again on its side; this is
// so that nobody learns about it from a round trip.
//
// Two shapes only ever appear in a listing and never in a request: `uid:<n>`
// for a person with no passwd entry, and `key:<access key>` for a retired
// access-key grant. They can be withdrawn — an owner may clear what a
// departure or an operator left behind — but not made.

export type RecipientKind = "user" | "group" | "uid" | "key";

export type Recipient = { kind: RecipientKind; value: string };

const NAME = /^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$/;
const GROUP = /^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$/;

/** A recipient as the wire spells it. */
export function wire(recipient: Recipient): string {
  return `${recipient.kind}:${recipient.value}`;
}

/** A recipient from the wire, or `null` when it is not one. */
export function fromWire(written: string): Recipient | null {
  const at = written.indexOf(":");
  if (at < 0) return null;
  const kind = written.slice(0, at);
  const value = written.slice(at + 1);
  switch (kind) {
    case "user":
    case "key":
      return NAME.test(value) ? { kind, value } : null;
    case "group":
      return GROUP.test(value) ? { kind, value } : null;
    case "uid":
      return /^\d+$/.test(value) ? { kind, value } : null;
    default:
      return null;
  }
}

/**
 * What somebody typed, as a recipient a share can be made to.
 *
 * A bare name is a person, which is the common case and the one the CLI takes
 * too. `group:physics` and `user:alice` are spelled out. Anything else — a uid,
 * a key, a name outside the character set — is `null`: those can be withdrawn,
 * never made.
 */
export function typed(written: string): Recipient | null {
  const trimmed = written.trim();
  if (trimmed === "") return null;
  if (!trimmed.includes(":")) {
    return NAME.test(trimmed) ? { kind: "user", value: trimmed } : null;
  }
  const parsed = fromWire(trimmed);
  return parsed !== null && (parsed.kind === "user" || parsed.kind === "group") ? parsed : null;
}

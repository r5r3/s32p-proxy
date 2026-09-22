// The bucket-name rule, client-side (design §7.1).
//
// The same rule `s32p-directory` enforces — 3–63 characters of `[a-z0-9.-]`,
// a letter or digit at each end, no two dots in a row. It is checked here as
// well so that somebody does not learn about it from a round trip, and it is
// written once, in one place, so the two cannot drift apart silently: a name
// this accepts and the service refuses is a bug in this file.

/** Why a name will not do, or `null` when it will. */
export type NameProblem = "tooShort" | "tooLong" | "characters" | "ends" | "dots";

const ALLOWED = /^[a-z0-9.-]*$/;

export function nameProblem(name: string): NameProblem | null {
  if (name.length < 3) return "tooShort";
  if (name.length > 63) return "tooLong";
  if (!ALLOWED.test(name)) return "characters";
  if (!/^[a-z0-9]/.test(name) || !/[a-z0-9]$/.test(name)) return "ends";
  if (name.includes("..")) return "dots";
  return null;
}

/**
 * A name to offer for a directory, which the person can then change.
 *
 * A suggestion, not a rule: it lower-cases, turns what is not allowed into a
 * dash, and collapses the runs that makes — and if what is left is still not a
 * name, it offers nothing rather than something that will be refused.
 */
export function suggest(directoryName: string): string {
  const lowered = directoryName
    .toLowerCase()
    .replace(/[^a-z0-9.-]+/g, "-")
    .replace(/-{2,}/g, "-")
    .replace(/\.{2,}/g, ".")
    .replace(/^[.-]+/, "")
    .replace(/[.-]+$/, "");
  return nameProblem(lowered) === null ? lowered : "";
}

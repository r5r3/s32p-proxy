// Dates, in the reader's language.
//
// The wire carries seconds since the Unix epoch and nothing else — a formatted
// date would be prose, and prose is the SPA's (design §6.3). `Intl` knows what
// a date looks like in German and in English; this file only decides that an
// absent one is a dash rather than a blank.

import { i18n } from "./i18n.svelte";

/** A date, or a dash when there is none to show. */
export function day(epochSecs: number | undefined): string {
  if (epochSecs === undefined) return "—";
  return new Intl.DateTimeFormat(i18n.locale, { dateStyle: "medium" }).format(
    new Date(epochSecs * 1000),
  );
}

/** A date and the time of day, for a stamp somebody may need to compare. */
export function moment(epochSecs: number | undefined): string {
  if (epochSecs === undefined) return "—";
  return new Intl.DateTimeFormat(i18n.locale, {
    dateStyle: "medium",
    timeStyle: "short",
  }).format(new Date(epochSecs * 1000));
}

// The catalogues, the locale, and the one function that turns a key into a
// sentence (design §6.3).
//
// The rule this exists to keep: no user-visible sentence is composed on the
// server. The backend answers a code — `invalid_recipient`, `too_many_keys` —
// and the prose lives here, in both languages, checked by `pixi run check-i18n`.

import { readCookie } from "./cookies";

import de from "../i18n/de.json";
import en from "../i18n/en.json";

export const LOCALES = ["de", "en"] as const;
export type Locale = (typeof LOCALES)[number];

const CATALOGUES: Record<Locale, unknown> = { de, en };
const COOKIE = "lang";

/**
 * The locale, as a rune, so that a component re-renders when it changes.
 *
 * Resolution (§6.3): an explicit choice in the `lang` cookie, then what the
 * browser asks for, then English. It must work before any session exists,
 * because the login page and the not-entitled page both need it — which is why
 * the choice is a cookie and not a field in the server-side session.
 */
export const i18n = $state({ locale: resolve() });

function resolve(): Locale {
  const chosen = readCookie(COOKIE);
  if (isLocale(chosen)) return chosen;
  for (const asked of navigator.languages ?? [navigator.language]) {
    const short = asked.slice(0, 2).toLowerCase();
    if (isLocale(short)) return short;
  }
  return "en";
}

function isLocale(value: string | null): value is Locale {
  return value !== null && (LOCALES as readonly string[]).includes(value);
}

/**
 * Remember a language choice, and apply it.
 *
 * Not `HttpOnly`: the page reads it, and what language somebody prefers is not
 * a secret. `Secure` wherever the product actually runs; left off on a plain
 * http dev server, where the browser would otherwise drop it.
 */
export function setLocale(locale: Locale): void {
  const secure = location.protocol === "https:" ? "; Secure" : "";
  document.cookie = `${COOKIE}=${locale}; Path=/; Max-Age=31536000; SameSite=Strict${secure}`;
  i18n.locale = locale;
  applyLang();
}

/** `<html lang>`, for screen readers and for hyphenation. */
export function applyLang(): void {
  document.documentElement.lang = i18n.locale;
}

/**
 * The string for `key` in the active language.
 *
 * `{name}` is replaced from `vars`; `{count, plural, one {…} other {…}}` picks
 * by `Intl.PluralRules`. German and English share the same two categories, so
 * nothing more of ICU is needed here.
 *
 * A key that is missing is returned as itself. `check-i18n` is what makes that
 * unreachable; a page that renders `login.heading` in the corner of the screen
 * is a better failure than one that renders nothing at all.
 */
export function t(key: string, vars: Record<string, string | number> = {}): string {
  const text = lookup(CATALOGUES[i18n.locale], key) ?? lookup(CATALOGUES.en, key);
  if (typeof text !== "string") return key;
  return interpolate(text, vars, i18n.locale);
}

function lookup(catalogue: unknown, key: string): unknown {
  let at: unknown = catalogue;
  for (const step of key.split(".")) {
    if (at === null || typeof at !== "object") return undefined;
    at = (at as Record<string, unknown>)[step];
  }
  return at;
}

function interpolate(text: string, vars: Record<string, string | number>, locale: Locale): string {
  // The forms are `one {# second} other {# seconds}`, so the body of a plural
  // contains braces of its own and cannot be matched lazily up to the first
  // `}` — that stops inside the first form and leaves the ICU text on screen.
  // One level of nesting is all this syntax has, and all this matches.
  const plural = /\{\s*(\w+)\s*,\s*plural\s*,\s*((?:[^{}]|\{[^{}]*\})*?)\s*\}/g;
  const withPlurals = text.replace(plural, (whole, name: string, forms: string) => {
    const count = vars[name];
    if (typeof count !== "number") return whole;
    const category = new Intl.PluralRules(locale).select(count);
    const chosen = form(forms, category) ?? form(forms, "other");
    return chosen === null ? whole : chosen.replaceAll("#", String(count));
  });
  return withPlurals.replace(/\{\s*(\w+)\s*\}/g, (whole, name: string) =>
    name in vars ? String(vars[name]) : whole,
  );
}

function form(forms: string, category: string): string | null {
  const match = new RegExp(`(?:^|\\s)${category}\\s*\\{([^}]*)\\}`).exec(forms);
  return match ? match[1] : null;
}

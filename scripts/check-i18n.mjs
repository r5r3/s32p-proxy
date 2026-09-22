// `pixi run check-i18n` — design §6.3.
//
// The invariant behind two languages is that no user-visible sentence is
// composed server-side: the backend answers a code, the SPA owns the prose.
// That only holds if every code has prose, in both languages, which is what
// this checks:
//
//   1. The catalogues have the same keys. A key in one and not the other is a
//      blank space in production for half the users.
//   2. A key's placeholders match. A translation that drops `{seconds}` loses
//      the number, and nothing else notices.
//   3. Every error code the API can answer has a string in both. The list
//      comes from `ErrorCode::ALL` by way of the `error-codes` example, so a
//      new code fails here rather than showing a user its wire form.
//   4. Every plural is one the SPA's renderer can read. A form it cannot parse
//      is not a missing word — it puts `{seconds, plural, one {…` on the
//      screen, which is the kind of thing that ships.
//
// Untranslated on purpose (§6.3): access key IDs, bucket names, the S3 and
// `rclone` snippets, the bucket-name rule. Those are literals, and a catalogue
// is not where they belong.

import { execFileSync } from "node:child_process";
import { join } from "node:path";

import { FRONTEND, frontendIsThere, isFile, nothingToCheck, read, shortPath, verdict } from "./common.mjs";

const NAME = "check-i18n";

// German first in the list only because it is the one that gets forgotten.
const LOCALES = ["de", "en"];
const catalogue = (locale) => join(FRONTEND, `src/i18n/${locale}.json`);

/** Every leaf of a nested catalogue, as `a.b.c`. */
function flatten(value, prefix = "") {
  const out = new Map();
  for (const [key, inner] of Object.entries(value)) {
    const path = prefix ? `${prefix}.${key}` : key;
    if (inner && typeof inner === "object" && !Array.isArray(inner)) {
      for (const [deep, leaf] of flatten(inner, path)) out.set(deep, leaf);
    } else {
      out.set(path, inner);
    }
  }
  return out;
}

/** The plural constructs in a string, matched exactly as `i18n.svelte.ts`
 *  matches them — one level of nesting, which is all this ICU subset has. */
const PLURAL = /\{\s*(\w+)\s*,\s*plural\s*,\s*((?:[^{}]|\{[^{}]*\})*?)\s*\}/g;
/** One form inside such a construct: `one {# second}`. */
const FORM = /(?:^|\s)([A-Za-z]+)\s*\{([^}]*)\}/g;
/** What `Intl.PluralRules` can select. The renderer falls back to `other`. */
const CATEGORIES = new Set(["zero", "one", "two", "few", "many", "other"]);

/** Whether the SPA could render this string's plurals, and not only find them. */
function pluralProblems(where, key, text) {
  const out = [];
  if (typeof text !== "string") return out;
  const parsed = [...text.matchAll(PLURAL)];
  const written = (text.match(/,\s*plural\s*,/g) ?? []).length;
  if (parsed.length !== written) {
    // The renderer leaves what it cannot parse in place, so this reaches a
    // user as ICU source rather than as a sentence.
    out.push(`${where}: ${key} has a plural the renderer cannot parse`);
    return out;
  }
  for (const [, name, forms] of parsed) {
    const categories = [...forms.matchAll(FORM)].map(([, category]) => category);
    if (!categories.includes("other")) {
      out.push(`${where}: ${key} has {${name}, plural, …} with no "other" form to fall back to`);
    }
    for (const category of categories) {
      if (!CATEGORIES.has(category)) {
        out.push(`${where}: ${key} has a plural form "${category}", which is not a plural category`);
      }
    }
  }
  return out;
}

/** `{name}` and ICU `{count, plural, …}` alike: what the string interpolates.
 *
 *  A plural's forms are prose, and prose after a `{` is not a placeholder —
 *  `{count, plural, one {You have # key} …}` interpolates `count`, not `You`.
 *  So each construct is flattened to its name before anything is counted;
 *  without that the two languages appear to disagree about every plural,
 *  because they start their sentences with different words. */
function placeholders(text) {
  if (typeof text !== "string") return new Set();
  const flattened = text.replace(PLURAL, (_whole, name) => `{${name}}`);
  return new Set([...flattened.matchAll(/\{\s*([A-Za-z0-9_]+)/g)].map(([, name]) => name));
}

/** The error codes the API can answer with, from the crate that defines them. */
function errorCodes(problems) {
  try {
    const listed = execFileSync(
      "cargo",
      ["run", "-q", "-p", "s32p-api", "--example", "error-codes"],
      { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] },
    );
    return listed.split("\n").map((line) => line.trim()).filter(Boolean);
  } catch (why) {
    // Not a reason to pass: the point of the check is the codes.
    problems.push(`could not list the API's error codes: ${why.stderr || why.message}`);
    return [];
  }
}

function main() {
  if (!frontendIsThere()) nothingToCheck(NAME);
  const problems = [];

  const loaded = new Map();
  for (const locale of LOCALES) {
    const path = catalogue(locale);
    if (!isFile(path)) {
      problems.push(`${shortPath(path)}: the ${locale} catalogue is missing`);
      continue;
    }
    try {
      loaded.set(locale, flatten(JSON.parse(read(path))));
    } catch (why) {
      problems.push(`${shortPath(path)}: ${why.message}`);
    }
  }
  if (loaded.size !== LOCALES.length) verdict(NAME, problems);

  // 1 and 2: the catalogues against each other.
  const every = new Set([...loaded.values()].flatMap((one) => [...one.keys()]));
  for (const key of [...every].sort()) {
    for (const locale of LOCALES) {
      const strings = loaded.get(locale);
      const text = strings.get(key);
      if (!strings.has(key)) {
        problems.push(`${shortPath(catalogue(locale))}: ${key} is missing`);
      } else if (typeof text !== "string" || text.trim() === "") {
        problems.push(`${shortPath(catalogue(locale))}: ${key} is empty`);
      } else {
        problems.push(...pluralProblems(shortPath(catalogue(locale)), key, text));
      }
    }
    if (LOCALES.every((locale) => typeof loaded.get(locale).get(key) === "string")) {
      // Every locale against the union, so neither language is the one the
      // other is measured against — a placeholder is either in all of them or
      // it is a bug in whichever is missing it.
      const named = LOCALES.map((locale) => [locale, placeholders(loaded.get(locale).get(key))]);
      const union = new Set(named.flatMap(([, names]) => [...names]));
      for (const name of union) {
        const has = named.filter(([, names]) => names.has(name)).map(([locale]) => locale);
        for (const [locale, names] of named) {
          if (!names.has(name)) {
            problems.push(
              `${shortPath(catalogue(locale))}: ${key} does not interpolate {${name}}, which ${has.join(" and ")} does`,
            );
          }
        }
      }
    }
  }

  // 3: the codes the backend can actually send.
  const codes = errorCodes(problems);
  for (const code of codes) {
    for (const locale of LOCALES) {
      if (!loaded.get(locale).has(`error.${code}`)) {
        problems.push(`${shortPath(catalogue(locale))}: error.${code} has no string`);
      }
    }
  }
  for (const key of every) {
    if (key.startsWith("error.") && !codes.includes(key.slice("error.".length))) {
      problems.push(`${key} is not a code the API answers with — renamed, or removed`);
    }
  }

  verdict(NAME, problems, `${every.size} keys, ${codes.length} error codes, ${LOCALES.join(" + ")}`);
}

main();

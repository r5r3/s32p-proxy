// The bucket-name rule, run rather than only type-checked.
//
// It exists twice — here and in `s32p-directory` — so that somebody does not
// learn about it from a round trip. Two copies of a rule drift; these cases are
// what makes the drift visible.

import assert from "node:assert/strict";
import { test } from "node:test";

import { nameProblem, suggest } from "./bucketName.ts";

test("a plain name is a name", () => {
  for (const name of ["data", "my-data", "a.b.c", "abc", "x9", "a".repeat(63)]) {
    if (name === "x9") continue; // two characters: covered below.
    assert.equal(nameProblem(name), null, name);
  }
});

test("the length is 3 to 63", () => {
  assert.equal(nameProblem("ab"), "tooShort");
  assert.equal(nameProblem(""), "tooShort");
  assert.equal(nameProblem("a".repeat(64)), "tooLong");
});

test("only lower case, digits, dots and dashes", () => {
  assert.equal(nameProblem("Data"), "characters");
  assert.equal(nameProblem("my_data"), "characters");
  assert.equal(nameProblem("my data"), "characters");
  assert.equal(nameProblem("dätä"), "characters");
});

test("a letter or a digit at each end", () => {
  assert.equal(nameProblem("-data"), "ends");
  assert.equal(nameProblem("data-"), "ends");
  assert.equal(nameProblem(".data"), "ends");
});

test("never two dots in a row", () => {
  // The rule that keeps a name out of path arithmetic.
  assert.equal(nameProblem("my..data"), "dots");
});

test("a suggestion is one the rule accepts, or nothing at all", () => {
  assert.equal(suggest("data"), "data");
  assert.equal(suggest("My Data"), "my-data");
  assert.equal(suggest("runs_2026"), "runs-2026");
  assert.equal(suggest("-weird-"), "weird");
  assert.equal(suggest("a..b"), "a.b");
  // Too short whatever is done to it: offer nothing rather than something the
  // service will refuse.
  assert.equal(suggest("ab"), "");
  assert.equal(suggest("_"), "");
  for (const directory of ["data", "My Data", "runs_2026", "-weird-", "a..b"]) {
    assert.equal(nameProblem(suggest(directory)), null, directory);
  }
});

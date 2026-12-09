// The public-name arithmetic the bucket page previews before a rename: a
// preview that disagrees with what the service makes is worse than none.

import assert from "node:assert/strict";
import { test } from "node:test";

import { publicBase, renamed, suffixOf } from "./publicName.ts";

const prefix = "j3ylgoctothw";

test("the suffix is what follows the prefix and its dash", () => {
  assert.equal(suffixOf(`${prefix}-data`), "data");
  assert.equal(suffixOf(`${prefix}-public-runs`), "public-runs");
  assert.equal(suffixOf(prefix), "");
});

test("a rename keeps the prefix, and an empty suffix is the bare prefix", () => {
  assert.equal(renamed(`${prefix}-data`, "other"), `${prefix}-other`);
  assert.equal(renamed(`${prefix}-data`, ""), prefix);
  assert.equal(renamed(prefix, "data"), `${prefix}-data`);
});

test("the address ends in a slash, and there is none without an endpoint", () => {
  assert.equal(publicBase("https://s3.example/", `${prefix}-data`), `https://s3.example/${prefix}-data/`);
  assert.equal(publicBase(undefined, prefix), null);
  assert.equal(publicBase("", prefix), null);
});

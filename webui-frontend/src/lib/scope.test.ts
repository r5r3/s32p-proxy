// The scope editor asks for the password exactly when the service will: run,
// because a disagreement is either a needless prompt or a refused save.

import assert from "node:assert/strict";
import { test } from "node:test";

import { widens } from "./scope.ts";

test("every bucket is the widest scope there is", () => {
  assert.equal(widens(null, null), false);
  assert.equal(widens(null, ["b-1"]), false);
  assert.equal(widens(["b-1"], null), true);
});

test("a bucket the scope did not name widens it; fewer or the same do not", () => {
  assert.equal(widens(["b-1"], ["b-1", "b-2"]), true);
  assert.equal(widens(["b-1", "b-2"], ["b-1"]), false);
  assert.equal(widens(["b-1"], ["b-1"]), false);
  assert.equal(widens(["b-1"], []), false);
  assert.equal(widens([], ["b-1"]), true);
});

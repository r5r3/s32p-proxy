import assert from "node:assert/strict";
import { test } from "node:test";

import { moved } from "./combobox.ts";

test("the highlight starts at neither end", () => {
  // Nothing is highlighted until somebody asks for it: Enter before that
  // submits what they typed, not the first thing the directory offered.
  assert.equal(moved(null, 1, 3), 0);
  assert.equal(moved(null, -1, 3), 2, "up reaches the end of a long list in one key");
});

test("it moves and wraps", () => {
  assert.equal(moved(0, 1, 3), 1);
  assert.equal(moved(1, -1, 3), 0);
  assert.equal(moved(2, 1, 3), 0, "past the end is the start again");
  assert.equal(moved(0, -1, 3), 2, "and back the other way");
});

test("an empty list highlights nothing, whatever is pressed", () => {
  assert.equal(moved(null, 1, 0), null);
  assert.equal(moved(0, 1, 0), null, "even when something was highlighted before");
});

test("one option is its own neighbour", () => {
  assert.equal(moved(null, 1, 1), 0);
  assert.equal(moved(0, 1, 1), 0);
  assert.equal(moved(0, -1, 1), 0);
});

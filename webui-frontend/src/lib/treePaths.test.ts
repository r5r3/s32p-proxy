// The tree's path arithmetic, run rather than only type-checked.
//
// It is small, and every one of these is a place a browse page can silently
// address the wrong directory.

import assert from "node:assert/strict";
import { test } from "node:test";

import { ancestorsOf, childIn, keyOf, lastSegment, partsOf } from "./treePaths.ts";

test("two different nodes never share a key", () => {
  // A root called `a` with path `b/c`, and one called `a\0b` with path `c`,
  // would collide under any separator a name may contain.
  assert.notEqual(keyOf("a", "b/c"), keyOf("a/b", "c"));
  assert.equal(keyOf("scratch", ""), "scratch\u0000");
  assert.equal(keyOf("scratch", "alice"), "scratch\u0000alice");
});

test("a key comes apart into exactly what went into it", () => {
  for (const [root, path] of [
    ["scratch", ""],
    ["scratch", "alice/runs"],
    ["a/b", "c"],
    ["one two", "a directory with spaces"],
  ]) {
    assert.deepEqual(partsOf(keyOf(root, path)), { root, path });
  }
});

test("a child of the root is the child alone", () => {
  assert.equal(childIn("", "alice"), "alice");
  assert.equal(childIn("alice", "runs"), "alice/runs");
  assert.equal(childIn("alice/runs", "2026"), "alice/runs/2026");
});

test("the ancestors of a path are what has to be open above it", () => {
  assert.deepEqual(ancestorsOf(""), [""]);
  assert.deepEqual(ancestorsOf("alice"), [""]);
  assert.deepEqual(ancestorsOf("alice/runs"), ["", "alice"]);
  assert.deepEqual(ancestorsOf("alice/runs/2026"), ["", "alice", "alice/runs"]);
});

test("a node is called by its last segment, and the root by its name", () => {
  assert.equal(lastSegment("", "scratch"), "scratch");
  assert.equal(lastSegment("alice", "scratch"), "alice");
  assert.equal(lastSegment("alice/runs/2026", "scratch"), "2026");
});

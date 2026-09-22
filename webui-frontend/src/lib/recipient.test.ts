// Whom a share is for, run rather than only type-checked.
//
// The character set is the reason: a recipient goes into a signed URL path, so
// a value this accepts and the service refuses is a round trip somebody did not
// need — and one that both accept but that is not one path segment would be a
// signature failure at best.

import assert from "node:assert/strict";
import { test } from "node:test";

import { fromWire, typed, wire } from "./recipient.ts";

test("a bare name is a person", () => {
  assert.deepEqual(typed("alice"), { kind: "user", value: "alice" });
  assert.deepEqual(typed("  alice  "), { kind: "user", value: "alice" });
});

test("a group is spelled out, and so may a person be", () => {
  assert.deepEqual(typed("group:physics"), { kind: "group", value: "physics" });
  assert.deepEqual(typed("user:alice"), { kind: "user", value: "alice" });
});

test("a share cannot be made to a uid or to a key", () => {
  // Both appear in a listing and can be withdrawn; neither can be granted.
  assert.equal(typed("uid:4242"), null);
  assert.equal(typed("key:alice-ci"), null);
});

test("nothing outside the character set becomes a recipient", () => {
  // Each of these would be more than one path segment, or would end the path.
  for (const written of ["", "  ", "a/b", "alice?x=1", "group:a/b", "-alice", "user:"]) {
    assert.equal(typed(written), null, written);
  }
});

test("what a listing carries comes back apart, including what cannot be made", () => {
  assert.deepEqual(fromWire("uid:4242"), { kind: "uid", value: "4242" });
  assert.deepEqual(fromWire("key:alice-ci"), { kind: "key", value: "alice-ci" });
  assert.deepEqual(fromWire("group:domain.users"), { kind: "group", value: "domain.users" });
  assert.equal(fromWire("uid:nope"), null);
  assert.equal(fromWire("nonsense"), null);
});

test("a name with a colon in it belongs to its kind, not to the split", () => {
  // `user:a:b` is not a user called `a`: the value is held to a charset that
  // has no colon in it, so the whole thing is refused rather than truncated.
  assert.equal(fromWire("user:a:b"), null);
});

test("round trip", () => {
  for (const written of ["user:alice", "group:physics", "uid:4242", "key:alice-ci"]) {
    assert.equal(wire(fromWire(written)!), written);
  }
});

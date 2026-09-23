import assert from "node:assert/strict";
import { test } from "node:test";

import { matching, queryFor, type Suggestion } from "./suggest.ts";

const user = (value: string): Suggestion => ({ to: { kind: "user", value } });
const group = (value: string): Suggestion => ({ to: { kind: "group", value } });

test("too little typed is not worth a round trip", () => {
  assert.equal(queryFor(""), null);
  assert.equal(queryFor("ph"), null);
  assert.equal(queryFor("  ph  "), null);
  assert.equal(queryFor("phy"), "phy");
});

test("a kind prefix says which kind, not what to search for", () => {
  // `group:phy` searches for `phy`. Searching for the literal `group:phy`
  // would match nothing in any directory.
  assert.equal(queryFor("group:phy"), "phy");
  assert.equal(queryFor("user:mmu"), "mmu");
  // The prefix alone is not three characters of anything to look for.
  assert.equal(queryFor("group:"), null);
  assert.equal(queryFor("group:ph"), null);
});

test("characters are counted, not bytes", () => {
  // Three characters of a name somebody may well type here.
  assert.equal(queryFor("müß"), "müß");
});

test("a kind prefix narrows what is offered", () => {
  const found = [user("physicist"), group("physics")];
  assert.deepEqual(matching("phy", found), found, "nothing typed, nothing ruled out");
  assert.deepEqual(matching("group:phy", found), [group("physics")]);
  assert.deepEqual(matching("user:phy", found), [user("physicist")]);
  assert.deepEqual(matching("uid:12", found), [], "not a kind a share can be made to");
});

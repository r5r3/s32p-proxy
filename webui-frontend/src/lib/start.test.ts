// The checklist's rules, run rather than only type-checked.
//
// `start.ts` is the one piece of the getting-started page that is a decision
// rather than a layout, and §7.6 names the cases it has to get right: after a
// partial completion, after a key is deleted, in a second browser, a year
// later. Those are cheap to check here and expensive to check by hand.
//
// Run by `node --test` (pixi run check-logic). No test framework: Node has one,
// and this file imports nothing but the module under test.

import assert from "node:assert/strict";
import { test } from "node:test";

import { settled, steps } from "./start.ts";

const noKeys = { keys: [], max_keys: 5 };
const oneKey = { keys: [{ access_key: "alice" }], max_keys: 5 };
const usedKey = { keys: [{ access_key: "alice", last_used_at_epoch_secs: 1 }], max_keys: 5 };

const noBuckets = { buckets: [], conflicts: [] };
const ownedBucket = {
  buckets: [{ bucket_id: "b-1", name: "data", access: "read_write", owned: true, name_source: { kind: "owner" as const } }],
  conflicts: [],
};
const sharedOnly = {
  buckets: [{ bucket_id: "b-2", name: "theirs", access: "read_only", owned: false, name_source: { kind: "owner" as const } }],
  conflicts: [],
};

const by = (id: string, list: ReturnType<typeof steps>) =>
  list.find((step) => step.id === id) ?? assert.fail(`no step ${id}`);

test("nothing is done before anything has been done", () => {
  const list = steps(noKeys, noBuckets);
  assert.deepEqual(list.map((step) => step.done), [false, false, false, false]);
  assert.equal(settled(list), false);
});

test("a step is done because the state says so, not because it was clicked", () => {
  // This is the whole point of §7.6: somebody who did all of it from a login
  // node opens the portal for the first time and is already finished.
  const list = steps(usedKey, ownedBucket);
  assert.equal(by("key", list).done, true);
  assert.equal(by("bucket", list).done, true);
  assert.equal(by("client", list).done, true);
  assert.equal(settled(list), true, "and the checklist gets out of the way");
});

test("a bucket somebody shared with you is not a bucket of your own", () => {
  assert.equal(by("bucket", steps(oneKey, sharedOnly)).done, false);
});

test("a key nothing has used leaves the client step open", () => {
  const list = steps(oneKey, ownedBucket);
  assert.equal(by("key", list).done, true);
  assert.equal(by("client", list).done, false);
  assert.equal(settled(list), false);
});

test("deleting the last key undoes the steps that depended on it", () => {
  // The case a remembered-progress wizard gets wrong, and the reason this is
  // derived from state at all.
  assert.equal(settled(steps(usedKey, ownedBucket)), true);
  assert.equal(settled(steps(noKeys, ownedBucket)), false);
});

test("sharing is optional: never done, and never in the way", () => {
  const share = by("share", steps(usedKey, ownedBucket));
  assert.equal(share.optional, true);
  assert.equal(share.done, false);
  assert.equal(share.here, true, "the share dialog is in the portal (§7.2)");
  assert.equal(settled(steps(usedKey, ownedBucket)), true, "optional does not hold it open");
});

test("an answer that never arrived is not a step that is done", () => {
  const list = steps(null, null);
  assert.deepEqual(list.map((step) => step.done), [false, false, false, false]);
});

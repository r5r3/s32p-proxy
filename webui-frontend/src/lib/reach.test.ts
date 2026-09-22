// The two local joins *My buckets* is built from, run rather than only
// type-checked.
//
// Both exist because §7.0 forbids a call per row: "which of my keys can see
// this bucket" is the key list intersected with each key's scope, and getting
// that wrong is the kind of mistake that reads as plausible on screen.

import assert from "node:assert/strict";
import { test } from "node:test";

import type { BucketEntry } from "./buckets.ts";
import type { KeyView } from "./keys.ts";
import { ordered, reaching } from "./reach.ts";

const key = (access_key: string, extra: Partial<KeyView> = {}): KeyView => ({
  access_key,
  ...extra,
});

const bucket = (bucket_id: string, name: string, owned: boolean): BucketEntry => ({
  bucket_id,
  name,
  access: "read_write",
  owned,
  name_source: { kind: "owner" },
});

test("a key with no scope reaches every bucket its owner can see", () => {
  const keys = [key("alice")];
  assert.deepEqual(reaching(keys, "b-1").map((k) => k.access_key), ["alice"]);
  assert.deepEqual(reaching(keys, "b-anything").map((k) => k.access_key), ["alice"]);
});

test("a scoped key reaches what it names and nothing else", () => {
  const keys = [key("alice-ci", { scope: ["b-1"] })];
  assert.deepEqual(reaching(keys, "b-1").map((k) => k.access_key), ["alice-ci"]);
  assert.deepEqual(reaching(keys, "b-2"), []);
});

test("a key scoped to nothing reaches nothing", () => {
  assert.deepEqual(reaching([key("alice-off", { scope: [] })], "b-1"), []);
});

test("a disabled key reaches nothing, whatever its scope says", () => {
  // S3 refuses it, so saying it reaches a bucket would be a lie on the one
  // page somebody looks at to find out why a client stopped working.
  const keys = [key("alice-old", { disabled_at_epoch_secs: 1_700_000_000 })];
  assert.deepEqual(reaching(keys, "b-1"), []);
});

test("the keys that reach a bucket are named in the order they are held", () => {
  const keys = [key("alice"), key("alice-ci", { scope: ["b-2"] }), key("alice-web")];
  assert.deepEqual(reaching(keys, "b-1").map((k) => k.access_key), ["alice", "alice-web"]);
});

test("your own buckets come first, and each group reads alphabetically", () => {
  const list = [
    bucket("b-3", "zebra", true),
    bucket("b-1", "alpha", false),
    bucket("b-2", "beta", true),
    bucket("b-4", "aardvark", false),
  ];
  assert.deepEqual(
    ordered(list).map((b) => b.name),
    ["beta", "zebra", "aardvark", "alpha"],
  );
});

test("ordering does not disturb the list it was given", () => {
  // The store holds it, and more than one page reads it.
  const list = [bucket("b-2", "beta", false), bucket("b-1", "alpha", true)];
  ordered(list);
  assert.deepEqual(list.map((b) => b.name), ["beta", "alpha"]);
});

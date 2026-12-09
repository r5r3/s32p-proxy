// The browse tree's order, run: directories first, then names as people read
// them rather than as code points sort them.

import assert from "node:assert/strict";
import { test } from "node:test";

import type { BrowseEntry } from "./browse.ts";
import { ordered } from "./treeOrder.ts";

const entry = (name: string, is_dir: boolean | undefined): BrowseEntry =>
  is_dir === undefined
    ? { name, symlink: true }
    : { name, symlink: false, meta: { is_dir, uid: 1, gid: 1, mode: 0o755, size: 0, mtime: 0 } };

test("directories come before files and unreadable entries", () => {
  const names = ordered([
    entry("README.txt", false),
    entry("zeta", true),
    entry("broken", undefined),
    entry("alpha", true),
  ]).map((e) => e.name);
  assert.deepEqual(names, ["alpha", "zeta", "broken", "README.txt"]);
});

test("case is ignored and numbers sort by value", () => {
  const names = ordered([
    entry("run-10", true),
    entry("Run-9", true),
    entry("run-1", true),
  ]).map((e) => e.name);
  assert.deepEqual(names, ["run-1", "Run-9", "run-10"]);
});

test("the input is left as it was", () => {
  const input = [entry("b", false), entry("a", true)];
  ordered(input);
  assert.deepEqual(input.map((e) => e.name), ["b", "a"]);
});

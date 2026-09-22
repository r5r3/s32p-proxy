// Which listed directories offer a register action, and what the others say
// instead (design §7.1).
//
// Run rather than only type-checked, because every one of these answers is a
// sentence on the screen and the wrong one sends somebody to the help desk.

import assert from "node:assert/strict";
import { test } from "node:test";

import type { BrowseEntry, BrowseListing } from "./browse.ts";
import { childPath, registerable } from "./registerable.ts";

const listing = (register_root: string | undefined): BrowseListing => ({
  root: "scratch",
  path: "alice",
  data_path: "/scratch/users/alice",
  register_root,
  entries: [],
});

const dir = (name: string, owner: string | undefined): BrowseEntry => ({
  name,
  symlink: false,
  meta: { is_dir: true, uid: 1000, gid: 1000, owner, mode: 0o750, size: 4096, mtime: 0 },
});

const none = new Set<string>();

test("a directory you own, under a root that allows it, can be registered", () => {
  const verdict = registerable(dir("runs", "alice"), listing("scratch"), "alice", none);
  assert.deepEqual(verdict, { can: true, path: "/scratch/users/alice/runs" });
});

test("a file is not a directory, and neither is a link leading nowhere", () => {
  const file: BrowseEntry = {
    name: "readme.txt",
    symlink: false,
    meta: { is_dir: false, uid: 1000, gid: 1000, mode: 0o644, size: 12, mtime: 0 },
  };
  const broken: BrowseEntry = { name: "out", symlink: true };
  for (const entry of [file, broken]) {
    const verdict = registerable(entry, listing("scratch"), "alice", none);
    assert.equal(verdict.can, false);
    assert.equal(verdict.can === false && verdict.why, "notADirectory");
  }
});

test("where no root allows registering, that is the reason and not ownership", () => {
  // The listing came through a root with `browse` only, and nothing above it
  // adds the right. Saying "not yours" here would be a lie.
  const verdict = registerable(dir("runs", "alice"), listing(undefined), "alice", none);
  assert.equal(verdict.can === false && verdict.why, "noRootHere");
});

test("somebody else's directory is theirs to register, not yours", () => {
  const verdict = registerable(dir("runs", "bob"), listing("scratch"), "alice", none);
  assert.equal(verdict.can === false && verdict.why, "notYours");
});

test("a directory whose owner has no name is not yours either", () => {
  // A departed account, or a uid NSS cannot resolve. The cautious answer.
  const verdict = registerable(dir("runs", undefined), listing("scratch"), "alice", none);
  assert.equal(verdict.can === false && verdict.why, "notYours");
});

test("a directory one of your buckets already serves says so", () => {
  const registered = new Set(["/scratch/users/alice/runs"]);
  const verdict = registerable(dir("runs", "alice"), listing("scratch"), "alice", registered);
  assert.equal(verdict.can === false && verdict.why, "alreadyRegistered");
});

test("the path is joined once, and the same way every time", () => {
  assert.equal(childPath(listing("scratch"), "runs"), "/scratch/users/alice/runs");
  const root: BrowseListing = { ...listing("scratch"), data_path: "/" };
  assert.equal(childPath(root, "scratch"), "/scratch");
});

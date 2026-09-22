// The routing rules, run rather than only type-checked.
//
// Two of them are worth executing. Matching, because `:key` segments arrived
// for one page (§7.4) and a router nobody tests is a router that silently
// stops matching. And `access`, because the alternative — each page checking
// for itself — is what let `/profile` go on showing a key list after its owner
// had signed out.

import assert from "node:assert/strict";
import { test } from "node:test";

import { type Route, access, findRoute } from "./routing.ts";

/** Routes only need a distinguishable `component` here. */
const page = (name: string) => name as unknown as Route["component"];

const table: Route[] = [
  { path: "/", component: page("home") },
  { path: "/browse", component: page("browse"), needsSession: true },
  { path: "/buckets/:id", component: page("bucket"), needsSession: true },
  { path: "/getting-started", component: page("start"), needsSession: true },
  { path: "/profile", component: page("profile"), needsSession: true },
  { path: "/not-entitled", component: page("notEntitled") },
  { path: "/keys/:key/secret", component: page("secret") },
];

const found = (path: string) => findRoute(table, path);

test("a plain path finds its page, however it is spelled", () => {
  assert.equal(found("/")?.route.component, page("home"));
  assert.equal(found("/profile")?.route.component, page("profile"));
  assert.equal(found("/getting-started")?.route.component, page("start"));
  assert.equal(found("/browse")?.route.component, page("browse"));
  assert.deepEqual(found("/buckets/bkt-data")?.params, { id: "bkt-data" });
  assert.equal(found("/profile/")?.route.component, page("profile"), "a trailing slash is none");
  assert.equal(found("")?.route.component, page("home"));
});

test("a parameter segment is handed to the page", () => {
  assert.deepEqual(found("/keys/alice-ci/secret")?.params, { key: "alice-ci" });
  // The address carries an access key ID, which may need escaping.
  assert.deepEqual(found("/keys/alice%20ci/secret")?.params, { key: "alice ci" });
});

test("an escape that will not decode is kept as it was written", () => {
  // Not an exception, and not a blank page: the page says it has no such key.
  assert.deepEqual(found("/keys/%/secret")?.params, { key: "%" });
});

test("a parameter matches one segment and never none", () => {
  assert.equal(found("/keys//secret"), null, "an empty segment is not a key");
  assert.equal(found("/keys/a/b/secret"), null, "nor is a path");
  assert.equal(found("/keys/alice-ci"), null);
  assert.equal(found("/nothing-here"), null);
});

test("a page behind the login is not rendered without one", () => {
  const profile = found("/profile")!.route;
  assert.equal(access(profile, false, false), "wait", "not yet known: one frame, not a flash");
  assert.equal(access(profile, true, false), "signIn");
  assert.equal(access(profile, true, true), "render");
});

test("a public page is rendered whoever is asking", () => {
  const home = found("/")!.route;
  // §7.8: their password was right and no token was issued, so there is no
  // session for that page to be behind.
  const notEntitled = found("/not-entitled")!.route;
  // §7.4: it renders in-memory state and nothing else, so a session protects
  // nothing here — and a blip that unmounted it would destroy a secret.
  const secret = found("/keys/alice/secret")!.route;
  for (const route of [home, notEntitled, secret]) {
    assert.equal(access(route, false, false), "render");
    assert.equal(access(route, true, false), "render");
    assert.equal(access(route, true, true), "render");
  }
});

test("an address that matches nothing is the not-found page, not the login", () => {
  assert.equal(access(null, true, false), "render");
});

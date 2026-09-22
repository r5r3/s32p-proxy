// Every page of the portal, in one table (design §6.1: the router is fifty
// lines, and this is the part worth reading).
//
// `:key` is a parameter the page reads back with `routeParams()`. Phases 3–5
// add their pages here: /buckets, /browse, /conflicts.

import type { Route } from "../lib/router.svelte";

import Browse from "./Browse.svelte";
import Bucket from "./Bucket.svelte";
import Home from "./Home.svelte";
import NotEntitled from "./NotEntitled.svelte";
import Profile from "./Profile.svelte";
import Secret from "./Secret.svelte";
import Start from "./Start.svelte";

export const routes: Route[] = [
  // Public: it is the login form while there is no session, and *My buckets*
  // once there is.
  { path: "/", component: Home },
  { path: "/browse", component: Browse, needsSession: true },
  // The address carries the bucket id, which is what every route that acts on
  // a bucket is built from.
  { path: "/buckets/:id", component: Bucket, needsSession: true },
  { path: "/getting-started", component: Start, needsSession: true },
  { path: "/profile", component: Profile, needsSession: true },
  // Public, and it has to be: the person's password was right and `admind`
  // issued no token, so there is no session for this page to be behind (§7.8).
  { path: "/not-entitled", component: NotEntitled },
  // The address carries the access key ID, never the secret (§7.4) — and this
  // page is **public on purpose**. It renders nothing but what is in memory,
  // so there is nothing here a session protects; and putting it behind one
  // would mean a network blip, which `refresh()` deliberately reads as signed
  // out, could unmount the one view a secret is ever shown in. Signing out
  // drops the secret explicitly instead (`endSession`).
  { path: "/keys/:key/secret", component: Secret },
];

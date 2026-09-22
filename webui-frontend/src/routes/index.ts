// Every page of the portal, in one table (design §6.1: the router is fifty
// lines, and this is the part worth reading).
//
// `:key` is a parameter the page reads back with `routeParams()`. Phases 3–5
// add their pages here: /buckets, /browse, /conflicts.

import type { Route } from "../lib/router.svelte";

import Home from "./Home.svelte";
import NotEntitled from "./NotEntitled.svelte";
import Profile from "./Profile.svelte";
import Secret from "./Secret.svelte";

export const routes: Route[] = [
  { path: "/", component: Home },
  { path: "/profile", component: Profile },
  { path: "/not-entitled", component: NotEntitled },
  // The address carries the access key ID, never the secret (§7.4).
  { path: "/keys/:key/secret", component: Secret },
];

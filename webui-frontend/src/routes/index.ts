// Every page of the portal, in one table (design §6.1: the router is fifty
// lines, and this is the part worth reading).
//
// Phases 2–5 add their pages here: /profile, /buckets, /browse, /conflicts.

import type { Route } from "../lib/router.svelte";

import Home from "./Home.svelte";
import NotEntitled from "./NotEntitled.svelte";

export const routes: Route[] = [
  { path: "/", component: Home },
  { path: "/not-entitled", component: NotEntitled },
];

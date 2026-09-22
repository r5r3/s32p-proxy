// Fifty lines of router, instead of a framework.
//
// The portal is a handful of pages behind one login (design §6.1). What
// SvelteKit would add here is file-based routing and a set of conventions
// shaped by server rendering, which this product does not do — so the paths
// live in one table, in `routes/index.ts`, where they can be read in one go.
//
// The backend serves `index.html` for every path it does not own, so these are
// real paths and not fragments: a bookmark works, and so does the browser's
// back button.
//
// This file is the reactive shell. The matching, and the rule about which
// pages are behind the login, are in `routing.ts`, which a test can run.

import type { Component } from "svelte";

import { type Route, findRoute, normalise } from "./routing";

export type { Route };

let routes: Route[] = [];
const current = $state({ path: location.pathname });

/** Called once, from `main.ts`, with the table in `routes/index.ts`. */
export function startRouting(table: Route[]): void {
  routes = table;
  addEventListener("popstate", () => {
    current.path = location.pathname;
  });
}

/** The route the current address names, or `null` when nothing matches. */
export function currentRoute(): Route | null {
  return findRoute(routes, current.path)?.route ?? null;
}

/** The component for the current path, or `null` when nothing matches. */
export function currentComponent(): Component | null {
  return currentRoute()?.component ?? null;
}

/**
 * The `:name` segments of the current route.
 *
 * One route needs this: the "secret issued" view (§7.4), whose address carries
 * the access key ID it is about — which is not a secret, so a bookmark or a
 * pasted URL gives nothing away. The secret itself is in memory only.
 */
export function routeParams(): Record<string, string> {
  return findRoute(routes, current.path)?.params ?? {};
}

export function currentPath(): string {
  return normalise(current.path);
}

/** Go to `path` without reloading the page. */
export function navigate(path: string, options: { replace?: boolean } = {}): void {
  if (normalise(path) === normalise(current.path)) return;
  history[options.replace ? "replaceState" : "pushState"]({}, "", path);
  current.path = path;
  scrollTo(0, 0);
}

/** For a link that should route rather than reload: `onclick={intercept}`. */
export function intercept(event: MouseEvent): void {
  const link = (event.currentTarget as HTMLAnchorElement | null)?.getAttribute("href");
  if (link === null || link === undefined || event.defaultPrevented) return;
  if (event.metaKey || event.ctrlKey || event.shiftKey || event.button !== 0) return;
  event.preventDefault();
  navigate(link);
}

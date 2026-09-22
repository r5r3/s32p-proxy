// Fifty lines of router, instead of a framework.
//
// The portal is a handful of pages behind one login (design §6.1). What
// SvelteKit would add here is file-based routing and a set of conventions
// shaped by server rendering, which this product does not do — so the paths
// live in one table below, where they can be read in one go.
//
// The backend serves `index.html` for every path it does not own, so these are
// real paths and not fragments: a bookmark works, and so does the browser's
// back button.

import type { Component } from "svelte";

/** A path, with `:name` for a segment the page reads back with [`routeParams`]. */
export type Route = { path: string; component: Component };

let routes: Route[] = [];
const current = $state({ path: location.pathname });

/** Called once, from `main.ts`, with the table in `routes/index.ts`. */
export function startRouting(table: Route[]): void {
  routes = table;
  addEventListener("popstate", () => {
    current.path = location.pathname;
  });
}

/** The component for the current path, or `null` when nothing matches. */
export function currentComponent(): Component | null {
  return resolve()?.component ?? null;
}

/**
 * The `:name` segments of the current route.
 *
 * One route needs this: the "secret issued" view (§7.4), whose address carries
 * the access key ID it is about — which is not a secret, so a bookmark or a
 * pasted URL gives nothing away. The secret itself is in memory only.
 */
export function routeParams(): Record<string, string> {
  return resolve()?.params ?? {};
}

/** The first route whose path matches, and what its parameters then are. */
function resolve(): { component: Component; params: Record<string, string> } | null {
  const path = normalise(current.path);
  for (const route of routes) {
    const params = match(normalise(route.path), path);
    if (params !== null) return { component: route.component, params };
  }
  return null;
}

function match(route: string, path: string): Record<string, string> | null {
  const wanted = route.split("/");
  const given = path.split("/");
  if (wanted.length !== given.length) return null;
  const params: Record<string, string> = {};
  for (const [at, segment] of wanted.entries()) {
    if (!segment.startsWith(":")) {
      if (segment !== given[at]) return null;
      continue;
    }
    if (given[at] === "") return null;
    params[segment.slice(1)] = decode(given[at]);
  }
  return params;
}

/** A segment as it was written. `decodeURIComponent` throws on a malformed
 *  escape, and a bad address is a page that says so, never a blank one. */
function decode(segment: string): string {
  try {
    return decodeURIComponent(segment);
  } catch {
    return segment;
  }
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

function normalise(path: string): string {
  const without = path.replace(/\/+$/, "");
  return without === "" ? "/" : without;
}

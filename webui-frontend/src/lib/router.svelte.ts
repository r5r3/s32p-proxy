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
  const path = normalise(current.path);
  return routes.find((route) => normalise(route.path) === path)?.component ?? null;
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

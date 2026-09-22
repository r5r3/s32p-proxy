// Which page an address names, and whether this browser may see it.
//
// Plain TypeScript, no runes: the reactive shell is `router.svelte.ts`, and
// what lives here is the part that is a decision rather than a subscription —
// so it can be run by a test (`pixi run check-logic`) rather than only
// type-checked.

import type { Component } from "svelte";

/** A path, with `:name` for a segment the page reads back with `routeParams`. */
export type Route = {
  path: string;
  component: Component;
  /**
   * Whether this page is behind the login.
   *
   * Stated here rather than checked inside each page, because a page that
   * forgets to check does not fail loudly — it keeps rendering what it loaded
   * while somebody was still signed in. That is what `/profile` did after a
   * sign-out: the key list stayed on the screen.
   */
  needsSession?: boolean;
};

/** What the shell should do with a route, for a browser in a given state. */
export type Access =
  /** Show the page. */
  | "render"
  /** Nothing yet: we do not know whether there is a session. One frame. */
  | "wait"
  /** Not for this browser. Send them to the login. */
  | "signIn";

export function access(route: Route | null, known: boolean, signedIn: boolean): Access {
  // An address that matches nothing is the "not found" page, which is for
  // everybody — and answering it with a login form would be a lie about why
  // it is not there.
  if (route === null || route.needsSession !== true) return "render";
  if (!known) return "wait";
  return signedIn ? "render" : "signIn";
}

/** The first route whose path matches, and what its parameters then are. */
export function findRoute(
  routes: Route[],
  path: string,
): { route: Route; params: Record<string, string> } | null {
  const wanted = normalise(path);
  for (const route of routes) {
    const params = match(normalise(route.path), wanted);
    if (params !== null) return { route, params };
  }
  return null;
}

export function normalise(path: string): string {
  const without = path.replace(/\/+$/, "");
  return without === "" ? "/" : without;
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

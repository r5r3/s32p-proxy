// Paths inside a browse root, as the tree addresses them.
//
// A node is a root's name and a path beneath it, `/`-separated, empty for the
// root itself — which is exactly what `GET /v1/browse` takes, so nothing here
// computes a path the service would have to be asked about.

/** A node's identity. The separator is a NUL, which no root name and no path
 *  component can contain, so two different nodes can never collide. */
export function keyOf(root: string, path: string): string {
  return `${root}\u0000${path}`;
}

/** A key taken apart again: the root's name, and the path beneath it. Exact,
 *  because the separator is the one character neither part may contain. */
export function partsOf(key: string): { root: string; path: string } {
  const at = key.indexOf("\u0000");
  return { root: key.slice(0, at), path: key.slice(at + 1) };
}

/** `name` inside `path`, still relative to the root. */
export function childIn(path: string, name: string): string {
  return path === "" ? name : `${path}/${name}`;
}

/**
 * Every directory above `path`, outermost first, not including `path` itself.
 *
 * What *jump to path* opens so that the tree shows where it landed: `a/b/c`
 * needs the root, `a` and `a/b` on the screen before `a/b/c` can be under
 * anything.
 */
export function ancestorsOf(path: string): string[] {
  const segments = path.split("/").filter((segment) => segment !== "");
  const out = [""];
  for (let at = 0; at < segments.length - 1; at += 1) {
    out.push(segments.slice(0, at + 1).join("/"));
  }
  return out;
}

/** What a node is called: its last segment, or the root's own name. */
export function lastSegment(path: string, rootName: string): string {
  const segments = path.split("/").filter((segment) => segment !== "");
  return segments.length === 0 ? rootName : segments[segments.length - 1];
}

// The browse tree: which directories are open, and what is in them.
//
// One call per **expansion**, never one per row (design §7.0). A node that
// nobody opens is never fetched, and a node that has been opened is not
// fetched again until somebody asks for it — opening and closing the same
// directory costs one call, not two.
//
// The roots are the exception, and deliberately: `GET /v1/browse` answers them
// whatever else was asked, so having them on the screen from the start costs
// nothing at all.

import { type BrowseEntry, type BrowseListing, type BrowseRoot, browse } from "./browse";
import { ancestorsOf, keyOf, partsOf } from "./treePaths";

export type Node = {
  /** The directory as the service described it; `null` until it has answered. */
  listing: BrowseListing | null;
  /** Its children, across however many pages have been asked for. */
  entries: BrowseEntry[];
  loading: boolean;
  /** Why this directory could not be listed — a refusal belongs in its own
   *  place in the tree, not in a banner over the whole page. "Too large to
   *  list" is the case §7.1 names, and *jump to path* is the way out of it. */
  failed: string | null;
};

export const tree = $state<{
  roots: BrowseRoot[];
  nodes: Record<string, Node>;
  open: Record<string, boolean>;
  loadingRoots: boolean;
  /** Why the roots could not be read. Nothing else can be shown without them. */
  trouble: string | null;
  known: boolean;
}>({ roots: [], nodes: {}, open: {}, loadingRoots: false, trouble: null, known: false });

function node(key: string): Node {
  return tree.nodes[key] ?? { listing: null, entries: [], loading: false, failed: null };
}

function put(key: string, next: Node): void {
  tree.nodes = { ...tree.nodes, [key]: next };
}

/** The roots this person may look in. They are the tree's first level. */
export async function loadRoots(): Promise<void> {
  tree.loadingRoots = true;
  const answer = await browse({});
  tree.loadingRoots = false;
  tree.known = true;
  if (!answer.ok) {
    tree.trouble = answer.failure.message;
    return;
  }
  tree.trouble = null;
  tree.roots = answer.value.roots;
}

/** Read one directory, replacing what was there. */
export async function fetchNode(root: string, path: string): Promise<void> {
  const key = keyOf(root, path);
  put(key, { ...node(key), loading: true, failed: null });
  const answer = await browse({ root, path: path === "" ? undefined : path });
  if (!answer.ok) {
    put(key, { ...node(key), loading: false, failed: answer.failure.message });
    return;
  }
  const listing = answer.value.listing ?? null;
  put(key, { listing, entries: listing?.entries ?? [], loading: false, failed: null });
}

/** The next page of a directory already open, appended to what it holds. */
export async function fetchMore(root: string, path: string): Promise<void> {
  const key = keyOf(root, path);
  const held = node(key);
  const after = held.listing?.next;
  if (after === undefined) return;
  put(key, { ...held, loading: true });
  const answer = await browse({ root, path: path === "" ? undefined : path, after });
  if (!answer.ok) {
    put(key, { ...node(key), loading: false, failed: answer.failure.message });
    return;
  }
  const listing = answer.value.listing ?? null;
  put(key, {
    listing,
    entries: [...held.entries, ...(listing?.entries ?? [])],
    loading: false,
    failed: null,
  });
}

/** Open a directory, reading it the first time. */
export async function openNode(root: string, path: string): Promise<void> {
  tree.open = { ...tree.open, [keyOf(root, path)]: true };
  // Opening and closing the same directory costs one call, not two.
  if (nodeAt(root, path).listing === null) await fetchNode(root, path);
}

/**
 * Read the roots again, and every directory that is open.
 *
 * The honest answer to "somebody else may have changed this" (§7.0): a button,
 * not polling. It costs one call per directory the person has opened, which is
 * a number they chose.
 */
export async function refreshTree(): Promise<void> {
  await loadRoots();
  const open = Object.entries(tree.open)
    .filter(([, yes]) => yes)
    .map(([key]) => partsOf(key));
  await Promise.all(open.map(({ root, path }) => fetchNode(root, path)));
}

export function closeNode(root: string, path: string): void {
  tree.open = { ...tree.open, [keyOf(root, path)]: false };
}

export function isOpen(root: string, path: string): boolean {
  return tree.open[keyOf(root, path)] === true;
}

export function nodeAt(root: string, path: string): Node {
  return node(keyOf(root, path));
}

/**
 * *Jump to path* (§7.1): one absolute path, resolved by the service, and the
 * tree opened down to where it landed.
 *
 * The chain above it is read too — one call per level, along one path, so that
 * the directory appears where it belongs rather than on its own. That is still
 * not a call per row: nobody walks a tree this way by accident.
 */
export async function reveal(absolute: string): Promise<string | null> {
  const answer = await browse({ path: absolute });
  if (!answer.ok) return answer.failure.message;
  tree.roots = answer.value.roots;
  const listing = answer.value.listing;
  if (listing === undefined) return null;

  const key = keyOf(listing.root, listing.path);
  put(key, { listing, entries: listing.entries, loading: false, failed: null });
  const opened: Record<string, boolean> = { ...tree.open, [key]: true };
  for (const ancestor of ancestorsOf(listing.path)) {
    opened[keyOf(listing.root, ancestor)] = true;
  }
  tree.open = opened;
  // The ancestors, so the tree shows the way down to it.
  for (const ancestor of ancestorsOf(listing.path)) {
    if (nodeAt(listing.root, ancestor).listing === null) {
      await fetchNode(listing.root, ancestor);
    }
  }
  return null;
}

/** Nothing of the person who was signed in stays behind for the next one. */
export function forgetTree(): void {
  tree.roots = [];
  tree.nodes = {};
  tree.open = {};
  tree.trouble = null;
  tree.known = false;
}

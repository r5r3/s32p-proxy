<!-- One open directory's children (design §7.1).

     It renders itself for a child somebody opens, which is what makes this a
     tree; the register decision for each child is made from *this* directory's
     listing, so opening a node costs one call and a row costs none (§7.0). -->
<script lang="ts">
  import TreeNode from "./TreeNode.svelte";
  import type { BrowseEntry, BrowseRoot } from "./browse";
  import { day } from "./format";
  import { t } from "./i18n.svelte";
  import { registerable } from "./registerable";
  import { childIn } from "./treePaths";
  import { closeNode, fetchMore, isOpen, nodeAt, openNode } from "./tree.svelte";

  let {
    root,
    path,
    username,
    registered,
    onregister,
  }: {
    root: BrowseRoot;
    /** Beneath the root, `/`-separated; empty for the root itself. */
    path: string;
    username: string;
    registered: ReadonlySet<string>;
    onregister: (path: string, directory: string) => void;
  } = $props();

  const here = $derived(nodeAt(root.name, path));

  function toggle(entry: BrowseEntry): void {
    const child = childIn(path, entry.name);
    if (isOpen(root.name, child)) closeNode(root.name, child);
    else void openNode(root.name, child);
  }
</script>

{#if here.failed !== null}
  <!-- In its place, not over the page: the rest of the tree is still good, and
       "too large to list" is answered by typing the path of the subdirectory
       somebody actually wanted. -->
  <p class="failed" role="alert">{here.failed}</p>
{:else if here.listing !== null}
  {@const listing = here.listing}
  <ul>
    {#each here.entries as entry (entry.name)}
      {@const verdict = registerable(entry, listing, username, registered)}
      {@const child = childIn(path, entry.name)}
      {@const directory = entry.meta?.is_dir === true}
      {@const open = directory && isOpen(root.name, child)}
      <li>
        <div class="row">
          {#if directory}
            <button
              type="button"
              class="twist"
              aria-expanded={open}
              onclick={() => toggle(entry)}
            >
              <span aria-hidden="true">{open ? "▾" : "▸"}</span>
              {entry.name}
            </button>
          {:else}
            <span class="file">{entry.name}</span>
          {/if}

          {#if entry.meta !== undefined}
            <span class="meta">
              {entry.meta.owner ?? t("browse.uid", { uid: entry.meta.uid })} · {day(
                entry.meta.mtime,
              )}
            </span>
          {:else}
            <span class="meta">{t("browse.unreadable")}</span>
          {/if}

          {#if verdict.can}
            <button
              type="button"
              class="action"
              onclick={() => onregister(verdict.path, entry.name)}
            >
              {t("browse.register")}
            </button>
          {:else if verdict.why !== "notADirectory"}
            <span class="why">{t(`browse.why.${verdict.why}`)}</span>
          {/if}
        </div>

        {#if open}
          <TreeNode {root} path={child} {username} {registered} {onregister} />
        {/if}
      </li>
    {/each}
  </ul>

  {#if here.entries.length === 0 && !here.loading}
    <p class="meta empty">{t("browse.empty")}</p>
  {/if}

  {#if listing.next !== undefined}
    <button type="button" onclick={() => void fetchMore(root.name, path)} disabled={here.loading}>
      {t("browse.more")}
    </button>
  {/if}
{:else if here.loading}
  <p class="meta">{t("browse.looking")}</p>
{/if}

<style>
  ul {
    border-left: 1px solid var(--color-border);
    list-style: none;
    margin: 0;
    padding: 0 0 0 var(--space-4);
  }

  li {
    padding: var(--space-1) 0;
  }

  .row {
    align-items: baseline;
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-3);
  }

  .twist {
    background: none;
    border: none;
    color: var(--color-accent);
    cursor: pointer;
    font: inherit;
    padding: 0;
    text-align: left;
  }

  .twist:hover {
    text-decoration: underline;
  }

  .file {
    color: var(--color-text-muted);
  }

  .meta,
  .why {
    color: var(--color-text-muted);
    font-size: var(--text-sm);
  }

  .empty {
    padding-left: var(--space-4);
  }

  .failed {
    background: var(--color-danger-quiet);
    border-radius: var(--radius-sm);
    color: var(--color-danger);
    font-size: var(--text-sm);
    margin: var(--space-2) 0 var(--space-2) var(--space-4);
    padding: var(--space-2) var(--space-3);
  }

  button {
    background: none;
    border: 1px solid var(--color-border-strong);
    border-radius: var(--radius-sm);
    color: var(--color-text);
    cursor: pointer;
    font: inherit;
    font-size: var(--text-sm);
    padding: var(--space-1) var(--space-3);
  }

  .action {
    border-color: var(--color-accent);
    color: var(--color-accent);
    margin-left: auto;
  }

  button:disabled {
    cursor: progress;
    opacity: 0.7;
  }
</style>

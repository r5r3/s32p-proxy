<!-- One open directory's children (design §7.1).

     It renders itself for a child somebody opens, which is what makes this a
     tree; the register decision for each child is made from *this* directory's
     listing, so opening a node costs one call and a row costs none (§7.0). -->
<script lang="ts">
  import TreeNode from "./TreeNode.svelte";
  import Button from "./Button.svelte";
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
  <!-- Said once, here, and driven by what the listing says rather than by the
       grant on the root this was reached through. Those are not the same
       question: grants add up, so a root carrying only `browse` nested inside
       one carrying `browse_register` does not take registering away, and
       `register_root` — the deepest root that contains this path and carries
       the grant — is the service's own answer. The badge this replaced read
       the root's grant and could sit above a working *Register* button. -->
  {#if listing.register_root === undefined && here.entries.length > 0}
    <p class="meta nowhere">{t("browse.noRegisterHere")}</p>
  {/if}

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
            <Button size="small" class="register-here" onclick={() => onregister(verdict.path, entry.name)}>
              {t("browse.register")}
            </Button>
          {:else if verdict.why !== "notADirectory" && verdict.why !== "noRootHere"}
            <!-- `noRootHere` is the one reason that is true of every row at
                 once, so it is said above the list and not on each of them. -->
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
    <Button size="small" onclick={() => void fetchMore(root.name, path)} disabled={here.loading} busy={here.loading}>
      {t("browse.more")}
    </Button>
  {/if}
{:else if here.loading}
  <p class="meta">{t("browse.looking")}</p>
{/if}

<style>
  ul {
    border-left: var(--border-width) solid var(--color-border-default);
    list-style: none;
    margin: 0;
    padding: 0 0 0 var(--space-lg);
  }

  li {
    padding: var(--space-xs) 0;
  }

  .row {
    align-items: baseline;
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-md);
  }

  .twist {
    background: none;
    border: none;
    color: var(--color-fg-accent);
    cursor: pointer;
    font: inherit;
    padding: 0;
    text-align: left;
  }

  .twist:hover {
    text-decoration: underline;
  }

  .file {
    color: var(--color-fg-muted);
  }

  .meta,
  .why {
    color: var(--color-fg-muted);
    font-size: var(--text-size-caption);
  }

  .empty,
  .nowhere {
    padding-left: var(--space-lg);
  }

  .nowhere {
    margin: 0 0 var(--space-sm);
  }

  .failed {
    background: var(--color-bg-danger-muted);
    border-radius: var(--radius-default);
    color: var(--color-fg-danger);
    font-size: var(--text-size-caption);
    margin: var(--space-sm) 0 var(--space-sm) var(--space-lg);
    padding: var(--space-sm) var(--space-md);
  }

  /* The register control sits at the far end of its row, away from the name
     it is about, so that a column of them lines up down the tree. */
  :global(.register-here) {
    margin-left: auto;
  }
</style>

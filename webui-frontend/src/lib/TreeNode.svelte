<!-- One open directory's children (design §7.1).

     It renders itself for a child somebody opens, which is what makes this a
     tree; the register decision for each child is made from *this* directory's
     listing, so opening a node costs one call and a row costs none (§7.0). -->
<script lang="ts">
  import TreeNode from "./TreeNode.svelte";
  import Button from "./Button.svelte";
  import Icon from "./Icon.svelte";
  import Label from "./Label.svelte";
  import Loading from "./Loading.svelte";
  import Notice from "./Notice.svelte";
  import type { BrowseEntry, BrowseRoot } from "./browse";
  import { day } from "./format";
  import { t } from "./i18n.svelte";
  import { type Served, registerable } from "./registerable";
  import { intercept } from "./router.svelte";
  import { childIn } from "./treePaths";
  import { ordered } from "./treeOrder";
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
    registered: ReadonlyMap<string, Served>;
    onregister: (path: string, directory: string) => void;
  } = $props();

  const here = $derived(nodeAt(root.name, path));
  const entries = $derived(ordered(here.entries));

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
  <Notice size="small" class="in-tree">{here.failed}</Notice>
{:else if here.listing !== null}
  {@const listing = here.listing}
  <!-- Whether anything here can be registered is said once, on the root's own
       row (Browse.svelte), from the root listing's `register_root`: below a
       root the answer cannot change, because `register_root` is the deepest
       root containing the path that carries the grant. -->
  <ul>
    {#each entries as entry (entry.name)}
      {@const verdict = registerable(entry, listing, username, registered)}
      {@const child = childIn(path, entry.name)}
      {@const directory = entry.meta?.is_dir === true}
      {@const open = directory && isOpen(root.name, child)}
      {@const served = verdict.can ? undefined : registered.get(verdict.path)}
      <li>
        <div class="row" class:file={!directory}>
          {#if directory}
            <button
              type="button"
              class="twist"
              aria-expanded={open}
              onclick={() => toggle(entry)}
            >
              <span class="arrow" aria-hidden="true">{open ? "▾" : "▸"}</span>
              <Icon name={open ? "folder-open" : "folder"} />
              <span class="name">{entry.name}</span>
            </button>
          {:else}
            <span class="twist">
              <span class="arrow" aria-hidden="true"></span>
              <Icon name="file" />
              <span class="name">{entry.name}</span>
            </span>
          {/if}

          <!-- The owner only when it is somebody else: on most rows it is the
               person looking, and saying so on every one of them is noise. When
               it is somebody else, it is also why the row has no register
               action, so it says both at once. -->
          {#if entry.meta === undefined}
            <span class="meta">{t("browse.unreadable")}</span>
          {:else if entry.meta.owner !== username}
            <span class="meta">
              {t("browse.owner", {
                owner: entry.meta.owner ?? t("browse.uid", { uid: entry.meta.uid }),
              })}
            </span>
          {/if}

          <span class="action">
            {#if verdict.can}
              <!-- Quiet at rest and a real button on the row in hand: a column
                   of identical buttons down the tree was all anybody saw. -->
              <Button
                size="small"
                variant="invisible"
                class="register-here"
                title={t("browse.registerHint")}
                onclick={() => onregister(verdict.path, entry.name)}
              >
                {t("browse.register")}
              </Button>
            {:else if served !== undefined}
              <a class="served" href="/buckets/{served.bucket_id}" onclick={intercept}>
                <Label tone="accent">{t("browse.bucketLink", { name: served.name })} →</Label>
              </a>
            {:else if verdict.why === "alreadyRegistered"}
              <span class="meta">{t("browse.why.alreadyRegistered")}</span>
            {/if}
          </span>

          <span class="date">{entry.meta === undefined ? "" : day(entry.meta.mtime)}</span>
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
    <div class="more">
      <Button size="small" onclick={() => void fetchMore(root.name, path)} disabled={here.loading} busy={here.loading}>
        {t("browse.more")}
      </Button>
    </div>
  {/if}
{:else if here.loading}
  <Loading label={t("browse.looking")} />
{/if}

<style>
  ul {
    border-left: var(--border-width) solid var(--color-border-default);
    list-style: none;
    margin: 0 0 0 0.45rem;
    padding: 0 0 0 var(--space-sm);
  }

  /* One line per entry, laid out like a file manager: name on the left, the
     action and the date in columns on the right that line up down the tree. */
  .row {
    align-items: center;
    border-radius: var(--radius-default);
    display: flex;
    gap: var(--space-md);
    min-height: 2rem;
    padding: 0 var(--space-sm) 0 var(--space-xs);
  }

  .row:hover,
  .row:focus-within {
    background: var(--color-bg-muted);
  }

  .twist {
    align-items: center;
    background: none;
    border: none;
    color: var(--color-fg-accent);
    display: inline-flex;
    font: inherit;
    gap: var(--space-xs);
    min-width: 0;
    padding: 0;
    text-align: left;
  }

  button.twist {
    cursor: pointer;
  }

  button.twist:hover .name {
    text-decoration: underline;
  }

  .file .twist {
    color: var(--color-fg-muted);
  }

  .arrow {
    display: inline-block;
    flex: none;
    font-size: var(--text-size-caption);
    text-align: center;
    width: 1em;
  }

  .name {
    overflow-wrap: anywhere;
  }

  .meta {
    color: var(--color-fg-muted);
    font-size: var(--text-size-caption);
  }

  .action {
    margin-left: auto;
  }

  .date {
    color: var(--color-fg-muted);
    flex: none;
    font-size: var(--text-size-caption);
    font-variant-numeric: tabular-nums;
    min-width: 6.5rem;
    text-align: right;
  }

  /* The register action reads as a link at rest and turns into a button on
     the row being pointed at or tabbed into. */
  .row:hover :global(.register-here),
  .row:focus-within :global(.register-here) {
    background: var(--color-btn-bg);
    border-color: var(--color-border-default);
    color: var(--color-fg-default);
  }

  .served {
    text-decoration: none;
  }

  .served:hover {
    text-decoration: underline;
  }

  .empty,
  .more {
    margin: var(--space-xs) 0 var(--space-sm) var(--space-lg);
  }

  /* Indented to the level it is about. */
  :global(.notice.in-tree) {
    margin: var(--space-sm) 0 var(--space-sm) var(--space-lg);
  }

  /* On a narrow screen the date gives way first: it is the least needed. */
  @media (max-width: 30rem) {
    .date {
      display: none;
    }
  }
</style>

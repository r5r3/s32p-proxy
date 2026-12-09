<!-- Browse and register (design §7.1), as a tree.

     **The roots are on the screen from the start.** `GET /v1/browse` answers
     them whatever else was asked, so showing them costs nothing — and a page
     that opens on "pick one of these" is a page that has already told somebody
     where they may look.

     Two behaviours the companion document constrains, and both are here:

     - **No search box.** A recursive walk to find a directory is a Lustre
       incident. *Jump to path* instead — one `stat`, resolved by the service,
       and the tree opens down to where it landed.
     - **A directory too large to list is not an error toast.** The refusal
       appears at that node, the rest of the tree stays good, and the
       jump-to-path box is on the screen to type the subdirectory that was
       actually wanted.

     One call per expansion, never one per row (§7.0). -->
<script lang="ts">
  import Button from "../lib/Button.svelte";
  import Field from "../lib/Field.svelte";
  import Icon from "../lib/Icon.svelte";
  import Label from "../lib/Label.svelte";
  import Loading from "../lib/Loading.svelte";
  import Notice from "../lib/Notice.svelte";
  import Page from "../lib/Page.svelte";
  import ConfirmDialog from "../lib/ConfirmDialog.svelte";
  import TreeNode from "../lib/TreeNode.svelte";
  import type { Served } from "../lib/registerable";
  import { type BrowseVia, register } from "../lib/browse";
  import { nameProblem, suggest } from "../lib/bucketName";
  import { t } from "../lib/i18n.svelte";
  import { session } from "../lib/session.svelte";
  import { loadS3, s3Facts } from "../lib/s3.svelte";
  import { load, store } from "../lib/store.svelte";
  import {
    closeNode,
    isOpen,
    loadRoots,
    nodeAt,
    openNode,
    refreshTree,
    reveal,
    tree,
  } from "../lib/tree.svelte";

  /** Why this root is one of yours (§12 Q3).
   *
   *  Said on every root, not only the ones that need explaining: a list where
   *  some rows carry a reason and others do not reads as if the silent ones
   *  were hiding something. */
  function why(via: BrowseVia): string {
    if (via.kind === "group") return t("browse.via.group", { group: via.name });
    return via.kind === "everyone" ? t("browse.via.everyone") : t("browse.via.you");
  }

  let jump = $state("");
  let jumping = $state(false);
  let jumpProblem = $state<string | null>(null);

  let asking = $state<{ path: string; from: string } | null>(null);
  let name = $state("");
  let busy = $state(false);
  let problem = $state<string | null>(null);
  let made = $state<string | null>(null);

  const username = $derived(session.user?.username ?? "");
  const s3 = $derived(s3Facts());
  /** Every path this person's own buckets already serve, for "already
   *  registered". A hint: a path stored under a different spelling — a root
   *  reached through a symbolic link is the ordinary case — will not match,
   *  and `admind` refuses the duplicate anyway. */
  const registered = $derived(
    new Map<string, Served>(
      (store.buckets?.buckets ?? [])
        .filter((bucket) => bucket.owned && bucket.data_path !== undefined)
        .map((bucket) => [
          bucket.data_path as string,
          { bucket_id: bucket.bucket_id, name: bucket.name },
        ]),
    ),
  );

  /** An example for the jump box that is a real place for this person — their
   *  own root if they have one — rather than a made-up path. */
  const jumpExample = $derived(
    (tree.roots.find((root) => root.via.kind === "you") ?? tree.roots[0])?.path ?? "",
  );

  /** Whether nothing under this root can be registered — known once its
   *  listing is in, from `register_root`, and not guessed from the root's own
   *  grant: grants add up, so a browse-only root nested in a registering one
   *  still registers. */
  function viewOnly(root: string): boolean {
    const listing = nodeAt(root, "").listing;
    return listing !== null && listing.register_root === undefined;
  }

  const nameWrong = $derived(name.trim() === "" ? null : nameProblem(name));

  $effect(() => {
    if (session.user === null) return;
    void load();
    if (!tree.known) void loadRoots();
    // For §7.7's sentence after a registration. Once per session, not per
    // visit: `loadS3` returns straight away when it has already asked.
    void loadS3();
  });

  async function goTo(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    const where = jump.trim();
    if (where === "") return;
    jumping = true;
    jumpProblem = await reveal(where);
    jumping = false;
  }

  function ask(path: string, from: string): void {
    asking = { path, from };
    name = suggest(from);
    problem = null;
  }

  async function make(): Promise<void> {
    if (asking === null) return;
    const wrong = nameProblem(name);
    if (wrong !== null) {
      problem = t(`register.name.${wrong}`);
      return;
    }
    busy = true;
    problem = null;
    const answer = await register(asking.path, name);
    busy = false;
    if (!answer.ok) {
      problem = answer.failure.message;
      return;
    }
    made = answer.value.name;
    asking = null;
    // The bucket list is what "already registered" is read from, and *My
    // buckets* shows the new one. This session made the change, so it asks
    // again rather than guessing at the stored spelling of the path (§7.0).
    await load();
  }
</script>

<Page>
  <div class="head">
    <h1>{t("browse.heading")}</h1>
    <!-- A tool beside the title, not the first thing on the page: most people
         click through the tree, and the box is there for the one who knows
         the path already — or whose directory is too large to list. -->
    <div class="tools">
      <form class="jump" onsubmit={goTo}>
        <label class="visually-hidden" for="jump">{t("browse.jump")}</label>
        <input
          id="jump"
          type="text"
          bind:value={jump}
          placeholder={jumpExample === "" ? t("browse.jump") : `${jumpExample}/…`}
          title={t("browse.jump")}
          spellcheck="false"
          autocapitalize="none"
        />
        <Button type="submit" size="small" disabled={jumping} busy={jumping}>{t("browse.go")}</Button>
      </form>
      <Button size="small" onclick={() => void refreshTree()} disabled={tree.loadingRoots} busy={tree.loadingRoots}>
        {tree.loadingRoots ? t("buckets.refreshing") : t("buckets.refresh")}
      </Button>
    </div>
  </div>
  {#if jumpProblem !== null}
    <Notice>{jumpProblem}</Notice>
  {/if}

  {#if made !== null}
    <Notice tone="success">
      {t("browse.registered", { name: made })}
      {s3.propagation_secs === undefined
        ? t("browse.soon")
        : t("browse.inSeconds", { seconds: s3.propagation_secs })}
    </Notice>
  {/if}

  {#if tree.trouble !== null}
    <Notice>{tree.trouble}</Notice>
  {:else if !tree.known}
    <Loading />
  {:else if tree.roots.length === 0}
    <p class="muted">{t("browse.noRoots")}</p>
  {/if}

  <ul class="roots">
    {#each tree.roots as root (root.name)}
      {@const open = isOpen(root.name, "")}
      <li>
        <!-- Two lines: what the root is and who it is for, then where it is.
             The path was the longest thing on the row and pushed the rest
             aside; it matters less than either. -->
        <div class="root-head">
          <button
            type="button"
            class="twist"
            aria-expanded={open}
            onclick={() => (open ? closeNode(root.name, "") : void openNode(root.name, ""))}
          >
            <span class="arrow" aria-hidden="true">{open ? "▾" : "▸"}</span>
            <Icon name={open ? "folder-open" : "folder"} />
            {root.name}
          </button>
          <Label>{why(root.via)}</Label>
          {#if viewOnly(root.name)}
            <span title={t("browse.noRegisterHere")}><Label>{t("browse.viewOnly")}</Label></span>
          {/if}
        </div>
        <code class="path">{root.path}</code>

        {#if open}
          <TreeNode {root} path="" {username} {registered} onregister={ask} />
        {/if}
      </li>
    {/each}
  </ul>
</Page>

{#if asking !== null}
  {@const where = asking}
  <!-- No password (design note 2026-12-09): the new bucket is reachable by
       this person's own keys and nobody else's. Sharing and publishing, which
       reach further, are the steps that ask for it. -->
  <ConfirmDialog
    heading={t("register.heading", { directory: where.from })}
    note={t("register.files")}
    confirm={t("browse.register")}
    variant="primary"
    {busy}
    {problem}
    onconfirm={() => void make()}
    oncancel={() => {
      asking = null;
      problem = null;
    }}
  >
    <p class="muted"><code>{where.path}</code></p>
    <Field
      id="bucket-name"
      label={t("register.name.label")}
      hint={t("register.name.rule")}
      bind:value={name}
      autocapitalize="none"
      spellcheck="false"
      autofocus
    />
    <!-- What the name is for, said with the name itself — or, while it is not
         one yet, what is wrong with it, before the password is asked for. -->
    {#if nameWrong !== null}
      <Notice size="small" live="status" class="name-check">{t(`register.name.${nameWrong}`)}</Notice>
    {:else if name.trim() !== ""}
      <p class="muted name-check">
        {t("register.previewBefore")} <code>{name.trim()}</code>{t("register.previewAfter")}
      </p>
    {/if}
  </ConfirmDialog>
{/if}

<style>
  .muted {
    color: var(--color-fg-muted);
    font-size: var(--text-size-caption);
  }

  .head {
    align-items: center;
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-md) var(--space-lg);
    justify-content: space-between;
    margin-bottom: var(--space-lg);
  }

  .head h1 {
    margin: 0;
  }

  .tools {
    align-items: center;
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-sm);
  }

  .jump {
    align-items: center;
    display: flex;
    gap: var(--space-xs);
  }

  .jump input {
    background: var(--color-bg-default);
    border: var(--border-width) solid var(--color-border-emphasis);
    border-radius: var(--radius-default);
    color: var(--color-fg-default);
    font-family: var(--font-mono);
    font-size: var(--text-size-caption);
    min-height: 1.75rem;
    padding: 0 var(--space-sm);
    width: 18rem;
    max-width: 60vw;
  }

  .jump input:focus-visible {
    outline-offset: var(--focus-outline-offset);
  }

  /* Narrow: the tools take their own full line under the title, the path box
     taking what the two buttons leave. */
  @media (max-width: 40rem) {
    .tools {
      flex-wrap: nowrap;
      width: 100%;
    }

    .jump {
      flex: 1;
      min-width: 0;
    }

    .jump input {
      flex: 1;
      max-width: none;
      min-width: 0;
      width: auto;
    }
  }

  .visually-hidden {
    clip: rect(0 0 0 0);
    clip-path: inset(50%);
    height: 1px;
    overflow: hidden;
    position: absolute;
    white-space: nowrap;
    width: 1px;
  }

  .roots {
    list-style: none;
    margin: 0;
    padding: 0;
  }

  .roots > li {
    border-top: var(--border-width) solid var(--color-border-default);
    padding: var(--space-md) 0;
  }

  .root-head {
    align-items: center;
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-sm) var(--space-md);
  }

  .twist {
    align-items: center;
    background: none;
    border: none;
    color: var(--color-fg-accent);
    cursor: pointer;
    display: inline-flex;
    font: inherit;
    font-weight: var(--text-weight-semibold);
    gap: var(--space-xs);
    padding: 0;
    text-align: left;
  }

  .twist:hover {
    text-decoration: underline;
  }

  .arrow {
    display: inline-block;
    font-size: var(--text-size-caption);
    text-align: center;
    width: 1em;
  }

  .path {
    color: var(--color-fg-muted);
    display: block;
    font-size: var(--text-size-caption);
    margin: var(--space-xxs) 0 var(--space-sm) calc(2em + var(--space-xs) * 2);
    overflow-wrap: anywhere;
  }

  :global(.name-check) {
    margin: var(--space-sm) 0 var(--space-lg);
  }

  p.name-check {
    margin: var(--space-sm) 0 var(--space-lg);
  }
</style>

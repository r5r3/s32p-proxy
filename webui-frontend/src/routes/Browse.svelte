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
  import Card from "../lib/Card.svelte";
  import PasswordPrompt from "../lib/PasswordPrompt.svelte";
  import TreeNode from "../lib/TreeNode.svelte";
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
    new Set(
      (store.buckets?.buckets ?? [])
        .filter((bucket) => bucket.owned && bucket.data_path !== undefined)
        .map((bucket) => bucket.data_path as string),
    ),
  );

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

  async function make(password: string): Promise<void> {
    if (asking === null) return;
    const wrong = nameProblem(name);
    if (wrong !== null) {
      problem = t(`register.name.${wrong}`);
      return;
    }
    busy = true;
    problem = null;
    const answer = await register(asking.path, name, password);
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

<Card wide>
  <div class="head">
    <h1>{t("browse.heading")}</h1>
    <button type="button" onclick={() => void refreshTree()} disabled={tree.loadingRoots}>
      {tree.loadingRoots ? t("buckets.refreshing") : t("buckets.refresh")}
    </button>
  </div>

  {#if made !== null}
    <p class="made" role="status">
      {t("browse.registered", { name: made })}
      {s3.propagation_secs === undefined
        ? t("browse.soon")
        : t("browse.inSeconds", { seconds: s3.propagation_secs })}
    </p>
  {/if}

  <form class="jump" onsubmit={goTo}>
    <label for="jump">{t("browse.jump")}</label>
    <div class="row">
      <input id="jump" bind:value={jump} placeholder="/scratch/users/you" spellcheck="false" />
      <button type="submit" disabled={jumping}>{t("browse.go")}</button>
    </div>
    {#if jumpProblem !== null}
      <p class="problem" role="alert">{jumpProblem}</p>
    {/if}
  </form>

  {#if tree.trouble !== null}
    <p class="problem" role="alert">{tree.trouble}</p>
  {:else if tree.known && tree.roots.length === 0}
    <p class="muted">{t("browse.noRoots")}</p>
  {/if}

  <ul class="roots">
    {#each tree.roots as root (root.name)}
      {@const open = isOpen(root.name, "")}
      <li>
        <div class="row">
          <button
            type="button"
            class="twist"
            aria-expanded={open}
            onclick={() => (open ? closeNode(root.name, "") : void openNode(root.name, ""))}
          >
            <span aria-hidden="true">{open ? "▾" : "▸"}</span>
            {root.name}
          </button>
          <code class="path">{root.path}</code>
          <span class="why">{why(root.via)}</span>
          {#if root.grant === "browse"}
            <!-- Said once, on the root, rather than on every directory under
                 it: this is where the answer comes from. -->
            <span class="why">{t("browse.lookOnly")}</span>
          {/if}
        </div>

        {#if open}
          <TreeNode {root} path="" {username} {registered} onregister={ask} />
        {/if}
      </li>
    {/each}
  </ul>
</Card>

{#if asking !== null}
  {@const where = asking}
  <PasswordPrompt
    heading={t("register.heading", { directory: where.from })}
    warning={t("register.files")}
    {busy}
    {problem}
    onconfirm={make}
    oncancel={() => {
      asking = null;
      problem = null;
    }}
  >
    <p class="muted"><code>{where.path}</code></p>
    <label for="bucket-name">{t("register.name.label")}</label>
    <input id="bucket-name" bind:value={name} autocapitalize="none" spellcheck="false" />
    <p class="muted rule">{t("register.name.rule")}</p>
  </PasswordPrompt>
{/if}

<style>
  .muted,
  .why {
    color: var(--color-text-muted);
    font-size: var(--text-sm);
  }

  .problem {
    background: var(--color-danger-quiet);
    border-radius: var(--radius-sm);
    color: var(--color-danger);
    margin: var(--space-2) 0 0;
    padding: var(--space-2) var(--space-3);
  }

  .made {
    background: var(--color-success-quiet);
    border-radius: var(--radius-sm);
    color: var(--color-success);
    padding: var(--space-3);
  }

  .head {
    align-items: baseline;
    display: flex;
    gap: var(--space-4);
    justify-content: space-between;
  }

  .head button {
    background: none;
    border: 1px solid var(--color-border-strong);
    border-radius: var(--radius-sm);
    color: var(--color-text);
    cursor: pointer;
    font: inherit;
    font-size: var(--text-sm);
    padding: var(--space-1) var(--space-3);
  }

  .jump {
    margin-bottom: var(--space-5);
  }

  .jump label {
    display: block;
    font-size: var(--text-sm);
    font-weight: 600;
    margin-bottom: var(--space-2);
  }

  .row {
    align-items: baseline;
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-3);
  }

  input {
    background: var(--color-surface);
    border: 1px solid var(--color-border-strong);
    border-radius: var(--radius-sm);
    color: var(--color-text);
    font: inherit;
    padding: var(--space-2) var(--space-3);
    width: 100%;
  }

  .roots {
    list-style: none;
    margin: 0;
    padding: 0;
  }

  .roots > li {
    border-top: 1px solid var(--color-border);
    padding: var(--space-3) 0;
  }

  .twist {
    background: none;
    border: none;
    color: var(--color-accent);
    cursor: pointer;
    font: inherit;
    font-weight: 600;
    padding: 0;
    text-align: left;
  }

  .twist:hover {
    text-decoration: underline;
  }

  .path {
    color: var(--color-text-muted);
    font-size: var(--text-sm);
    overflow-wrap: anywhere;
  }

  button[type="submit"] {
    background: none;
    border: 1px solid var(--color-border-strong);
    border-radius: var(--radius-sm);
    color: var(--color-text);
    cursor: pointer;
    font: inherit;
    padding: var(--space-2) var(--space-4);
  }

  label {
    display: block;
    font-size: var(--text-sm);
    font-weight: 600;
    margin-bottom: var(--space-2);
  }

  .rule {
    margin: var(--space-2) 0 var(--space-4);
  }
</style>

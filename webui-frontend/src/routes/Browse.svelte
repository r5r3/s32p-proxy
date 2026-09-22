<!-- Browse and register (design §7.1).

     Two behaviours the companion document constrains, and both are here:

     - **No search box.** A recursive walk to find a directory is a Lustre
       incident. *Jump to path* instead — one `stat`, and it is also what
       somebody who already knows their path reaches for first.
     - **A directory too large to list is not an error toast.** The refusal is
       said in place, with the jump-to-path box still on the screen, because
       typing the path of the subdirectory they wanted is the way out.

     Each row says whether it can be registered and, when it cannot, why —
     inline, so that "why is this greyed out" is not a ticket. -->
<script lang="ts">
  import Card from "../lib/Card.svelte";
  import PasswordPrompt from "../lib/PasswordPrompt.svelte";
  import {
    type BrowseEntry,
    type BrowseListing,
    type BrowseQuery,
    type BrowseRoot,
    browse,
    register,
  } from "../lib/browse";
  import { nameProblem, suggest } from "../lib/bucketName";
  import { day } from "../lib/format";
  import { t } from "../lib/i18n.svelte";
  import { registerable } from "../lib/registerable";
  import { session } from "../lib/session.svelte";
  import { s3Site } from "../lib/site.svelte";
  import { load, store } from "../lib/store.svelte";

  let roots = $state<BrowseRoot[]>([]);
  let listing = $state<BrowseListing | null>(null);
  let entries = $state<BrowseEntry[]>([]);
  let looking = $state(true);
  let trouble = $state<string | null>(null);
  let jump = $state("");

  let asking = $state<{ path: string; from: string } | null>(null);
  let name = $state("");
  let busy = $state(false);
  let problem = $state<string | null>(null);
  let made = $state<string | null>(null);

  const username = $derived(session.user?.username ?? "");
  const s3 = $derived(s3Site());
  /** Every path this person's own buckets already serve, for "already
   *  registered". A hint: a path stored under a different spelling — a root
   *  reached through a symbolic link — will not match, and `admind` refuses
   *  the duplicate anyway. */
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
    void look({});
  });

  async function look(query: BrowseQuery, append = false): Promise<void> {
    looking = true;
    const answer = await browse(query);
    looking = false;
    if (!answer.ok) {
      trouble = answer.failure.message;
      return;
    }
    trouble = null;
    roots = answer.value.roots;
    const found = answer.value.listing ?? null;
    listing = found;
    entries = append ? [...entries, ...(found?.entries ?? [])] : (found?.entries ?? []);
  }

  function into(entry: BrowseEntry): void {
    if (listing === null) return;
    const path = listing.path === "" ? entry.name : `${listing.path}/${entry.name}`;
    void look({ root: listing.root, path });
  }

  /** The breadcrumb: the root, then each segment of the path within it. */
  const crumbs = $derived(
    listing === null
      ? []
      : listing.path
          .split("/")
          .filter((segment) => segment !== "")
          .map((segment, at, all) => ({ segment, path: all.slice(0, at + 1).join("/") })),
  );

  function open(entry: BrowseEntry): void {
    if (entry.meta?.is_dir === true) into(entry);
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
  <h1>{t("browse.heading")}</h1>

  {#if made !== null}
    <p class="made" role="status">
      {t("browse.registered", { name: made })}
      {s3.propagation_secs === undefined
        ? t("browse.soon")
        : t("browse.inSeconds", { seconds: s3.propagation_secs })}
    </p>
  {/if}

  <!-- Always on the screen, refusal or not: it is the way out of a directory
       too large to list, and the first thing somebody who knows their path
       will use. -->
  <form
    class="jump"
    onsubmit={(event) => {
      event.preventDefault();
      if (jump.trim() !== "") void look({ path: jump.trim() });
    }}
  >
    <label for="jump">{t("browse.jump")}</label>
    <div class="row">
      <input id="jump" bind:value={jump} placeholder="/scratch/users/you" spellcheck="false" />
      <button type="submit" disabled={looking}>{t("browse.go")}</button>
    </div>
  </form>

  {#if trouble !== null}
    <p class="problem" role="alert">{trouble}</p>
  {/if}

  {#if roots.length === 0 && !looking}
    <p class="muted">{t("browse.noRoots")}</p>
  {/if}

  <nav class="where">
    {#each roots as root (root.name)}
      <button
        type="button"
        class="crumb"
        class:here={listing?.root === root.name && listing?.path === ""}
        onclick={() => void look({ root: root.name })}
      >
        {root.name}
      </button>
    {/each}
  </nav>

  {#if listing !== null}
    {@const here = listing}
    <p class="path">
      <code>{here.data_path}</code>
    </p>

    {#if crumbs.length > 0}
      <nav class="where">
        <button type="button" class="crumb" onclick={() => void look({ root: here.root })}>
          {here.root}
        </button>
        {#each crumbs as crumb (crumb.path)}
          <button
            type="button"
            class="crumb"
            onclick={() => void look({ root: here.root, path: crumb.path })}
          >
            {crumb.segment}
          </button>
        {/each}
      </nav>
    {/if}

    <ul class="entries">
      {#each entries as entry (entry.name)}
        {@const verdict = registerable(entry, here, username, registered)}
        <li>
          <div class="entry">
            {#if entry.meta?.is_dir === true}
              <button type="button" class="link" onclick={() => open(entry)}>{entry.name}/</button>
            {:else}
              <span class="plain">{entry.name}</span>
            {/if}

            {#if entry.meta !== undefined}
              <span class="muted">
                {entry.meta.owner ?? t("browse.uid", { uid: entry.meta.uid })}
                · {day(entry.meta.mtime)}
              </span>
            {:else}
              <span class="muted">{t("browse.unreadable")}</span>
            {/if}

            {#if verdict.can}
              <button type="button" class="action" onclick={() => ask(verdict.path, entry.name)}>
                {t("browse.register")}
              </button>
            {:else if verdict.why !== "notADirectory"}
              <!-- The reason, in place. The alternative is a greyed-out button
                   and a ticket asking why. -->
              <span class="why">{t(`browse.why.${verdict.why}`)}</span>
            {/if}
          </div>
        </li>
      {/each}
    </ul>

    {#if entries.length === 0 && !looking}
      <p class="muted">{t("browse.empty")}</p>
    {/if}

    {#if here.next !== undefined}
      {@const after = here.next}
      <button
        type="button"
        onclick={() => void look({ root: here.root, path: here.path, after }, true)}
        disabled={looking}
      >
        {t("browse.more")}
      </button>
    {/if}
  {/if}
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
  .muted {
    color: var(--color-text-muted);
    font-size: var(--text-sm);
  }

  .problem {
    background: var(--color-danger-quiet);
    border-radius: var(--radius-sm);
    color: var(--color-danger);
    padding: var(--space-2) var(--space-3);
  }

  .made {
    background: var(--color-success-quiet);
    border-radius: var(--radius-sm);
    color: var(--color-success);
    padding: var(--space-3);
  }

  .jump {
    margin-bottom: var(--space-4);
  }

  .jump label {
    display: block;
    font-size: var(--text-sm);
    font-weight: 600;
    margin-bottom: var(--space-2);
  }

  .row {
    display: flex;
    gap: var(--space-2);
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

  .where {
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-2);
    margin-bottom: var(--space-3);
  }

  .path {
    color: var(--color-text-muted);
    font-size: var(--text-sm);
    margin: 0 0 var(--space-2);
    overflow-wrap: anywhere;
  }

  .entries {
    list-style: none;
    margin: 0;
    padding: 0;
  }

  li {
    border-top: 1px solid var(--color-border);
    padding: var(--space-2) 0;
  }

  .entry {
    align-items: baseline;
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-3);
  }

  .plain {
    color: var(--color-text-muted);
  }

  .why {
    color: var(--color-text-muted);
    font-size: var(--text-sm);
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

  button:hover:not(:disabled) {
    background: var(--color-surface-sunken);
  }

  button:disabled {
    cursor: progress;
    opacity: 0.7;
  }

  .link,
  .crumb {
    border: none;
    color: var(--color-accent);
    font-size: var(--text-base);
    padding: 0;
    text-decoration: underline;
  }

  .crumb {
    border: 1px solid var(--color-border);
    border-radius: var(--radius-sm);
    font-size: var(--text-sm);
    padding: var(--space-1) var(--space-3);
    text-decoration: none;
  }

  .here {
    background: var(--color-accent-quiet);
  }

  .action {
    border-color: var(--color-accent);
    color: var(--color-accent);
    margin-left: auto;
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

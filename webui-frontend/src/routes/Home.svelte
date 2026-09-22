<!-- `/` — the login form while there is no session, and *My buckets* once
     there is (design §7, §7.3, §7.6).

     Everything this person can reach, in one list: the buckets they own, the
     ones shared with them, and the ones a name conflict hides. Nothing here is
     mutable — registering is phase 4 and sharing is phase 5 — so where an act
     is not in the portal yet, the command that can do it is named rather than
     left to be guessed at.

     Getting started is its own page. It was the empty state of this one, as
     §7.6 had it, and that put two subjects under one heading; what is left
     here is a line pointing at it for somebody who has not finished, so a new
     account does not land on an empty list with nowhere to go. -->
<script lang="ts">
  import Card from "../lib/Card.svelte";
  import type { BucketEntry, ConflictEntry, NameSource } from "../lib/buckets";
  import { t } from "../lib/i18n.svelte";
  import { ordered, reaching } from "../lib/reach";
  import { intercept } from "../lib/router.svelte";
  import { setAlias } from "../lib/shares";
  import { session } from "../lib/session.svelte";
  import { settled, steps } from "../lib/start";
  import { load, store } from "../lib/store.svelte";
  import Login from "./Login.svelte";

  $effect(() => {
    if (session.user === null) return;
    void load();
  });

  const list = $derived(steps(store.keys, store.buckets));

  /** What has been typed into each conflict's rename box. */
  let names = $state<Record<string, string>>({});
  let renaming = $state<string | null>(null);

  async function rename(event: SubmitEvent, bucketId: string): Promise<void> {
    event.preventDefault();
    const chosen = (names[bucketId] ?? "").trim();
    if (chosen === "") return;
    renaming = bucketId;
    const answer = await setAlias(bucketId, chosen);
    renaming = null;
    if (!answer.ok) {
      store.trouble = answer.failure.message;
      return;
    }
    // It has a name now, so it is a bucket rather than a conflict: the list
    // says so once it is read again.
    await load();
  }
  const buckets = $derived(ordered(store.buckets?.buckets ?? []));
  const conflicts = $derived(store.buckets?.conflicts ?? []);
  const keys = $derived(store.keys?.keys ?? []);

  /** Who owns a bucket, by name where the uid has one (§7 — the uid is the
   *  identity; the name is for display, and a share from a departed account
   *  still has to render). */
  function owner(entry: BucketEntry | ConflictEntry): string {
    if (entry.owner === undefined) return t("buckets.ownerUnknown");
    return entry.owner.username ?? t("buckets.ownerUid", { uid: entry.owner.uid });
  }

  /** Why this person sees a bucket under this name. */
  function via(source: NameSource): string | null {
    if (source.kind === "alias") return t("buckets.viaAlias");
    if (source.kind !== "grant") return null;
    const principal = source.principal;
    return principal.type === "group_name"
      ? t("buckets.viaGroup", { group: String(principal.name) })
      : t("buckets.viaYou");
  }

  /** The bucket that kept a contested name, by the name this person sees. */
  function keptBy(conflict: ConflictEntry): string {
    return buckets.find((bucket) => bucket.bucket_id === conflict.kept_by)?.name ?? conflict.name;
  }

  function reachedBy(bucketId: string): string | null {
    if (keys.length === 0) return null;
    const mine = reaching(keys, bucketId);
    return mine.length === 0
      ? t("buckets.reachedByNone")
      : t("buckets.reachedBy", { keys: mine.map((key) => key.access_key).join(", ") });
  }
</script>

{#if !session.known}
  <!-- Nothing: one frame, and never a login form that flashes at somebody who
       is already signed in. -->
{:else if session.user === null}
  <Login />
{:else}
  <Card wide>
    <div class="head">
      <h1>{t("buckets.heading")}</h1>
      <!-- Somebody else's share can appear here with no action by the person
           looking at it (§7.0). A button is honest; polling would not be. -->
      <button type="button" onclick={() => void load()} disabled={store.loading}>
        {store.loading ? t("buckets.refreshing") : t("buckets.refresh")}
      </button>
    </div>

    {#if store.trouble !== null}
      <p class="problem" role="alert">{store.trouble}</p>
    {/if}

    {#if store.known}
      {#if buckets.length === 0 && conflicts.length === 0}
        <p class="muted">{t("buckets.none")}</p>
        {#if !settled(list)}
          <!-- Not the checklist itself: that is its own page now. Just the way
               to it, for an account that has not got there yet. -->
          <p><a href="/getting-started" onclick={intercept}>{t("buckets.newHere")}</a></p>
        {/if}
      {:else}
        <ul class="buckets">
          {#each buckets as bucket (bucket.bucket_id)}
            {@const source = via(bucket.name_source)}
            {@const reach = reachedBy(bucket.bucket_id)}
            <li>
              <div class="name">
                <h2>
                  <a href="/buckets/{bucket.bucket_id}" onclick={intercept}>{bucket.name}</a>
                </h2>
                <span class="tag">
                  {bucket.owned ? t("buckets.yours") : t("buckets.shared")}
                </span>
                <span class="tag">
                  {bucket.access === "read_write"
                    ? t("buckets.readWrite")
                    : t("buckets.readOnly")}
                </span>
              </div>

              <p class="detail">
                {#if !bucket.owned}{t("buckets.ownedBy", { owner: owner(bucket) })}{/if}
                {#if source !== null}{" "}{source}{/if}
              </p>

              {#if bucket.data_path !== undefined}
                <p class="detail"><code>{bucket.data_path}</code></p>
              {/if}

              {#if reach !== null}
                <p class="detail">{reach}</p>
              {/if}
            </li>
          {/each}

          {#each conflicts as conflict (conflict.bucket_id)}
            {@const source = via(conflict.name_source)}
            <li class="conflict">
              <div class="name">
                <h2>{conflict.name}</h2>
                <span class="tag needs-name">{t("buckets.conflict.badge")}</span>
              </div>
              <!-- Never an error: nothing was done wrong, and a name collision
                   is the expected state in a system where group membership
                   changes (§7.3). -->
              <p class="detail">
                {t("buckets.conflict.body", {
                  name: conflict.name,
                  kept: keptBy(conflict),
                })}
                {" "}{t("buckets.ownedBy", { owner: owner(conflict) })}
                {#if source !== null}{" "}{source}{/if}
              </p>
              <!-- Inline, as §7.3 asks: the name is the only thing to decide
                   and the page should not send anybody elsewhere to decide it. -->
              <form onsubmit={(event) => void rename(event, conflict.bucket_id)}>
                <label for="rename-{conflict.bucket_id}">{t("buckets.giveAName")}</label>
                <div class="rename">
                  <input
                    id="rename-{conflict.bucket_id}"
                    bind:value={names[conflict.bucket_id]}
                    autocapitalize="none"
                    spellcheck="false"
                  />
                  <button type="submit" disabled={renaming !== null}>{t("alias.save")}</button>
                </div>
              </form>
            </li>
          {/each}
        </ul>
      {/if}
    {/if}
  </Card>
{/if}

<style>
  .head {
    align-items: baseline;
    display: flex;
    gap: var(--space-4);
    justify-content: space-between;
  }

  .muted {
    color: var(--color-text-muted);
  }

  .problem {
    background: var(--color-danger-quiet);
    border-radius: var(--radius-sm);
    color: var(--color-danger);
    padding: var(--space-2) var(--space-3);
  }

  .buckets {
    list-style: none;
    margin: var(--space-4) 0 0;
    padding: 0;
  }

  li {
    border-top: 1px solid var(--color-border);
    padding: var(--space-4) 0;
  }

  .name {
    align-items: baseline;
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-3);
  }

  h2 {
    font-size: var(--text-base);
    margin: 0;
    overflow-wrap: anywhere;
  }

  .tag {
    background: var(--color-surface-sunken);
    border-radius: var(--radius-sm);
    color: var(--color-text-muted);
    font-size: var(--text-sm);
    padding: 0 var(--space-2);
  }

  .needs-name {
    background: var(--color-accent-quiet);
    color: var(--color-text);
  }

  .detail {
    color: var(--color-text-muted);
    font-size: var(--text-sm);
    margin: var(--space-2) 0 0;
  }

  .detail code {
    overflow-wrap: anywhere;
  }

  label {
    color: var(--color-text-muted);
    display: block;
    font-size: var(--text-sm);
    font-weight: 600;
    margin: var(--space-3) 0 var(--space-2);
  }

  .rename {
    display: flex;
    gap: var(--space-2);
    max-width: var(--measure);
  }

  .rename input {
    background: var(--color-surface);
    border: 1px solid var(--color-border-strong);
    border-radius: var(--radius-sm);
    color: var(--color-text);
    font: inherit;
    padding: var(--space-2) var(--space-3);
    width: 100%;
  }

  .rename button {
    white-space: nowrap;
  }

  h2 a {
    text-decoration: none;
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
</style>

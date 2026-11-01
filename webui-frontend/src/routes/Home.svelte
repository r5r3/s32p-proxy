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
  import Button from "../lib/Button.svelte";
  import Field from "../lib/Field.svelte";
  import Label from "../lib/Label.svelte";
  import Loading from "../lib/Loading.svelte";
  import Notice from "../lib/Notice.svelte";
  import Page from "../lib/Page.svelte";
  import Row from "../lib/Row.svelte";
  import RowList from "../lib/RowList.svelte";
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
  <Page>
    <div class="head">
      <h1>{t("buckets.heading")}</h1>
      <!-- Somebody else's share can appear here with no action by the person
           looking at it (§7.0). A button is honest; polling would not be. -->
      <Button size="small" onclick={() => void load()} disabled={store.loading} busy={store.loading}>
        {store.loading ? t("buckets.refreshing") : t("buckets.refresh")}
      </Button>
    </div>

    {#if store.trouble !== null}
      <Notice>{store.trouble}</Notice>
    {/if}

    {#if !store.known}
      <Loading />
    {:else if buckets.length === 0 && conflicts.length === 0}
      <p class="muted">{t("buckets.none")}</p>
      {#if !settled(list)}
        <!-- Not the checklist itself: that is its own page now. Just the way
             to it, for an account that has not got there yet. -->
        <p><a href="/getting-started" onclick={intercept}>{t("buckets.newHere")}</a></p>
      {/if}
    {:else}
      <RowList>
        {#each buckets as bucket (bucket.bucket_id)}
          {@const source = via(bucket.name_source)}
          {@const reach = reachedBy(bucket.bucket_id)}
          <Row>
            {#snippet title()}
              <h2><a href="/buckets/{bucket.bucket_id}" onclick={intercept}>{bucket.name}</a></h2>
            {/snippet}
            {#snippet badges()}
              <Label>{bucket.owned ? t("buckets.yours") : t("buckets.shared")}</Label>
              <Label>
                {bucket.access === "read_write" ? t("buckets.readWrite") : t("buckets.readOnly")}
              </Label>
              {#if bucket.public !== undefined}
                <Label>{t("buckets.publicBadge")}</Label>
              {/if}
            {/snippet}
            {#snippet meta()}
              {#if !bucket.owned || source !== null}
                <span>
                  {#if !bucket.owned}{t("buckets.ownedBy", { owner: owner(bucket) })}{/if}
                  {#if source !== null}{" "}{source}{/if}
                </span>
              {/if}
              {#if bucket.data_path !== undefined}
                <code>{bucket.data_path}</code>
              {/if}
              {#if reach !== null}
                <span>{reach}</span>
              {/if}
            {/snippet}
          </Row>
        {/each}

        {#each conflicts as conflict (conflict.bucket_id)}
          {@const source = via(conflict.name_source)}
          <Row>
            {#snippet title()}
              <h2>{conflict.name}</h2>
            {/snippet}
            {#snippet badges()}
              <Label tone="accent">{t("buckets.conflict.badge")}</Label>
            {/snippet}
            <!-- Never an error: nothing was done wrong, and a name collision is
                 the expected state in a system where group membership changes
                 (§7.3). -->
            {#snippet meta()}
              <span>
                {t("buckets.conflict.body", { name: conflict.name, kept: keptBy(conflict) })}
                {" "}{t("buckets.ownedBy", { owner: owner(conflict) })}
                {#if source !== null}{" "}{source}{/if}
              </span>
            {/snippet}
            <!-- Inline, as §7.3 asks: the name is the only thing to decide and
                 the page should not send anybody elsewhere to decide it. -->
            <form class="rename" onsubmit={(event) => void rename(event, conflict.bucket_id)}>
              <Field
                id="rename-{conflict.bucket_id}"
                class="grow"
                label={t("buckets.giveAName")}
                bind:value={names[conflict.bucket_id]}
                autocapitalize="none"
                spellcheck="false"
              />
              <Button type="submit" disabled={renaming !== null} busy={renaming !== null}>
                {t("alias.save")}
              </Button>
            </form>
          </Row>
        {/each}
      </RowList>
    {/if}
  </Page>
{/if}

<style>
  .head {
    align-items: baseline;
    display: flex;
    gap: var(--space-lg);
    justify-content: space-between;
  }

  .muted {
    color: var(--color-fg-muted);
  }

  .rename {
    align-items: flex-end;
    display: flex;
    gap: var(--space-sm);
    margin-top: var(--space-md);
    max-width: var(--measure);
  }

  .rename :global(.grow) {
    flex: 1;
  }
</style>

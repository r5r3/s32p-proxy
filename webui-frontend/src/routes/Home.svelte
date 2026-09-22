<!-- `/` is the login form while there is no session, and the portal once there
     is. Behind the login it is the getting-started checklist (§7.6), which is
     computed from state and disappears once it has done its job — in phase 3
     *My buckets* takes this place and the checklist becomes its empty state,
     which is the arrangement §7.6 asks for. -->
<script lang="ts">
  import Card from "../lib/Card.svelte";
  import GettingStarted from "../lib/GettingStarted.svelte";
  import { type BucketsResponse, listBuckets } from "../lib/buckets";
  import { t } from "../lib/i18n.svelte";
  import { type KeysResponse, listKeys } from "../lib/keys";
  import { intercept } from "../lib/router.svelte";
  import { session } from "../lib/session.svelte";
  import { settled, steps } from "../lib/start";
  import Login from "./Login.svelte";

  let keys = $state<KeysResponse | null>(null);
  let buckets = $state<BucketsResponse | null>(null);
  let loaded = $state(false);

  // Two calls for the page, one per kind of thing, and never one per row
  // (§7.0). They are the same two the checklist is derived from: do you have a
  // key, and do you own a bucket.
  $effect(() => {
    if (session.user === null) {
      loaded = false;
      return;
    }
    void load();
  });

  async function load(): Promise<void> {
    const [mine, seen] = await Promise.all([listKeys(), listBuckets()]);
    if (mine.ok) keys = mine.value;
    if (seen.ok) buckets = seen.value;
    loaded = true;
  }

  const list = $derived(steps(keys, buckets));
</script>

{#if !session.known}
  <!-- Nothing: one frame, and never a login form that flashes at somebody who
       is already signed in. -->
{:else if session.user === null}
  <Login />
{:else}
  <Card wide>
    <h1>{session.user.username}</h1>

    {#if loaded}
      {#if settled(list)}
        <!-- The checklist is gone, as §7.6 says it should be. Until phase 3
             fills this page with *My buckets*, a sentence and the way on: an
             empty page reads as a failure, not as success. -->
        <p>{t("start.settled")}</p>
        <a class="action" href="/profile" onclick={intercept}>{t("nav.keys")}</a>
      {:else}
        <GettingStarted steps={list} />
      {/if}
    {/if}
  </Card>
{/if}

<style>
  .action {
    background: var(--color-accent);
    border-radius: var(--radius-sm);
    color: var(--color-text-inverted);
    display: inline-block;
    font-weight: 600;
    padding: var(--space-2) var(--space-5);
    text-decoration: none;
  }

  .action:hover {
    background: var(--color-accent-hover);
  }
</style>

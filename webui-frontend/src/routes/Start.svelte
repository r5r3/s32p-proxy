<!-- Getting started (design §7.6), on a page of its own.

     §7.6 had it as the empty state of *My buckets*: one page, the checklist
     while the list was empty, nothing once it was done. In use that turned out
     to be two subjects on one page — so it is its own address and its own
     entry in the navigation, and it stays reachable after it is finished,
     because the two sentences it carries about what this product does are
     worth being able to go back to. -->
<script lang="ts">
  import Card from "../lib/Card.svelte";
  import GettingStarted from "../lib/GettingStarted.svelte";
  import { t } from "../lib/i18n.svelte";
  import { session } from "../lib/session.svelte";
  import { settled, steps } from "../lib/start";
  import { load, store } from "../lib/store.svelte";

  $effect(() => {
    if (session.user === null) return;
    void load();
  });

  const list = $derived(steps(store.keys, store.buckets));
</script>

<Card wide>
  <h1>{t("start.heading")}</h1>

  {#if store.trouble !== null}
    <p class="problem" role="alert">{store.trouble}</p>
  {/if}

  {#if store.known}
    {#if settled(list)}
      <p class="settled">{t("start.settled")}</p>
    {/if}
    <GettingStarted steps={list} />
  {/if}
</Card>

<style>
  .problem {
    background: var(--color-danger-quiet);
    border-radius: var(--radius-sm);
    color: var(--color-danger);
    padding: var(--space-2) var(--space-3);
  }

  .settled {
    background: var(--color-success-quiet);
    border-radius: var(--radius-sm);
    color: var(--color-success);
    padding: var(--space-3);
  }
</style>

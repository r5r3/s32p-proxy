<!-- Getting started (design §7.6), and the place this product explains itself
     to somebody who has never heard of S3-over-POSIX.

     Two sentences here are load-bearing, because both are common
     misconceptions: that registering a directory moves the files, and that S3
     access sidesteps Unix permissions. Neither is true, and both are said
     plainly where they matter.

     Steps the portal cannot do yet name the command that can. A step with no
     action and no explanation is a step that reads as broken. -->
<script lang="ts">
  import { t } from "./i18n.svelte";
  import { intercept } from "./router.svelte";
  import { loadS3, s3Facts } from "./s3.svelte";
  import type { Step } from "./start";

  let { steps }: { steps: Step[] } = $props();

  const s3 = $derived(s3Facts());
  // The *connect a client* step names the endpoint and the region (§7.6).
  // Once per session; this only renders behind the login.
  $effect(() => {
    void loadS3();
  });

  function state(step: Step): string {
    if (step.done) return t("start.state.done");
    return step.optional ? t("start.state.optional") : t("start.state.todo");
  }
</script>

<section>
  <ol>
    {#each steps as step (step.id)}
      <li class:done={step.done}>
        <h3>
          {t(`start.${step.id}.title`)}
          <span class="state" class:is-done={step.done}>{state(step)}</span>
        </h3>
        <p>{t(`start.${step.id}.body`)}</p>

        {#if step.id === "key"}
          {#if !step.done}
            <a class="action" href="/profile" onclick={intercept}>{t("start.key.action")}</a>
          {/if}
        {:else if step.id === "bucket"}
          <p class="load-bearing">{t("start.bucket.files")}</p>
          {#if !step.done}
            <a class="action" href="/browse" onclick={intercept}>{t("start.bucket.action")}</a>
          {/if}
        {:else if step.id === "client"}
          {#if s3.endpoint === undefined}
            <p class="elsewhere">{t("start.client.noEndpoint")}</p>
          {:else}
            <p>
              {t("start.client.where", {
                endpoint: s3.endpoint,
                region: s3.region ?? "us-east-1",
              })}
            </p>
          {/if}
        {:else if step.id === "share"}
          <p class="elsewhere">{t("start.notYet")}</p>
          <pre><code>s32p share &lt;bucket&gt; user:&lt;name&gt;</code></pre>
        {/if}
      </li>
    {/each}
  </ol>

  <p class="load-bearing">{t("start.permissions")}</p>
</section>

<style>
  ol {
    margin: 0;
    padding-left: var(--space-5);
  }

  li {
    margin-bottom: var(--space-5);
  }

  .done {
    color: var(--color-text-muted);
  }

  h3 {
    align-items: baseline;
    display: flex;
    flex-wrap: wrap;
    font-size: var(--text-base);
    gap: var(--space-3);
    margin-bottom: var(--space-2);
  }

  .state {
    background: var(--color-surface-sunken);
    border-radius: var(--radius-sm);
    color: var(--color-text-muted);
    font-size: var(--text-sm);
    font-weight: 400;
    padding: 0 var(--space-2);
  }

  .is-done {
    background: var(--color-success-quiet);
    color: var(--color-success);
  }

  p {
    margin-bottom: var(--space-2);
  }

  .load-bearing {
    background: var(--color-accent-quiet);
    border-radius: var(--radius-sm);
    padding: var(--space-3);
  }

  .elsewhere {
    color: var(--color-text-muted);
    font-size: var(--text-sm);
    margin-top: var(--space-3);
  }

  pre {
    background: var(--color-surface-sunken);
    border: 1px solid var(--color-border);
    border-radius: var(--radius-sm);
    margin: 0;
    overflow-x: auto;
    padding: var(--space-2) var(--space-3);
  }

  .action {
    background: var(--color-accent);
    border-radius: var(--radius-sm);
    color: var(--color-text-inverted);
    display: inline-block;
    font-weight: 600;
    margin-top: var(--space-2);
    padding: var(--space-2) var(--space-4);
    text-decoration: none;
  }

  .action:hover {
    background: var(--color-accent-hover);
  }
</style>

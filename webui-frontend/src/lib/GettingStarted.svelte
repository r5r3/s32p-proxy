<!-- Getting started (design §7.6), and the place this product explains itself
     to somebody who has never heard of S3-over-POSIX.

     Two sentences here are load-bearing, because both are common
     misconceptions: that registering a directory moves the files, and that S3
     access sidesteps Unix permissions. Neither is true, and both are said
     plainly where they matter.

     Steps the portal cannot do yet name the command that can. A step with no
     action and no explanation is a step that reads as broken. -->
<script lang="ts">
  import type { BucketsResponse } from "./buckets";
  import { t } from "./i18n.svelte";
  import { intercept } from "./router.svelte";
  import { loadS3, s3Facts } from "./s3.svelte";
  import type { Step } from "./start";

  let { steps, buckets }: { steps: Step[]; buckets: BucketsResponse | null } = $props();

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
          <!-- The share dialog lives on the bucket's own page (§7.2); sharing
               has been in the portal since phase 5, so there is no
               login-node fallback to show. -->
          {@const mine = buckets?.buckets.find((bucket) => bucket.owned)}
          <a class="action" href={mine === undefined ? "/buckets" : `/buckets/${mine.bucket_id}`} onclick={intercept}>
            {t("start.share.action")}
          </a>
          {#if s3.public_sharing_enabled !== false}
            <p class="elsewhere">{t("start.share.publish")}</p>
          {/if}
        {/if}
      </li>
    {/each}
  </ol>

  <p class="load-bearing">{t("start.permissions")}</p>
</section>

<style>
  ol {
    margin: 0;
    padding-left: var(--space-xl);
  }

  li {
    margin-bottom: var(--space-xl);
  }

  .done {
    color: var(--color-fg-muted);
  }

  h3 {
    align-items: baseline;
    display: flex;
    flex-wrap: wrap;
    font-size: var(--text-size-body);
    gap: var(--space-md);
    margin-bottom: var(--space-sm);
  }

  .state {
    background: var(--color-bg-muted);
    border-radius: var(--radius-default);
    color: var(--color-fg-muted);
    font-size: var(--text-size-caption);
    font-weight: var(--text-weight-normal);
    padding: 0 var(--space-sm);
  }

  .is-done {
    background: var(--color-bg-success-muted);
    color: var(--color-fg-success);
  }

  p {
    margin-bottom: var(--space-sm);
  }

  .load-bearing {
    background: var(--color-bg-accent-muted);
    border-radius: var(--radius-default);
    padding: var(--space-md);
  }

  .elsewhere {
    color: var(--color-fg-muted);
    font-size: var(--text-size-caption);
    margin-top: var(--space-md);
  }

  /* A link, not a button — it navigates — but it is the step's one action, so
     it wears `Button`'s primary clothes and has to match them exactly. */
  .action {
    align-items: center;
    background: var(--color-btn-primary-bg);
    border: var(--border-width) solid transparent;
    border-radius: var(--radius-default);
    color: var(--color-fg-on-emphasis);
    display: inline-flex;
    font-weight: var(--text-weight-medium);
    line-height: var(--text-lineHeight-tight);
    margin-top: var(--space-sm);
    min-height: 2rem;
    padding: 0 var(--space-md);
  }

  .action:hover {
    background: var(--color-btn-primary-bg-hover);
    text-decoration: none;
  }
</style>

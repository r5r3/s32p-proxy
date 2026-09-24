<!-- The shell for a page that is one short thing (design §6.4): signing in, a
     refusal, a wrong address. Centred in the viewport, because there is nothing
     below the fold and nothing that grows.

     Everything that is a list uses `Page` instead. Both shells existed as this
     one file until 2026-09-24, which is why a bucket list used to float in the
     middle of the screen. -->
<script lang="ts">
  import type { Snippet } from "svelte";

  import LanguageChoice from "./LanguageChoice.svelte";
  import { t } from "./i18n.svelte";
  import { intercept } from "./router.svelte";
  import { siteStrings } from "./site.svelte";

  let { children }: { children: Snippet } = $props();

  const site = $derived(siteStrings());
</script>

<main>
  <a class="mark" href="/" onclick={intercept}>
    <!-- Served from /theme/, with per-file fallback to the built-in mark, and
         as an image: an SVG is never inlined into this document (§6.2). -->
    <img src="/theme/logo.svg" alt={site.product_name ?? t("app.name")} height="32" />
  </a>

  <div class="card">
    {@render children()}
  </div>

  <footer>
    {#if site.footer}
      <p class="site">{site.footer}</p>
    {/if}
    <nav class="links">
      {#if site.support_url}
        <a href={site.support_url}>{site.support_label ?? t("site.support")}</a>
      {/if}
      {#if site.imprint_url}
        <a href={site.imprint_url}>{site.imprint_label ?? t("site.imprint")}</a>
      {/if}
    </nav>
    <LanguageChoice />
  </footer>
</main>

<style>
  main {
    align-items: center;
    display: flex;
    flex-direction: column;
    justify-content: center;
    min-height: 100dvh;
    padding: var(--space-xl);
  }

  .mark {
    display: flex;
    padding-bottom: var(--space-xl);
  }

  .card {
    background: var(--color-bg-default);
    border: var(--border-width) solid var(--color-border-default);
    border-radius: var(--radius-large);
    box-shadow: var(--shadow-resting-small);
    max-width: var(--measure);
    padding: var(--space-xxl);
    width: 100%;
  }

  footer {
    align-items: center;
    display: flex;
    flex-direction: column;
    gap: var(--space-sm);
    padding-top: var(--space-lg);
    text-align: center;
  }

  .site {
    color: var(--color-fg-muted);
    font-size: var(--text-size-caption);
    margin: 0;
  }

  .links {
    display: flex;
    gap: var(--space-lg);
    justify-content: center;
  }

  .links a {
    font-size: var(--text-size-caption);
  }
</style>

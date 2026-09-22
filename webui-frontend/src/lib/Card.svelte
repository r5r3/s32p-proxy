<!-- The one page shape phase 1 has: something short, in the middle, under the
     site's logo and above whatever the site says about itself. -->
<script lang="ts">
  import type { Snippet } from "svelte";

  import LanguageChoice from "./LanguageChoice.svelte";
  import { t } from "./i18n.svelte";
  import { siteStrings } from "./site.svelte";

  let { children }: { children: Snippet } = $props();

  const site = $derived(siteStrings());
</script>

<main>
  <header>
    <!-- Served from /theme/, with per-file fallback to the built-in mark, and
         as an image: an SVG is never inlined into this document (§6.2). -->
    <img src="/theme/logo.svg" alt={site.product_name ?? t("app.name")} height="32" />
  </header>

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
    padding: var(--space-5);
  }

  header {
    padding-bottom: var(--space-5);
  }

  .card {
    background: var(--color-surface);
    border: 1px solid var(--color-border);
    border-radius: var(--radius-lg);
    box-shadow: var(--shadow-card);
    max-width: var(--measure);
    padding: var(--space-6);
    width: 100%;
  }

  footer {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
    padding-top: var(--space-4);
    text-align: center;
  }

  .site {
    color: var(--color-text-muted);
    font-size: var(--text-sm);
    margin: 0;
  }

  .links {
    display: flex;
    gap: var(--space-4);
    justify-content: center;
  }

  .links a {
    font-size: var(--text-sm);
  }
</style>

<!-- The page shape: something in the middle, under the site's logo and above
     whatever the site says about itself.
     `wide` is for a page that is a list rather than a paragraph — the profile
     page's keys do not fit in a measure meant for prose. -->
<script lang="ts">
  import type { Snippet } from "svelte";

  import LanguageChoice from "./LanguageChoice.svelte";
  import { t } from "./i18n.svelte";
  import { intercept } from "./router.svelte";
  import { endSession, session } from "./session.svelte";
  import { siteStrings } from "./site.svelte";

  let { children, wide = false }: { children: Snippet; wide?: boolean } = $props();

  const site = $derived(siteStrings());
</script>

<main>
  <header>
    <!-- Served from /theme/, with per-file fallback to the built-in mark, and
         as an image: an SVG is never inlined into this document (§6.2). -->
    <img src="/theme/logo.svg" alt={site.product_name ?? t("app.name")} height="32" />

    <!-- The only navigation phase 2 needs: who you are, the one page there is,
         and the way out. -->
    {#if session.user !== null}
      <nav>
        <span class="who">{session.user.username}</span>
        <a href="/" onclick={intercept}>{t("nav.buckets")}</a>
        <a href="/browse" onclick={intercept}>{t("nav.browse")}</a>
        <a href="/getting-started" onclick={intercept}>{t("nav.start")}</a>
        <a href="/profile" onclick={intercept}>{t("nav.keys")}</a>
        <button type="button" onclick={endSession}>{t("nav.signOut")}</button>
      </nav>
    {/if}
  </header>

  <div class="card" class:wide>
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
    align-items: center;
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-4);
    justify-content: center;
    padding-bottom: var(--space-5);
  }

  nav {
    align-items: baseline;
    display: flex;
    font-size: var(--text-sm);
    gap: var(--space-4);
  }

  .who {
    color: var(--color-text-muted);
  }

  nav button {
    background: none;
    border: none;
    color: var(--color-accent);
    cursor: pointer;
    font: inherit;
    padding: 0;
    text-decoration: underline;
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

  .wide {
    max-width: var(--measure-wide);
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

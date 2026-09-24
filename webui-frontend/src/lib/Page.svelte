<!-- The shell for a page that is a list (design §6.4).
     `Card` centres its contents in the viewport, which is right for the four
     pages that are one short thing — signing in, a secret, a refusal, a wrong
     address — and wrong for every page that grows. A short list floated oddly
     high; a long one pushed the logo off the top.

     Here the bar stays where it is, the content starts at the top and grows
     downwards, and the navigation says which page you are on — which it never
     did: `aria-current` appeared exactly once in the whole frontend. -->
<script lang="ts">
  import type { Snippet } from "svelte";

  import LanguageChoice from "./LanguageChoice.svelte";
  import { t } from "./i18n.svelte";
  import { currentPath, intercept } from "./router.svelte";
  import { endSession, session } from "./session.svelte";
  import { siteStrings } from "./site.svelte";

  let { children }: { children: Snippet } = $props();

  const site = $derived(siteStrings());
  const here = $derived(currentPath());

  // *Getting started* leads, because it is where somebody who has not done any
  // of this yet has to begin — and the first item is the one place a menu is
  // read without being searched.
  const links = $derived([
    { href: "/getting-started", label: t("nav.start") },
    { href: "/", label: t("nav.buckets") },
    { href: "/browse", label: t("nav.browse") },
    { href: "/profile", label: t("nav.keys") },
  ]);

  /** A bucket's own page belongs under *My buckets*: that is where you came
   *  from, and leaving the bar blank there looks like a page with no home. */
  function current(href: string): boolean {
    return here === href || (href === "/" && here.startsWith("/buckets/"));
  }
</script>

<header>
  <div class="bar">
    <a class="mark" href="/" onclick={intercept}>
      <!-- Served from /theme/, with per-file fallback to the built-in mark, and
           as an image: an SVG is never inlined into this document (§6.2). -->
      <img src="/theme/logo.svg" alt={site.product_name ?? t("app.name")} height="28" />
    </a>

    <!-- The one page in this shell that is public is the issued secret (§7.4),
         which renders in-memory state and can be reached with no session at
         all. Neither the navigation nor a *Sign out* belongs to that visitor,
         and an empty username beside a button would be worse than neither. -->
    {#if session.user !== null}
      <nav>
        {#each links as link (link.href)}
          <a
            href={link.href}
            onclick={intercept}
            class:here={current(link.href)}
            aria-current={current(link.href) ? "page" : undefined}
          >
            {link.label}
          </a>
        {/each}
      </nav>

      <div class="who">
        <span>{session.user.username}</span>
        <button type="button" onclick={endSession}>{t("nav.signOut")}</button>
      </div>
    {/if}
  </div>
</header>

<main>
  {@render children()}
</main>

<footer>
  <div class="bar">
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
  </div>
</footer>

<style>
  header {
    background: var(--color-bg-default);
    border-bottom: var(--border-width) solid var(--color-border-default);
    position: sticky;
    top: 0;
    z-index: 10;
  }

  .bar {
    align-items: center;
    display: flex;
    gap: var(--space-lg);
    margin: 0 auto;
    max-width: var(--measure-wide);
    padding: var(--space-md) var(--space-lg);
    width: 100%;
  }

  .mark {
    display: flex;
  }

  nav {
    display: flex;
    flex: 1;
    gap: var(--space-md);
  }

  nav a {
    border-radius: var(--radius-default);
    color: var(--color-fg-muted);
    font-size: var(--text-size-body);
    font-weight: var(--text-weight-medium);
    padding: var(--space-xs) var(--space-sm);
  }

  nav a:hover {
    background: var(--color-bg-muted);
    color: var(--color-fg-default);
    text-decoration: none;
  }

  /* Colour alone would not say it — the weight and the rule under it do. */
  nav a.here {
    box-shadow: inset 0 -2px 0 0 var(--color-fg-accent);
    border-radius: 0;
    color: var(--color-fg-default);
    font-weight: var(--text-weight-semibold);
  }

  .who {
    align-items: center;
    color: var(--color-fg-muted);
    display: flex;
    font-size: var(--text-size-caption);
    gap: var(--space-md);
  }

  .who button {
    background: none;
    border: none;
    color: var(--color-fg-accent);
    cursor: pointer;
    font: inherit;
    padding: 0;
  }

  .who button:hover {
    text-decoration: underline;
  }

  main {
    margin: 0 auto;
    max-width: var(--measure-wide);
    padding: var(--space-xl) var(--space-lg) var(--space-xxl);
    width: 100%;
  }

  footer {
    border-top: var(--border-width) solid var(--color-border-default);
  }

  footer .bar {
    align-items: center;
    flex-wrap: wrap;
    justify-content: space-between;
  }

  .site {
    color: var(--color-fg-muted);
    font-size: var(--text-size-caption);
    margin: 0;
  }

  .links {
    flex: 0;
  }

  .links a {
    color: var(--color-fg-muted);
    font-size: var(--text-size-caption);
    font-weight: var(--text-weight-normal);
    padding: 0;
  }

  /* Below Primer's `medium` breakpoint the bar stops being one line: the
     navigation gets a row of its own rather than squeezing the username out. */
  @media (max-width: 48rem) {
    .bar {
      flex-wrap: wrap;
      gap: var(--space-sm);
    }

    nav {
      flex-basis: 100%;
      order: 3;
      overflow-x: auto;
    }

    .who {
      margin-left: auto;
    }
  }
</style>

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

  import SiteFooter from "./SiteFooter.svelte";
  import { confirmedFor, loadConfirmation, lockConfirmation, minutesLeft } from "./confirmation.svelte";
  import { t } from "./i18n.svelte";
  import { currentPath, intercept } from "./router.svelte";
  import { endSession, session } from "./session.svelte";
  import { siteStrings } from "./site.svelte";

  let { children }: { children: Snippet } = $props();

  const site = $derived(siteStrings());

  // Whether a password typed a moment ago still stands in (design note
  // 2026-12-09): asked on every page entry, which is one small read, so a
  // window opened in another tab or closed by a restart shows here too.
  $effect(() => {
    if (session.user !== null) void loadConfirmation();
  });
  const here = $derived(currentPath());

  // *Getting started* leads, because it is where somebody who has not done any
  // of this yet has to begin — and the first item is the one place a menu is
  // read without being searched. The rest follow the order of its steps
  // (`start.ts`): a key first, then a directory registered from *Browse*, then
  // the buckets that registration made — where sharing and publishing happen.
  const links = $derived([
    { href: "/getting-started", label: t("nav.start") },
    { href: "/profile", label: t("nav.keys") },
    { href: "/browse", label: t("nav.browse") },
    { href: "/", label: t("nav.buckets") },
  ]);

  /** A bucket's own page belongs under *My buckets*: that is where you came
   *  from, and leaving the bar blank there looks like a page with no home. */
  function current(href: string): boolean {
    return here === href || (href === "/" && here.startsWith("/buckets/"));
  }
</script>

<div class="shell">
  <header>
    <div class="bar">
      <a class="mark" href="/" onclick={intercept}>
        <!-- Served from /theme/, with per-file fallback to the built-in mark, and
             as an image: an SVG is never inlined into this document (§6.2). -->
        <img src="/theme/logo.svg" alt={site.product_name ?? t("app.name")} />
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
          {#if confirmedFor() > 0}
            <!-- Said where the person looks for who they are signed in as,
                 with the way to end it beside it: on a shared computer the
                 window is the one thing worth closing before walking away. -->
            <span
              class="confirmed"
              role="status"
              title={t("confirm.indicatorHint", { minutes: minutesLeft() })}
            >
              {t("confirm.indicator", { minutes: minutesLeft() })}
              <button type="button" title={t("confirm.lockHint")} onclick={() => void lockConfirmation()}>
                {t("confirm.lock")}
              </button>
            </span>
          {/if}
          <span>{session.user.username}</span>
          <button type="button" onclick={endSession}>{t("nav.signOut")}</button>
        </div>
      {/if}
    </div>
  </header>

  <main>
    {@render children()}
  </main>

  <SiteFooter />
</div>

<style>
  /* The full viewport at least, so that the footer sits at the bottom of a
     short page instead of halfway up it. */
  .shell {
    display: flex;
    flex-direction: column;
    min-height: 100dvh;
  }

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

  .mark img {
    height: var(--logo-height);
    width: auto;
  }

  nav {
    display: flex;
    flex: 1;
    gap: var(--space-md);
  }

  nav a {
    white-space: nowrap;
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

  .confirmed {
    align-items: center;
    background: var(--color-bg-accent-muted);
    border-radius: var(--radius-full);
    display: inline-flex;
    gap: var(--space-sm);
    padding: 0 var(--space-sm);
    white-space: nowrap;
  }

  main {
    flex: 1;
    margin: 0 auto;
    max-width: var(--measure-wide);
    padding: var(--space-xl) var(--space-lg) var(--space-xxl);
    width: 100%;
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

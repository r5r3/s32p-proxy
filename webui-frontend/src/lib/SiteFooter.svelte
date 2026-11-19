<!-- The site footer, shared by both shells (`Page` and `Card`).

     Two rows. The first is the site's heading and address, and appears only
     when `theme.toml` gives one of them. The second is always there: the
     site's links on the left — its own list, then imprint and support — and
     on the right the short `footer` line and the language choice. A site that
     sets nothing gets the thin line this always was.

     It is a band of its own rather than a line under the content, because a
     corporate design commonly gives the footer its own ground — a dark band
     with an emblem in it — and that only works if the band spans the width and
     sits at the bottom of the viewport on a short page.

     Inside the band the general tokens are re-pointed at the footer's, so that
     whatever is placed in it — `LanguageChoice` today — follows the footer's
     palette without knowing it is in one.

     Every string is plain text from `theme.toml`, rendered as text; the line
     breaks of the heading and address are kept by CSS, not by markup. -->
<script lang="ts">
  import LanguageChoice from "./LanguageChoice.svelte";
  import { t } from "./i18n.svelte";
  import { siteStrings } from "./site.svelte";

  const site = $derived(siteStrings());

  const links = $derived([
    ...(site.footer_links ?? []),
    ...(site.imprint_url ? [{ label: site.imprint_label ?? t("site.imprint"), url: site.imprint_url }] : []),
    ...(site.support_url ? [{ label: site.support_label ?? t("site.support"), url: site.support_url }] : []),
  ]);
</script>

<footer>
  <div class="bar">
    {#if site.footer_heading || site.footer_address}
      <div class="about">
        {#if site.footer_heading}
          <p class="heading">{site.footer_heading}</p>
        {/if}
        {#if site.footer_address}
          <p class="address">{site.footer_address}</p>
        {/if}
      </div>
    {/if}

    <div class="base">
      <nav class="links">
        {#each links as link}
          <a href={link.url}>{link.label}</a>
        {/each}
      </nav>
      <div class="end">
        {#if site.footer}
          <p class="site">{site.footer}</p>
        {/if}
        <LanguageChoice />
      </div>
    </div>
  </div>
</footer>

<style>
  footer {
    --color-fg-default: var(--color-footer-fg-strong);
    --color-fg-muted: var(--color-footer-fg);
    --color-fg-accent: var(--color-footer-link);
    --color-bg-default: var(--color-footer-control-bg-chosen);
    --color-bg-muted: var(--color-footer-control-bg);
    --color-border-default: var(--color-footer-border);
    --color-focus: var(--color-footer-focus);

    align-items: flex-end;
    background-color: var(--color-footer-bg);
    background-image: var(--footer-image);
    background-position: var(--footer-image-position);
    background-repeat: no-repeat;
    background-size: var(--footer-image-size);
    border-top: var(--border-width) solid var(--color-footer-border);
    color: var(--color-footer-fg);
    display: flex;
    min-height: var(--footer-min-height);
  }

  .bar {
    margin: 0 auto;
    max-width: var(--measure-wide);
    padding: var(--space-md) var(--space-lg);
    width: 100%;
  }

  /* The heading block gets the room a footer with something to say needs; the
     bottom row keeps the compact padding a bare footer always had. */
  .about {
    padding: var(--space-xxl) 0 var(--space-xl);
  }

  .heading {
    color: var(--color-footer-fg-strong);
    font-size: var(--text-size-title-small);
    font-weight: var(--text-weight-semibold);
    line-height: var(--text-lineHeight-snug);
    margin: 0 0 var(--space-lg);
    white-space: pre-line;
  }

  .address {
    margin: 0;
    white-space: pre-line;
  }

  .base {
    align-items: center;
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-sm) var(--space-lg);
    justify-content: space-between;
  }

  .about + .base {
    padding: var(--space-xl) 0 var(--space-md);
  }

  .links {
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-xs) var(--space-lg);
  }

  .links a {
    color: var(--color-footer-link);
  }

  .end {
    align-items: center;
    display: flex;
    gap: var(--space-lg);
    margin-left: auto;
  }

  .site,
  .links a {
    font-size: var(--text-size-caption);
    margin: 0;
  }

  /* With a heading block above it, the bottom row is part of a larger footer
     and reads at body size, as the address does. */
  .about ~ .base .site,
  .about ~ .base .links a,
  .address {
    font-size: var(--text-size-body);
  }

  @media (max-width: 34rem) {
    .end {
      flex-wrap: wrap;
      margin-left: 0;
    }
  }
</style>

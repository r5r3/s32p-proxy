<!-- The site footer, shared by both shells (`Page` and `Card`): the operator's
     footer line, support and imprint links, and the language choice.

     It is a band of its own rather than a line under the content, because a
     corporate design commonly gives the footer its own ground — a dark band
     with an emblem in it — and that only works if the band spans the width and
     sits at the bottom of the viewport on a short page. In the default theme
     the band has the page's own ground, and reads as the thin line it always
     was.

     Inside the band the general tokens are re-pointed at the footer's, so that
     whatever is placed in it — `LanguageChoice` today — follows the footer's
     palette without knowing it is in one. -->
<script lang="ts">
  import LanguageChoice from "./LanguageChoice.svelte";
  import { t } from "./i18n.svelte";
  import { siteStrings } from "./site.svelte";

  const site = $derived(siteStrings());
</script>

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
  footer {
    --color-fg-default: var(--color-footer-fg-strong);
    --color-fg-muted: var(--color-footer-fg);
    --color-fg-accent: var(--color-footer-link);
    --color-bg-default: var(--color-footer-control-bg-chosen);
    --color-bg-muted: var(--color-footer-control-bg);
    --color-border-default: var(--color-footer-border);
    --color-focus: var(--color-footer-focus);

    align-items: center;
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
    align-items: center;
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-lg);
    justify-content: space-between;
    margin: 0 auto;
    max-width: var(--measure-wide);
    padding: var(--space-md) var(--space-lg);
    width: 100%;
  }

  .site {
    font-size: var(--text-size-caption);
    margin: 0;
  }

  .links {
    display: flex;
    gap: var(--space-lg);
  }

  .links a {
    color: var(--color-footer-link);
    font-size: var(--text-size-caption);
  }

  @media (max-width: 34rem) {
    .bar {
      flex-direction: column;
      gap: var(--space-sm);
      text-align: center;
    }
  }
</style>

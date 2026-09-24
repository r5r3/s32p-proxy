<!-- Two buttons, because there are two languages (design §6.3). The choice is
     a cookie, so it survives a reload and is available before a session
     exists — the login page needs it, and so does the not-entitled page. -->
<script lang="ts">
  import { LOCALES, i18n, setLocale, t } from "./i18n.svelte";
</script>

<nav class="choice" aria-label={t("language.label")}>
  {#each LOCALES as locale (locale)}
    <button
      type="button"
      class:chosen={i18n.locale === locale}
      aria-current={i18n.locale === locale ? "true" : undefined}
      onclick={() => setLocale(locale)}
    >
      {t(`language.${locale}`)}
    </button>
  {/each}
</nav>

<style>
  /* Primer's SegmentedControl, in miniature: one track, the chosen segment
     raised out of it. Two underlined links side by side never said which of
     them was the state and which was the action. */
  .choice {
    background: var(--color-bg-muted);
    border-radius: var(--radius-default);
    display: inline-flex;
    gap: var(--space-xxs);
    padding: var(--space-xxs);
  }

  button {
    background: none;
    border: var(--border-width) solid transparent;
    border-radius: var(--radius-small);
    color: var(--color-fg-muted);
    cursor: pointer;
    font: inherit;
    font-size: var(--text-size-caption);
    padding: var(--space-xxs) var(--space-sm);
  }

  button:hover {
    color: var(--color-fg-default);
  }

  .chosen {
    background: var(--color-bg-default);
    border-color: var(--color-border-default);
    color: var(--color-fg-default);
    font-weight: var(--text-weight-medium);
  }
</style>

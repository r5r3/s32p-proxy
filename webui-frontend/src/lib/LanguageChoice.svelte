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
  .choice {
    display: flex;
    gap: var(--space-2);
    justify-content: center;
  }

  button {
    background: none;
    border: none;
    border-radius: var(--radius-sm);
    color: var(--color-text-muted);
    cursor: pointer;
    font: inherit;
    font-size: var(--text-sm);
    padding: var(--space-1) var(--space-2);
  }

  button:hover {
    color: var(--color-text);
  }

  .chosen {
    color: var(--color-text);
    text-decoration: underline;
    text-underline-offset: 3px;
  }
</style>

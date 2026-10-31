<!-- The visible loading state (design §6.4, step 5).
     Several pages rendered nothing at all until their first answer arrived,
     which on a slow admin API looks exactly like a page that is broken.

     It fades in after a short delay rather than at once: an answer that comes
     back in 100 ms should not flash a spinner at anybody, and one that takes a
     second should not leave them looking at a blank page. -->
<script lang="ts">
  import { t } from "./i18n.svelte";

  let { label }: { label?: string } = $props();
</script>

<p class="loading" role="status">
  <span class="spinner" aria-hidden="true"></span>
  {label ?? t("app.loading")}
</p>

<style>
  .loading {
    align-items: center;
    animation: appear 0.2s ease-out 0.25s both;
    color: var(--color-fg-muted);
    display: flex;
    font-size: var(--text-size-caption);
    gap: var(--space-sm);
    margin: var(--space-md) 0;
  }

  .spinner {
    animation: spin 0.8s linear infinite;
    border: var(--border-width-thick) solid var(--color-border-default);
    border-radius: var(--radius-full);
    border-top-color: var(--color-fg-accent);
    display: inline-block;
    flex: none;
    height: 0.875rem;
    width: 0.875rem;
  }

  @keyframes appear {
    from {
      opacity: 0;
    }
    to {
      opacity: 1;
    }
  }

  @keyframes spin {
    to {
      transform: rotate(1turn);
    }
  }

  /* Still says it is loading; it just stops moving. */
  @media (prefers-reduced-motion: reduce) {
    .loading,
    .spinner {
      animation: none;
    }
  }
</style>

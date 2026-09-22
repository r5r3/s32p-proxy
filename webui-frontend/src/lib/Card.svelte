<!-- The one page shape phase 1 has: something short, in the middle. -->
<script lang="ts">
  import type { Snippet } from "svelte";

  import LanguageChoice from "./LanguageChoice.svelte";

  let { children }: { children: Snippet } = $props();
</script>

<main>
  <div class="card">
    {@render children()}
  </div>
  <footer><LanguageChoice /></footer>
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
    padding-top: var(--space-4);
  }
</style>

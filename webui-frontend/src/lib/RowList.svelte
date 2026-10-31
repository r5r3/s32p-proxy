<!-- The container for `Row`s (design §6.4, step 4): one bordered box, rows
     separated by a quiet rule — Primer's Box with a list inside. -->
<script lang="ts">
  import type { Snippet } from "svelte";

  let { children, label }: { children: Snippet; label?: string } = $props();
</script>

<ul class="rows" aria-label={label}>
  {@render children()}
</ul>

<style>
  .rows {
    background: var(--color-bg-default);
    border: var(--border-width) solid var(--color-border-default);
    border-radius: var(--radius-default);
    list-style: none;
    margin: var(--space-lg) 0;
    padding: 0;
  }

  /* Here and not in `Row`: one row cannot see its neighbour. */
  .rows > :global(li + li) {
    border-top: var(--border-width) solid var(--color-border-muted);
  }
</style>

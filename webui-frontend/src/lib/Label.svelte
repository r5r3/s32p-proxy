<!-- A badge beside a row's name (design §6.4, step 4): *Yours*, *Read only*,
     *Disabled*. Primer calls it a Label. Two pages each had their own `.tag`
     before, and a third its own `.disabled`. -->
<script lang="ts">
  import type { Snippet } from "svelte";

  let {
    children,
    tone = "default",
  }: {
    children: Snippet;
    tone?: "default" | "accent" | "danger";
  } = $props();
</script>

<span class="label {tone}">{@render children()}</span>

<style>
  .label {
    border-radius: var(--radius-full);
    display: inline-block;
    font-size: var(--text-size-caption);
    font-weight: var(--text-weight-medium);
    line-height: var(--text-lineHeight-normal);
    padding: 0 var(--space-sm);
    white-space: nowrap;
  }

  .default {
    background: var(--color-bg-muted);
    color: var(--color-fg-muted);
  }

  .accent {
    background: var(--color-bg-accent-muted);
    color: var(--color-fg-default);
  }

  .danger {
    background: var(--color-bg-danger-muted);
    color: var(--color-fg-danger);
  }
</style>

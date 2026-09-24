<!-- The one button (design §6.4).
     Before this existed, ten components declared their own `button { … }` —
     similar but never identical, which reads as carelessness without anybody
     being able to say why. The variants are Primer's: `default` for an ordinary
     action, `primary` for the one the page is about, `danger` for a destructive
     one, `invisible` for a control that should not look like a button until you
     reach for it.

     `busy` rather than a second `disabled`: a control that is waiting is not
     the same as one that is unavailable, and a screen reader should hear the
     difference. -->
<script lang="ts">
  import type { Snippet } from "svelte";
  import type { HTMLButtonAttributes } from "svelte/elements";

  type Props = Omit<HTMLButtonAttributes, "class"> & {
    children: Snippet;
    variant?: "default" | "primary" | "danger" | "invisible";
    size?: "small" | "medium";
    busy?: boolean;
    /** Merged after the variant classes, for the rare page-specific tweak. */
    class?: string;
  };

  let {
    children,
    variant = "default",
    size = "medium",
    busy = false,
    type = "button",
    class: extra = "",
    ...rest
  }: Props = $props();
</script>

<button {...rest} {type} class="btn {variant} {size} {extra}" class:busy aria-busy={busy || undefined}>
  {@render children()}
</button>

<style>
  .btn {
    align-items: center;
    border: var(--border-width) solid transparent;
    border-radius: var(--radius-default);
    cursor: pointer;
    display: inline-flex;
    font: inherit;
    font-weight: var(--text-weight-medium);
    gap: var(--space-sm);
    justify-content: center;
    line-height: var(--text-lineHeight-tight);
    text-align: center;
    white-space: nowrap;
  }

  /* Primer's control heights. 32px is what a text input is, so a button beside
   * one lines up without either of them being nudged. */
  .medium {
    font-size: var(--text-size-body);
    min-height: 2rem;
    padding: 0 var(--space-md);
  }

  .small {
    font-size: var(--text-size-caption);
    min-height: 1.75rem;
    padding: 0 var(--space-sm);
  }

  .default {
    background: var(--color-btn-bg);
    border-color: var(--color-border-default);
    color: var(--color-fg-default);
  }

  .default:hover:not(:disabled) {
    background: var(--color-btn-bg-hover);
    border-color: var(--color-border-emphasis);
  }

  .primary {
    background: var(--color-btn-primary-bg);
    color: var(--color-fg-on-emphasis);
  }

  .primary:hover:not(:disabled) {
    background: var(--color-btn-primary-bg-hover);
  }

  /* Quiet until you touch it, then unmistakable. A destructive control that is
   * red at rest turns every page it sits on into a warning. */
  .danger {
    background: var(--color-btn-bg);
    border-color: var(--color-border-default);
    color: var(--color-fg-danger);
  }

  .danger:hover:not(:disabled) {
    background: var(--color-bg-danger-emphasis);
    border-color: var(--color-bg-danger-emphasis);
    color: var(--color-fg-on-emphasis);
  }

  .invisible {
    background: none;
    color: var(--color-fg-accent);
  }

  .invisible:hover:not(:disabled) {
    background: var(--color-bg-muted);
  }

  .btn:disabled {
    cursor: not-allowed;
    opacity: 0.6;
  }

  .busy:disabled {
    cursor: progress;
  }

  /* Inset, as Primer has it: an outline drawn outside a 32px control in a tight
   * toolbar overlaps its neighbour. */
  .btn:focus-visible {
    outline-offset: var(--focus-outline-offset);
  }
</style>

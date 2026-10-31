<!-- The one message box (design §6.4, step 5).
     Before this existed, eight components styled their own `.problem` and four
     more their own `.made`, `.notice`, `.settled`, `.warning` or `.failed` —
     the same tinted box with a different padding each time.

     `tone` says what kind of message it is (`neutral` is an explanation set
     apart from the prose around it, not news of any kind), and by default
     also how a screen reader hears it: a failure interrupts (`alert`), a
     success waits its turn (`status`). `live` overrides that where the default is wrong — a refusal
     that appears while somebody is still typing must not interrupt them at
     every pause, and a sentence that is simply part of the page should not be
     announced at all. -->
<script lang="ts">
  import type { Snippet } from "svelte";

  let {
    children,
    tone = "danger",
    live,
    size = "medium",
    class: extra = "",
  }: {
    children: Snippet;
    tone?: "danger" | "success" | "accent" | "neutral";
    live?: "alert" | "status" | "off";
    size?: "small" | "medium";
    /** Merged after the tone classes, for the rare placement tweak. */
    class?: string;
  } = $props();

  const role = $derived.by(() => {
    const chosen = live ?? (tone === "danger" ? "alert" : "status");
    return chosen === "off" ? undefined : chosen;
  });
</script>

<p class="notice {tone} {size} {extra}" {role}>{@render children()}</p>

<style>
  .notice {
    border-radius: var(--radius-default);
    margin: var(--space-md) 0;
    overflow-wrap: anywhere;
  }

  .medium {
    padding: var(--space-sm) var(--space-md);
  }

  .small {
    font-size: var(--text-size-caption);
    padding: var(--space-xs) var(--space-sm);
  }

  .danger {
    background: var(--color-bg-danger-muted);
    color: var(--color-fg-danger);
  }

  .success {
    background: var(--color-bg-success-muted);
    color: var(--color-fg-success);
  }

  .neutral {
    background: var(--color-bg-muted);
    color: var(--color-fg-default);
  }

  .accent {
    background: var(--color-bg-accent-muted);
    color: var(--color-fg-default);
  }
</style>

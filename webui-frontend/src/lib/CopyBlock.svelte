<!-- A block of text somebody has to get out of the browser intact, with a
     button that does it for them (design §7.4).

     The text is real text in the document — not a CSS `content`, not an
     attribute — so selecting and copying it by hand works when the clipboard
     API does not, which is what the fallback line says. -->
<script lang="ts">
  import Button from "./Button.svelte";
  import { t } from "./i18n.svelte";

  let { label, text }: { label: string; text: string } = $props();

  let state: "idle" | "copied" | "failed" = $state("idle");

  async function copy(): Promise<void> {
    try {
      await navigator.clipboard.writeText(text);
      state = "copied";
    } catch {
      // Not every browser and context grants this. Saying so beats a button
      // that silently does nothing on the one page where that matters.
      state = "failed";
    }
  }
</script>

<div class="block">
  <div class="head">
    <span class="label">{label}</span>
    <Button size="small" onclick={copy}>
      {state === "copied" ? t("secret.copied") : t("secret.copy")}
    </Button>
  </div>
  <pre><code>{text}</code></pre>
  {#if state === "failed"}
    <p class="failed" role="alert">{t("secret.copyFailed")}</p>
  {/if}
</div>

<style>
  .block {
    margin-bottom: var(--space-lg);
  }

  .head {
    align-items: baseline;
    display: flex;
    gap: var(--space-md);
    justify-content: space-between;
  }

  .label {
    color: var(--color-fg-muted);
    font-family: var(--font-mono);
    font-size: var(--text-size-caption);
  }

  pre {
    background: var(--color-bg-muted);
    border: var(--border-width) solid var(--color-border-default);
    border-radius: var(--radius-default);
    margin: var(--space-sm) 0 0;
    overflow-x: auto;
    padding: var(--space-md);
  }

  code {
    /* Long enough to matter: a secret must wrap rather than be cut off. */
    white-space: pre-wrap;
    word-break: break-all;
  }

  .failed {
    color: var(--color-fg-danger);
    font-size: var(--text-size-caption);
    margin: var(--space-sm) 0 0;
  }
</style>

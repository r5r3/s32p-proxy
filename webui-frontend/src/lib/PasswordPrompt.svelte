<!-- The password prompt that precedes every issued secret (design §3.6, §7.4).
     Its submission *is* the create or rotate request: the portal token says who
     is asking, this says that they are entitled to a credential just now. It
     explains itself in one line, so the second prompt after a fresh login does
     not read as a bug. -->
<script lang="ts">
  import type { Snippet } from "svelte";

  import { t } from "./i18n.svelte";

  let {
    heading,
    warning = null,
    busy = false,
    problem = null,
    children,
    onconfirm,
    oncancel,
  }: {
    heading: string;
    /** What this act costs, said before the button does anything (§3.6). */
    warning?: string | null;
    busy?: boolean;
    problem?: string | null;
    /** Anything the act needs besides the password — a name for a new key. */
    children?: Snippet;
    onconfirm: (password: string) => void;
    oncancel: () => void;
  } = $props();

  let password = $state("");
  let dialog = $state<HTMLDialogElement | undefined>();

  // `showModal` rather than an `open` attribute: the focus trap, the escape
  // key and the inert background are the browser's to get right, not ours.
  $effect(() => {
    // Guarded: `showModal` on an already-open dialog throws, and an effect may
    // run more than once.
    if (dialog !== undefined && !dialog.open) dialog.showModal();
  });

  function submit(event: SubmitEvent): void {
    event.preventDefault();
    const typed = password;
    // Not kept for the next render. The request below is the only copy.
    password = "";
    onconfirm(typed);
  }
</script>

<dialog bind:this={dialog} oncancel={oncancel} aria-labelledby="password-prompt-heading">
  <form onsubmit={submit}>
    <h2 id="password-prompt-heading">{heading}</h2>
    {#if warning !== null}
      <p class="warning">{warning}</p>
    {/if}
    <p class="why">{t("keys.prompt.explain")}</p>

    {#if children}{@render children()}{/if}

    <label for="prompt-password">{t("keys.prompt.password")}</label>
    <!-- svelte-ignore a11y_autofocus -- a modal asking one thing focuses it -->
    <input
      id="prompt-password"
      type="password"
      autocomplete="current-password"
      required
      autofocus
      bind:value={password}
    />

    {#if problem !== null}
      <p class="problem" role="alert">{problem}</p>
    {/if}

    <div class="actions">
      <button type="button" class="quiet" onclick={oncancel} disabled={busy}>
        {t("keys.prompt.cancel")}
      </button>
      <button type="submit" disabled={busy}>
        {busy ? t("keys.prompt.working") : t("keys.prompt.confirm")}
      </button>
    </div>
  </form>
</dialog>

<style>
  dialog {
    background: var(--color-surface);
    border: 1px solid var(--color-border);
    border-radius: var(--radius-lg);
    box-shadow: var(--shadow-raised);
    color: var(--color-text);
    max-width: var(--measure);
    padding: var(--space-5);
    width: calc(100% - var(--space-6));
  }

  dialog::backdrop {
    background: var(--color-backdrop);
  }

  h2 {
    font-size: var(--text-lg);
  }

  .why {
    color: var(--color-text-muted);
    font-size: var(--text-sm);
  }

  label {
    display: block;
    font-size: var(--text-sm);
    font-weight: 600;
    margin-bottom: var(--space-2);
  }

  input {
    background: var(--color-surface);
    border: 1px solid var(--color-border-strong);
    border-radius: var(--radius-sm);
    color: var(--color-text);
    font: inherit;
    padding: var(--space-2) var(--space-3);
    width: 100%;
  }

  .warning {
    background: var(--color-danger-quiet);
    border-radius: var(--radius-sm);
    color: var(--color-danger);
    padding: var(--space-2) var(--space-3);
  }

  .problem {
    background: var(--color-danger-quiet);
    border-radius: var(--radius-sm);
    color: var(--color-danger);
    margin: var(--space-3) 0 0;
    padding: var(--space-2) var(--space-3);
  }

  .actions {
    display: flex;
    gap: var(--space-3);
    justify-content: flex-end;
    margin-top: var(--space-5);
  }

  button {
    background: var(--color-accent);
    border: none;
    border-radius: var(--radius-sm);
    color: var(--color-text-inverted);
    cursor: pointer;
    font: inherit;
    font-weight: 600;
    padding: var(--space-2) var(--space-4);
  }

  button:hover:not(:disabled) {
    background: var(--color-accent-hover);
  }

  .quiet {
    background: none;
    border: 1px solid var(--color-border-strong);
    color: var(--color-text);
    font-weight: 400;
  }

  .quiet:hover:not(:disabled) {
    background: var(--color-surface-sunken);
  }

  button:disabled {
    cursor: progress;
    opacity: 0.7;
  }
</style>

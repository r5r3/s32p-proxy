<!-- The password prompt that precedes every issued secret (design §3.6, §7.4).
     Its submission *is* the create or rotate request: the portal token says who
     is asking, this says that they are entitled to a credential just now. It
     explains itself in one line, so the second prompt after a fresh login does
     not read as a bug. -->
<script lang="ts">
  import type { Snippet } from "svelte";

  import Button from "./Button.svelte";
  import Notice from "./Notice.svelte";
  import Field from "./Field.svelte";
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
      <Notice live="off">{warning}</Notice>
    {/if}
    <p class="why">{t("keys.prompt.explain")}</p>

    {#if children}{@render children()}{/if}

    <!-- `autofocus`: a modal that asks for one thing focuses it. -->
    <Field
      id="prompt-password"
      label={t("keys.prompt.password")}
      type="password"
      autocomplete="current-password"
      required
      autofocus
      bind:value={password}
    />

    {#if problem !== null}
      <Notice>{problem}</Notice>
    {/if}

    <div class="actions">
      <Button onclick={oncancel} disabled={busy}>{t("keys.prompt.cancel")}</Button>
      <Button type="submit" variant="primary" disabled={busy} {busy}>
        {busy ? t("keys.prompt.working") : t("keys.prompt.confirm")}
      </Button>
    </div>
  </form>
</dialog>

<style>
  dialog {
    background: var(--color-bg-default);
    border: var(--border-width) solid var(--color-border-default);
    border-radius: var(--radius-large);
    box-shadow: var(--shadow-floating-medium);
    color: var(--color-fg-default);
    max-width: var(--measure);
    padding: var(--space-xl);
    width: calc(100% - var(--space-xxl));
  }

  dialog::backdrop {
    background: var(--color-backdrop);
  }

  h2 {
    font-size: var(--text-size-title);
  }

  .why {
    color: var(--color-fg-muted);
    font-size: var(--text-size-caption);
  }



  .actions {
    display: flex;
    gap: var(--space-md);
    justify-content: flex-end;
    margin-top: var(--space-xl);
  }

</style>

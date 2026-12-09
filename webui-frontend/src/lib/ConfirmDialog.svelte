<!-- A question before an act that does not widen anybody's reach — so it asks
     for a yes, not for the password (that is PasswordPrompt's job, design note
     2026-12-09).

     Two kinds of act use it. One that cannot be taken back with another click
     — unregistering, deleting a key, breaking every link to a public bucket —
     gets a `warning` and a danger button, and the focus starts on *Cancel*.
     One that only needs its details settled — registering a directory under a
     name — gets a neutral `note`, a primary button, and its own fields. -->
<script lang="ts">
  import type { Snippet } from "svelte";

  import Button from "./Button.svelte";
  import Notice from "./Notice.svelte";
  import { t } from "./i18n.svelte";

  let {
    heading,
    warning = null,
    note = null,
    confirm,
    variant = "danger",
    busy = false,
    problem = null,
    children,
    onconfirm,
    oncancel,
  }: {
    heading: string;
    /** What the act costs, said before the button does anything (§3.6). */
    warning?: string | null;
    /** What the act is, in a neutral box — for an act that costs nothing. A
     *  dialog has a `warning` or a `note`, not both. */
    note?: string | null;
    /** The confirm button's label: the act itself, not "OK". */
    confirm: string;
    /** `danger` for an act that takes something away, `primary` otherwise. */
    variant?: "danger" | "primary";
    busy?: boolean;
    problem?: string | null;
    /** Anything worth seeing before deciding — the old and the new address. */
    children?: Snippet;
    onconfirm: () => void;
    oncancel: () => void;
  } = $props();

  let dialog = $state<HTMLDialogElement | undefined>();

  $effect(() => {
    if (dialog !== undefined && !dialog.open) dialog.showModal();
  });

  function submit(event: SubmitEvent): void {
    event.preventDefault();
    onconfirm();
  }
</script>

<dialog bind:this={dialog} oncancel={oncancel} aria-labelledby="confirm-heading">
  <form onsubmit={submit}>
    <h2 id="confirm-heading">{heading}</h2>
    {#if warning !== null}
      <Notice live="off" class="lead">{warning}</Notice>
    {:else if note !== null}
      <Notice tone="neutral" live="off" class="lead">{note}</Notice>
    {/if}

    {#if children}{@render children()}{/if}

    {#if problem !== null}
      <Notice>{problem}</Notice>
    {/if}

    <div class="actions">
      <!-- For a dangerous act Cancel takes the focus: the safe answer is the
           one Enter gives. Otherwise the dialog's own first field has it. -->
      <Button onclick={oncancel} disabled={busy} autofocus={variant === "danger"}>
        {t("keys.prompt.cancel")}
      </Button>
      <Button type="submit" {variant} disabled={busy} {busy}>
        {busy ? t("keys.prompt.working") : confirm}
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

  form :global(.lead) {
    margin-bottom: var(--space-lg);
  }

  .actions {
    display: flex;
    gap: var(--space-md);
    justify-content: flex-end;
    margin-top: var(--space-xl);
  }
</style>

<!-- A question before an act that cannot be taken back with another click, but
     that does not widen anybody's reach — so it asks for a yes, not for the
     password (that is PasswordPrompt's job). Breaking every link to a public
     bucket is the case it was made for: nothing is lost on the server, but the
     addresses already handed out stop working — for good after a new prefix,
     until the name is changed back after a rename. -->
<script lang="ts">
  import type { Snippet } from "svelte";

  import Button from "./Button.svelte";
  import Notice from "./Notice.svelte";
  import { t } from "./i18n.svelte";

  let {
    heading,
    warning,
    confirm,
    busy = false,
    problem = null,
    children,
    onconfirm,
    oncancel,
  }: {
    heading: string;
    /** What the act costs, said before the button does anything (§3.6). */
    warning: string;
    /** The confirm button's label: the act itself, not "OK". */
    confirm: string;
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
    <Notice live="off" class="lead">{warning}</Notice>

    {#if children}{@render children()}{/if}

    {#if problem !== null}
      <Notice>{problem}</Notice>
    {/if}

    <div class="actions">
      <!-- Cancel takes the focus: the safe answer is the one Enter gives. -->
      <Button onclick={oncancel} disabled={busy} autofocus>{t("keys.prompt.cancel")}</Button>
      <Button type="submit" variant="danger" disabled={busy} {busy}>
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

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
  import { confirmedFor, minutesLeft } from "./confirmation.svelte";
  import { t } from "./i18n.svelte";

  let {
    heading,
    why,
    warning = null,
    note = null,
    busy = false,
    problem = null,
    step = "always",
    children,
    onconfirm,
    oncancel,
  }: {
    heading: string;
    /** Why this act asks for the password again. Required, and one per act:
     *  a single shared sentence about issuing secrets ended up on dialogs
     *  that issue none (delete, register, share, unregister). */
    why: string;
    /** What this act costs, said before the button does anything (§3.6). */
    warning?: string | null;
    /** What the act is, or a reassurance about it — said in a neutral box,
     *  because red on an act that costs nothing teaches people to ignore red.
     *  A dialog has a `warning` or a `note`, not both. */
    note?: string | null;
    busy?: boolean;
    problem?: string | null;
    /** Anything the act needs besides the password — a name for a new key. */
    children?: Snippet;
    /** `window`: a password typed in this session a moment ago may stand in
     *  for this one (design note 2026-12-09) — sharing, publishing, turning
     *  listing on. `always`: it is asked for every time — issuing a secret. */
    step?: "always" | "window";
    /** `null` when the recent confirmation stood in for the password. */
    onconfirm: (password: string | null) => void;
    oncancel: () => void;
  } = $props();

  let password = $state("");
  let dialog = $state<HTMLDialogElement | undefined>();
  /** Whether this dialog asks for no password: allowed here, and confirmed a
   *  moment ago. If the window closes at the far end first, the request is
   *  refused `password_required`, the window closes here too, and the field
   *  appears — with that refusal as the problem. */
  const skip = $derived(step === "window" && confirmedFor() > 0);

  // `showModal` rather than an `open` attribute: the focus trap, the escape
  // key and the inert background are the browser's to get right, not ours.
  $effect(() => {
    // Guarded: `showModal` on an already-open dialog throws, and an effect may
    // run more than once.
    if (dialog !== undefined && !dialog.open) dialog.showModal();
  });

  function submit(event: SubmitEvent): void {
    event.preventDefault();
    const typed = skip ? null : password;
    // Not kept for the next render. The request below is the only copy.
    password = "";
    onconfirm(typed);
  }
</script>

<dialog bind:this={dialog} oncancel={oncancel} aria-labelledby="password-prompt-heading">
  <form onsubmit={submit}>
    <h2 id="password-prompt-heading">{heading}</h2>
    {#if warning !== null}
      <Notice live="off" class="lead">{warning}</Notice>
    {:else if note !== null}
      <Notice tone="neutral" live="off" class="lead">{note}</Notice>
    {/if}

    {#if children}{@render children()}{/if}

    <!-- `autofocus`: a modal that asks for one thing focuses it.

         `why` is the field's hint, right under it, and not a line at the top
         of the dialog: up there it sat between the heading and the fields and
         was read past. Here it is where the eye is when the question is asked,
         and `aria-describedby` reads it out with the field on opening. -->
    {#if skip}
      <p class="recent">{t("confirm.recent", { minutes: minutesLeft() })}</p>
    {:else}
      <Field
        id="prompt-password"
        label={t("keys.prompt.password")}
        hint={why}
        type="password"
        autocomplete="current-password"
        required
        autofocus
        bind:value={password}
      />
    {/if}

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



  /* The box under the heading is followed by fields, not by prose: it needs
     the room a paragraph would otherwise have given it. */
  form :global(.lead) {
    margin-bottom: var(--space-lg);
  }

  .recent {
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

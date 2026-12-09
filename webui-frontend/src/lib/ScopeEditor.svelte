<!-- What one key reaches (design §3.6).
     Narrowing a key somebody already holds gains them nothing, so it needs no
     password. Widening one — "all my buckets" for a key that has a scope, or a
     bucket it did not reach — is more reach for a credential that may already
     be out of its owner's hands, so the password field appears for exactly
     that (design note 2026-12-09; `scope.ts`, which decides as the service
     does). "All your buckets" is a state, not the absence of a choice: an
     unscoped key picks up buckets shared with its owner later without anybody
     touching it. -->
<script lang="ts">
  import { untrack } from "svelte";

  import Button from "./Button.svelte";
  import Field from "./Field.svelte";
  import Notice from "./Notice.svelte";
  import type { BucketEntry } from "./buckets";
  import { confirmedFor, minutesLeft } from "./confirmation.svelte";
  import { t } from "./i18n.svelte";
  import { widens } from "./scope";

  let {
    accessKey,
    buckets,
    scope,
    busy = false,
    problem = null,
    onsave,
    oncancel,
  }: {
    accessKey: string;
    buckets: BucketEntry[];
    /** The key's current scope: bucket ids, or null for all of them. */
    scope: string[] | null;
    busy?: boolean;
    problem?: string | null;
    /** `password` is null unless the change widens the key. */
    onsave: (bucketIds: string[] | null, password: string | null) => void;
    oncancel: () => void;
  } = $props();

  // Read once, on purpose: this dialog is mounted for the key it is about and
  // closes when that changes, so the prop is an initial value and not a
  // dependency. `untrack` says so, rather than leaving a warning that invites
  // somebody to "fix" it into a form that discards what the user has ticked.
  let all = $state(untrack(() => scope === null));
  let chosen = $state(new Set(untrack(() => scope) ?? []));
  let dialog = $state<HTMLDialogElement | undefined>();
  let password = $state("");

  const next = $derived(all ? null : [...chosen]);
  const widening = $derived(widens(scope, next));
  /** A widening asks for the password — unless one was typed in this session
   *  a moment ago (design note 2026-12-09). */
  const asking = $derived(widening && confirmedFor() <= 0);

  $effect(() => {
    if (dialog !== undefined && !dialog.open) dialog.showModal();
  });

  function toggle(bucketId: string): void {
    // A new Set each time: mutating one in place changes nothing Svelte reads.
    const next = new Set(chosen);
    if (next.has(bucketId)) next.delete(bucketId);
    else next.add(bucketId);
    chosen = next;
  }

  function submit(event: SubmitEvent): void {
    event.preventDefault();
    const typed = asking ? password : null;
    // Not kept for the next render. The request is the only copy.
    password = "";
    onsave(next, typed);
  }
</script>

<dialog bind:this={dialog} oncancel={oncancel} aria-labelledby="scope-heading">
  <form onsubmit={submit}>
    <h2 id="scope-heading">{t("profile.scopeHeading", { key: accessKey })}</h2>
    <p class="why">{t("profile.scopeExplain")}</p>

    <label class="choice">
      <input type="radio" name="scope" checked={all} onchange={() => (all = true)} />
      {t("profile.scopeAll")}
    </label>
    <label class="choice">
      <input type="radio" name="scope" checked={!all} onchange={() => (all = false)} />
      {t("profile.scopeChosen")}
    </label>

    {#if buckets.length === 0}
      <p class="hint">{t("profile.noBucketsToScope")}</p>
    {:else}
      <ul class:dimmed={all}>
        {#each buckets as bucket (bucket.bucket_id)}
          <li>
            <label>
              <input
                type="checkbox"
                checked={chosen.has(bucket.bucket_id)}
                disabled={all}
                onchange={() => toggle(bucket.bucket_id)}
              />
              {bucket.name}
            </label>
          </li>
        {/each}
      </ul>
    {/if}

    {#if widening && !asking}
      <p class="hint">{t("confirm.recent", { minutes: minutesLeft() })}</p>
    {:else if asking}
      <!-- Only while the choice would let the key reach more. -->
      <div class="password">
        <Field
          id="scope-password"
          label={t("keys.prompt.password")}
          hint={t("keys.prompt.why.scope")}
          type="password"
          autocomplete="current-password"
          required
          bind:value={password}
        />
      </div>
    {/if}

    {#if problem !== null}
      <Notice>{problem}</Notice>
    {/if}

    <div class="actions">
      <Button onclick={oncancel} disabled={busy}>{t("profile.cancel")}</Button>
      <Button type="submit" variant="primary" disabled={busy} {busy}>{t("profile.save")}</Button>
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

  .why,
  .hint {
    color: var(--color-fg-muted);
    font-size: var(--text-size-caption);
  }

  .password {
    margin-top: var(--space-lg);
  }

  .choice {
    display: block;
    margin-bottom: var(--space-sm);
  }

  ul {
    list-style: none;
    margin: var(--space-md) 0 0;
    max-height: 40vh;
    overflow-y: auto;
    padding: 0 0 0 var(--space-xl);
  }

  .dimmed {
    opacity: 0.5;
  }

  li {
    margin-bottom: var(--space-xs);
  }


  .actions {
    display: flex;
    gap: var(--space-md);
    justify-content: flex-end;
    margin-top: var(--space-xl);
  }

</style>

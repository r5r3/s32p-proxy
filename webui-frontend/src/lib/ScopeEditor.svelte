<!-- What one key reaches (design §3.6).
     No password: narrowing a key somebody already holds gains them nothing.
     `null` widens it again, which is why the choice is explicit — "all your
     buckets" is a state, not the absence of a choice, and an unscoped key
     picks up buckets shared with its owner later without anybody touching it. -->
<script lang="ts">
  import { untrack } from "svelte";

  import type { BucketEntry } from "./buckets";
  import { t } from "./i18n.svelte";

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
    onsave: (bucketIds: string[] | null) => void;
    oncancel: () => void;
  } = $props();

  // Read once, on purpose: this dialog is mounted for the key it is about and
  // closes when that changes, so the prop is an initial value and not a
  // dependency. `untrack` says so, rather than leaving a warning that invites
  // somebody to "fix" it into a form that discards what the user has ticked.
  let all = $state(untrack(() => scope === null));
  let chosen = $state(new Set(untrack(() => scope) ?? []));
  let dialog = $state<HTMLDialogElement | undefined>();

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
    onsave(all ? null : [...chosen]);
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

    {#if problem !== null}
      <p class="problem" role="alert">{problem}</p>
    {/if}

    <div class="actions">
      <button type="button" class="quiet" onclick={oncancel} disabled={busy}>
        {t("profile.cancel")}
      </button>
      <button type="submit" disabled={busy}>{t("profile.save")}</button>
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

  .why,
  .hint {
    color: var(--color-text-muted);
    font-size: var(--text-sm);
  }

  .choice {
    display: block;
    margin-bottom: var(--space-2);
  }

  ul {
    list-style: none;
    margin: var(--space-3) 0 0;
    max-height: 40vh;
    overflow-y: auto;
    padding: 0 0 0 var(--space-5);
  }

  .dimmed {
    opacity: 0.5;
  }

  li {
    margin-bottom: var(--space-1);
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

  button:disabled {
    cursor: progress;
    opacity: 0.7;
  }
</style>

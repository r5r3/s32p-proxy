<!-- What one key reaches (design §3.6).
     No password: narrowing a key somebody already holds gains them nothing.
     `null` widens it again, which is why the choice is explicit — "all your
     buckets" is a state, not the absence of a choice, and an unscoped key
     picks up buckets shared with its owner later without anybody touching it. -->
<script lang="ts">
  import { untrack } from "svelte";

  import Button from "./Button.svelte";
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

  .problem {
    background: var(--color-bg-danger-muted);
    border-radius: var(--radius-default);
    color: var(--color-fg-danger);
    margin: var(--space-md) 0 0;
    padding: var(--space-sm) var(--space-md);
  }

  .actions {
    display: flex;
    gap: var(--space-md);
    justify-content: flex-end;
    margin-top: var(--space-xl);
  }

</style>

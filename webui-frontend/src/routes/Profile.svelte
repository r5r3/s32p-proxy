<!-- The profile page: everything about this person's long-term S3 keys
     (design §3.5, §3.6).

     Per key, the six things §3.5 lists — the access key ID, when it was made,
     when its secret last changed, when a request last used it, whether it still
     works, and what it reaches — and the four acts: create another, give one a
     new secret, narrow what it reaches, delete it. The secret of a creation or
     a rotation is never on this page; it is handed to §7.4's view, which is the
     only place one is ever shown. -->
<script lang="ts">
  import Card from "../lib/Card.svelte";
  import PasswordPrompt from "../lib/PasswordPrompt.svelte";
  import ScopeEditor from "../lib/ScopeEditor.svelte";
  import { type BucketEntry, listBuckets } from "../lib/buckets";
  import { day, moment } from "../lib/format";
  import { t } from "../lib/i18n.svelte";
  import { hold } from "../lib/issued.svelte";
  import {
    type KeyView,
    type KeysResponse,
    createKey,
    deleteKey,
    listKeys,
    rotateKey,
    setScope,
  } from "../lib/keys";
  import { navigate } from "../lib/router.svelte";
  import { session } from "../lib/session.svelte";

  /** Which dialog is open, and about which key. */
  type Asking =
    | { what: "create" }
    | { what: "rotate"; key: KeyView }
    | { what: "delete"; key: KeyView }
    | { what: "scope"; key: KeyView }
    | null;

  let held = $state<KeysResponse | null>(null);
  let buckets = $state<BucketEntry[]>([]);
  let loading = $state(true);
  let trouble = $state<string | null>(null);

  let asking = $state<Asking>(null);
  let suffix = $state("");
  let busy = $state(false);
  let problem = $state<string | null>(null);

  const full = $derived(held !== null && held.keys.length >= held.max_keys);

  $effect(() => {
    if (session.user === null) {
      // The shell unmounts this page when the session ends, so this is belt
      // and braces — and it is the belt: nothing of somebody else's stays in
      // this component if it is ever rendered without one.
      held = null;
      buckets = [];
      return;
    }
    void load();
  });

  async function load(): Promise<void> {
    // Two calls, because the page is about two things: the keys, and the names
    // a scope is chosen from (§7.0 — one call per page, per kind of thing, and
    // never one per row).
    const [keys, seen] = await Promise.all([listKeys(), listBuckets()]);
    loading = false;
    if (!keys.ok) {
      trouble = keys.failure.message;
      return;
    }
    trouble = null;
    held = keys.value;
    // A bucket list that did not arrive is not a reason to hide the keys: the
    // scope editor says there is nothing to choose from, which is the same
    // thing it says to somebody with no buckets.
    buckets = seen.ok ? seen.value.buckets : [];
  }

  function close(): void {
    asking = null;
    problem = null;
    suffix = "";
  }

  /** A secret was issued: it goes to memory, and the page that shows it once. */
  function issued(accessKey: string, rotated: boolean, secret: string): void {
    hold({ access_key: accessKey, secret_key: secret }, rotated);
    navigate(`/keys/${encodeURIComponent(accessKey)}/secret`);
  }

  async function create(password: string): Promise<void> {
    busy = true;
    problem = null;
    const answer = await createKey(suffix.trim() === "" ? null : suffix.trim(), password);
    busy = false;
    if (!answer.ok) {
      problem = answer.failure.message;
      return;
    }
    close();
    issued(answer.value.access_key, false, answer.value.secret_key);
  }

  async function rotate(key: KeyView, password: string): Promise<void> {
    busy = true;
    problem = null;
    const answer = await rotateKey(key.access_key, password);
    busy = false;
    if (!answer.ok) {
      problem = answer.failure.message;
      return;
    }
    close();
    issued(answer.value.access_key, true, answer.value.secret_key);
  }

  async function remove(key: KeyView, password: string): Promise<void> {
    busy = true;
    problem = null;
    const answer = await deleteKey(key.access_key, password);
    busy = false;
    if (!answer.ok) {
      problem = answer.failure.message;
      return;
    }
    close();
    await load();
  }

  async function saveScope(key: KeyView, bucketIds: string[] | null): Promise<void> {
    busy = true;
    problem = null;
    const answer = await setScope(key.access_key, bucketIds);
    busy = false;
    if (!answer.ok) {
      problem = answer.failure.message;
      return;
    }
    close();
    await load();
  }

  /** What a key reaches, in the names this person sees the buckets by. */
  function reaches(key: KeyView): string {
    if (key.scope === undefined) return t("profile.allBuckets");
    if (key.scope.length === 0) return t("profile.noBuckets");
    return key.scope
      .map((id) => buckets.find((bucket) => bucket.bucket_id === id)?.name ?? id)
      .join(", ");
  }
</script>

<Card wide>
  <h1>{t("profile.heading")}</h1>

  {#if loading}
    <p class="muted">{t("profile.loading")}</p>
  {:else if trouble !== null}
    <p class="problem" role="alert">{trouble}</p>
  {:else if held !== null}
    {#if held.keys.length === 0}
      <p>{t("profile.none")}</p>
    {:else}
      <p class="muted">{t("profile.count", { held: held.keys.length, max: held.max_keys })}</p>
    {/if}

    <ul class="keys">
      {#each held.keys as key (key.access_key)}
        <li class="key">
          <div class="name">
            <h2>{key.access_key}</h2>
            {#if key.disabled_at_epoch_secs !== undefined}
              <span class="disabled">{t("profile.status.disabled")}</span>
            {/if}
          </div>

          {#if key.disabled_at_epoch_secs !== undefined}
            <p class="problem">{t("profile.disabledNote")}</p>
          {/if}

          <dl>
            <dt>{t("profile.created")}</dt>
            <dd>{day(key.created_at_epoch_secs)}</dd>
            <dt>{t("profile.rotated")}</dt>
            <dd>{day(key.rotated_at_epoch_secs)}</dd>
            <dt>{t("profile.lastUsed")}</dt>
            <dd>{moment(key.last_used_at_epoch_secs)}</dd>
            <dt>{t("profile.reaches")}</dt>
            <dd>{reaches(key)}</dd>
          </dl>

          <div class="actions">
            <button type="button" onclick={() => (asking = { what: "rotate", key })}>
              {t("profile.rotate")}
            </button>
            <button type="button" onclick={() => (asking = { what: "scope", key })}>
              {t("profile.scope")}
            </button>
            <button type="button" class="danger" onclick={() => (asking = { what: "delete", key })}>
              {t("profile.delete")}
            </button>
          </div>
        </li>
      {/each}
    </ul>

    <p class="muted hint">{t("profile.lastUsedHint")}</p>

    <button type="button" class="action" disabled={full} onclick={() => (asking = { what: "create" })}>
      {t("profile.create")}
    </button>
    {#if full}
      <p class="muted hint">{t("profile.full", { max: held.max_keys })}</p>
    {/if}
  {/if}
</Card>

{#if asking?.what === "create"}
  <PasswordPrompt
    heading={t("profile.createHeading")}
    warning={t("profile.createExplain")}
    {busy}
    {problem}
    onconfirm={create}
    oncancel={close}
  >
    <label for="suffix">{t("profile.suffix")}</label>
    <input id="suffix" bind:value={suffix} autocapitalize="none" spellcheck="false" />
    <p class="suffix-hint">
      {t("profile.suffixHint", {
        example: suffix.trim() === ""
          ? (session.user?.username ?? "")
          : `${session.user?.username ?? ""}-${suffix.trim()}`,
      })}
    </p>
  </PasswordPrompt>
{:else if asking?.what === "rotate"}
  {@const key = asking.key}
  <PasswordPrompt
    heading={t("profile.rotateHeading", { key: key.access_key })}
    warning={t("profile.rotateWarning")}
    {busy}
    {problem}
    onconfirm={(password) => rotate(key, password)}
    oncancel={close}
  />
{:else if asking?.what === "delete"}
  {@const key = asking.key}
  <PasswordPrompt
    heading={t("profile.deleteHeading", { key: key.access_key })}
    warning={t("profile.deleteWarning")}
    {busy}
    {problem}
    onconfirm={(password) => remove(key, password)}
    oncancel={close}
  />
{:else if asking?.what === "scope"}
  {@const key = asking.key}
  <ScopeEditor
    accessKey={key.access_key}
    {buckets}
    scope={key.scope ?? null}
    {busy}
    {problem}
    onsave={(ids) => saveScope(key, ids)}
    oncancel={close}
  />
{/if}

<style>
  .muted {
    color: var(--color-text-muted);
    font-size: var(--text-sm);
  }

  .hint {
    margin-top: var(--space-4);
  }

  .problem {
    background: var(--color-danger-quiet);
    border-radius: var(--radius-sm);
    color: var(--color-danger);
    padding: var(--space-2) var(--space-3);
  }

  .keys {
    list-style: none;
    margin: var(--space-5) 0 0;
    padding: 0;
  }

  .key {
    border-top: 1px solid var(--color-border);
    padding: var(--space-4) 0;
  }

  .name {
    align-items: baseline;
    display: flex;
    gap: var(--space-3);
  }

  h2 {
    font-family: var(--font-mono);
    font-size: var(--text-base);
    margin: 0;
    word-break: break-all;
  }

  .disabled {
    background: var(--color-danger-quiet);
    border-radius: var(--radius-sm);
    color: var(--color-danger);
    font-size: var(--text-sm);
    padding: 0 var(--space-2);
  }

  dl {
    display: grid;
    gap: var(--space-1) var(--space-4);
    grid-template-columns: max-content 1fr;
    margin: var(--space-3) 0;
  }

  dt {
    color: var(--color-text-muted);
    font-size: var(--text-sm);
  }

  dd {
    margin: 0;
    overflow-wrap: anywhere;
  }

  .actions {
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-2);
  }

  button {
    background: none;
    border: 1px solid var(--color-border-strong);
    border-radius: var(--radius-sm);
    color: var(--color-text);
    cursor: pointer;
    font: inherit;
    font-size: var(--text-sm);
    padding: var(--space-1) var(--space-3);
  }

  button:hover:not(:disabled) {
    background: var(--color-surface-sunken);
  }

  .danger {
    border-color: var(--color-danger);
    color: var(--color-danger);
  }

  .action {
    background: var(--color-accent);
    border-color: var(--color-accent);
    color: var(--color-text-inverted);
    font-size: var(--text-base);
    font-weight: 600;
    margin-top: var(--space-5);
    padding: var(--space-2) var(--space-5);
  }

  .action:hover:not(:disabled) {
    background: var(--color-accent-hover);
  }

  .action:disabled {
    cursor: not-allowed;
    opacity: 0.6;
  }

  label {
    display: block;
    font-size: var(--text-sm);
    font-weight: 600;
    margin-bottom: var(--space-2);
  }

  #suffix {
    background: var(--color-surface);
    border: 1px solid var(--color-border-strong);
    border-radius: var(--radius-sm);
    color: var(--color-text);
    font: inherit;
    padding: var(--space-2) var(--space-3);
    width: 100%;
  }

  .suffix-hint {
    color: var(--color-text-muted);
    font-size: var(--text-sm);
    margin: var(--space-2) 0 var(--space-4);
  }
</style>

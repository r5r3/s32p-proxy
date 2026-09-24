<!-- The profile page: everything about this person's long-term S3 keys
     (design §3.5, §3.6).

     Per key, the six things §3.5 lists — the access key ID, when it was made,
     when its secret last changed, when a request last used it, whether it still
     works, and what it reaches — and the four acts: create another, give one a
     new secret, narrow what it reaches, delete it. The secret of a creation or
     a rotation is never on this page; it is handed to §7.4's view, which is the
     only place one is ever shown. -->
<script lang="ts">
  import Button from "../lib/Button.svelte";
  import Field from "../lib/Field.svelte";
  import Page from "../lib/Page.svelte";
  import PasswordPrompt from "../lib/PasswordPrompt.svelte";
  import ScopeEditor from "../lib/ScopeEditor.svelte";
  import { day, moment } from "../lib/format";
  import { t } from "../lib/i18n.svelte";
  import { hold } from "../lib/issued.svelte";
  import { type KeyView, createKey, deleteKey, rotateKey, setScope } from "../lib/keys";
  import { navigate } from "../lib/router.svelte";
  import { session } from "../lib/session.svelte";
  import { keyChanged, keyGone, load, store } from "../lib/store.svelte";

  /** Which dialog is open, and about which key. */
  type Asking =
    | { what: "create" }
    | { what: "rotate"; key: KeyView }
    | { what: "delete"; key: KeyView }
    | { what: "scope"; key: KeyView }
    | null;

  let asking = $state<Asking>(null);
  let suffix = $state("");
  let busy = $state(false);
  let problem = $state<string | null>(null);

  // The two lists this page needs are the two the whole session shares (§7.0);
  // the bucket list is here for the names a scope is chosen from. A bucket
  // list that did not arrive is not a reason to hide the keys — the scope
  // editor then says there is nothing to choose from, which is what it says to
  // somebody with no buckets either.
  const held = $derived(store.keys);
  const buckets = $derived(store.buckets?.buckets ?? []);
  const full = $derived(held !== null && held.keys.length >= held.max_keys);

  $effect(() => {
    if (session.user === null) return;
    void load();
  });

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
    // This session's own mutation, applied exactly: the key is gone, and
    // saying so costs no round trip (§7.0).
    keyGone(key.access_key);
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
    // The answer is the key as it now is, so the list is exact without asking
    // again (§7.0).
    keyChanged(answer.value);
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

<Page>
  <h1>{t("profile.heading")}</h1>

  {#if !store.known}
    <p class="muted">{t("profile.loading")}</p>
  {:else if store.trouble !== null}
    <p class="problem" role="alert">{store.trouble}</p>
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
            <Button size="small" onclick={() => (asking = { what: "rotate", key })}>
              {t("profile.rotate")}
            </Button>
            <Button size="small" onclick={() => (asking = { what: "scope", key })}>
              {t("profile.scope")}
            </Button>
            <Button size="small" variant="danger" onclick={() => (asking = { what: "delete", key })}>
              {t("profile.delete")}
            </Button>
          </div>
        </li>
      {/each}
    </ul>

    <p class="muted hint">{t("profile.lastUsedHint")}</p>

    <Button variant="primary" class="create" disabled={full} onclick={() => (asking = { what: "create" })}>
      {t("profile.create")}
    </Button>
    {#if full}
      <p class="muted hint">{t("profile.full", { max: held.max_keys })}</p>
    {/if}
  {/if}
</Page>

{#if asking?.what === "create"}
  <PasswordPrompt
    heading={t("profile.createHeading")}
    warning={t("profile.createExplain")}
    {busy}
    {problem}
    onconfirm={create}
    oncancel={close}
  >
    <Field
      id="suffix"
      class="suffix"
      label={t("profile.suffix")}
      hint={t("profile.suffixHint", {
        example: suffix.trim() === ""
          ? (session.user?.username ?? "")
          : `${session.user?.username ?? ""}-${suffix.trim()}`,
      })}
      bind:value={suffix}
      autocapitalize="none"
      spellcheck="false"
    />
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
    color: var(--color-fg-muted);
    font-size: var(--text-size-caption);
  }

  .hint {
    margin-top: var(--space-lg);
  }

  .problem {
    background: var(--color-bg-danger-muted);
    border-radius: var(--radius-default);
    color: var(--color-fg-danger);
    padding: var(--space-sm) var(--space-md);
  }

  .keys {
    list-style: none;
    margin: var(--space-xl) 0 0;
    padding: 0;
  }

  .key {
    border-top: var(--border-width) solid var(--color-border-muted);
    padding: var(--space-lg) 0;
  }

  .name {
    align-items: baseline;
    display: flex;
    gap: var(--space-md);
  }

  h2 {
    font-family: var(--font-mono);
    font-size: var(--text-size-title-small);
    margin: 0;
    word-break: break-all;
  }

  .disabled {
    background: var(--color-bg-danger-muted);
    border-radius: var(--radius-default);
    color: var(--color-fg-danger);
    font-size: var(--text-size-caption);
    padding: 0 var(--space-sm);
  }

  dl {
    display: grid;
    gap: var(--space-xs) var(--space-lg);
    grid-template-columns: max-content 1fr;
    margin: var(--space-md) 0;
  }

  dt {
    color: var(--color-fg-muted);
    font-size: var(--text-size-caption);
  }

  dd {
    margin: 0;
    overflow-wrap: anywhere;
  }

  .actions {
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-sm);
  }

  :global(.create) {
    margin-top: var(--space-xl);
  }

  :global(.suffix) {
    margin-bottom: var(--space-lg);
  }
</style>

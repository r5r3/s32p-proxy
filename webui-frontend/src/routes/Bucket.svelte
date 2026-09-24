<!-- One bucket: who it is shared with, and what its owner can do about that
     (design §7.2). For a bucket somebody shared with *you*, the one thing you
     decide is what to call it (§7.3, companion §4.2 rank 1).

     The share dialog is where the stored share name appears — *share this
     bucket with … as …* — with the conflict check inline, **before** anybody
     types their password rather than after. -->
<script lang="ts">
  import Card from "../lib/Card.svelte";
  import PasswordPrompt from "../lib/PasswordPrompt.svelte";
  import RecipientField from "../lib/RecipientField.svelte";
  import { unregisterBucket } from "../lib/buckets";
  import { day } from "../lib/format";
  import { t } from "../lib/i18n.svelte";
  import { reaching } from "../lib/reach";
  import { fromWire, typed } from "../lib/recipient";
  import { intercept, routeParams } from "../lib/router.svelte";
  import { session } from "../lib/session.svelte";
  import {
    type AccessLevel,
    type ShareCheckResponse,
    type ShareEntry,
    checkShare,
    listShares,
    removeAlias,
    revokeShare,
    setAlias,
    shareBucket,
    suggestRecipients,
  } from "../lib/shares";
  import { type Suggestion, matching, queryFor } from "../lib/suggest";
  import { load, store } from "../lib/store.svelte";

  const bucketId = $derived(routeParams().id ?? "");
  const bucket = $derived(
    (store.buckets?.buckets ?? []).find((entry) => entry.bucket_id === bucketId) ?? null,
  );
  const conflict = $derived(
    (store.buckets?.conflicts ?? []).find((entry) => entry.bucket_id === bucketId) ?? null,
  );
  const keys = $derived(store.keys?.keys ?? []);

  let shares = $state<ShareEntry[] | null>(null);
  let trouble = $state<string | null>(null);
  let notice = $state<string | null>(null);

  // The share dialog.
  let asking = $state(false);
  let to = $state("");
  let access = $state<AccessLevel>("read_only");
  let shareAs = $state("");
  let checked = $state<ShareCheckResponse | null>(null);
  let checking = $state(false);
  /** The check's answer that this is nobody, **and the text it was about**.
   *
   *  Paired with what was typed so a refusal never outlives the name it
   *  describes: the check is debounced, so without this the message would go
   *  on accusing a name the person has already corrected. */
  let unknown = $state<{ to: string; message: string } | null>(null);
  /** Whether the recipient field has been left since it was last typed into.
   *
   *  The refusal waits for it. Every half-typed name is nobody — `ada.lov` is
   *  not a person and saying so is true and useless — so a message that
   *  appears at every pause is noise during the one activity it is about.
   *  Leaving the field is what says "this is what I meant". */
  let left = $state(false);
  /** Names offered for the recipient field. Empty is the ordinary state: a
   *  site with no directory search and a query that matched nothing look the
   *  same from here, on purpose (§12 Q3). */
  let found = $state<Suggestion[]>([]);
  let busy = $state(false);
  let problem = $state<string | null>(null);

  // Your own name for a bucket somebody shared with you.
  let alias = $state("");
  let naming = $state(false);

  // Unregistering. `busy` and `problem` are shared with the share dialog above
  // — only one of the two can be open, because each is opened by a button the
  // other's dialog covers.
  let removing = $state(false);
  /** The outcome, held once the bucket is gone.
   *
   *  It is gone from the store as well by then, so without this the page would
   *  fall through to *no such bucket* — a 404 shown to the person who has just
   *  removed it, in place of the two things they are owed: that the files are
   *  still there, and when S3 stops answering. */
  let gone = $state<{ name: string; path?: string; endsWithinSecs: number } | null>(null);

  $effect(() => {
    if (session.user === null) return;
    void load();
  });

  $effect(() => {
    if (bucket?.owned === true) void readShares(bucketId);
  });

  async function readShares(id: string): Promise<void> {
    const answer = await listShares(id);
    if (answer.ok) {
      shares = answer.value.shares;
      trouble = null;
    } else {
      trouble = answer.failure.message;
    }
  }

  // The check, as the dialog is filled in — not when it is submitted. A
  // recipient that is not one never becomes a request.
  $effect(() => {
    const recipient = typed(to);
    const name = shareAs;
    const asked = to.trim();
    if (!asking || recipient === null) {
      checked = null;
      unknown = null;
      left = false;
      return;
    }
    checking = true;
    const timer = setTimeout(async () => {
      const answer = await checkShare(bucketId, recipient, name);
      checking = false;
      checked = answer.ok ? answer.value : null;
      // **Only** "that is not a recipient". A network blip, or a service that
      // is down, must not accuse somebody of mistyping a colleague's name —
      // and the directory search is not the authority here anyway: `admind`
      // resolves the name through the OS, and this is its answer.
      unknown =
        !answer.ok && answer.failure.code === "invalid_recipient"
          ? { to: asked, message: answer.failure.message }
          : null;
    }, 400);
    return () => {
      clearTimeout(timer);
      checking = false;
    };
  });

  // Names to offer, as the recipient field is typed into. Debounced like the
  // check above, and for a better reason: every keystroke that reached the
  // service would be a directory search somebody else's server pays for.
  $effect(() => {
    const query = asking ? queryFor(to) : null;
    if (query === null) {
      found = [];
      return;
    }
    const timer = setTimeout(async () => {
      const answer = await suggestRecipients(query);
      // A failure is not worth a message: nothing the person asked for has
      // failed — they are typing a name, and it still works without help.
      found = answer.ok ? answer.value : [];
    }, 250);
    return () => clearTimeout(timer);
  });

  const offered = $derived(matching(to, found));

  /** The refusal to show under the recipient field, if it is still about what
   *  is in it. */
  const noSuchRecipient = $derived(
    left && unknown !== null && unknown.to === to.trim() ? unknown.message : null,
  );

  function soon(seconds: number): string {
    return seconds === 0 ? t("share.nowVisible") : t("share.withinSeconds", { seconds });
  }

  async function makeShare(password: string): Promise<void> {
    const recipient = typed(to);
    if (recipient === null) {
      problem = t("share.notARecipient");
      return;
    }
    busy = true;
    problem = null;
    const answer = await shareBucket(bucketId, recipient, access, shareAs, password);
    busy = false;
    if (!answer.ok) {
      problem = answer.failure.message;
      return;
    }
    asking = false;
    to = "";
    shareAs = "";
    checked = null;
    notice = `${t("share.shared")} ${soon(answer.value.visible_within_secs)}`;
    await readShares(bucketId);
  }

  async function withdraw(entry: ShareEntry): Promise<void> {
    const answer = await revokeShare(bucketId, entry.to);
    if (!answer.ok) {
      trouble = answer.failure.message;
      return;
    }
    notice = `${t("share.revoked")} ${soon(answer.value.visible_within_secs)}`;
    await readShares(bucketId);
  }

  async function unregister(password: string): Promise<void> {
    busy = true;
    problem = null;
    // Read before the call: the reload below drops the bucket, and the
    // sentence about its files is about a bucket that no longer exists.
    const path = bucket?.data_path;
    const answer = await unregisterBucket(bucketId, password);
    busy = false;
    if (!answer.ok) {
      problem = answer.failure.message;
      return;
    }
    removing = false;
    gone = {
      name: answer.value.name,
      path,
      endsWithinSecs: answer.value.ends_within_secs,
    };
    // The whole list again, not an exact removal as a deleted key gets: a
    // bucket this one was shadowing (§7.3) becomes visible the moment the name
    // is free, and nothing here can know which one that is.
    await load();
  }

  async function name(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    naming = true;
    const answer = await setAlias(bucketId, alias.trim());
    naming = false;
    if (!answer.ok) {
      trouble = answer.failure.message;
      return;
    }
    notice = `${t("alias.saved")} ${soon(answer.value.visible_within_secs)}`;
    await load();
  }

  async function unname(): Promise<void> {
    naming = true;
    const answer = await removeAlias(bucketId);
    naming = false;
    if (!answer.ok) {
      trouble = answer.failure.message;
      return;
    }
    alias = "";
    notice = `${t("alias.removed")} ${soon(answer.value.visible_within_secs)}`;
    await load();
  }
</script>

<Card wide>
  {#if gone !== null}
    <!-- §12 Q4 in three lines: what happened, what did not, and when S3 stops
         answering. No link to site documentation — this project does not
         control it and a dead link is worse than the sentence. -->
    <h1>{t("bucket.unregistered", { name: gone.name })}</h1>
    <p>{t("bucket.filesRemain")}</p>
    {#if gone.path !== undefined}
      <p><code>{gone.path}</code></p>
    {/if}
    <p class="muted">
      {gone.endsWithinSecs === 0
        ? t("bucket.accessEndsNow")
        : t("bucket.accessEndsWithin", { seconds: gone.endsWithinSecs })}
    </p>
    <p class="back"><a href="/" onclick={intercept}>{t("bucket.back")}</a></p>
  {:else if !store.known}
    <p class="muted">{t("profile.loading")}</p>
  {:else if bucket === null && conflict === null}
    <h1>{t("bucket.notFound")}</h1>
    <p>{t("bucket.notFoundBody")}</p>
    <a href="/" onclick={intercept}>{t("bucket.back")}</a>
  {:else}
    {@const shown = bucket ?? conflict}
    <h1>{shown?.name}</h1>
    <p class="muted"><code>{bucketId}</code></p>

    {#if notice !== null}
      <p class="notice" role="status">{notice}</p>
    {/if}
    {#if trouble !== null}
      <p class="problem" role="alert">{trouble}</p>
    {/if}

    {#if bucket !== null}
      <dl>
        <dt>{t("buckets.reaches")}</dt>
        <dd>
          {#if keys.length === 0}
            —
          {:else}
            {@const mine = reaching(keys, bucketId)}
            {mine.length === 0
              ? t("buckets.reachedByNone")
              : mine.map((key) => key.access_key).join(", ")}
          {/if}
        </dd>
        {#if bucket.data_path !== undefined}
          <dt>{t("bucket.path")}</dt>
          <dd><code>{bucket.data_path}</code></dd>
        {/if}
      </dl>
    {/if}

    {#if bucket?.owned === true}
      <h2>{t("share.heading")}</h2>
      {#if shares === null}
        <p class="muted">{t("profile.loading")}</p>
      {:else if shares.length === 0}
        <p class="muted">{t("share.none")}</p>
      {:else}
        <ul class="shares">
          {#each shares as entry (entry.to)}
            {@const who = fromWire(entry.to)}
            <li>
              <div class="row">
                <span class="who">
                  {who === null
                    ? entry.to
                    : t(`share.kind.${who.kind}`, { name: who.value })}
                </span>
                <span class="muted">
                  {entry.access === "read_write" ? t("share.readWrite") : t("share.readOnly")}
                  {#if entry.share_as !== undefined}
                    · {t("share.as", { name: entry.share_as })}
                  {/if}
                  {#if entry.created_at !== undefined}
                    · {day(entry.created_at)}
                  {/if}
                </span>
                <button type="button" class="danger" onclick={() => void withdraw(entry)}>
                  {t("share.revoke")}
                </button>
              </div>
              {#if who !== null && who.kind !== "user" && who.kind !== "group"}
                <!-- A grant an operator wrote, or one a departure left behind.
                     It can be withdrawn; it cannot be made again here. -->
                <p class="muted">{t("share.notMadeHere")}</p>
              {/if}
            </li>
          {/each}
        </ul>
      {/if}

      <button type="button" class="action" onclick={() => (asking = true)}>
        {t("share.add")}
      </button>

      <!-- Last on the page and set apart, because it is the one act here that
           cannot be undone with another click. -->
      <section class="dangerous">
        <h2>{t("bucket.unregisterSection")}</h2>
        <p class="muted">{t("bucket.unregisterExplain")}</p>
        <button type="button" class="danger" onclick={() => (removing = true)}>
          {t("bucket.unregister")}
        </button>
      </section>
    {:else}
      <!-- Not yours. The one thing you decide about it is what to call it — an
           alias outranks every name a share offers, and yields only to your own
           buckets (companion §4.2 rank 1). -->
      <h2>{t("alias.heading")}</h2>
      <p class="muted">{t("alias.explain")}</p>
      <form class="naming" onsubmit={name}>
        <label for="alias">{t("alias.name")}</label>
        <div class="row">
          <input id="alias" bind:value={alias} autocapitalize="none" spellcheck="false" />
          <button type="submit" disabled={naming || alias.trim() === ""}>{t("alias.save")}</button>
          <button type="button" onclick={() => void unname()} disabled={naming}>
            {t("alias.remove")}
          </button>
        </div>
      </form>
    {/if}

    <p class="back"><a href="/" onclick={intercept}>{t("bucket.back")}</a></p>
  {/if}
</Card>

{#if asking}
  <PasswordPrompt
    heading={t("share.dialogHeading", { bucket: bucket?.name ?? bucketId })}
    {busy}
    {problem}
    onconfirm={makeShare}
    oncancel={() => {
      asking = false;
      problem = null;
    }}
  >
    <label for="share-to">{t("share.to")}</label>
    <!-- Still a text field: a name the directory never suggested can be typed
         and shared with, because the search has its own `base_dn` and the OS
         is what decides who exists (§4.2). The list is help, not a gate. -->
    <RecipientField
      id="share-to"
      bind:value={to}
      suggestions={offered}
      onedit={() => (left = false)}
      onleft={() => (left = true)}
    />
    {#if noSuchRecipient !== null}
      <!-- Said here, before the password is asked for, rather than after the
           share is submitted. `status` and not `alert`: this appears while
           somebody is still typing, and an assertive live region would
           interrupt them at every pause.

           A refusal and **not** a block: the field stays free text. The
           directory search is a convenience with its own `base_dn`, and the
           OS is what decides who exists (§4.2) — so a name it never suggested
           can still be the right one. -->
      <p class="problem hint" role="status">{noSuchRecipient}</p>
    {:else}
      <p class="muted hint">{t("share.toHint")}</p>
    {/if}

    <fieldset>
      <legend>{t("share.access")}</legend>
      <label class="choice">
        <input
          type="radio"
          name="access"
          checked={access === "read_only"}
          onchange={() => (access = "read_only")}
        />
        {t("share.readOnly")}
      </label>
      <label class="choice">
        <input
          type="radio"
          name="access"
          checked={access === "read_write"}
          onchange={() => (access = "read_write")}
        />
        {t("share.readWrite")}
      </label>
    </fieldset>

    <label for="share-as">{t("share.asLabel")}</label>
    <input id="share-as" bind:value={shareAs} autocapitalize="none" spellcheck="false" />
    <p class="muted hint">
      {#if typed(to) === null}
        {t("share.toHint")}
      {:else if checking}
        {t("share.checking")}
      {:else if checked === null}
        {t("share.asHint")}
      {:else if checked.available}
        {t("share.free", { name: checked.name })}
      {:else}
        {t("share.taken", { name: checked.name })}
        {#if checked.suggestion !== undefined}
          <button type="button" class="link" onclick={() => (shareAs = checked?.suggestion ?? "")}>
            {t("share.trySuggestion", { name: checked.suggestion })}
          </button>
        {/if}
      {/if}
    </p>
  </PasswordPrompt>
{:else if removing}
  <!-- The warning says what it costs *before* the button does anything (§3.6),
       and what it does not cost: the files. -->
  <PasswordPrompt
    heading={t("bucket.unregisterHeading", { bucket: bucket?.name ?? bucketId })}
    warning={t("bucket.unregisterWarning")}
    {busy}
    {problem}
    onconfirm={unregister}
    oncancel={() => {
      removing = false;
      problem = null;
    }}
  />
{/if}

<style>
  .muted {
    color: var(--color-text-muted);
    font-size: var(--text-sm);
  }

  .problem {
    background: var(--color-danger-quiet);
    border-radius: var(--radius-sm);
    color: var(--color-danger);
    padding: var(--space-2) var(--space-3);
  }

  .notice {
    background: var(--color-success-quiet);
    border-radius: var(--radius-sm);
    color: var(--color-success);
    padding: var(--space-3);
  }

  h2 {
    font-size: var(--text-lg);
    margin-top: var(--space-5);
  }

  dl {
    display: grid;
    gap: var(--space-1) var(--space-4);
    grid-template-columns: max-content 1fr;
    margin: var(--space-4) 0;
  }

  dt {
    color: var(--color-text-muted);
    font-size: var(--text-sm);
  }

  dd {
    margin: 0;
    overflow-wrap: anywhere;
  }

  .shares {
    list-style: none;
    margin: 0;
    padding: 0;
  }

  .shares li {
    border-top: 1px solid var(--color-border);
    padding: var(--space-3) 0;
  }

  .row {
    align-items: baseline;
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-3);
  }

  .who {
    font-weight: 600;
  }

  .naming label,
  fieldset legend,
  label {
    display: block;
    font-size: var(--text-sm);
    font-weight: 600;
    margin-bottom: var(--space-2);
  }

  .choice {
    font-weight: 400;
  }

  fieldset {
    border: none;
    margin: 0 0 var(--space-4);
    padding: 0;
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

  input[type="radio"] {
    width: auto;
  }

  .hint {
    margin: var(--space-2) 0 var(--space-4);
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
    margin-left: auto;
  }

  .action {
    border-color: var(--color-accent);
    color: var(--color-accent);
    margin-top: var(--space-4);
  }

  .link {
    border: none;
    color: var(--color-accent);
    padding: 0;
    text-decoration: underline;
  }

  .back {
    margin-top: var(--space-5);
  }

  /* Set apart by a rule rather than by colour: the section is not a warning,
     it is the end of the page. The warning is on the dialog, where the act is. */
  .dangerous {
    border-top: 1px solid var(--color-border);
    margin-top: var(--space-5);
    padding-top: var(--space-4);
  }

  .dangerous .danger {
    margin-left: 0;
  }
</style>

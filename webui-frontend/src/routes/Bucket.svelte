<!-- One bucket: who it is shared with, and what its owner can do about that
     (design §7.2). For a bucket somebody shared with *you*, the one thing you
     decide is what to call it (§7.3, companion §4.2 rank 1).

     The share dialog is where the stored share name appears — *share this
     bucket with … as …* — with the conflict check inline, **before** anybody
     types their password rather than after. -->
<script lang="ts">
  import Button from "../lib/Button.svelte";
  import Field from "../lib/Field.svelte";
  import Label from "../lib/Label.svelte";
  import Loading from "../lib/Loading.svelte";
  import Notice from "../lib/Notice.svelte";
  import Page from "../lib/Page.svelte";
  import PasswordPrompt from "../lib/PasswordPrompt.svelte";
  import RecipientField from "../lib/RecipientField.svelte";
  import Row from "../lib/Row.svelte";
  import RowList from "../lib/RowList.svelte";
  import { unregisterBucket } from "../lib/buckets";
  import { day } from "../lib/format";
  import { t } from "../lib/i18n.svelte";
  import {
    isPrefixOnly,
    publishBucket,
    publicUrl,
    rotatePublic,
    unpublish,
    updatePublic,
  } from "../lib/public";
  import { reaching } from "../lib/reach";
  import { fromWire, typed } from "../lib/recipient";
  import { intercept, routeParams } from "../lib/router.svelte";
  import { loadS3, s3Facts } from "../lib/s3.svelte";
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
  /** The share being changed, when the dialog is changing one rather than
   *  making one. Sharing again with the same recipient replaces their grant —
   *  access and name, keeping when it was made — so changing a share is the
   *  same request as making it, with the recipient fixed. */
  let editing = $state<ShareEntry | null>(null);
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
    // Nothing to suggest for a recipient that is fixed.
    const query = asking && editing === null ? queryFor(to) : null;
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

  /** Empty the dialog, so the next one starts from nothing. */
  function clearDialog(): void {
    to = "";
    access = "read_only";
    shareAs = "";
    checked = null;
    problem = null;
  }

  function startShare(): void {
    // A draft of a new share survives a cancel, as it always has; the values
    // of a share somebody was changing do not, because they were not typed.
    if (editing !== null) clearDialog();
    editing = null;
    asking = true;
  }

  function startEdit(entry: ShareEntry): void {
    clearDialog();
    editing = entry;
    to = entry.to;
    access = entry.access;
    // As stored. For a group that is the prefixed default when the sharer
    // chose none, which resolution would not produce by itself, so it has to
    // be sent back rather than left empty.
    shareAs = entry.share_as ?? "";
    asking = true;
  }

  function cancelShare(): void {
    asking = false;
    problem = null;
    if (editing !== null) {
      clearDialog();
      editing = null;
    }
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
    const changed = editing !== null;
    asking = false;
    editing = null;
    clearDialog();
    notice = `${changed ? t("share.changed") : t("share.shared")} ${soon(answer.value.visible_within_secs)}`;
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

  // Public access (design §17). The publish dialog.
  let publishing = $state(false);
  let publicSuffix = $state("");
  let pubBusy = $state(false);
  let publishListable = $state(false);
  // "Random prefix only": no readable suffix in the public name (§17.2).
  let publishPrefixOnly = $state(false);
  // The listing flag as it stands now, for the toggle.
  let listable = $state(false);
  // The suffix form's prefix-only checkbox.
  let prefixOnly = $state(false);

  // Whether saving the suffix form would change anything: the box flipped, or
  // a non-empty suffix typed. (Unchecking on a bare-prefix name restores the
  // bucket's own name as the suffix, so that alone is a change.)
  const suffixChangePending = $derived(
    prefixOnly !== (bucket?.public !== undefined && isPrefixOnly(bucket.public)) ||
      publicSuffix.trim() !== "",
  );

  // The proxy's facts, asked once per session: the endpoint for printing the
  // public address, and whether this site serves public buckets at all
  // (§17.7) — the publish controls are not offered when it has said no.
  $effect(() => {
    void loadS3();
    if (bucket?.public !== undefined) {
      listable = bucket.public_listable ?? false;
      prefixOnly = isPrefixOnly(bucket.public);
    }
  });

  /** False only when the proxy has said the switch is off; absent means it
   *  has not said (no channel), and the controls are offered. */
  const publicAllowed = $derived(s3Facts().public_sharing_enabled !== false);

  async function makePublic(password: string): Promise<void> {
    busy = true;
    problem = null;
    // An empty suffix on the wire means "bare random prefix only" (§17.2).
    const suffix = publishPrefixOnly ? "" : publicSuffix.trim() || undefined;
    const answer = await publishBucket(bucketId, suffix, publishListable, password);
    busy = false;
    if (!answer.ok) {
      // The ownership is already known client-side, so a not_found here is
      // the route being absent: the site's switch is off (§17.7).
      problem =
        answer.failure.code === "not_found" ? t("public.disabled") : answer.failure.message;
      return;
    }
    publishing = false;
    publicSuffix = "";
    publishListable = false;
    publishPrefixOnly = false;
    notice = `${t("public.published")} ${soon(answer.value.visible_within_secs)}`;
    await load();
  }

  async function saveSuffix(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    pubBusy = true;
    trouble = null;
    // An empty field means the bucket's own name — the same default as at
    // publish — so unchecking "prefix only" on a bare-prefix name restores a
    // suffix; a checked box sends "" (bare prefix, §17.2).
    const suffix = prefixOnly ? "" : publicSuffix.trim() || bucket?.name || "";
    const answer = await updatePublic(bucketId, { suffix });
    pubBusy = false;
    if (!answer.ok) {
      trouble = answer.failure.message;
      return;
    }
    publicSuffix = "";
    notice = `${t("public.published")} ${soon(answer.value.visible_within_secs)}`;
    await load();
  }

  // The owner's per-bucket choice whether anonymous callers may list the keys
  // (§17.10 Q11); flipping it replaces nothing, so no password.
  async function toggleListable(): Promise<void> {
    pubBusy = true;
    trouble = null;
    const answer = await updatePublic(bucketId, { listable });
    pubBusy = false;
    if (!answer.ok) {
      trouble = answer.failure.message;
      listable = !listable;
      return;
    }
    notice = `${listable ? t("public.listingOn") : t("public.listingOff")} ${soon(answer.value.visible_within_secs)}`;
    await load();
  }

  async function rotate(): Promise<void> {
    pubBusy = true;
    trouble = null;
    const answer = await rotatePublic(bucketId);
    pubBusy = false;
    if (!answer.ok) {
      trouble = answer.failure.message;
      return;
    }
    notice = `${t("public.rotated")} ${soon(answer.value.visible_within_secs)}`;
    await load();
  }

  async function makePrivate(): Promise<void> {
    pubBusy = true;
    trouble = null;
    const answer = await unpublish(bucketId);
    pubBusy = false;
    if (!answer.ok) {
      trouble = answer.failure.message;
      return;
    }
    notice = `${t("public.unpublished")} ${soon(answer.value.visible_within_secs)}`;
    await load();
  }
</script>

<Page>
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
    <Loading />
  {:else if bucket === null && conflict === null}
    <h1>{t("bucket.notFound")}</h1>
    <p>{t("bucket.notFoundBody")}</p>
    <a href="/" onclick={intercept}>{t("bucket.back")}</a>
  {:else}
    {@const shown = bucket ?? conflict}
    <h1>{shown?.name}</h1>
    <p class="muted"><code>{bucketId}</code></p>

    {#if notice !== null}
      <Notice tone="success">{notice}</Notice>
    {/if}
    {#if trouble !== null}
      <Notice>{trouble}</Notice>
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
        <Loading />
      {:else if shares.length === 0}
        <p class="muted">{t("share.none")}</p>
      {:else}
        <RowList>
          {#each shares as entry (entry.to)}
            {@const who = fromWire(entry.to)}
            <Row>
              {#snippet title()}
                <h3>
                  {who === null ? entry.to : t(`share.kind.${who.kind}`, { name: who.value })}
                </h3>
              {/snippet}
              {#snippet badges()}
                <Label>
                  {entry.access === "read_write" ? t("share.readWrite") : t("share.readOnly")}
                </Label>
              {/snippet}
              {#snippet meta()}
                {#if entry.share_as !== undefined}
                  <span>{t("share.as", { name: entry.share_as })}</span>
                {/if}
                {#if entry.created_at !== undefined}
                  <span>{day(entry.created_at)}</span>
                {/if}
                {#if who !== null && who.kind !== "user" && who.kind !== "group"}
                  <!-- A grant an operator wrote, or one a departure left
                       behind. It can be withdrawn; it cannot be made again
                       here. -->
                  <span>{t("share.notMadeHere")}</span>
                {/if}
              {/snippet}
              {#snippet actions()}
                {#if who !== null && (who.kind === "user" || who.kind === "group")}
                  <!-- Only what could be made here can be changed here: a
                       uid or key grant cannot be sent back as a share. -->
                  <Button size="small" onclick={() => startEdit(entry)}>
                    {t("share.edit")}
                  </Button>
                {/if}
                <Button size="small" variant="danger" onclick={() => void withdraw(entry)}>
                  {t("share.revoke")}
                </Button>
              {/snippet}
            </Row>
          {/each}
        </RowList>
      {/if}

      <Button variant="primary" class="add" onclick={startShare}>
        {t("share.add")}
      </Button>

      <h2>{t("public.heading")}</h2>
      {#if !publicAllowed}
        <!-- The proxy has said public sharing is off (§17.7): no controls,
             because admind answers those routes as routes that do not exist.
             A bucket published before the switch was flipped still shows its
             state, read-only. -->
        <p class="muted">{t("public.disabled")}</p>
        {#if bucket.public !== undefined}
          <dl>
            <dt>{t("public.url")}</dt>
            <dd><code>{publicUrl(s3Facts().endpoint, bucket.public)}</code></dd>
            <dt>{t("public.listing")}</dt>
            <dd>{listable ? t("public.listingOn") : t("public.listingOff")}</dd>
          </dl>
        {/if}
      {:else if bucket.public === undefined}
        <p class="muted">{t("public.notPublished")}</p>
        <Button variant="primary" onclick={() => (publishing = true)}>
          {t("public.publish")}
        </Button>
      {:else}
        <dl>
          <dt>{t("public.url")}</dt>
          <dd><code>{publicUrl(s3Facts().endpoint, bucket.public)}</code></dd>
          <dt>{t("public.listing")}</dt>
          <dd>{listable ? t("public.listingOn") : t("public.listingOff")}</dd>
        </dl>
        <form class="naming" onsubmit={saveSuffix}>
          <div class="row">
            <Field
              id="public-suffix"
              class="grow"
              label={t("public.suffix")}
              bind:value={publicSuffix}
              disabled={prefixOnly}
              autocapitalize="none"
              spellcheck="false"
            />
            <Button type="submit" disabled={pubBusy || !suffixChangePending} busy={pubBusy}>
              {t("alias.save")}
            </Button>
          </div>
          <label>
            <input type="checkbox" bind:checked={prefixOnly} disabled={pubBusy} />
            {t("public.prefixOnly")}
          </label>
          <p class="muted hint">{t("public.suffixHint")}</p>
        </form>
        <label>
          <input
            type="checkbox"
            bind:checked={listable}
            disabled={pubBusy}
            onchange={() => void toggleListable()}
          />
          {t("public.listable")}
        </label>
        <p class="muted hint">{t("public.listableHint")}</p>
        <p class="muted">{t("public.rotateExplain")}</p>
        <Button size="small" onclick={() => void rotate()} busy={pubBusy}>
          {t("public.rotate")}
        </Button>
        <Button size="small" variant="danger" onclick={() => void makePrivate()} busy={pubBusy}>
          {t("public.unpublish")}
        </Button>
      {/if}

      <!-- Last on the page and set apart, because it is the one act here that
           cannot be undone with another click. -->
      <section class="dangerous">
        <h2>{t("bucket.unregisterSection")}</h2>
        <p class="muted">{t("bucket.unregisterExplain")}</p>
        <Button variant="danger" onclick={() => (removing = true)}>
          {t("bucket.unregister")}
        </Button>
      </section>
    {:else}
      <!-- Not yours. The one thing you decide about it is what to call it — an
           alias outranks every name a share offers, and yields only to your own
           buckets (companion §4.2 rank 1). -->
      <h2>{t("alias.heading")}</h2>
      <p class="muted">{t("alias.explain")}</p>
      <form class="naming" onsubmit={name}>
        <div class="row">
          <Field
            id="alias"
            class="grow"
            label={t("alias.name")}
            bind:value={alias}
            autocapitalize="none"
            spellcheck="false"
          />
          <Button type="submit" disabled={naming || alias.trim() === ""} busy={naming}>
            {t("alias.save")}
          </Button>
          <Button onclick={() => void unname()} disabled={naming}>{t("alias.remove")}</Button>
        </div>
      </form>
    {/if}

    <p class="back"><a href="/" onclick={intercept}>{t("bucket.back")}</a></p>
  {/if}
</Page>

{#if asking}
  {@const fixed = editing === null ? null : fromWire(editing.to)}
  <PasswordPrompt
    heading={fixed === null
      ? t("share.dialogHeading", { bucket: bucket?.name ?? bucketId })
      : t("share.editHeading", { who: t(`share.kind.${fixed.kind}`, { name: fixed.value }) })}
    why={editing === null ? t("keys.prompt.why.share") : t("keys.prompt.why.shareChange")}
    {busy}
    {problem}
    onconfirm={makeShare}
    oncancel={cancelShare}
  >
    {#if editing === null}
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
        <Notice size="small" live="status" class="hint">{noSuchRecipient}</Notice>
      {:else}
        <p class="muted hint">{t("share.toHint")}</p>
      {/if}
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

    <Field
      id="share-as"
      label={t("share.asLabel")}
      bind:value={shareAs}
      autocapitalize="none"
      spellcheck="false"
    />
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
    why={t("keys.prompt.why.unregister")}
    warning={t("bucket.unregisterWarning")}
    {busy}
    {problem}
    onconfirm={unregister}
    oncancel={() => {
      removing = false;
      problem = null;
    }}
  />
{:else if publishing}
  <!-- Publishing widens the bucket's reach beyond the cluster, so it asks for
       the password like a share does (§8.6 measure 4). -->
  <PasswordPrompt
    heading={t("public.publishHeading", { bucket: bucket?.name ?? bucketId })}
    why={t("keys.prompt.why.publish")}
    warning={t("public.publishWarning")}
    {busy}
    {problem}
    onconfirm={makePublic}
    oncancel={() => {
      publishing = false;
      problem = null;
    }}
  >
    <Field
      id="public-suffix"
      label={t("public.suffix")}
      bind:value={publicSuffix}
      disabled={publishPrefixOnly}
      autocapitalize="none"
      spellcheck="false"
    />
    <p class="muted hint">{t("public.suffixHint")}</p>
    <label>
      <input type="checkbox" bind:checked={publishPrefixOnly} />
      {t("public.prefixOnly")}
    </label>
    <label>
      <input type="checkbox" bind:checked={publishListable} />
      {t("public.listable")}
    </label>
    <p class="muted hint">{t("public.listableHint")}</p>
  </PasswordPrompt>
{/if}

<style>
  .muted {
    color: var(--color-fg-muted);
    font-size: var(--text-size-caption);
  }

  h2 {
    font-size: var(--text-size-title);
    margin-top: var(--space-xl);
  }

  dl {
    display: grid;
    gap: var(--space-xs) var(--space-lg);
    grid-template-columns: max-content 1fr;
    margin: var(--space-lg) 0;
  }

  dt {
    color: var(--color-fg-muted);
    font-size: var(--text-size-caption);
  }

  dd {
    margin: 0;
    overflow-wrap: anywhere;
  }

  .row {
    align-items: baseline;
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-md);
  }

  fieldset legend,
  label {
    display: block;
    font-size: var(--text-size-caption);
    font-weight: var(--text-weight-semibold);
    margin-bottom: var(--space-sm);
  }

  .choice {
    font-weight: var(--text-weight-normal);
  }

  fieldset {
    border: none;
    margin: 0 0 var(--space-lg);
    padding: 0;
  }

  .hint,
  :global(.notice.hint) {
    margin: var(--space-sm) 0 var(--space-lg);
  }

  :global(.add) {
    margin-top: var(--space-lg);
  }

  .link {
    background: none;
    border: none;
    color: var(--color-fg-accent);
    cursor: pointer;
    font: inherit;
    padding: 0;
    text-decoration: underline;
  }

  .back {
    margin-top: var(--space-xl);
  }

  /* Set apart by a rule rather than by colour: the section is not a warning,
     it is the end of the page. The warning is on the dialog, where the act is. */
  .dangerous {
    border-top: var(--border-width) solid var(--color-border-default);
    margin-top: var(--space-xl);
    padding-top: var(--space-lg);
  }

  .naming .row {
    align-items: flex-end;
  }

  .naming :global(.grow) {
    flex: 1;
    min-width: 12rem;
  }
</style>

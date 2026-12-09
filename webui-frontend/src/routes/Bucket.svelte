<!-- One bucket: who it is shared with, and what its owner can do about that
     (design §7.2). For a bucket somebody shared with *you*, the one thing you
     decide is what to call it (§7.3, companion §4.2 rank 1).

     The share dialog is where the stored share name appears — *share this
     bucket with … as …* — with the conflict check inline, **before** anybody
     types their password rather than after. -->
<script lang="ts">
  import Button from "../lib/Button.svelte";
  import ConfirmDialog from "../lib/ConfirmDialog.svelte";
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
  import { publishBucket, rotatePublic, unpublish, updatePublic } from "../lib/public";
  import {
    PREFIX_LEN,
    isPrefixOnly,
    publicBase,
    publicUrl,
    renamed,
    suffixOf,
  } from "../lib/publicName";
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

  async function makeShare(password: string | null): Promise<void> {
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

  async function unregister(): Promise<void> {
    busy = true;
    problem = null;
    // Read before the call: the reload below drops the bucket, and the
    // sentence about its files is about a bucket that no longer exists.
    const path = bucket?.data_path;
    const answer = await unregisterBucket(bucketId);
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
  /** News and failures about public access, said in its own section rather
   *  than at the top of the page, far from the control that caused them. */
  let pubNotice = $state<string | null>(null);
  let pubTrouble = $state<string | null>(null);
  /** The act waiting for a yes: each of these breaks every link handed out. */
  let confirming = $state<"rename" | "rotate" | "unpublish" | null>(null);
  let confirmProblem = $state<string | null>(null);
  /** Whether the rename waiting for a yes came from the prefix-only box, which
   *  takes effect on its own (with the question) rather than waiting for a
   *  button nobody would think to press after ticking a box. A no puts the box
   *  back. */
  let fromCheckbox = $state(false);
  let copied = $state<"idle" | "copied" | "failed">("idle");
  /** The password prompt for turning anonymous listing on. */
  let askingListing = $state(false);
  let listingProblem = $state<string | null>(null);

  /** The public name the suffix form would give. An empty field means the
   *  bucket's own name — the same default as at publish. */
  const nextName = $derived.by(() => {
    if (bucket?.public === undefined) return null;
    return renamed(bucket.public, prefixOnly ? "" : publicSuffix.trim() || bucket.name);
  });

  // Whether saving the suffix form would change the address at all.
  const suffixChangePending = $derived(
    nextName !== null && bucket?.public !== undefined && nextName !== bucket.public,
  );

  /** The address up to the public name — `https://host/` — or nothing when the
   *  deployment names no endpoint. */
  const addressHead = $derived.by(() => {
    const endpoint = s3Facts().endpoint;
    return endpoint === undefined || endpoint === "" ? "" : `${endpoint.replace(/\/+$/, "")}/`;
  });

  const pubBase = $derived(
    bucket?.public === undefined ? null : publicBase(s3Facts().endpoint, bucket.public),
  );

  // The proxy's facts, asked once per session: the endpoint for printing the
  // public address, and whether this site serves public buckets at all
  // (§17.7) — the publish controls are not offered when it has said no.
  $effect(() => {
    void loadS3();
  });

  // The form shows the address as it stands — the current suffix in the field,
  // not an empty one the owner has to compare with the URL by eye. Reset each
  // time the stored name changes, i.e. after every successful save.
  $effect(() => {
    const name = bucket?.public;
    if (name !== undefined) {
      listable = bucket?.public_listable ?? false;
      prefixOnly = isPrefixOnly(name);
      publicSuffix = suffixOf(name);
    } else {
      // Unpublished: the publish dialog starts from nothing.
      publicSuffix = "";
    }
    copied = "idle";
  });

  /** The operators chose the public name (design note 2026-12-09). */
  const assigned = $derived(bucket?.public_assigned === true);

  /** False only when the proxy has said the switch is off; absent means it
   *  has not said (no channel), and the controls are offered. */
  const publicAllowed = $derived(s3Facts().public_sharing_enabled !== false);

  /** The proxy's delay, in the words of public access — not those of a share,
   *  whose sentence is about a person seeing the bucket. */
  function soonPublic(seconds: number): string {
    return seconds === 0 ? t("public.nowVisible") : t("public.withinSeconds", { seconds });
  }

  async function copyAddress(text: string): Promise<void> {
    try {
      await navigator.clipboard.writeText(text);
      copied = "copied";
    } catch {
      copied = "failed";
    }
  }

  async function makePublic(password: string | null): Promise<void> {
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
    publishListable = false;
    publishPrefixOnly = false;
    pubTrouble = null;
    pubNotice = `${t("public.published")} ${soonPublic(answer.value.visible_within_secs)}`;
    await load();
  }

  function askRename(event: SubmitEvent): void {
    event.preventDefault();
    if (suffixChangePending) confirming = "rename";
  }

  function prefixOnlyChanged(): void {
    if (!suffixChangePending) return;
    fromCheckbox = true;
    confirming = "rename";
  }

  function cancelConfirm(): void {
    if (fromCheckbox) prefixOnly = !prefixOnly;
    fromCheckbox = false;
    confirming = null;
    confirmProblem = null;
  }

  /** Run the confirmed act; the dialog stays open, with the failure in it,
   *  until it succeeds or is cancelled. */
  async function confirmed(): Promise<void> {
    const act = confirming;
    if (act === null) return;
    pubBusy = true;
    confirmProblem = null;
    let answer;
    let said: string;
    if (act === "rename") {
      // A checked box sends "" (bare prefix, §17.2); an empty field the
      // bucket's own name, as `nextName` shows it.
      const suffix = prefixOnly ? "" : publicSuffix.trim() || bucket?.name || "";
      answer = await updatePublic(bucketId, { suffix });
      said = t("public.renamed");
    } else if (act === "rotate") {
      answer = await rotatePublic(bucketId);
      said = t("public.rotated");
    } else {
      answer = await unpublish(bucketId);
      said = t("public.unpublished");
    }
    pubBusy = false;
    if (!answer.ok) {
      confirmProblem = answer.failure.message;
      return;
    }
    confirming = null;
    fromCheckbox = false;
    pubTrouble = null;
    pubNotice = `${said} ${soonPublic(answer.value.visible_within_secs)}`;
    await load();
  }

  // The owner's per-bucket choice whether anonymous callers may list the keys
  // (§17.10 Q11). Turning it on hands every holder of the URL the whole key
  // list — more reach — so it asks for the password first, like the publish
  // did; turning it off narrows and goes straight through (design note
  // 2026-12-09).
  function listableChanged(): void {
    if (listable) {
      // Not on until the password has said so: the box goes back, and the
      // prompt decides.
      listable = false;
      listingProblem = null;
      askingListing = true;
      return;
    }
    void setListable(false, null);
  }

  async function setListable(on: boolean, password: string | null): Promise<void> {
    pubBusy = true;
    pubTrouble = null;
    listingProblem = null;
    const answer = await updatePublic(
      bucketId,
      password === null ? { listable: on } : { listable: on, password },
    );
    pubBusy = false;
    if (!answer.ok) {
      if (askingListing) listingProblem = answer.failure.message;
      else pubTrouble = answer.failure.message;
      // Turning it off failed: the box shows what is still true.
      if (!on) listable = true;
      return;
    }
    askingListing = false;
    listable = on;
    const state = listable ? t("public.listingOn") : t("public.listingOff");
    // The two states are phrased to follow a label; as news they are a sentence.
    pubNotice = `${state.charAt(0).toUpperCase()}${state.slice(1)}. ${soonPublic(answer.value.visible_within_secs)}`;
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
    <h1>
      {shown?.name}
      {#if bucket?.public !== undefined}
        <!-- The one fact about this bucket that reaches beyond the cluster, so
             it is said where the page starts, not only in its section. -->
        <a class="badge" href="#public-access"><Label tone="accent">{t("buckets.publicBadge")}</Label></a>
      {/if}
    </h1>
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

      <section id="public-access" class="public" class:on={bucket.public !== undefined}>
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
        {#if pubNotice !== null}
          <Notice tone="success">{pubNotice}</Notice>
        {/if}
        <p class="muted">{t("public.notPublished")}</p>
        <Button variant="primary" onclick={() => (publishing = true)}>
          {t("public.publish")}
        </Button>
      {:else}
        <p>{t("public.isPublic")}</p>
        {#if pubNotice !== null}
          <Notice tone="success">{pubNotice}</Notice>
        {/if}
        {#if pubTrouble !== null}
          <Notice>{pubTrouble}</Notice>
        {/if}

        <!-- What the owner comes here for most: the address, to hand out. -->
        <p class="caption">{t("public.url")}</p>
        {#if pubBase !== null}
          <div class="address">
            <code>{pubBase}</code>
            <Button size="small" onclick={() => void copyAddress(pubBase ?? "")}>
              {copied === "copied" ? t("public.copied") : t("public.copy")}
            </Button>
            {#if listable}
              <a href={pubBase} target="_blank" rel="noopener noreferrer">
                {t("public.openListing")}
              </a>
            {/if}
          </div>
          {#if copied === "failed"}
            <Notice size="small">{t("public.copyFailed")}</Notice>
          {/if}
          <p class="muted hint">
            {t("public.addressHint", { example: `${pubBase}bericht.pdf` })}
          </p>
        {:else}
          <!-- No `server.public_endpoint`: only the path part is known. -->
          <p><code>{publicUrl(s3Facts().endpoint, bucket.public)}</code></p>
        {/if}
        {#if assigned}
          <Notice size="small">{t("public.assignedNote")}</Notice>
        {/if}

        <label>
          <input
            type="checkbox"
            bind:checked={listable}
            disabled={pubBusy}
            onchange={listableChanged}
          />
          {t("public.listable")}
        </label>
        <p class="muted hint">{t("public.listableHint")}</p>

        <!-- Everything that changes the address, together and under the one
             warning it shares: the old address stops working. -->
        <h3>{t("public.addressHeading")}</h3>
        {#if assigned}
          <!-- An address the operators chose has no suffix to edit: the one
               change open to the owner is a random address in its place. -->
          <p class="muted">{t("public.assignedExplain")}</p>
          <Button size="small" onclick={() => (confirming = "rotate")} disabled={pubBusy}>
            {t("public.assignedRotate")}
          </Button>
        {:else}
          <p class="muted">{t("public.addressWarning")}</p>
          <!-- The address itself is the form: the fixed part as text, the one
               editable part as a field sized to its content. What is shown is
               what saving gives, so there is no separate preview to compare. -->
          <form class="suffix-form" onsubmit={askRename}>
            <label for="public-suffix" class:hidden={prefixOnly}>{t("public.suffix")}</label>
            <div class="row">
              <div class="composed">
                <span class="fixed">{addressHead}{bucket.public.slice(0, PREFIX_LEN)}</span>
                {#if !prefixOnly}
                  <span class="fixed">-</span>
                  <input
                    id="public-suffix"
                    bind:value={publicSuffix}
                    placeholder={bucket.name}
                    maxlength={63 - PREFIX_LEN - 1}
                    style:width="{Math.max(publicSuffix.length || bucket.name.length, 4) + 1}ch"
                    autocapitalize="none"
                    autocomplete="off"
                    spellcheck="false"
                    aria-describedby="public-suffix-hint"
                  />
                {/if}
                <span class="fixed">/</span>
              </div>
              <!-- Primary while a typed suffix is waiting, so an unsaved change
                   does not look like a saved one. -->
              <Button
                type="submit"
                variant={suffixChangePending ? "primary" : "default"}
                disabled={pubBusy || !suffixChangePending}
              >
                {t("public.suffixSave")}
              </Button>
            </div>
            <label class="choice">
              <input
                type="checkbox"
                bind:checked={prefixOnly}
                disabled={pubBusy}
                onchange={prefixOnlyChanged}
              />
              {t("public.prefixOnly")}
            </label>
            {#if !prefixOnly}
              <p class="muted hint" id="public-suffix-hint">{t("public.suffixHint")}</p>
            {/if}
          </form>
          <p class="muted">{t("public.rotateExplain")}</p>
          <Button size="small" onclick={() => (confirming = "rotate")} disabled={pubBusy}>
            {t("public.rotate")}
          </Button>
        {/if}

        <h3>{t("public.privateHeading")}</h3>
        <p class="muted">{t("public.privateExplain")}</p>
        <Button size="small" variant="danger" onclick={() => (confirming = "unpublish")} disabled={pubBusy}>
          {t("public.unpublish")}
        </Button>
      {/if}
      </section>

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
    step="window"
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
       and what it does not cost: the files. A yes, not the password: it only
       takes reach away (design note 2026-12-09). -->
  <ConfirmDialog
    heading={t("bucket.unregisterHeading", { bucket: bucket?.name ?? bucketId })}
    warning={t("bucket.unregisterWarning")}
    confirm={t("bucket.unregister")}
    {busy}
    {problem}
    onconfirm={() => void unregister()}
    oncancel={() => {
      removing = false;
      problem = null;
    }}
  />
{:else if askingListing}
  <!-- More reach for everyone holding the address, so the password, as at
       publish (§8.6 measure 4). -->
  <PasswordPrompt
    heading={t("public.listingHeading", { bucket: bucket?.name ?? bucketId })}
    why={t("keys.prompt.why.listing")}
    warning={t("public.listingWarning")}
    busy={pubBusy}
    problem={listingProblem}
    step="window"
    onconfirm={(password) => void setListable(true, password)}
    oncancel={() => {
      askingListing = false;
      listingProblem = null;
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
    step="window"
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
{:else if confirming !== null && bucket?.public !== undefined}
  {@const current = publicBase(s3Facts().endpoint, bucket.public) ?? `${bucket.public}/`}
  <ConfirmDialog
    heading={confirming === "rename"
      ? t("public.renameHeading")
      : confirming === "rotate"
        ? (assigned ? t("public.assignedRotateHeading") : t("public.rotateHeading"))
        : t("public.unpublishHeading", { bucket: bucket.name })}
    warning={confirming === "rename"
      ? t("public.renameWarning")
      : confirming === "rotate"
        ? (assigned ? t("public.assignedRotateWarning") : t("public.rotateWarning"))
        : t("public.unpublishWarning")}
    confirm={confirming === "rename"
      ? t("public.renameConfirm")
      : confirming === "rotate"
        ? (assigned ? t("public.assignedRotateConfirm") : t("public.rotateConfirm"))
        : t("public.unpublishConfirm")}
    busy={pubBusy}
    problem={confirmProblem}
    onconfirm={() => void confirmed()}
    oncancel={cancelConfirm}
  >
    <dl>
      <dt>{t("public.oldAddress")}</dt>
      <dd><code>{current}</code></dd>
      {#if confirming === "rename" && nextName !== null}
        <dt>{t("public.newAddress")}</dt>
        <dd><code>{publicBase(s3Facts().endpoint, nextName) ?? `${nextName}/`}</code></dd>
      {/if}
    </dl>
  </ConfirmDialog>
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

  h1 {
    align-items: center;
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-md);
  }

  .badge {
    font-size: var(--text-size-body);
    text-decoration: none;
  }

  h3 {
    font-size: var(--text-size-body);
    margin: var(--space-xl) 0 var(--space-sm);
  }

  /* A published bucket's section is framed in the accent colour: its state is
     the one on this page that reaches beyond the cluster. */
  .public.on {
    border: var(--border-width) solid var(--color-border-default);
    border-left: 4px solid var(--color-fg-accent);
    border-radius: var(--radius-default);
    margin-top: var(--space-xl);
    padding: 0 var(--space-lg) var(--space-lg);
  }

  .public.on h2 {
    margin-top: var(--space-lg);
  }

  .caption {
    color: var(--color-fg-muted);
    font-size: var(--text-size-caption);
    margin: var(--space-lg) 0 var(--space-xs);
  }

  .address {
    align-items: center;
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-md);
  }

  .address code {
    background: var(--color-bg-muted);
    border: var(--border-width) solid var(--color-border-default);
    border-radius: var(--radius-default);
    overflow-wrap: anywhere;
    padding: var(--space-xs) var(--space-sm);
  }

  .suffix-form .row {
    align-items: center;
    margin-bottom: var(--space-sm);
  }

  .hidden {
    display: none;
  }

  /* One box that reads as the address, with the editable part as a field
     inside it: font and baseline shared, so the two run on as one string. */
  .composed {
    align-items: center;
    background: var(--color-bg-muted);
    border: var(--border-width) solid var(--color-border-default);
    border-radius: var(--radius-default);
    display: inline-flex;
    flex-wrap: wrap;
    font-family: var(--font-mono);
    font-size: var(--text-size-caption);
    max-width: 100%;
    min-height: 2rem;
    padding: 0 var(--space-sm);
  }

  .fixed {
    color: var(--color-fg-muted);
    overflow-wrap: anywhere;
  }

  .composed input {
    /* Content-box, so the inline `ch` width is the text's alone and padding
       does not cut the last characters off. */
    box-sizing: content-box;
    background: var(--color-bg-default);
    border: var(--border-width) solid var(--color-border-emphasis);
    border-radius: var(--radius-default);
    color: var(--color-fg-default);
    font: inherit;
    margin: var(--space-xxs) 1px;
    max-width: calc(100% - 2 * var(--space-xs));
    min-width: 4ch;
    padding: var(--space-xxs) var(--space-xs);
  }

  .composed input:focus-visible {
    outline-offset: var(--focus-outline-offset);
  }

  .naming .row {
    align-items: flex-end;
  }

  .naming :global(.grow) {
    flex: 1;
    min-width: 12rem;
  }
</style>

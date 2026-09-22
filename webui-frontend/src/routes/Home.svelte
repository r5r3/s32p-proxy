<!-- `/` is the login form while there is no session, and the portal once there
     is. What is behind the login is still short: phase 2's first live step of
     the getting-started checklist (§7.5, §7.6) — whether this person has an S3
     credential at all, and the one action that gives them one. The full key
     list and the checklist proper take this place next. -->
<script lang="ts">
  import Card from "../lib/Card.svelte";
  import PasswordPrompt from "../lib/PasswordPrompt.svelte";
  import { t } from "../lib/i18n.svelte";
  import { hold } from "../lib/issued.svelte";
  import { type KeysResponse, createKey, listKeys } from "../lib/keys";
  import { navigate } from "../lib/router.svelte";
  import { endSession, session } from "../lib/session.svelte";
  import Login from "./Login.svelte";

  let held: KeysResponse | null = $state(null);
  let asking = $state(false);
  let busy = $state(false);
  let problem: string | null = $state(null);

  // One call for the page (§7.0), and only once there is somebody to make it
  // for.
  $effect(() => {
    if (session.user === null) {
      held = null;
      return;
    }
    void load();
  });

  async function load(): Promise<void> {
    const answer = await listKeys();
    if (answer.ok) held = answer.value;
  }

  async function create(password: string): Promise<void> {
    busy = true;
    problem = null;
    // No suffix: the first key is named like the username (§7.5, companion
    // §10.1). A second key with a name of its own is the key list's business.
    const answer = await createKey(null, password);
    busy = false;
    if (!answer.ok) {
      problem = answer.failure.message;
      return;
    }
    asking = false;
    // The secret goes to memory and the address carries only the key's ID,
    // which is not a secret (§7.4).
    hold(answer.value, false);
    navigate(`/keys/${encodeURIComponent(answer.value.access_key)}/secret`);
  }
</script>

{#if !session.known}
  <!-- Nothing: one frame, and never a login form that flashes at somebody who
       is already signed in. -->
{:else if session.user === null}
  <Login />
{:else}
  <Card>
    <h1>{session.user.username}</h1>

    {#if held !== null}
      <p>
        {held.keys.length === 0
          ? t("keys.none")
          : t("keys.some", { count: held.keys.length })}
      </p>
      <!-- Never automatically at login: the moment a key is created is the only
           moment its secret is visible, and that moment does not arrive on a
           screen somebody is clicking past (§7.5). -->
      <button type="button" class="action" onclick={() => (asking = true)}>
        {t("keys.create")}
      </button>
    {/if}

    <button type="button" onclick={endSession}>{t("home.signOut")}</button>
  </Card>

  {#if asking}
    <PasswordPrompt
      heading={t("keys.prompt.createHeading")}
      {busy}
      {problem}
      onconfirm={create}
      oncancel={() => {
        asking = false;
        problem = null;
      }}
    />
  {/if}
{/if}

<style>
  button {
    background: none;
    border: 1px solid var(--color-border-strong);
    border-radius: var(--radius-sm);
    color: var(--color-text);
    cursor: pointer;
    font: inherit;
    padding: var(--space-2) var(--space-4);
  }

  .action {
    background: var(--color-accent);
    border-color: var(--color-accent);
    color: var(--color-text-inverted);
    font-weight: 600;
    margin-bottom: var(--space-5);
    margin-right: var(--space-3);
  }

  .action:hover {
    background: var(--color-accent-hover);
  }
</style>

<!-- `/` is the login form while there is no session, and the portal once there
     is. What is behind the login is still short: whether this person has an S3
     credential at all (§7.5), which is step 1 of the getting-started checklist
     and the one step phase 2 makes live. The checklist proper, and *My
     buckets* behind it, arrive in phase 3. -->
<script lang="ts">
  import Card from "../lib/Card.svelte";
  import { t } from "../lib/i18n.svelte";
  import { type KeysResponse, listKeys } from "../lib/keys";
  import { intercept } from "../lib/router.svelte";
  import { session } from "../lib/session.svelte";
  import Login from "./Login.svelte";

  let held = $state<KeysResponse | null>(null);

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
        {held.keys.length === 0 ? t("keys.none") : t("keys.some", { count: held.keys.length })}
      </p>
      <!-- Never created automatically at login: the moment a key is made is the
           only moment its secret is visible, and that moment does not arrive on
           a screen somebody is clicking past (§7.5). -->
      <a class="action" href="/profile" onclick={intercept}>
        {held.keys.length === 0 ? t("keys.create") : t("nav.keys")}
      </a>
    {/if}
  </Card>
{/if}

<style>
  .action {
    background: var(--color-accent);
    border-radius: var(--radius-sm);
    color: var(--color-text-inverted);
    display: inline-block;
    font-weight: 600;
    padding: var(--space-2) var(--space-5);
    text-decoration: none;
  }

  .action:hover {
    background: var(--color-accent-hover);
  }
</style>

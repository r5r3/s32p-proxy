<!-- `/` is the login form while there is no session, and the portal once there
     is. Phase 1 has no portal yet: what is behind the login is a placeholder
     that proves the session exists and can be ended again. The profile page
     (phase 2) takes this place. -->
<script lang="ts">
  import Card from "../lib/Card.svelte";
  import { t } from "../lib/i18n.svelte";
  import { endSession, session } from "../lib/session.svelte";
  import Login from "./Login.svelte";
</script>

{#if !session.known}
  <!-- Nothing: one frame, and never a login form that flashes at somebody who
       is already signed in. -->
{:else if session.user === null}
  <Login />
{:else}
  <Card>
    <h1>{session.user.username}</h1>
    <p>{t("home.placeholder")}</p>
    <button type="button" onclick={endSession}>{t("home.signOut")}</button>
  </Card>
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
</style>

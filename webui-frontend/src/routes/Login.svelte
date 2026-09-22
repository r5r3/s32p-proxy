<!-- The login relay (design §4.1, §7.5).
     The form posts to our own backend; the backend performs the login against
     `admind` and keeps the portal token. Nothing here ever sees a token, and
     the password is not kept after the request that carries it. -->
<script lang="ts">
  import Card from "../lib/Card.svelte";
  import { postJson } from "../lib/api";
  import { t } from "../lib/i18n.svelte";
  import { pending } from "../lib/pending.svelte";
  import { navigate } from "../lib/router.svelte";
  import { refresh } from "../lib/session.svelte";

  let username = $state("");
  let password = $state("");
  let busy = $state(false);
  let problem: string | null = $state(null);

  async function submit(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    busy = true;
    problem = null;
    const answer = await postJson<unknown>("/api/login", { username, password });
    // Whatever happened, the password does not stay in memory for the next
    // render. It is one line, and it is the only copy the page ever had.
    password = "";
    busy = false;
    if (answer.ok) {
      await refresh();
      navigate("/");
      return;
    }
    if (answer.failure.code === "not_entitled") {
      pending.username = username;
      navigate("/not-entitled");
      return;
    }
    // A wrong password and an unknown user name are one answer, from the
    // service and therefore from this page as well (§4.1).
    problem = answer.failure.code === "invalid_credentials" ? t("login.rejected") : answer.failure.message;
  }
</script>

<Card>
  <h1>{t("login.heading")}</h1>
  <p class="hint">{t("login.hint")}</p>

  <form onsubmit={submit}>
    <label for="username">{t("login.username")}</label>
    <input
      id="username"
      name="username"
      autocomplete="username"
      autocapitalize="none"
      spellcheck="false"
      required
      bind:value={username}
    />

    <label for="password">{t("login.password")}</label>
    <input
      id="password"
      name="password"
      type="password"
      autocomplete="current-password"
      required
      bind:value={password}
    />

    {#if problem !== null}
      <p class="problem" role="alert">{problem}</p>
    {/if}

    <button type="submit" disabled={busy}>{busy ? t("login.working") : t("login.submit")}</button>
  </form>
</Card>

<style>
  .hint {
    color: var(--color-text-muted);
    font-size: var(--text-sm);
  }

  form {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
  }

  label {
    font-size: var(--text-sm);
    font-weight: 600;
    margin-top: var(--space-3);
  }

  input {
    background: var(--color-surface);
    border: 1px solid var(--color-border-strong);
    border-radius: var(--radius-sm);
    color: var(--color-text);
    font: inherit;
    padding: var(--space-2) var(--space-3);
  }

  .problem {
    background: var(--color-danger-quiet);
    border-radius: var(--radius-sm);
    color: var(--color-danger);
    margin: var(--space-3) 0 0;
    padding: var(--space-2) var(--space-3);
  }

  button {
    background: var(--color-accent);
    border: none;
    border-radius: var(--radius-sm);
    color: var(--color-text-inverted);
    cursor: pointer;
    font: inherit;
    font-weight: 600;
    margin-top: var(--space-5);
    padding: var(--space-3);
  }

  button:hover:not(:disabled) {
    background: var(--color-accent-hover);
  }

  button:disabled {
    cursor: progress;
    opacity: 0.7;
  }
</style>

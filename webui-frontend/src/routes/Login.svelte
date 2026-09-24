<!-- The login relay (design §4.1, §7.5).
     The form posts to our own backend; the backend performs the login against
     `admind` and keeps the portal token. Nothing here ever sees a token, and
     the password is not kept after the request that carries it. -->
<script lang="ts">
  import Button from "../lib/Button.svelte";
  import Card from "../lib/Card.svelte";
  import Field from "../lib/Field.svelte";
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
    <Field
      id="username"
      label={t("login.username")}
      name="username"
      autocomplete="username"
      autocapitalize="none"
      spellcheck="false"
      required
      bind:value={username}
    />

    <Field
      id="password"
      label={t("login.password")}
      name="password"
      type="password"
      autocomplete="current-password"
      required
      bind:value={password}
    />

    {#if problem !== null}
      <p class="problem" role="alert">{problem}</p>
    {/if}

    <Button type="submit" variant="primary" disabled={busy} {busy} class="submit">
      {busy ? t("login.working") : t("login.submit")}
    </Button>
  </form>
</Card>

<style>
  .hint {
    color: var(--color-fg-muted);
    font-size: var(--text-size-caption);
  }

  form {
    display: flex;
    flex-direction: column;
    gap: var(--space-lg);
  }

  .problem {
    background: var(--color-bg-danger-muted);
    border-radius: var(--radius-default);
    color: var(--color-fg-danger);
    margin: 0;
    padding: var(--space-sm) var(--space-md);
  }

  /* The one action on the page, and the page is nothing else: full width, as
     Primer has a form's primary action when it is the form's only one. */
  form :global(.submit) {
    margin-top: var(--space-sm);
    width: 100%;
  }
</style>

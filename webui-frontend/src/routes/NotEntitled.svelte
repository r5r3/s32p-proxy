<!-- Design §7.8. The one page that says "your password was right, and you
     still cannot use this". It says so plainly, offers the site's own hint
     when the theme supplies one, and does not pretend the login failed. -->
<script lang="ts">
  import Card from "../lib/Card.svelte";
  import { t } from "../lib/i18n.svelte";
  import { pending } from "../lib/pending.svelte";
  import { intercept } from "../lib/router.svelte";
  import { siteStrings } from "../lib/site.svelte";

  // What this site requires of an account, in the operator's own words. The
  // right sentence is site-specific — "membership of the s3-users group, which
  // your group leader can request" — so ours is only the fallback.
  const hint = $derived(siteStrings().entitlement_hint ?? t("notEntitled.hint"));
</script>

<Card>
  <h1>{t("notEntitled.heading")}</h1>
  <!-- Their password was right, and the page says so first: somebody who is
       told only "no" retypes it three times and opens a ticket. -->
  {#if pending.username !== ""}
    <p>{t("notEntitled.signedInAs", { username: pending.username })}</p>
  {/if}
  <p>{t("notEntitled.body")}</p>
  <p class="hint">{hint}</p>
  <a href="/" onclick={intercept}>{t("notEntitled.back")}</a>
</Card>

<style>
  .hint {
    color: var(--color-text-muted);
  }
</style>

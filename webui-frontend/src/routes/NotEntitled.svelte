<!-- Design §7.8. The one page that says "your password was right, and you
     still cannot use this". It says so plainly, offers the site's own hint
     when the theme supplies one, and does not pretend the login failed. -->
<script lang="ts">
  import Card from "../lib/Card.svelte";
  import { t } from "../lib/i18n.svelte";
  import { intercept } from "../lib/router.svelte";
</script>

<Card>
  <h1>{t("notEntitled.heading")}</h1>
  <p>{t("notEntitled.body")}</p>
  <!-- Replaced by the site's `entitlement_hint` from theme.toml once runtime
       theming lands; until then the built-in sentence, which is the fallback
       that page is specified to have anyway. -->
  <p class="hint">{t("notEntitled.hint")}</p>
  <a href="/" onclick={intercept}>{t("notEntitled.back")}</a>
</Card>

<style>
  .hint {
    color: var(--color-text-muted);
  }
</style>

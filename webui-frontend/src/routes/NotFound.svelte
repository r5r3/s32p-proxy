<script lang="ts">
  import Card from "../lib/Card.svelte";
  import { t } from "../lib/i18n.svelte";
  import { intercept } from "../lib/router.svelte";
</script>

<Card>
  <h1>{t("notFound.heading")}</h1>
  <p>{t("notFound.body")}</p>
  <a href="/" onclick={intercept}>{t("notFound.back")}</a>
</Card>

<script lang="ts">
  import { currentComponent } from "./lib/router.svelte";
  import NotFound from "./routes/NotFound.svelte";

  const Page = $derived(currentComponent() ?? NotFound);
</script>

<Page />

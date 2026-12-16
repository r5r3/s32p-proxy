<!-- The shell: which page, and whether this browser may see it.
     The second question is asked here rather than inside each page. A page
     that forgets to ask does not fail loudly — it goes on showing what it
     loaded while somebody was still signed in, which is what `/profile` did
     after a sign-out. -->
<script lang="ts">
  import { currentRoute, navigate } from "./lib/router.svelte";
  import { access } from "./lib/routing";
  import { session } from "./lib/session.svelte";
  import { siteStrings } from "./lib/site.svelte";
  import NotFound from "./routes/NotFound.svelte";

  const route = $derived(currentRoute());
  const Page = $derived(route?.component ?? NotFound);
  const allowed = $derived(access(route, session.known, session.user !== null));

  $effect(() => {
    // `replace`, so the back button does not lead to a page this browser is
    // no longer allowed to see.
    if (allowed === "signIn") navigate("/", { replace: true });
  });

  $effect(() => {
    // The tab says what the site calls this, when the site says so — in the
    // language in use, so switching language changes it too.
    const named = siteStrings().product_name;
    if (named !== undefined && named !== "") document.title = named;
  });
</script>

{#if allowed === "render"}
  <Page />
{/if}

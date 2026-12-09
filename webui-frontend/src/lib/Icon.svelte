<!-- The few pictures the browse tree needs to tell a directory from a file at a
     glance (design §7.1). Drawn inline in `currentColor`, so they follow the
     theme and the row's colour without a file per icon, and hidden from
     assistive technology: the row's own text and `aria-expanded` already say
     what each one shows. -->
<script lang="ts">
  let { name }: { name: "folder" | "folder-open" | "file" } = $props();
</script>

<svg class="icon" viewBox="0 0 16 16" width="16" height="16" aria-hidden="true" focusable="false">
  {#if name === "folder"}
    <path
      d="M1.75 3h4.1l1.5 1.5h6.9c.41 0 .75.34.75.75v7c0 .41-.34.75-.75.75H1.75A.75.75 0 0 1 1 12.25v-8.5C1 3.34 1.34 3 1.75 3Z"
      fill="currentColor"
      opacity="0.85"
    />
  {:else if name === "folder-open"}
    <path
      d="M1.75 3h4.1l1.5 1.5h5.9c.41 0 .75.34.75.75V6.5H4.2a1 1 0 0 0-.95.68L1 13V3.75C1 3.34 1.34 3 1.75 3Z"
      fill="currentColor"
      opacity="0.85"
    />
    <path d="M3.6 7.5h11.15l-2.1 5.5H1.5Z" fill="currentColor" />
  {:else}
    <path
      d="M3.75 1.5h5.5L13 5.25v8.5c0 .41-.34.75-.75.75h-8.5a.75.75 0 0 1-.75-.75V2.25c0-.41.34-.75.75-.75Z"
      fill="none"
      stroke="currentColor"
      stroke-width="1.2"
    />
    <path d="M9 1.75V5.5h3.75" fill="none" stroke="currentColor" stroke-width="1.2" />
  {/if}
</svg>

<style>
  .icon {
    flex: none;
    vertical-align: -0.15em;
  }
</style>

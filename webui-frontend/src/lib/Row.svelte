<!-- One row of a list (design §6.4, step 4), and the grammar every list in
     the portal follows: **the name, its badges, one line of metadata, the
     actions at the right.** Buckets, keys and shares each had a layout of their
     own — a heading and three detail lines in one, a heading and a definition
     list in another, a flex row in the third — so the same fact sat in a
     different place on every page.

     At wide widths the actions are a column of their own at the right edge,
     so a list of them reads as a table. Below Primer's `medium` breakpoint
     they drop under the metadata instead of squeezing the name.

     Snippets:
     - `title`: the name, usually an `h2` (with a link, when the row has a page).
     - `badges`: `Label`s.
     - `meta`: a sequence of elements; they are joined with a middle dot, so a
       page never writes the separator itself.
     - `actions`: buttons.
     - `children`: anything the row needs below that — a note, an inline form. -->
<script lang="ts">
  import type { Snippet } from "svelte";

  let {
    title,
    badges,
    meta,
    actions,
    children,
  }: {
    title: Snippet;
    badges?: Snippet;
    meta?: Snippet;
    actions?: Snippet;
    children?: Snippet;
  } = $props();
</script>

<li class="row">
  <div class="name">
    {@render title()}
    {#if badges}{@render badges()}{/if}
  </div>
  {#if actions}
    <div class="actions">{@render actions()}</div>
  {/if}
  {#if meta}
    <div class="meta">{@render meta()}</div>
  {/if}
  {#if children}
    <div class="more">{@render children()}</div>
  {/if}
</li>

<style>
  .row {
    column-gap: var(--space-lg);
    display: grid;
    grid-template-areas:
      "name actions"
      "meta actions"
      "more more";
    grid-template-columns: minmax(0, 1fr) auto;
    padding: var(--space-md) var(--space-lg);
  }

  .name {
    align-items: baseline;
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-sm);
    grid-area: name;
    min-width: 0;
  }

  .name > :global(h2),
  .name > :global(h3) {
    font-size: var(--text-size-title-small);
    margin: 0;
    overflow-wrap: anywhere;
  }

  .name :global(h2 a),
  .name :global(h3 a) {
    text-decoration: none;
  }

  .name :global(h2 a:hover),
  .name :global(h3 a:hover) {
    text-decoration: underline;
  }

  .meta {
    color: var(--color-fg-muted);
    font-size: var(--text-size-caption);
    grid-area: meta;
    margin-top: var(--space-xs);
    min-width: 0;
    overflow-wrap: anywhere;
  }

  /* The separator is the grammar's, not the page's. */
  .meta > :global(* + *)::before {
    color: var(--color-fg-muted);
    content: " · ";
  }

  .actions {
    align-items: center;
    align-self: center;
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-sm);
    grid-area: actions;
    justify-content: flex-end;
  }

  .more {
    grid-area: more;
    min-width: 0;
  }

  /* Primer's `medium` breakpoint, as in `Page`. */
  @media (max-width: 48rem) {
    .row {
      grid-template-areas:
        "name"
        "meta"
        "actions"
        "more";
      grid-template-columns: minmax(0, 1fr);
      padding: var(--space-md);
    }

    .actions {
      justify-content: flex-start;
      margin-top: var(--space-sm);
    }
  }
</style>

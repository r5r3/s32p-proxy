<!-- The recipient field of the share dialog: a text box with a list of names
     under it (design §7.2, §12 Q3).

     **This was a `<datalist>`, and had to stop being one.** The browser's own
     control gets the keyboard, the focus and the screen-reader semantics right
     for free, which is why it was the first choice. What it cannot do is
     reopen: once its popup has closed — and it closes whenever the list goes
     empty — nothing in script can show it again. Typing `user:ada` empties the
     list five times on the way (`use` and `user` match nobody; the rest is too
     short once the prefix is stripped), so the suggestion that finally arrived
     was in the document and invisible.

     So the popup is ours, and with it the work the browser was doing:

     - `combobox`/`listbox`/`option` roles, `aria-expanded`, `aria-controls`
       and `aria-activedescendant`, so the highlight is announced;
     - the field keeps focus and keeps its own value — the highlight moves,
       the text does not, and Enter without a highlight submits what was typed;
     - Escape closes the list and **stops there**: this lives inside a
       `<dialog>`, whose own Escape would otherwise throw away everything
       somebody had filled in;
     - the pointer chooses without the field ever losing focus, so the
       "no such recipient" message — which waits for the field to be left —
       does not flash while somebody is picking.

     The one decision that is not markup, where the highlight goes, is in
     `combobox.ts`, where a test can run it. -->
<script lang="ts">
  import { moved } from "./combobox";
  import { wire } from "./recipient";
  import type { Suggestion } from "./suggest";

  let {
    id,
    value = $bindable(),
    suggestions,
    onedit,
    onleft,
  }: {
    id: string;
    value: string;
    /** What to offer. Empty is the ordinary state, and closes the list. */
    suggestions: Suggestion[];
    /** The value was changed by hand or by picking. */
    onedit?: () => void;
    /** The field was left, which is when a verdict on its contents is worth
     *  showing (§7.2). */
    onleft?: () => void;
  } = $props();

  let open = $state(false);
  let active = $state<number | null>(null);
  let list = $state<HTMLUListElement | undefined>();

  const listId = $derived(`${id}-listbox`);
  const optionId = (index: number) => `${id}-option-${index}`;
  const shown = $derived(open && suggestions.length > 0);

  // A highlight that survived its option — the list is reloaded as somebody
  // types — would point at a different name than the one lit up.
  $effect(() => {
    if (active !== null && active >= suggestions.length) active = null;
  });

  // Keep the highlighted option in view without moving the page.
  $effect(() => {
    if (!shown || active === null || list === undefined) return;
    list.children[active]?.scrollIntoView({ block: "nearest" });
  });

  function choose(index: number): void {
    const picked = suggestions[index];
    if (picked === undefined) return;
    // The wire form, kind and all: picking `Ada Lovelace` must put something
    // in the field that says *which* Ada, and `user:` is how it says it.
    value = wire(picked.to);
    open = false;
    active = null;
    onedit?.();
  }

  function key(event: KeyboardEvent): void {
    if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      if (suggestions.length === 0) return;
      event.preventDefault();
      if (!open) {
        open = true;
        return;
      }
      active = moved(active, event.key === "ArrowDown" ? 1 : -1, suggestions.length);
      return;
    }
    if (event.key === "Enter" && shown && active !== null) {
      // Only with something highlighted: otherwise Enter belongs to the form,
      // and somebody who typed a name the list never offered must be able to
      // submit it.
      event.preventDefault();
      choose(active);
      return;
    }
    if (event.key === "Escape" && shown) {
      event.preventDefault();
      // The dialog around this closes on Escape. Closing the list is what was
      // meant; discarding the whole share was not.
      event.stopPropagation();
      open = false;
      active = null;
    }
  }
</script>

<div class="field">
  <input
    {id}
    type="text"
    role="combobox"
    autocapitalize="none"
    spellcheck="false"
    autocomplete="off"
    aria-expanded={shown}
    aria-controls={listId}
    aria-autocomplete="list"
    aria-activedescendant={shown && active !== null ? optionId(active) : undefined}
    bind:value
    oninput={() => {
      open = true;
      active = null;
      onedit?.();
    }}
    onfocus={() => (open = true)}
    onblur={() => {
      open = false;
      active = null;
      onleft?.();
    }}
    onkeydown={key}
  />

  {#if shown}
    <!-- svelte-ignore a11y_no_noninteractive_element_to_interactive_role -->
    <ul
      bind:this={list}
      id={listId}
      role="listbox"
      onmousedown={(event) => event.preventDefault()}
    >
      {#each suggestions as suggestion, index (wire(suggestion.to))}
        <!-- svelte-ignore a11y_click_events_have_key_events -->
        <li
          id={optionId(index)}
          role="option"
          aria-selected={index === active}
          class:active={index === active}
          onclick={() => choose(index)}
          onmousemove={() => (active = index)}
        >
          <span class="name">{wire(suggestion.to)}</span>
          {#if suggestion.display}<span class="display">{suggestion.display}</span>{/if}
        </li>
      {/each}
    </ul>
  {/if}
</div>

<style>
  .field {
    position: relative;
  }

  input {
    background: var(--color-surface);
    border: 1px solid var(--color-border-strong);
    border-radius: var(--radius-sm);
    color: var(--color-text);
    font: inherit;
    padding: var(--space-2) var(--space-3);
    width: 100%;
  }

  ul {
    background: var(--color-surface);
    border: 1px solid var(--color-border-strong);
    border-radius: var(--radius-sm);
    box-shadow: var(--shadow-raised);
    left: 0;
    list-style: none;
    margin: var(--space-1) 0 0;
    max-height: 15rem;
    overflow-y: auto;
    padding: var(--space-1);
    position: absolute;
    right: 0;
    top: 100%;
    z-index: 1;
  }

  li {
    border-radius: var(--radius-sm);
    cursor: pointer;
    display: flex;
    gap: var(--space-3);
    justify-content: space-between;
    padding: var(--space-2) var(--space-3);
  }

  li.active {
    background: var(--color-accent-quiet);
  }

  .name {
    font-family: var(--font-mono);
    font-size: var(--text-sm);
  }

  .display {
    color: var(--color-text-muted);
    font-size: var(--text-sm);
  }
</style>

<!-- A labelled text input (design §6.4), so that five components stop styling
     `input { … }` for themselves.

     The label is always rendered and always bound — a placeholder is not a
     label: it disappears exactly when the person needs it, and it is invisible
     to some assistive technology. A `hint` is wired up with `aria-describedby`
     rather than merely sitting nearby, so it is read out with the field it
     explains. -->
<script lang="ts">
  import type { HTMLInputAttributes } from "svelte/elements";

  type Props = Omit<HTMLInputAttributes, "class" | "id" | "value"> & {
    id: string;
    label: string;
    /** Shown under the field, and announced as its description. */
    hint?: string;
    value?: string;
    class?: string;
  };

  // `$bindable()` with **no** fallback, deliberately. Svelte refuses
  // `bind:value={x}` when `x` is `undefined` and the bindable declares a
  // fallback (`props_invalid_value`), and that throw takes down the whole
  // render, not just this field. *My buckets* binds `names[bucketId]` for a
  // conflict nobody has typed a name for yet, which is exactly that case.
  let { id, label, hint, value = $bindable(), class: extra = "", ...rest }: Props = $props();
</script>

<div class="field {extra}">
  <label for={id}>{label}</label>
  <input {...rest} {id} bind:value aria-describedby={hint === undefined ? undefined : `${id}-hint`} />
  {#if hint !== undefined}
    <p class="hint" id="{id}-hint">{hint}</p>
  {/if}
</div>

<style>
  .field {
    display: flex;
    flex-direction: column;
    gap: var(--space-xs);
  }

  label {
    font-size: var(--text-size-caption);
    font-weight: var(--text-weight-semibold);
  }

  input {
    background: var(--color-bg-default);
    border: var(--border-width) solid var(--color-border-emphasis);
    border-radius: var(--radius-default);
    color: var(--color-fg-default);
    font: inherit;
    font-size: var(--text-size-body);
    min-height: 2rem;
    padding: 0 var(--space-md);
    width: 100%;
  }

  input:focus-visible {
    outline-offset: var(--focus-outline-offset);
  }

  .hint {
    color: var(--color-fg-muted);
    font-size: var(--text-size-caption);
    margin: 0;
  }
</style>

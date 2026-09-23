// Moving through a list of suggestions with the keyboard.
//
// Separated from the component because it is the part that is a decision
// rather than markup, and the part that is wrong in most hand-written
// comboboxes: where the highlight goes from nothing, and what happens at the
// ends. A `<datalist>` got this right for free — it is one of the things given
// up by replacing it (`RecipientField.svelte` says why), so it is tested here
// instead.

/** Where the highlight lands after a move of `delta` through `count` options.
 *
 *  `null` is "nothing highlighted", which is where the list starts: the field
 *  holds what somebody typed, and pressing Enter must submit that rather than
 *  whatever happened to be first. From nothing, down goes to the first option
 *  and up to the last — so ↑ reaches the end of a long list in one key.
 *
 *  It wraps. A list of at most twenty is short enough that running off the end
 *  and continuing is what people expect, and a highlight that sticks at the
 *  bottom reads as a stuck key. */
export function moved(active: number | null, delta: 1 | -1, count: number): number | null {
  if (count === 0) return null;
  if (active === null) return delta === 1 ? 0 : count - 1;
  return (active + delta + count) % count;
}

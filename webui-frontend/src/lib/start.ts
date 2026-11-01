// The getting-started checklist, derived from state (design §7.6).
//
// **Not from a "seen" flag.** A checklist computed from two things the page
// already asks — do you have a key, do you own a bucket — is correct after a
// partial completion, after a key is deleted, in a second browser, and a year
// later. A wizard with remembered progress is wrong in all of those, and needs
// somewhere to remember it.
//
// The steps are a real sequence: each one is impossible before the one above
// it, which is why numbering them is honest here rather than decorative.

import type { BucketsResponse } from "./buckets";
import type { KeysResponse } from "./keys";

export type StepId = "key" | "bucket" | "client" | "share";

export type Step = {
  id: StepId;
  done: boolean;
  /** Never required: the checklist is finished without it (§7.6). */
  optional: boolean;
  /** Whether the portal can do this step yet, or a login node still has to. */
  here: boolean;
};

export function steps(keys: KeysResponse | null, buckets: BucketsResponse | null): Step[] {
  return [
    { id: "key", done: keys !== null && keys.keys.length > 0, optional: false, here: true },
    {
      id: "bucket",
      done: buckets !== null && buckets.buckets.some((bucket) => bucket.owned),
      optional: false,
      here: true,
    },
    {
      // "Connect a client" is checkable because the directory records when a
      // key was last used (§7.6.1) — otherwise it would be a step somebody has
      // to self-certify.
      id: "client",
      done: keys !== null && keys.keys.some((key) => key.last_used_at_epoch_secs !== undefined),
      optional: false,
      here: false,
    },
    {
      // Never marked done, deliberately: whether somebody has shared a bucket
      // would take one call per bucket to answer (§7.0 forbids that), and it
      // is optional anyway — a checklist that nags about it is a checklist
      // people learn to ignore. The share dialog lives on the bucket's page.
      id: "share",
      done: false,
      optional: true,
      here: true,
    },
  ];
}

/** Whether the checklist has done its job and should get out of the way. */
export function settled(steps: Step[]): boolean {
  return steps.every((step) => step.optional || step.done);
}

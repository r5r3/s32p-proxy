// The public name of a published bucket and the address built from it (design
// §17.2): pure, so the preview the bucket page shows before a rename can be
// run rather than only type-checked.

/** The random prefix length (§17.2); a public name of exactly this length is
 *  prefix-only. */
export const PREFIX_LEN = 12;

/** Whether a public name is the bare random prefix, with no suffix. */
export function isPrefixOnly(publicName: string): boolean {
  return publicName.length === PREFIX_LEN;
}

/** The owner-chosen tail of a public name; empty for a bare prefix. */
export function suffixOf(publicName: string): string {
  return isPrefixOnly(publicName) ? "" : publicName.slice(PREFIX_LEN + 1);
}

/** The public name a suffix change would give: the prefix survives it, and an
 *  empty `suffix` is the bare prefix (§17.2). */
export function renamed(publicName: string, suffix: string): string {
  const prefix = publicName.slice(0, PREFIX_LEN);
  return suffix === "" ? prefix : `${prefix}-${suffix}`;
}

/** The address of a published bucket, ending in `/` so an object name can be
 *  appended — or null when the deployment names no `server.public_endpoint`,
 *  and there is no address to copy or open. */
export function publicBase(endpoint: string | undefined, publicName: string): string | null {
  if (endpoint === undefined || endpoint === "") return null;
  return `${endpoint.replace(/\/+$/, "")}/${publicName}/`;
}

/** The public URL of a published bucket, path-style — the form that always
 *  works (design §17.10 Q3); `endpoint` is the proxy's `server.public_endpoint`
 *  when the deployment names one. */
export function publicUrl(endpoint: string | undefined, publicName: string): string {
  const base = endpoint !== undefined && endpoint !== "" ? endpoint.replace(/\/+$/, "") : null;
  return base === null
    ? `${publicName}/<key>`
    : `${base}/${publicName}/<key>`;
}

// The site's own strings, from `theme.toml` by way of `GET /api/site`
// (design §6.2).
//
// Everything here is optional and everything has a fallback in the
// catalogues: layout, structure and any copy that carries meaning are not
// themeable, and what is — the product name, the footer, the support and
// imprint links, and the entitlement hint of §7.8 — is site-specific enough
// that a wrong sentence is worse than ours.
//
// Both languages arrive at once, with the fallbacks already applied, so
// switching language needs no second request.
//
// **Where S3 clients point is not here** (§12 Q13). It was, as configuration
// of this service's own; it is the proxy's, it arrives over `GET /api/s3`, and
// it needs a session — which this route deliberately does not, because §7.8's
// not-entitled page is read before anybody has one. See `s3.svelte.ts`.

import { i18n } from "./i18n.svelte";

export type SiteStrings = {
  product_name?: string;
  footer?: string;
  footer_heading?: string;
  footer_address?: string;
  footer_links?: { label: string; url: string }[];
  support_url?: string;
  support_label?: string;
  imprint_url?: string;
  imprint_label?: string;
  entitlement_hint?: string;
};

type SiteAnswer = { strings: Record<string, SiteStrings> };

const site = $state<{ byLocale: Record<string, SiteStrings> }>({ byLocale: {} });

/** The site's strings for the language now in use. */
export function siteStrings(): SiteStrings {
  return site.byLocale[i18n.locale] ?? {};
}

/**
 * Ask once, at startup.
 *
 * A failure is silence, not an error: every one of these values has a
 * fallback, and a portal that refused to render because it could not read a
 * footer would be worse than one without a footer.
 */
export async function loadSite(): Promise<void> {
  try {
    const answer = await fetch("/api/site", { credentials: "same-origin" });
    if (!answer.ok) return;
    const loaded = (await answer.json()) as SiteAnswer;
    site.byLocale = loaded.strings ?? {};
    // The tab says what the site calls this, when the site says so.
    const named = siteStrings().product_name;
    if (named !== undefined && named !== "") document.title = named;
  } catch {
    return;
  }
}

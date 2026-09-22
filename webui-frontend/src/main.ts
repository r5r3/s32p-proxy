import { mount } from "svelte";

import App from "./App.svelte";
import { applyLang } from "./lib/i18n.svelte";
import { startRouting } from "./lib/router.svelte";
import { refresh } from "./lib/session.svelte";
import { loadSite } from "./lib/site.svelte";
import { routes } from "./routes";
import "./theme/tokens.css";
import "./theme/base.css";

applyLang();
startRouting(routes);
// Not awaited: the shell renders at once and pages wait on `session.known`,
// so a slow backend delays the answer and not the page.
void refresh();
// The site's own strings, which the footer and the §7.8 page use when there
// are any. Also not awaited: every one of them has a fallback.
void loadSite();

const target = document.getElementById("app");
if (target === null) throw new Error("index.html has no #app");
mount(App, { target });

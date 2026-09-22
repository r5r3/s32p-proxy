// The one check in the release task (design §5.3).
//
// `webui-frontend/dist/` is committed with a `.gitkeep` so that the backend
// always compiles — `rust-embed` wants the directory to exist — and the
// backend serves "the frontend is not built" when the embedded set has no
// `index.html`. That is the right answer for somebody building only the proxy
// and exactly the wrong thing to ship, so the release build refuses it.

import { join } from "node:path";

import { FRONTEND, isFile, verdict } from "./common.mjs";

const index = join(FRONTEND, "dist/index.html");
verdict(
  "check-dist",
  isFile(index) ? [] : [`${index}: the frontend is not built — run \`pixi run webui-build\` before a release`],
  "the release would ship a built frontend",
);

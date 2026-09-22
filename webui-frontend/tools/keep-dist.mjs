// Put `dist/.gitkeep` back after a build.
//
// `dist/` is committed as an empty directory, because `rust-embed` wants it to
// exist at compile time and somebody building only the proxy should get a
// binary and a sentence rather than a macro error. Vite empties the directory
// on every build — which is right, or a renamed chunk would linger for ever —
// and the placeholder goes with it, leaving a deletion in everybody's working
// tree. One line puts it back.

import { writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

writeFileSync(join(dirname(dirname(fileURLToPath(import.meta.url))), "dist/.gitkeep"), "");

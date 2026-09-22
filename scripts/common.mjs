// Shared plumbing for the `pixi run check-*` tasks.
//
// These are written in Node rather than Python because `nodejs` is the one
// dependency the root environment already has, and because what they read —
// stylesheets and translation catalogues — is the frontend's own material.

import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";

export const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
export const FRONTEND = join(ROOT, "webui-frontend");

/**
 * Whether there is a frontend to check yet.
 *
 * `webui-frontend/` arrives with the next step of web UI phase 1. Until it
 * does, these checks say so and pass, rather than failing on every run for a
 * reason nobody can act on. Once the directory exists, a missing token file or
 * a missing catalogue is an error like any other — the tolerance is for "no
 * frontend at all", never for "frontend with a piece missing".
 */
export function frontendIsThere() {
  return existsSync(join(FRONTEND, "package.json"));
}

/** Every file under `dir` with one of `exts`, skipping what tooling generates. */
export function walk(dir, exts) {
  const skip = new Set(["node_modules", "dist", ".svelte-kit", ".vite", "build"]);
  const out = [];
  const visit = (at) => {
    if (!existsSync(at)) return;
    for (const entry of readdirSync(at, { withFileTypes: true })) {
      if (entry.name.startsWith(".") && entry.name !== ".gitkeep") continue;
      const path = join(at, entry.name);
      if (entry.isDirectory()) {
        if (!skip.has(entry.name)) visit(path);
      } else if (exts.some((ext) => entry.name.endsWith(ext))) {
        out.push(path);
      }
    }
  };
  visit(dir);
  return out.sort();
}

export const read = (path) => readFileSync(path, "utf8");
export const shortPath = (path) => relative(ROOT, path);
export const isFile = (path) => existsSync(path) && statSync(path).isFile();

/**
 * Print the verdict and exit.
 *
 * Problems are printed one per line and lead with a path, so an editor and a
 * terminal can both jump to them.
 */
export function verdict(name, problems, summary) {
  if (problems.length === 0) {
    console.log(`${name}: ok${summary ? ` — ${summary}` : ""}`);
    process.exit(0);
  }
  for (const problem of problems) console.error(`${name}: ${problem}`);
  console.error(`${name}: ${problems.length} problem${problems.length === 1 ? "" : "s"}`);
  process.exit(1);
}

/** Say why there is nothing to check, and pass. */
export function nothingToCheck(name) {
  console.log(`${name}: webui-frontend/ does not exist yet — nothing to check`);
  process.exit(0);
}

/**
 * CSS without its comments.
 *
 * Only so that a colour written down in a comment — which is exactly where a
 * designer writes one — is not reported as a hole in the theme.
 */
export function withoutComments(css) {
  return css.replace(/\/\*[\s\S]*?\*\//g, (match) => match.replace(/[^\n]/g, " "));
}

/**
 * The body of the first block whose selector matches, with balanced braces.
 *
 * A regular expression cannot count braces, and a CSS parser is a dependency
 * for two files. Counting them here is a dozen lines and does not need a
 * lockfile.
 */
export function blockBody(css, selector) {
  const at = css.search(selector);
  if (at < 0) return null;
  const open = css.indexOf("{", at);
  if (open < 0) return null;
  let depth = 0;
  for (let i = open; i < css.length; i += 1) {
    if (css[i] === "{") depth += 1;
    else if (css[i] === "}") {
      depth -= 1;
      if (depth === 0) return css.slice(open + 1, i);
    }
  }
  return null;
}

/** The custom properties a block declares, in source order. */
export function tokensIn(css) {
  const names = [];
  for (const [, name] of css.matchAll(/(?:^|[;{]|\s)(--[A-Za-z0-9_-]+)\s*:/g)) {
    if (!names.includes(name)) names.push(name);
  }
  return names;
}

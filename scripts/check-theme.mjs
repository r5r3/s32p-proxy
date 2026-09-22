// `pixi run check-theme` — design §6.2.
//
// Two rules, and both of them are about the same failure: a theme that cannot
// reach part of the UI.
//
//   1. Colours and typefaces are declared in the token file and nowhere else.
//      One hardcoded `#146D7B` in a component is a hole no theme can patch,
//      and those accumulate quietly.
//   2. Every colour token is defined in all three blocks — the light palette,
//      the `prefers-color-scheme: dark` one, and the explicit
//      `[data-theme="dark"]` toggle. A palette that covers only light renders
//      its brand colours on the dark ground.
//
// With a directory as an argument the same rules are applied to a theme that
// is not in this repository:
//
//     node scripts/check-theme.mjs /etc/s32p-webui/theme
//
// which is how an operator finds out that their thirty-line override forgot
// dark mode, before their users do.
//
// What it does not do: render the pages. §6.2 asks for that too, and it needs
// a headless browser this repository does not otherwise want. The static rules
// below are the ones that catch the drift; the render check is still open.

import { join } from "node:path";

import {
  FRONTEND,
  blockBody,
  frontendIsThere,
  isFile,
  nothingToCheck,
  read,
  shortPath,
  tokensIn,
  verdict,
  walk,
  withoutComments,
} from "./common.mjs";

const NAME = "check-theme";

// The one file allowed to name a colour. Everything else consumes tokens.
const TOKEN_FILE = join(FRONTEND, "src/theme/tokens.css");

// Tokens that carry a colour and must therefore exist in every scheme. Sizes,
// spacings and radii are scheme-independent and are defined once.
const SCHEME_BOUND = /^--(color|shadow)-/;

// The three blocks, exactly as §6.2 specifies them. The guard on the media
// query is what lets an explicit light choice win over the browser's
// preference, so it is part of the shape and not decoration.
const BLOCKS = [
  { what: "the light palette", selector: /(^|\})\s*:root\s*\{/ },
  {
    what: 'the `prefers-color-scheme: dark` palette, guarded by `:root:not([data-theme="light"])`',
    selector: /@media\s*\(\s*prefers-color-scheme\s*:\s*dark\s*\)/,
    within: /:root:not\(\[data-theme=["']light["']\]\)\s*\{/,
  },
  { what: 'the `:root[data-theme="dark"]` palette', selector: /:root\[data-theme=["']dark["']\]\s*\{/ },
];

/** The three palettes of a token stylesheet, or the reason there are not three. */
function palettes(css, where, problems) {
  const found = [];
  for (const block of BLOCKS) {
    let body = blockBody(css, block.selector);
    if (body !== null && block.within) body = blockBody(body, block.within);
    if (body === null) {
      problems.push(`${where}: ${block.what} is missing`);
      found.push(null);
    } else {
      found.push(tokensIn(body));
    }
  }
  return found;
}

/** Every colour token defined for light is defined for both darks, and vice versa. */
function checkPalettes(css, where, problems, mustExist) {
  const [light, mediaDark, toggleDark] = palettes(css, where, problems);
  if (!light || !mediaDark || !toggleDark) return;

  for (const [what, dark] of [
    ["the dark palette", mediaDark],
    ['the `[data-theme="dark"]` palette', toggleDark],
  ]) {
    for (const token of light) {
      if (SCHEME_BOUND.test(token) && !dark.includes(token)) {
        problems.push(`${where}: ${token} is defined for light but not in ${what}`);
      }
    }
    for (const token of dark) {
      if (!light.includes(token)) {
        problems.push(`${where}: ${token} is defined in ${what} but not for light`);
      }
    }
  }

  // For a theme directory: a token it overrides that the default does not
  // define is a typo, and a typo in a stylesheet is silent.
  if (mustExist) {
    for (const token of new Set([...light, ...mediaDark, ...toggleDark])) {
      if (!mustExist.includes(token)) {
        problems.push(`${where}: ${token} is not a token this build defines — a typo, or a theme for another version`);
      }
    }
  }
  return light;
}

/** Colours and typefaces written down outside the token file. */
function checkComponents(problems) {
  const patterns = [
    [/#[0-9a-fA-F]{3,8}\b/, "a hex colour"],
    [/\b(?:rgba?|hsla?|oklch|oklab|lab|lch|color-mix)\s*\(/, "a colour function"],
    // `font-family: var(--font-body)` is the point; a literal stack is the hole.
    [/\bfont-family\s*:(?!\s*var\()/, "a font-family that is not a token"],
  ];
  for (const file of walk(join(FRONTEND, "src"), [".css", ".svelte", ".ts", ".js"])) {
    if (file === TOKEN_FILE) continue;
    const lines = withoutComments(read(file)).split("\n");
    lines.forEach((line, index) => {
      for (const [pattern, what] of patterns) {
        if (pattern.test(line)) {
          problems.push(
            `${shortPath(file)}:${index + 1}: ${what} — the token file is the only place for one`,
          );
          break;
        }
      }
    });
  }
}

function main() {
  const problems = [];
  const themeDir = process.argv[2];

  if (!frontendIsThere() && !themeDir) nothingToCheck(NAME);

  let defaults = null;
  if (frontendIsThere()) {
    if (!isFile(TOKEN_FILE)) {
      problems.push(`${shortPath(TOKEN_FILE)}: the token file is missing`);
    } else {
      const css = withoutComments(read(TOKEN_FILE));
      defaults = checkPalettes(css, shortPath(TOKEN_FILE), problems, null);
      checkComponents(problems);
    }
  }

  if (themeDir) {
    const css = join(themeDir, "theme.css");
    if (!isFile(css)) {
      problems.push(`${css}: a theme directory without a theme.css overrides nothing`);
    } else {
      checkPalettes(withoutComments(read(css)), css, problems, defaults);
    }
  }

  verdict(NAME, problems, themeDir ? `checked ${themeDir}` : undefined);
}

main();

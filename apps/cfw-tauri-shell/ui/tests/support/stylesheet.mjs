// The stylesheet as the bundler reads it: styles.css imports its partials in
// cascade order and holds nothing else, so a test that checks a rule, or how
// later rules override earlier ones, reads the partials joined in that order.
import { readFile } from "node:fs/promises";

const IMPORT = /^@import "\.\/styles\/(?<name>[a-z0-9-]+\.css)";$/u;

/** The partials an entry imports, in order; anything else in it is refused. */
export function stylesheetImports(entry) {
  const names = [];
  for (const line of entry.replace(/\/\*.*?\*\//gsu, "").split("\n")) {
    const statement = line.trim();
    if (!statement) continue;
    const match = IMPORT.exec(statement);
    if (!match) throw new Error(`styles.css holds more than its imports: ${statement}`);
    names.push(match.groups.name);
  }
  if (names.length === 0) throw new Error("styles.css imports no partial");
  return names;
}

/** The declarations of a rule's body by property. A value keeps any colon in
 * it. */
export function declarations(body) {
  return Object.fromEntries(
    body
      .split(";")
      .map((entry) => entry.trim())
      .filter(Boolean)
      .map((entry) => {
        const separator = entry.indexOf(":");
        return [entry.slice(0, separator).trim(), entry.slice(separator + 1).trim()];
      }),
  );
}

/** The rules of a stylesheet in cascade order: the selectors of each, its
 * declarations, and the condition of the media query it is in, or null. The
 * blocks of other at-rules, such as keyframes, hold no rules here. Text that is
 * in no rule is refused, so that nothing is left out unseen. */
export function stylesheetRules(styles) {
  const text = styles.replace(/\/\*.*?\*\//gsu, "");
  const rules = [];
  const scan = (from, to, media) => {
    let at = from;
    for (let open = text.indexOf("{", at); open !== -1 && open < to; open = text.indexOf("{", at)) {
      const prelude = text.slice(at, open).trim();
      const close = blockEnd(text, open);
      if (prelude.startsWith("@media ")) {
        scan(open + 1, close, prelude.slice("@media ".length));
      } else if (!prelude.startsWith("@")) {
        rules.push({
          selectors: prelude.split(",").map((selector) => selector.trim()),
          declarations: declarations(text.slice(open + 1, close)),
          media,
        });
      }
      at = close + 1;
    }
    const rest = text.slice(at, to).trim();
    if (rest) throw new Error(`stylesheet text is in no rule: ${rest.slice(0, 60)}`);
  };
  scan(0, text.length, null);
  return rules;
}

function blockEnd(text, open) {
  let depth = 0;
  for (let index = open; index < text.length; index += 1) {
    if (text[index] === "{") depth += 1;
    else if (text[index] === "}" && (depth -= 1) === 0) return index;
  }
  throw new Error("a block of the stylesheet is not closed");
}

export async function readStylesheet() {
  const entry = await readFile(new URL("../../styles.css", import.meta.url), "utf8");
  const partials = await Promise.all(
    stylesheetImports(entry).map((name) => readFile(new URL(`../../styles/${name}`, import.meta.url), "utf8")),
  );
  return partials.join("\n");
}

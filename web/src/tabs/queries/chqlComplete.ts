// Autocomplete for the CHQL editor: node labels after "(n:", edge kinds after
// "[:" or "|", and property names after "n.".

export type CompletionKind = "label" | "edge" | "property";

export interface CompletionContext {
  kind: CompletionKind;
  /** The partial word before the caret (replaced on accept). */
  prefix: string;
  /** Index where the prefix starts. */
  start: number;
}

/** Properties every node has (columnar, fast); collector properties are added from /columns. */
export const BUILTIN_PROPERTIES = [
  "name",
  "objectid",
  "kind",
  "id",
  "tier0",
  "owned",
  "enabled",
  "isdisabled",
  "admincount",
  "highvalue",
  "unconstraineddelegation",
  "dontreqpreauth",
  "hasspn",
  "system_tags",
];

/** Labels that are not node kinds (docs/CHQL.md → Patterns). */
export const EXTRA_LABELS = ["Base", "AZBase", "Tag_Tier_Zero", "Tag_Owned"];

/** What to complete at `caret`, or null when nothing applies (in a string or comment, after other text). */
export function completionAt(text: string, caret: number): CompletionContext | null {
  const before = text.slice(0, caret);
  // Not inside a string literal or a // comment on this line.
  const line = before.slice(before.lastIndexOf("\n") + 1);
  if ((line.match(/'/g)?.length ?? 0) % 2 === 1 || (line.match(/"/g)?.length ?? 0) % 2 === 1 || line.includes("//")) return null;
  const m = /[A-Za-z_][A-Za-z0-9_]*$/.exec(before);
  const prefix = m ? m[0] : "";
  const start = caret - prefix.length;
  const prev = before.slice(0, start);
  // Property: identifier followed by "."
  if (/[A-Za-z_][A-Za-z0-9_]*\.$/.test(prev)) return { kind: "property", prefix, start };
  if (!/[:|]\s*$/.test(prev)) return null;
  // Label or relationship type: the innermost open bracket decides.
  let depthParen = 0;
  let depthBracket = 0;
  for (let i = prev.length - 1; i >= 0; i--) {
    const c = prev[i];
    if (c === ")") depthParen++;
    else if (c === "]") depthBracket++;
    else if (c === "(") {
      if (depthParen === 0) return { kind: "label", prefix, start };
      depthParen--;
    } else if (c === "[") {
      if (depthBracket === 0) return { kind: "edge", prefix, start };
      depthBracket--;
    } else if (c === "{" || c === "}") return null;
  }
  return null;
}

/** Candidates that start with the prefix first, then those containing it. */
export function filterCandidates(all: string[], prefix: string, max = 12): string[] {
  const p = prefix.toLowerCase();
  const starts = all.filter((x) => x.toLowerCase().startsWith(p));
  const contains = p ? all.filter((x) => !x.toLowerCase().startsWith(p) && x.toLowerCase().includes(p)) : [];
  const out = [...starts, ...contains];
  // The exact word already typed needs no suggestion.
  if (out.length === 1 && out[0] === prefix) return [];
  return out.slice(0, max);
}

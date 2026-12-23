// A small Markdown renderer for the bundled docs (docs/*.md): headings with
// GitHub-style anchors, paragraphs, lists, code blocks, tables, block quotes,
// images and inline code / emphasis / links. It builds React elements, never
// raw HTML, so nothing in a document can run as markup.

import type { ReactNode } from "react";

/** GitHub's heading anchor: lower case, punctuation dropped, spaces to hyphens. */
export function slug(text: string): string {
  return text
    .toLowerCase()
    .replace(/[`*_]/g, "")
    .replace(/\[([^\]]*)\]\([^)]*\)/g, "$1")
    .replace(/[^\p{L}\p{N}\s_-]/gu, "")
    .trim()
    .replace(/\s/g, "-");
}

export interface LinkTarget {
  /** Another bundled document (`CHQL.md`) and an anchor in it, or an anchor in this one. */
  doc?: string;
  anchor?: string;
  /** An outside address: opens in a new tab. */
  external?: string;
}

/** Where a Markdown link goes, relative to the bundled docs. */
export function resolveLink(href: string): LinkTarget {
  if (/^(https?:|mailto:)/i.test(href)) return { external: href };
  if (href.startsWith("#")) return { anchor: href.slice(1) };
  const [path = "", anchor] = href.split("#");
  const name = path.split("/").pop() ?? "";
  if (name.toLowerCase().endsWith(".md")) return { doc: name, anchor };
  return {};
}

export interface RenderOptions {
  /** Image URL for a path such as `screenshots/data.png`, or undefined to drop the image. */
  image: (src: string) => string | undefined;
  /** Follow a link to a bundled doc or an anchor. */
  onLink: (t: LinkTarget) => void;
}

// ------------------------------------------------------------------ inline

const INLINE = /(`+)([\s\S]*?[^`])\1(?!`)|!\[([^\]]*)\]\(([^)\s]+)\)|\[([^\]]+)\]\(([^)\s]+)\)|<(https?:\/\/[^>\s]+)>|\*\*([^*]+)\*\*|__([^_]+)__|\*([^*\s][^*]*)\*|_([^_\s][^_]*)_(?![\w])/g;

function inline(text: string, o: RenderOptions, key: string): ReactNode[] {
  const out: ReactNode[] = [];
  let last = 0;
  let n = 0;
  const re = new RegExp(INLINE);
  for (let m = re.exec(text); m; m = re.exec(text)) {
    const at = m.index;
    // Not inside a word (snake_case). Checked here: Safari before 16.4 has no lookbehind.
    if (m[11] !== undefined && at > 0 && /\w/.test(text[at - 1]!)) {
      re.lastIndex = at + 1;
      continue;
    }
    if (at > last) out.push(text.slice(last, at));
    const k = `${key}.${n++}`;
    if (m[1] !== undefined) {
      out.push(<code key={k}>{m[2]!.trim()}</code>);
    } else if (m[4] !== undefined) {
      const url = o.image(m[4]);
      if (url) out.push(<img key={k} src={url} alt={m[3] ?? ""} loading="lazy" />);
    } else if (m[6] !== undefined) {
      out.push(link(m[6], inline(m[5]!, o, k), o, k));
    } else if (m[7] !== undefined) {
      out.push(link(m[7], [m[7]], o, k));
    } else if (m[8] !== undefined || m[9] !== undefined) {
      out.push(<strong key={k}>{inline(m[8] ?? m[9]!, o, k)}</strong>);
    } else {
      out.push(<em key={k}>{inline(m[10] ?? m[11]!, o, k)}</em>);
    }
    last = at + m[0].length;
  }
  if (last < text.length) out.push(text.slice(last));
  return out;
}

function link(href: string, children: ReactNode[], o: RenderOptions, key: string): ReactNode {
  const t = resolveLink(href);
  if (t.external) {
    return (
      <a key={key} href={t.external} target="_blank" rel="noreferrer noopener">
        {children}
      </a>
    );
  }
  if (!t.doc && !t.anchor) return <span key={key}>{children}</span>;
  return (
    <a
      key={key}
      href={`#${t.anchor ?? ""}`}
      onClick={(e) => {
        e.preventDefault();
        o.onLink(t);
      }}
    >
      {children}
    </a>
  );
}

// ------------------------------------------------------------------ blocks

const isTableSep = (l: string) => /^\s*\|?\s*:?-{2,}:?\s*(\|\s*:?-{2,}:?\s*)*\|?\s*$/.test(l);
/** The cells of a table row; `\|` is a pipe inside a cell. */
function cells(l: string): string[] {
  const out: string[] = [];
  for (const part of l.trim().replace(/^\|/, "").replace(/\|$/, "").split("|")) {
    const last = out[out.length - 1];
    if (last?.endsWith("\\")) out[out.length - 1] = `${last}|${part}`;
    else out.push(part);
  }
  return out.map((c) => c.trim().replace(/\\\|/g, "|"));
}
const LIST_ITEM = /^(\s*)([-*+]|\d+[.)])\s+(.*)$/;

/** Render a Markdown document to React elements. */
export function renderMarkdown(src: string, o: RenderOptions): ReactNode[] {
  const lines = src.replace(/\r\n?/g, "\n").split("\n");
  return blocks(lines, o, "b");
}

function blocks(lines: string[], o: RenderOptions, key: string): ReactNode[] {
  const out: ReactNode[] = [];
  let i = 0;
  let n = 0;
  const k = () => `${key}.${n++}`;
  while (i < lines.length) {
    const line = lines[i]!;
    if (!line.trim()) {
      i++;
      continue;
    }
    const fence = /^(\s*)(```+|~~~+)\s*([\w-]*)/.exec(line);
    if (fence) {
      const close = fence[2]!;
      const body: string[] = [];
      i++;
      while (i < lines.length && !lines[i]!.trim().startsWith(close)) body.push(lines[i++]!.slice(fence[1]!.length));
      i++;
      out.push(
        <pre key={k()} className="code-block">
          <code>{body.join("\n")}</code>
        </pre>,
      );
      continue;
    }
    const h = /^(#{1,6})\s+(.*?)\s*#*\s*$/.exec(line);
    if (h) {
      const level = h[1]!.length;
      const text = h[2]!;
      const Tag = `h${Math.min(level + 1, 6)}` as "h2";
      out.push(
        <Tag key={k()} id={`doc-${slug(text)}`} data-anchor={slug(text)}>
          {inline(text, o, `${key}h${n}`)}
        </Tag>,
      );
      i++;
      continue;
    }
    if (/^\s*([-*_])(\s*\1){2,}\s*$/.test(line)) {
      out.push(<hr key={k()} />);
      i++;
      continue;
    }
    if (line.includes("|") && i + 1 < lines.length && isTableSep(lines[i + 1]!)) {
      const head = cells(line);
      const rows: string[][] = [];
      i += 2;
      while (i < lines.length && lines[i]!.includes("|") && lines[i]!.trim()) rows.push(cells(lines[i++]!));
      const tk = k();
      out.push(
        <div key={tk} className="table-scroll">
          <table className="data-table compact">
            <thead>
              <tr>
                {head.map((c, j) => (
                  <th key={j}>{inline(c, o, `${tk}h${j}`)}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {rows.map((r, ri) => (
                // A row led by a `Name` (an edge kind in EDGES.md) can be linked to as #name.
                <tr key={ri} data-anchor={/^`([A-Za-z0-9_]+)`$/.exec(r[0]?.trim() ?? "")?.[1]?.toLowerCase()}>
                  {head.map((_, j) => (
                    <td key={j}>{inline(r[j] ?? "", o, `${tk}r${ri}c${j}`)}</td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>,
      );
      continue;
    }
    if (/^\s*>/.test(line)) {
      const body: string[] = [];
      while (i < lines.length && /^\s*>/.test(lines[i]!)) body.push(lines[i++]!.replace(/^\s*>\s?/, ""));
      out.push(<blockquote key={k()}>{blocks(body, o, k())}</blockquote>);
      continue;
    }
    const li = LIST_ITEM.exec(line);
    if (li) {
      const indent = li[1]!.length;
      const ordered = /\d/.test(li[2]!);
      const items: string[][] = [];
      while (i < lines.length) {
        const l = lines[i]!;
        const m = LIST_ITEM.exec(l);
        if (m && m[1]!.length === indent && /\d/.test(m[2]!) === ordered) {
          items.push([m[3]!]);
          i++;
        } else if (l.trim() && (l.length - l.trimStart().length > indent || (!m && !/^\s*#/.test(l) && lines[i - 1]!.trim() !== ""))) {
          // Nested content (indented), or a paragraph line wrapped right after
          // the item: drop the item's indentation.
          items[items.length - 1]!.push(l.slice(Math.min(indent + 2, l.length - l.trimStart().length)));
          i++;
        } else if (!l.trim() && i + 1 < lines.length && lines[i + 1]!.length - lines[i + 1]!.trimStart().length > indent && lines[i + 1]!.trim()) {
          items[items.length - 1]!.push("");
          i++;
        } else {
          break;
        }
      }
      const lk = k();
      const children = items.map((it, j) => {
        const nested = it.length > 1 && it.slice(1).some((x) => x.trim());
        return <li key={j}>{nested ? blocks(it, o, `${lk}.${j}`) : inline(it[0]!, o, `${lk}.${j}`)}</li>;
      });
      out.push(ordered ? <ol key={lk}>{children}</ol> : <ul key={lk}>{children}</ul>);
      continue;
    }
    // Paragraph: up to a blank line or the start of another block.
    const para: string[] = [];
    while (
      i < lines.length &&
      lines[i]!.trim() &&
      !/^(#{1,6})\s/.test(lines[i]!) &&
      !/^\s*(```|~~~)/.test(lines[i]!) &&
      !(para.length > 0 && LIST_ITEM.test(lines[i]!)) &&
      !/^\s*>/.test(lines[i]!)
    ) {
      para.push(lines[i++]!.trim());
    }
    if (para.length === 0) {
      // Defensive: never loop forever on an unrecognised line.
      para.push(lines[i++]!.trim());
    }
    out.push(<p key={k()}>{inline(para.join(" "), o, k())}</p>);
  }
  return out;
}

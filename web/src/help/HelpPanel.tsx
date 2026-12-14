import { useEffect, useMemo, useRef, useState } from "react";
import { api } from "../api/client";
import type { UpdateStatus } from "../api/types";
import { useCatalog } from "../state/CatalogContext";
import { GLOSSARY, glossaryEntry, type GlossaryKey } from "../util/glossary";
import { Checklist } from "./Checklist";
import { DOCS, docImage, docTitle, hasDoc, loadDoc } from "./docs";
import { HELP_EVENT, type HelpRequest, type HelpTab } from "./events";
import { renderMarkdown, slug, type LinkTarget } from "./markdown";

const TABS: { id: HelpTab; label: string }[] = [
  { id: "start", label: "Start here" },
  { id: "glossary", label: "Glossary" },
  { id: "docs", label: "Docs" },
  { id: "shortcuts", label: "Shortcuts" },
  { id: "about", label: "About" },
];

const SHORTCUTS: [string, string][] = [
  ["/ or Ctrl+K", "Search for an object"],
  ["?", "Open this help"],
  ["Esc", "Close a dialog, menu, popover or the details panel"],
  ["Ctrl+Enter", "Run the query in the Queries editor"],
  ["Right-click a node", "Node menu: paths, expand, mark owned or Tier Zero, add to the fix list"],
  ["Click a dotted term", "Its explanation (glossary)"],
];

/** About: a newer release, when the optional update check found one. */
function UpdateLine() {
  const [u, setU] = useState<UpdateStatus | null>(null);
  useEffect(() => {
    api.updates().then(setU, () => undefined);
  }, []);
  if (!u?.enabled || !u.newer || !u.latest) return null;
  return (
    <p>
      <strong>{u.latest}</strong> is available.{" "}
      {u.url && (
        <a href={u.url} target="_blank" rel="noreferrer noopener">
          Release notes
        </a>
      )}{" "}
      Read Docs → Upgrading before you update.
    </p>
  );
}

function GlossaryList({ highlight }: { highlight: string | null }) {
  const [q, setQ] = useState("");
  const entries = useMemo(
    () =>
      (Object.keys(GLOSSARY) as GlossaryKey[])
        .map((k) => ({ k, ...glossaryEntry(k) }))
        .sort((a, b) => a.name.localeCompare(b.name)),
    [],
  );
  const ref = useRef<HTMLDListElement>(null);
  useEffect(() => {
    if (highlight) ref.current?.querySelector(`[data-term="${highlight}"]`)?.scrollIntoView({ block: "center" });
  }, [highlight]);
  const needle = q.trim().toLowerCase();
  const shown = needle ? entries.filter((e) => e.name.toLowerCase().includes(needle) || e.text.toLowerCase().includes(needle)) : entries;
  return (
    <>
      <input type="search" aria-label="Search the glossary" placeholder="Search terms…" value={q} onChange={(e) => setQ(e.target.value)} />
      <dl className="glossary" ref={ref}>
        {shown.map((e) => (
          <div key={e.k} data-term={e.k} className={highlight === e.k ? "highlight" : ""}>
            <dt>{e.name}</dt>
            <dd>{e.text}</dd>
          </div>
        ))}
        {shown.length === 0 && <p className="muted">No term matches “{q}”.</p>}
      </dl>
      <p className="muted small-text">
        Relationship names (GenericAll, HasSession, …) are explained where they appear (ⓘ) and in Docs → Relationships.
      </p>
    </>
  );
}

function DocView({ file, anchor, onOpen }: { file: string; anchor: string | null; onOpen: (t: LinkTarget) => void }) {
  const [src, setSrc] = useState<string | null | undefined>(undefined);
  const body = useRef<HTMLDivElement>(null);
  useEffect(() => {
    let live = true;
    setSrc(undefined);
    loadDoc(file).then(
      (s) => live && setSrc(s),
      () => live && setSrc(null),
    );
    return () => {
      live = false;
    };
  }, [file]);
  const content = useMemo(() => (src ? renderMarkdown(src, { image: docImage, onLink: onOpen }) : null), [src, onOpen]);
  const toc = useMemo(
    () =>
      src
        ? src
            .split("\n")
            .filter((l) => /^##\s/.test(l))
            .map((l) => l.replace(/^##\s+/, "").trim())
        : [],
    [src],
  );
  useEffect(() => {
    if (!content) return;
    const el = anchor ? body.current?.querySelector(`[data-anchor="${CSS.escape(anchor)}"]`) : null;
    if (el) el.scrollIntoView({ block: "start" });
    else body.current?.scrollTo({ top: 0 });
  }, [content, anchor]);

  if (src === undefined) return <p className="muted">Loading…</p>;
  if (src === null) return <p className="error">This document is not part of this build.</p>;
  return (
    <>
      {toc.length > 2 && (
        <select
          aria-label="Jump to section"
          value=""
          onChange={(e) => body.current?.querySelector(`[data-anchor="${CSS.escape(e.target.value)}"]`)?.scrollIntoView({ block: "start" })}
        >
          <option value="">Jump to section…</option>
          {toc.map((t) => (
            <option key={t} value={slug(t)}>
              {t}
            </option>
          ))}
        </select>
      )}
      <div className="doc-body rich-text" ref={body}>
        {content}
      </div>
    </>
  );
}

/** Help: a side panel opened by the top bar's "?" button, the `?` key, or `openHelp()`. */
export function HelpPanel() {
  const { health } = useCatalog();
  const [open, setOpen] = useState(false);
  const [tab, setTab] = useState<HelpTab>("start");
  const [doc, setDoc] = useState<{ file: string; anchor: string | null } | null>(null);
  const [term, setTerm] = useState<string | null>(null);
  const panel = useRef<HTMLElement>(null);
  const opener = useRef<Element | null>(null);

  useEffect(() => {
    const onHelp = (e: Event) => {
      const r = (e as CustomEvent<HelpRequest>).detail ?? {};
      opener.current = document.activeElement;
      setOpen(true);
      if (r.doc && hasDoc(r.doc)) {
        setTab("docs");
        setDoc({ file: r.doc, anchor: r.anchor ?? null });
      } else {
        setTab(r.tab ?? (r.term ? "glossary" : "start"));
      }
      setTerm(r.term ?? null);
    };
    window.addEventListener(HELP_EVENT, onHelp);
    return () => window.removeEventListener(HELP_EVENT, onHelp);
  }, []);

  const close = () => {
    setOpen(false);
    if (opener.current instanceof HTMLElement) opener.current.focus();
  };

  useEffect(() => {
    if (!open) return;
    panel.current?.focus();
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !e.defaultPrevented) close();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open]);

  const follow = useMemo(
    () => (t: LinkTarget) => {
      if (t.doc && hasDoc(t.doc)) setDoc({ file: t.doc, anchor: t.anchor ?? null });
      else if (t.anchor) setDoc((d) => (d ? { ...d, anchor: t.anchor! } : d));
    },
    [],
  );

  if (!open) return null;
  return (
    <aside className="help-panel" role="dialog" aria-label="Help" tabIndex={-1} ref={panel}>
      <div className="help-head">
        <h2>Help</h2>
        <button type="button" className="icon-btn" aria-label="Close help" onClick={close}>
          ×
        </button>
      </div>
      <div className="tabs help-tabs" role="tablist">
        {TABS.map((t) => (
          <button
            key={t.id}
            type="button"
            role="tab"
            aria-selected={tab === t.id}
            className={tab === t.id ? "active" : ""}
            onClick={() => {
              setTab(t.id);
              if (t.id === "docs") setDoc(null);
            }}
          >
            {t.label}
          </button>
        ))}
      </div>
      <div className="help-body">
        {tab === "start" && (
          <>
            <p>
              CopperHound finds the ways an attacker could get from an ordinary account to the objects that control your whole Active
              Directory or Entra ID (<strong>Tier Zero</strong>), and what to fix to cut them off.
            </p>
            <Checklist topFinding={null} inHelp />
          </>
        )}
        {tab === "glossary" && <GlossaryList highlight={term} />}
        {tab === "docs" &&
          (doc ? (
            <>
              <div className="row gap">
                <button type="button" className="link-btn" onClick={() => setDoc(null)}>
                  ← All docs
                </button>
                <strong>{docTitle(doc.file)}</strong>
              </div>
              <DocView file={doc.file} anchor={doc.anchor} onOpen={follow} />
            </>
          ) : (
            <ul className="doc-list">
              {DOCS.filter((d) => hasDoc(d.file)).map((d) => (
                <li key={d.file}>
                  <button type="button" className="link-btn" onClick={() => setDoc({ file: d.file, anchor: null })}>
                    {d.title}
                  </button>
                  <span className="muted small-text"> {d.about}</span>
                </li>
              ))}
            </ul>
          ))}
        {tab === "shortcuts" && (
          <table className="data-table compact">
            <tbody>
              {SHORTCUTS.map(([k, what]) => (
                <tr key={k}>
                  <td>
                    <kbd>{k}</kbd>
                  </td>
                  <td>{what}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {tab === "about" && (
          <>
            <p>
              CopperHound {health?.version ? `v${health.version}` : ""}. The documents under Docs are the ones for this version, bundled with it,
              so they work without internet access.
            </p>
            <UpdateLine />
            <p className="muted small-text">
              Automation: the REST API is described under Docs → REST API, and{" "}
              <a href="/api/v1/openapi.json" target="_blank" rel="noreferrer noopener">
                /api/v1/openapi.json
              </a>{" "}
              is its OpenAPI description. Create a personal API token under Account &amp; API tokens.
            </p>
          </>
        )}
      </div>
    </aside>
  );
}

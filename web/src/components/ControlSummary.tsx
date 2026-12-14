// BloodHound-style summary counts in the details drawer: sessions, local admins,
// admin rights, members and inbound / outbound control. Counts that the node's
// edge counts already give are free; the rest are small CHQL count queries, run
// when the section is open. Clicking a count draws it (through the Queries tab,
// so the query is visible and can be edited).

import { useEffect, useState } from "react";
import { api } from "../api/client";
import type { NodeDetail } from "../api/types";
import { useCatalog } from "../state/CatalogContext";
import { requestQueryRun } from "../tabs/queries/runRequest";
import { Section } from "./Section";

/** A count, with the query that draws what it counts. */
interface Count {
  label: string;
  /** Known up front (from the edge counts) or fetched with `countQuery`. */
  value?: number;
  countQuery?: string;
  draw: string;
  title?: string;
}

interface Row {
  label: string;
  counts: Count[];
}

const MEMBER_KINDS = new Set(["MemberOf", "AZMemberOf"]);

/** Edge kind list for a CHQL relationship pattern. */
const kindList = (kinds: string[]) => kinds.map((k) => (/^[A-Za-z_][A-Za-z0-9_]*$/.test(k) ? k : `\`${k}\``)).join("|");

function rowsFor(d: NodeDetail, isTraversable: (k: string) => boolean): Row[] {
  const id = d.id;
  const out = d.edge_counts.out;
  const inn = d.edge_counts.in;
  const rows: Row[] = [];
  if (d.kind === "Computer") {
    rows.push({
      label: "Sessions",
      counts: [{ label: "", value: out.HasSession ?? 0, draw: `MATCH (c)-[r:HasSession]->(u) WHERE id(c) = ${id} RETURN c, r, u`, title: "Users with a session on this computer" }],
    });
    rows.push({
      label: "Local admins",
      counts: [
        { label: "direct", value: inn.AdminTo ?? 0, draw: `MATCH (a)-[r:AdminTo]->(c) WHERE id(c) = ${id} RETURN a, r, c` },
        {
          label: "via groups",
          countQuery: `MATCH (a)-[:MemberOf*1..]->(g)-[:AdminTo]->(c) WHERE id(c) = ${id} RETURN count(DISTINCT a)`,
          draw: `MATCH p = (a)-[:MemberOf*1..]->(g)-[:AdminTo]->(c) WHERE id(c) = ${id} RETURN p`,
          title: "Principals that are local admins through (nested) group membership",
        },
      ],
    });
  }
  if (d.kind === "User") {
    rows.push({
      label: "Admin rights",
      counts: [
        { label: "direct", value: out.AdminTo ?? 0, draw: `MATCH (u)-[r:AdminTo]->(c) WHERE id(u) = ${id} RETURN u, r, c` },
        {
          label: "via groups",
          countQuery: `MATCH (u)-[:MemberOf*1..]->(g)-[:AdminTo]->(c) WHERE id(u) = ${id} RETURN count(DISTINCT c)`,
          draw: `MATCH p = (u)-[:MemberOf*1..]->(g)-[:AdminTo]->(c) WHERE id(u) = ${id} RETURN p`,
          title: "Computers this user administers through (nested) group membership",
        },
      ],
    });
    rows.push({
      label: "Sessions",
      counts: [{ label: "", value: inn.HasSession ?? 0, draw: `MATCH (c)-[r:HasSession]->(u) WHERE id(u) = ${id} RETURN c, r, u`, title: "Computers this user has a session on" }],
    });
  }
  if (d.kind === "Group" || d.kind === "AZGroup") {
    const m = d.kind === "Group" ? "MemberOf" : "AZMemberOf";
    rows.push({
      label: "Members",
      counts: [
        { label: "direct", value: inn[m] ?? 0, draw: `MATCH (m)-[r:${m}]->(g) WHERE id(g) = ${id} RETURN m, r, g` },
        {
          label: "with nested",
          countQuery: `MATCH (m)-[:${m}*1..]->(g) WHERE id(g) = ${id} RETURN count(DISTINCT m)`,
          draw: `MATCH p = (m)-[:${m}*1..]->(g) WHERE id(g) = ${id} RETURN p`,
          title: "Direct and nested members",
        },
      ],
    });
  }
  // Control: attack edges, membership aside (being a member is not control of the group).
  const outKinds = Object.keys(out).filter((k) => isTraversable(k) && !MEMBER_KINDS.has(k));
  const inKinds = Object.keys(inn).filter((k) => isTraversable(k) && !MEMBER_KINDS.has(k));
  rows.push({
    label: "Outbound control",
    counts: [
      {
        label: "direct",
        ...(outKinds.length === 0 ? { value: 0 } : { countQuery: `MATCH (n)-[:${kindList(outKinds)}]->(m) WHERE id(n) = ${id} RETURN count(DISTINCT m)` }),
        draw: `MATCH (n)-[r:${kindList(outKinds.length ? outKinds : ["AdminTo"])}]->(m) WHERE id(n) = ${id} RETURN n, r, m`,
        title: "Objects this one controls through one attack edge",
      },
      {
        label: "reachable",
        countQuery: `MATCH (n)-[*1..]->(m) WHERE id(n) = ${id} AND id(m) <> ${id} RETURN count(DISTINCT m)`,
        draw: `MATCH p = (n)-[*1..]->(m) WHERE id(n) = ${id} RETURN p LIMIT 200`,
        title: "Objects reachable over any chain of attack edges (the drawing shows the first 200)",
      },
    ],
  });
  rows.push({
    label: "Inbound control",
    counts: [
      {
        label: "direct",
        ...(inKinds.length === 0 ? { value: 0 } : { countQuery: `MATCH (m)-[:${kindList(inKinds)}]->(n) WHERE id(n) = ${id} RETURN count(DISTINCT m)` }),
        draw: `MATCH (m)-[r:${kindList(inKinds.length ? inKinds : ["AdminTo"])}]->(n) WHERE id(n) = ${id} RETURN m, r, n`,
        title: "Objects that control this one through one attack edge",
      },
      {
        label: "can reach it",
        countQuery: `MATCH (m)-[*1..]->(n) WHERE id(n) = ${id} AND id(m) <> ${id} RETURN count(DISTINCT m)`,
        draw: `MATCH p = (m)-[*1..]->(n) WHERE id(n) = ${id} RETURN p LIMIT 200`,
        title: "Objects with any chain of attack edges to this one (the drawing shows the first 200)",
      },
    ],
  });
  return rows;
}

/** Counts fetched for the open section, by query; null = failed or timed out. */
type Fetched = Record<string, number | null>;

export function ControlSummary({ detail, open, onToggle }: { detail: NodeDetail; open: boolean; onToggle: () => void }) {
  const { isTraversable } = useCatalog();
  const rows = rowsFor(detail, isTraversable);
  const [fetched, setFetched] = useState<{ id: number; counts: Fetched }>({ id: detail.id, counts: {} });
  const queries = rows.flatMap((r) => r.counts.flatMap((c) => (c.countQuery ? [c.countQuery] : [])));
  const key = queries.join("\n");

  useEffect(() => {
    setFetched({ id: detail.id, counts: {} });
    if (!open) return;
    let live = true;
    for (const q of key.split("\n").filter(Boolean)) {
      api.query({ query: q, limit: 1, timeout_ms: 8000 }).then(
        (r) => {
          const v = Number(r.rows?.[0]?.[0]);
          if (live) setFetched((f) => (f.id === detail.id ? { ...f, counts: { ...f.counts, [q]: Number.isFinite(v) ? v : null } } : f));
        },
        () => live && setFetched((f) => (f.id === detail.id ? { ...f, counts: { ...f.counts, [q]: null } } : f)),
      );
    }
    return () => {
      live = false;
    };
  }, [detail.id, key, open]);

  const valueOf = (c: Count): number | null | undefined => {
    if (c.value !== undefined) return c.value;
    if (!c.countQuery || fetched.id !== detail.id) return undefined;
    return fetched.counts[c.countQuery];
  };

  return (
    <Section title="Access and control" open={open} onToggle={onToggle}>
      <dl className="control-summary">
        {rows.map((r) => (
          <div key={r.label} className="control-row">
            <dt>{r.label}</dt>
            <dd>
              {r.counts.map((c, i) => {
                const v = valueOf(c);
                return (
                  <span key={c.label || i} className="control-count">
                    {i > 0 && <span className="muted"> · </span>}
                    {c.label && <span className="muted">{c.label} </span>}
                    {v === undefined ? (
                      <span className="muted" aria-label="loading">
                        …
                      </span>
                    ) : v === null ? (
                      <span className="muted" title="Could not count (timed out or failed)">
                        –
                      </span>
                    ) : v === 0 ? (
                      <span className="num muted">0</span>
                    ) : (
                      <button
                        type="button"
                        className="link-btn num"
                        title={`${c.title ?? `${r.label}${c.label ? `, ${c.label}` : ""}`}. Click to draw.`}
                        onClick={() => requestQueryRun(c.draw, `${detail.name}: ${r.label.toLowerCase()}${c.label ? ` (${c.label})` : ""}`)}
                      >
                        {v.toLocaleString()}
                      </button>
                    )}
                  </span>
                );
              })}
            </dd>
          </div>
        ))}
      </dl>
    </Section>
  );
}

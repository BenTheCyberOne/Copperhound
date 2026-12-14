import { useCallback, useRef, useState } from "react";
import { ApiError, api, errorMessage } from "../../api/client";
import type { CompareNode, GraphResult, HistoryGraph, QueryCompare } from "../../api/types";
import { readLocal, writeLocal } from "../../hooks/localStore";
import { useSettings } from "../../settings/SettingsContext";
import { useApp } from "../../state/AppContext";
import { startActivity } from "../../graph/canvasUi";
import { ownLimitReached } from "../../util/queryLimit";

/** Above this many paths, a query result is listed as a table too. */
const MANY_PATHS = 100;

const RECENT_KEY = "copperhound.recentQueries";
const RECENT_MAX = 20;

export interface RecentQuery {
  query: string;
  name?: string;
  at: string;
}

export type QueryFailure =
  | { kind: "syntax" | "semantic"; message: string; position: number | null }
  | { kind: "timeout" | "cancelled" | "other"; message: string };

function loadRecent(): RecentQuery[] {
  const raw = readLocal<unknown>(RECENT_KEY, []);
  if (!Array.isArray(raw)) return [];
  return raw.filter(
    (r): r is RecentQuery => !!r && typeof r === "object" && typeof (r as RecentQuery).query === "string",
  );
}

/** "12 Nov 2026, 09:15" for a kept graph. */
export function graphLabel(g: HistoryGraph): string {
  if (!g.created_at) return g.snapshot_id;
  return new Date(g.created_at).toLocaleString(undefined, { day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" });
}

/** A past graph to run against: its snapshot id and how to name it. */
export interface PastGraph {
  id: string;
  label: string;
}

/**
 * Past-graph results go to the table only: their node ids belong to that graph,
 * so the canvas (and clicks that fetch details) would show the wrong objects.
 */
function pastTable(res: GraphResult): { columns: string[]; rows: unknown[][] } {
  if (res.columns && res.rows) return { columns: res.columns, rows: res.rows };
  if (res.edges.length > 0) {
    const name = new Map(res.nodes.map((n) => [n.id, n.name]));
    return { columns: ["source", "relationship", "target"], rows: res.edges.map((e) => [name.get(e.src) ?? e.src, e.kind, name.get(e.dst) ?? e.dst]) };
  }
  return { columns: ["name", "kind", "objectid"], rows: res.nodes.map((n) => [n.name, n.kind, n.objectid]) };
}

const nodeCells = (n: CompareNode) => [n.name, n.kind, n.objectid];

/** A comparison as one table with a leading "change" column. */
export function compareTable(c: QueryCompare): { columns: string[]; rows: unknown[][] } {
  if (c.columns && c.rows) {
    return {
      columns: ["change", ...c.columns],
      rows: [...c.rows.added.map((r) => ["added", ...r]), ...c.rows.removed.map((r) => ["removed", ...r])],
    };
  }
  if (c.edges.before + c.edges.after > 0) {
    const cells = (e: QueryCompare["edges"]["added"][number]) => [e.src.name, e.kind, e.dst.name];
    return {
      columns: ["change", "source", "relationship", "target"],
      rows: [...c.edges.added.map((e) => ["added", ...cells(e)]), ...c.edges.removed.map((e) => ["removed", ...cells(e)])],
    };
  }
  return {
    columns: ["change", "name", "kind", "objectid"],
    rows: [...c.nodes.added.map((n) => ["added", ...nodeCells(n)]), ...c.nodes.removed.map((n) => ["removed", ...nodeCells(n)])],
  };
}

/** Counts behind {@link compareTable}. */
function compareCounts(c: QueryCompare): { added: number; removed: number; before: number; after: number; listed: number; what: string } {
  const side = c.columns && c.rows ? c.rows : c.edges.before + c.edges.after > 0 ? c.edges : c.nodes;
  const what = c.columns && c.rows ? "rows" : c.edges.before + c.edges.after > 0 ? "relationships" : "objects";
  return { added: side.added_count, removed: side.removed_count, before: side.before, after: side.after, listed: side.added.length + side.removed.length, what };
}

/** Client-chosen id for DELETE /query/{id}; crypto.randomUUID needs a secure context, so avoid it. */
const newQueryId = () => `q-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`;

/** Runs CHQL with timeout + cancel support and routes results to the canvas / table. */
export function useQueryRunner() {
  const { loadResult, setTable, track, store, select, addToCanvas, notify } = useApp();
  const { settings } = useSettings();
  const [running, setRunning] = useState(false);
  const [failure, setFailure] = useState<QueryFailure | null>(null);
  const [summary, setSummary] = useState<string | null>(null);
  const [result, setResult] = useState<GraphResult | null>(null);
  const [recent, setRecent] = useState<RecentQuery[]>(loadRecent);
  const currentId = useRef<string | null>(null);

  const remember = useCallback((query: string, name?: string) => {
    setRecent((r) => {
      const next = [{ query, name, at: new Date().toISOString() }, ...r.filter((x) => x.query !== query)].slice(0, RECENT_MAX);
      writeLocal(RECENT_KEY, next);
      return next;
    });
  }, []);

  const clearRecent = useCallback(() => {
    setRecent([]);
    writeLocal(RECENT_KEY, []);
  }, []);

  const run = useCallback(
    async (query: string, opts: { title?: string; limit: number; past?: PastGraph | null }) => {
      const q = query.trim();
      if (!q || currentId.current) return;
      const queryId = newQueryId();
      currentId.current = queryId;
      setRunning(true);
      setFailure(null);
      setSummary(null);
      setResult(null);
      // A new query replaces the previous table, also when it returns a graph or fails.
      setTable(null);
      remember(q, opts.title);
      // The canvas shows that a query runs, with a Cancel button.
      const endActivity = startActivity(opts.title ? `Running “${opts.title}”…` : "Running query…", () => {
        api.cancelQuery(queryId).catch((e: unknown) => setFailure({ kind: "other", message: `Cancel failed: ${errorMessage(e)}` }));
      });
      try {
        const res = await track(
          api.query({
            query: q,
            limit: opts.limit,
            query_id: queryId,
            ...(opts.past ? { snapshot: opts.past.id } : {}),
            ...(settings.queryTimeoutMs > 0 ? { timeout_ms: settings.queryTimeoutMs } : {}),
          }),
        );
        const parts: string[] = [];
        if (opts.past) {
          const t = pastTable(res);
          setTable({ title: `${opts.title ?? q} · ${opts.past.label}`, columns: t.columns, rows: t.rows, truncated: res.truncated });
          parts.push(`${t.rows.length} ${res.columns ? "rows" : res.edges.length > 0 ? "relationships" : "objects"} in ${opts.past.label}`);
          setSummary(`${parts.join(" · ")} · ${res.elapsed_ms.toFixed(1)} ms${res.truncated ? " · truncated" : ""}`);
          return;
        }
        if (res.columns && res.rows) {
          const own = ownLimitReached(res);
          setTable({ title: opts.title ?? q, columns: res.columns, rows: res.rows, truncated: res.truncated && own === null, ...(own !== null ? { limit: own } : {}) });
          parts.push(`${res.rows.length} rows`);
        }
        if (res.nodes.length === 0 && res.columns && store.graph.order > 0) {
          // A table-only answer: an older, unrelated drawing should not sit above it unnoticed.
          if (addToCanvas) {
            notify("This query returned a table only; the canvas still shows earlier results.");
          } else {
            store.clear();
            select(null);
          }
        }
        if (res.nodes.length > 0) {
          const isPath = (res.paths?.length ?? 0) > 0;
          loadResult(res, { path: isPath });
          parts.push(`${res.nodes.length} nodes`, `${res.edges.length} edges`);
          if (isPath) parts.push(`${res.paths!.length} paths`);
          if (!isPath && res.edges.length === 0 && res.nodes.length > 20 && !(res.columns && res.rows)) {
            // Many objects and no relationships (a member list) read better as a table.
            const rows = res.nodes.map((n) => [n.name, n.kind, n.enabled, n.tier0, n.objectid]);
            setTable({ title: opts.title ?? q, columns: ["name", "kind", "enabled", "tier0", "objectid"], rows, truncated: res.truncated });
          }
          if (isPath && res.paths!.length > MANY_PATHS && !(res.columns && res.rows)) {
            // Hundreds of paths do not read as a drawing: list them as a table too.
            const name = new Map(res.nodes.map((n) => [n.id, n.name]));
            const rows = res.paths!.map((p) => [name.get(p[0]!) ?? String(p[0]), p.length - 1, name.get(p[p.length - 1]!) ?? String(p[p.length - 1])]);
            setTable({ title: `${opts.title ?? q} · paths`, columns: ["start", "hops", "end"], rows, truncated: res.truncated });
            notify(`${res.paths!.length} paths: listed in the table below as well, since a drawing that size is hard to read.`);
          }
        }
        if (parts.length === 0) {
          parts.push("no results");
          // The canvas keeps its empty-state text: say so where the user is looking.
          notify(res.notices?.length ? `No results. ${res.notices.join(" ")}` : "The query returned no results.", res.notices?.length ? "warn" : "info");
        } else if (res.notices?.length) {
          notify(res.notices.join(" "), "warn");
        }
        const limit = ownLimitReached(res);
        setSummary(`${parts.join(" · ")} · ${res.elapsed_ms.toFixed(1)} ms${limit !== null ? ` · LIMIT ${limit} reached` : res.truncated ? " · truncated" : ""}`);
        setResult(res);
      } catch (e) {
        if (e instanceof ApiError && (e.code === "timeout" || e.status === 408)) {
          setFailure({ kind: "timeout", message: e.message });
        } else if (e instanceof ApiError && (e.code === "cancelled" || e.status === 409)) {
          setFailure({ kind: "cancelled", message: e.message });
        } else if (e instanceof ApiError && e.status === 400) {
          setFailure({ kind: e.code === "semantic" ? "semantic" : "syntax", message: e.message, position: e.position });
        } else {
          setFailure({ kind: "other", message: errorMessage(e) });
        }
      } finally {
        endActivity();
        currentId.current = null;
        setRunning(false);
      }
    },
    [addToCanvas, loadResult, notify, remember, select, setTable, settings.queryTimeoutMs, store, track],
  );

  const compare = useCallback(
    async (query: string, past: PastGraph) => {
      const q = query.trim();
      if (!q || currentId.current) return;
      currentId.current = "compare";
      setRunning(true);
      setFailure(null);
      setSummary(null);
      setResult(null);
      remember(q);
      const endActivity = startActivity(`Comparing with ${past.label}…`);
      try {
        const c = await track(
          api.compareQuery({ query: q, snapshot: past.id, ...(settings.queryTimeoutMs > 0 ? { timeout_ms: settings.queryTimeoutMs } : {}) }),
        );
        const t = compareTable(c);
        const n = compareCounts(c);
        setTable({ title: `${q} · ${past.label} → now`, columns: t.columns, rows: t.rows, truncated: c.truncated || n.listed < n.added + n.removed });
        setSummary(
          `Since ${past.label}: ${n.added} ${n.what} added, ${n.removed} removed (${n.before} then, ${n.after} now)` +
            (c.truncated ? " · incomplete: a side hit the row limit" : ""),
        );
      } catch (e) {
        if (e instanceof ApiError && e.status === 400) {
          setFailure({ kind: e.code === "semantic" ? "semantic" : "syntax", message: e.message, position: e.position });
        } else if (e instanceof ApiError && (e.code === "timeout" || e.status === 408)) {
          setFailure({ kind: "timeout", message: e.message });
        } else {
          setFailure({ kind: "other", message: errorMessage(e) });
        }
      } finally {
        endActivity();
        currentId.current = null;
        setRunning(false);
      }
    },
    [remember, setTable, settings.queryTimeoutMs, track],
  );

  const cancel = useCallback(async () => {
    const id = currentId.current;
    // A comparison has no query id to cancel; it ends with its timeout.
    if (!id || id === "compare") return;
    try {
      await api.cancelQuery(id);
    } catch (e) {
      setFailure({ kind: "other", message: `Cancel failed: ${errorMessage(e)}` });
    }
  }, []);

  return { run, compare, cancel, running, failure, clearFailure: () => setFailure(null), summary, result, recent, clearRecent };
}

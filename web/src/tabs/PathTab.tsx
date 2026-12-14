import { useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import { ApiError, api, errorMessage } from "../api/client";
import type { CostProfile, GraphResult, Hop, Node } from "../api/types";
import { CategoryChecklist } from "../components/CategoryChecklist";
import { EdgeHelpView, EdgeKindToggle } from "../components/EdgeHelp";
import { NodePicker } from "../components/NodePicker";
import { PathHops } from "../components/PathHops";
import { PathStory } from "../components/PathStory";
import { startActivity } from "../graph/canvasUi";
import { allHops, downloadPathCsv } from "../graph/hops";
import { openHelp } from "../help/events";
import { useSettings } from "../settings/SettingsContext";
import { useApp } from "../state/AppContext";
import { useCatalog } from "../state/CatalogContext";
import { GLOSSARY } from "../util/glossary";
import { chqlString } from "./queries/runRequest";

/** Phones: the hop list is shown full width first, the graph on request. */
const NARROW = "(max-width: 700px)";

/** CHQL for paths from every owned object (the API's path search takes one start). */
function ownedPathQuery(to: Node | null, mode: "hops" | CostProfile, all: boolean): string {
  const fn = mode === "effort" ? "cheapestPath" : mode === "stealth" ? "stealthiestPath" : all ? "allShortestPaths" : "shortestPath";
  const target = to ? `(t {objectid:${chqlString(to.objectid)}})` : "(t {tier0:true})";
  return `MATCH p = ${fn}((o {owned:true})-[*1..]->${target}) RETURN p`;
}

/** Most paths listed one by one from an "all shortest paths" result. */
const ENUM_MAX = 1000;

/**
 * Every shortest path in an "all shortest paths" result (the union of those paths
 * as one subgraph): each walk of exactly `length` hops from the start to an end
 * node is one of them. Returns the paths and whether the list was capped.
 */
function enumeratePaths(res: GraphResult, toTier0: boolean): { paths: Hop[][]; capped: boolean } | null {
  const first = res.paths?.[0];
  const length = res.all_paths?.length;
  if (!first || first.length < 2 || !length) return null;
  const start = first[0]!;
  const end = first[first.length - 1]!;
  const tier0 = new Set(res.nodes.filter((n) => n.tier0).map((n) => n.id));
  const isEnd = (id: number) => (toTier0 ? tier0.has(id) : id === end);
  const out = new Map<number, Hop[]>();
  for (const e of [...res.edges].sort((a, b) => a.kind.localeCompare(b.kind))) {
    const l = out.get(e.src);
    if (l) l.push(e);
    else out.set(e.src, [e]);
  }
  const paths: Hop[][] = [];
  let capped = false;
  const walk = (at: number, hops: Hop[]) => {
    if (capped) return;
    if (hops.length === length) {
      if (isEnd(at)) {
        if (paths.length >= ENUM_MAX) capped = true;
        else paths.push([...hops]);
      }
      return;
    }
    for (const e of out.get(at) ?? []) {
      hops.push(e);
      walk(e.dst, hops);
      hops.pop();
    }
  };
  walk(start, []);
  return paths.length > 0 ? { paths, capped } : null;
}

/** Client-chosen id so a running owned-paths query can be cancelled. */
const newQueryId = () => `p-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`;

/** Name without its "@DOMAIN" / ".domain" part. */
const baseName = (n: Node) => {
  const at = n.name.lastIndexOf("@");
  const dot = n.name.indexOf(".");
  return at > 0 ? n.name.slice(0, at) : dot > 0 ? n.name.slice(0, dot) : n.name;
};

/** Objects among `ends` that share their name with an object of another domain or tenant. */
async function namesakes(ends: Node[]): Promise<Node[]> {
  const out: Node[] = [];
  for (const n of ends) {
    const base = baseName(n);
    if (base.length < 2 || base === n.name) continue;
    const hits = await api.search(base, 20, n.kind).catch(() => []);
    if (hits.some((h) => h.id !== n.id && baseName(h).toLowerCase() === base.toLowerCase())) out.push(n);
  }
  return out;
}

export function PathTab() {
  const { pathFrom, pathTo, setPathFrom, setPathTo, loadResult, track, pathRequest, store } = useApp();
  const { edgeKinds } = useCatalog();
  const { settings } = useSettings();
  /** Start from every owned object instead of one. */
  const [fromOwned, setFromOwned] = useState(false);
  /** Which path of a multi-path result the hop list shows (and the canvas highlights). */
  const [pathIndex, setPathIndex] = useState(0);
  /** Edge kind whose help is shown under the exclusion list. */
  const [lookup, setLookup] = useState("");
  /** Phone: the hop list covers the screen until "Show graph". */
  const [hopsFirst, setHopsFirst] = useState(false);
  /** Whether the shown result was a search to any Tier Zero object. */
  const resultToTier0 = useRef(false);
  /** Bumped to drop the result of a search the user cancelled. */
  const searchSeq = useRef(0);
  const [toTier0, setToTier0] = useState(false);
  const [allEdges, setAllEdges] = useState(false);
  const [allPaths, setAllPaths] = useState(false);
  const [network, setNetwork] = useState(false);
  const [mode, setMode] = useState<"hops" | CostProfile>("hops");
  /** Ignore sessions older than this many days ("" = every session). */
  const [sessionDays, setSessionDays] = useState("");
  const [hasConduits, setHasConduits] = useState(false);
  useEffect(() => {
    api.network().then(
      (s) => setHasConduits(s.conduits !== null),
      () => setHasConduits(false),
    );
  }, []);
  const useNetwork = network && hasConduits && mode === "hops";
  const [exclude, setExclude] = useState<Set<string>>(new Set());
  const [result, setResult] = useState<GraphResult | null>(null);
  const [status, setStatus] = useState<{ text: string; error: boolean; hint?: string } | null>(null);
  const [running, setRunning] = useState(false);

  const items = useMemo(
    () =>
      edgeKinds
        .filter((k) => allEdges || k.traversable)
        .map((k) => ({ name: k.name, category: k.category, count: k.count, muted: !k.traversable })),
    [edgeKinds, allEdges],
  );

  const canRun = (fromOwned || pathFrom !== null) && (toTier0 || pathTo !== null) && !running;

  /** A result arrived: draw it, show its hops (phones: the hop list first). */
  const show = (res: GraphResult, tier0: boolean) => {
    resultToTier0.current = tier0;
    setResult(res);
    setPathIndex(0);
    loadResult(res, { path: true });
    if (window.matchMedia(NARROW).matches) setHopsFirst(true);
  };

  const searchOwned = async (to: Node | null, tier0: boolean, m: "hops" | CostProfile) => {
    const seq = ++searchSeq.current;
    const queryId = newQueryId();
    setRunning(true);
    setStatus(null);
    const end = startActivity("Finding paths from owned objects…", () => {
      searchSeq.current++;
      void api.cancelQuery(queryId).catch(() => undefined);
      setRunning(false);
      setStatus({ text: "Search cancelled.", error: false });
      end();
    });
    try {
      const res = await track(
        api.query({ query: ownedPathQuery(tier0 ? null : to, m, allPaths && m === "hops"), limit: settings.queryLimit, query_id: queryId }),
      );
      if (seq !== searchSeq.current) return;
      const n = allHops(res).length;
      if (n === 0) {
        setResult(null);
        const owned = await api.query({ query: "MATCH (o {owned:true}) RETURN count(o)", limit: 1 }).catch(() => null);
        const count = Number(owned?.rows?.[0]?.[0] ?? NaN);
        setStatus({
          text: count === 0 ? "No objects are marked owned." : "No path from an owned object.",
          error: false,
          hint: count === 0 ? "Mark an object owned from its details or its right-click menu." : undefined,
        });
        return;
      }
      setStatus({ text: `${n} path${n === 1 ? "" : "s"} from owned objects${res.truncated ? " (capped)" : ""} · ${res.elapsed_ms.toFixed(1)} ms`, error: false });
      show(res, tier0);
    } catch (err) {
      if (seq !== searchSeq.current) return;
      setResult(null);
      setStatus({ text: errorMessage(err), error: true });
    } finally {
      if (seq === searchSeq.current) {
        setRunning(false);
        end();
      }
    }
  };

  const search = async (from: Node, to: Node | null, tier0: boolean, m: "hops" | CostProfile) => {
    const net = network && hasConduits && m === "hops";
    const seq = ++searchSeq.current;
    setRunning(true);
    setStatus(null);
    // Cancel aborts the request and drops whatever arrives.
    const controller = new AbortController();
    const end = startActivity(`Finding path from ${from.name || from.objectid}…`, () => {
      searchSeq.current++;
      controller.abort();
      setRunning(false);
      setStatus({ text: "Search cancelled.", error: false });
      end();
    });
    try {
      // Object ids survive graph rebuilds; numeric ids do not.
      const res = await track(
        api.path({
          from: from.objectid,
          ...(tier0 || !to ? {} : { to: to.objectid }),
          to_tier0: tier0,
          exclude: [...exclude],
          all_edges: allEdges,
          all: allPaths && !net && m === "hops",
          ...(net ? { network: true } : {}),
          ...(m !== "hops" ? { cost: m } : {}),
          ...(Number(sessionDays) > 0 ? { session_max_age_days: Math.round(Number(sessionDays)) } : {}),
        }, controller.signal),
      );
      if (seq !== searchSeq.current) return;
      const hops = allHops(res)[0] ?? [];
      if (hops.length === 0) {
        setResult(null);
        const text = net ? "No path the network conduits allow." : "No path found.";
        setStatus({ text, error: false });
        // Same-named objects in other domains are the usual reason for a surprising "no path".
        const same = await namesakes(tier0 || !to ? [from] : [from, to]);
        const hint =
          same.length > 0
            ? `Check you picked the right object: ${same.map((n) => n.name).join(" and ")} share${same.length === 1 ? "s" : ""} ${same.length === 1 ? "its" : "their"} name with objects in other domains.`
            : exclude.size > 0 || Number(sessionDays) > 0 || net
              ? "Excluded edge kinds, the session age or the network filter may hide the path; try without them."
              : "Only attack (traversable) relationships count. Try the other direction, or “Any Tier Zero object” as the target.";
        setStatus({ text, error: false, hint });
        return;
      }
      const many = res.all_paths;
      const zones = res.zones?.filter((z): z is string => z !== null) ?? [];
      const route = zones.filter((z, i) => i === 0 || z !== zones[i - 1]);
      const extra = res.cost
        ? ` · ${res.cost.profile} cost ${res.cost.total}`
        : many
          ? ` · all shortest paths: ${many.nodes} objects, ${many.edges} relationships${many.truncated ? " (capped)" : ""}`
          : res.network
            ? ` · network-feasible${route.length > 0 ? `: ${route.join(" → ")}` : ""}`
            : "";
      // A Tier Zero start still gets a path to another Tier Zero object; say so.
      const already = tier0 && from.tier0 ? `${from.name || from.objectid} is already Tier Zero · ` : "";
      setStatus({ text: `${already}${hops.length} hop${hops.length === 1 ? "" : "s"}${extra} · ${res.elapsed_ms.toFixed(1)} ms`, error: false });
      show(res, tier0);
    } catch (err) {
      // A cancelled search is not a failure: Cancel already said so.
      if (seq !== searchSeq.current || (err instanceof ApiError && err.code === "cancelled")) return;
      setResult(null);
      setStatus({ text: errorMessage(err), error: true });
    } finally {
      if (seq === searchSeq.current) {
        setRunning(false);
        end();
      }
    }
  };

  const run = (e?: FormEvent) => {
    e?.preventDefault();
    if (!toTier0 && !pathTo) return;
    if (fromOwned) void searchOwned(pathTo, toTier0, mode);
    else if (pathFrom) void search(pathFrom, pathTo, toTier0, mode);
  };

  // Every path of the result; the hop list shows one at a time.
  const listed = useMemo(() => {
    if (!result) return { paths: [] as Hop[][], capped: false };
    return (result.all_paths ? enumeratePaths(result, resultToTier0.current) : null) ?? { paths: allHops(result), capped: false };
  }, [result]);
  const paths = listed.paths;
  const index = Math.min(pathIndex, Math.max(0, paths.length - 1));
  const hops = paths[index] ?? [];
  /** Highlight one path of a multi-path result on the canvas (null: all of them). */
  const highlightPath = (i: number | null) => {
    if (!result) return;
    if (i === null) {
      store.setHighlight(result.nodes.map((n) => n.id), result.edges);
      return;
    }
    const p = paths[i] ?? [];
    store.setHighlight([...new Set(p.flatMap((h) => [h.src, h.dst]))], p);
  };
  const step = (delta: number) => {
    const next = (index + delta + paths.length) % paths.length;
    setPathIndex(next);
    highlightPath(next);
  };

  // A search handed over by another panel (e.g. Cheapest routes to Tier Zero).
  const handled = useRef(0);
  useEffect(() => {
    if (!pathRequest || pathRequest.nonce === handled.current) return;
    handled.current = pathRequest.nonce;
    setFromOwned(false);
    setPathFrom(pathRequest.from);
    setPathTo(pathRequest.to ?? null);
    setToTier0(!pathRequest.to);
    setMode(pathRequest.mode);
    void search(pathRequest.from, pathRequest.to ?? null, !pathRequest.to, pathRequest.mode);
    // eslint-disable-next-line react-hooks/exhaustive-deps -- runs once per request
  }, [pathRequest]);

  const hopView = result && hops.length > 0 && (
    <>
      {paths.length > 1 && (
        <div className="path-stepper" role="group" aria-label="Paths">
          <button type="button" className="small tb-icon" onClick={() => step(-1)} aria-label="Previous path">
            ◀
          </button>
          <span>
            Showing path <strong>{index + 1}</strong> of {paths.length.toLocaleString()}
            {listed.capped ? "+" : ""}
          </span>
          <button type="button" className="small tb-icon" onClick={() => step(1)} aria-label="Next path">
            ▶
          </button>
          <button type="button" className="link-btn small-text" onClick={() => highlightPath(null)} title="Highlight every path on the canvas">
            highlight all
          </button>
        </div>
      )}
      <PathStory hops={hops} nodes={result.nodes} />
      <PathHops hops={hops} nodes={result.nodes} costs={index === 0 ? result.cost?.hop_costs : undefined} />
    </>
  );

  return (
    <form className="tab-body" onSubmit={run}>
      <div className="field-label">From</div>
      <label className="toggle" title="Start from every object marked owned">
        <input type="checkbox" checked={fromOwned} onChange={(e) => setFromOwned(e.target.checked)} />
        All owned objects
      </label>
      {!fromOwned && <NodePicker label="Path start" value={pathFrom} onSelect={setPathFrom} onClear={() => setPathFrom(null)} />}

      <div className="field-label">To</div>
      <label className="toggle" title={GLOSSARY.tier0}>
        <input type="checkbox" checked={toTier0} onChange={(e) => setToTier0(e.target.checked)} />
        Any Tier Zero object
      </label>
      {!toTier0 && <NodePicker label="Path end" value={pathTo} onSelect={setPathTo} onClear={() => setPathTo(null)} />}
      <div className="field-label">Optimise for</div>
      <div className="seg" role="radiogroup" aria-label="Optimise for">
        {(
          [
            ["hops", "Fewest hops", "The shortest path by number of steps"],
            ["effort", "Least effort", "The path that needs the least work: credential theft, cracking and coercion cost more"],
            ["stealth", "Stealthiest", "The path least likely to be noticed: DCSync, password resets and group membership changes cost more"],
          ] as const
        ).map(([v, label, title]) => (
          <button key={v} type="button" role="radio" aria-checked={mode === v} className={mode === v ? "on" : ""} title={title} onClick={() => setMode(v)}>
            {label}
          </button>
        ))}
      </div>
      {mode === "hops" && (
        <label className="toggle" title="Draw every path of the shortest length, not just one">
          <input type="checkbox" checked={allPaths && !useNetwork} disabled={useNetwork} onChange={(e) => setAllPaths(e.target.checked)} />
          All shortest paths
        </label>
      )}
      {hasConduits && mode === "hops" && !fromOwned && (
        <label className="toggle" title="Follow only paths the network conduits allow (Admin → Server → Network conduits)">
          <input type="checkbox" checked={network} onChange={(e) => setNetwork(e.target.checked)} />
          Only paths the network allows
        </label>
      )}

      {!fromOwned && (
        <label className="toggle session-age" title="Sessions are dated from logon data and collection times; undated sessions always count">
          Sessions seen in the last
          <input
            type="number"
            min={1}
            max={3650}
            placeholder="all"
            value={sessionDays}
            onChange={(e) => setSessionDays(e.target.value)}
            aria-label="Only sessions seen in the last N days"
          />
          days
        </label>
      )}

      {fromOwned ? (
        <p className="muted small-text">From all owned objects, every attack edge kind counts: exclusions and the session age do not apply.</p>
      ) : (
        <details className="kind-filter">
          <summary>
            Excluded edge kinds {exclude.size > 0 && <span className="tag">{exclude.size}</span>}
          </summary>
          <label className="toggle" title={GLOSSARY.traversable}>
            <input type="checkbox" checked={allEdges} onChange={(e) => setAllEdges(e.target.checked)} />
            Include non-traversable edge kinds
          </label>
          <CategoryChecklist label="Edge kinds to exclude" items={items} checked={exclude} onChange={setExclude} filterable open={false} />
          {exclude.size > 0 && (
            <div className="excluded-help">
              <span className="muted small-text">Excluded:</span>
              {[...exclude].sort().map((k) => (
                <span key={k} className="excluded-kind">
                  <EdgeKindToggle kind={k} />
                </span>
              ))}
            </div>
          )}
          <div className="row gap wrap edge-lookup">
            <select value={lookup} onChange={(e) => setLookup(e.target.value)} aria-label="What does an edge kind mean?">
              <option value="">What does an edge kind mean?</option>
              {[...items].sort((a, b) => a.name.localeCompare(b.name)).map((i) => (
                <option key={i.name} value={i.name}>
                  {i.name}
                </option>
              ))}
            </select>
            <button type="button" className="link-btn small-text" onClick={() => openHelp({ doc: "EDGES.md" })}>
              All edge kinds
            </button>
          </div>
          {lookup && (
            <div className="edge-lookup-help">
              <EdgeHelpView kind={lookup} compact />
              <button type="button" className="link-btn small-text" onClick={() => setLookup("")}>
                close
              </button>
            </div>
          )}
        </details>
      )}

      <div className="row gap">
        <button type="submit" className="primary" disabled={!canRun}>
          {running ? "Searching…" : mode === "hops" ? (fromOwned ? "Find shortest paths" : "Find shortest path") : fromOwned ? "Find cheapest paths" : "Find cheapest path"}
        </button>
        <button
          type="button"
          onClick={() => {
            const f = pathFrom;
            setPathFrom(pathTo);
            setPathTo(f);
          }}
          disabled={toTier0 || fromOwned || (!pathFrom && !pathTo)}
          title="Swap start and end"
        >
          Swap
        </button>
      </div>

      {status && <p className={status.error ? "error" : "muted"}>{status.text}</p>}
      {status?.hint && <p className="small-text path-hint">{status.hint}</p>}
      {hopView && (
        <button type="button" className="small phone-only path-show-hops" onClick={() => setHopsFirst(true)}>
          Show hop list
        </button>
      )}
      {hopView}
      {result && hops.length > 0 && (
        <button type="button" className="small path-export" onClick={() => downloadPathCsv(paths, result.nodes)} title="One row per step: path, step, source, edge, target">
          Export hops (CSV)
        </button>
      )}

      {hopsFirst && hopView && (
        <div className="path-phone" role="dialog" aria-label="Path hops">
          <div className="path-phone-head">
            <strong>{status?.text ?? "Path"}</strong>
            <button type="button" className="small primary" onClick={() => setHopsFirst(false)}>
              Show graph
            </button>
          </div>
          <div className="path-phone-body">{hopView}</div>
        </div>
      )}
    </form>
  );
}

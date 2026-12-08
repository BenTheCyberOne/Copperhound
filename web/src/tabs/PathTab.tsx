import { useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import { api, errorMessage } from "../api/client";
import type { CostProfile, GraphResult, Node } from "../api/types";
import { CategoryChecklist } from "../components/CategoryChecklist";
import { NodePicker } from "../components/NodePicker";
import { hopsOf, PathHops } from "../components/PathHops";
import { allHops, downloadPathCsv } from "../graph/hops";
import { useApp } from "../state/AppContext";
import { useCatalog } from "../state/CatalogContext";
import { GLOSSARY } from "../util/glossary";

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
  const { pathFrom, pathTo, setPathFrom, setPathTo, loadResult, track, pathRequest } = useApp();
  const { edgeKinds } = useCatalog();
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

  const canRun = pathFrom !== null && (toTier0 || pathTo !== null) && !running;

  const search = async (from: Node, to: Node | null, tier0: boolean, m: "hops" | CostProfile) => {
    const net = network && hasConduits && m === "hops";
    setRunning(true);
    setStatus(null);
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
        }),
      );
      const hops = hopsOf(res);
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
      setResult(res);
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
      loadResult(res, { path: true });
    } catch (err) {
      setResult(null);
      setStatus({ text: errorMessage(err), error: true });
    } finally {
      setRunning(false);
    }
  };

  const run = (e?: FormEvent) => {
    e?.preventDefault();
    if (!pathFrom || (!toTier0 && !pathTo)) return;
    void search(pathFrom, pathTo, toTier0, mode);
  };

  // A search handed over by another panel (e.g. Cheapest routes to Tier Zero).
  const handled = useRef(0);
  useEffect(() => {
    if (!pathRequest || pathRequest.nonce === handled.current) return;
    handled.current = pathRequest.nonce;
    setPathFrom(pathRequest.from);
    setPathTo(pathRequest.to ?? null);
    setToTier0(!pathRequest.to);
    setMode(pathRequest.mode);
    void search(pathRequest.from, pathRequest.to ?? null, !pathRequest.to, pathRequest.mode);
    // eslint-disable-next-line react-hooks/exhaustive-deps -- runs once per request
  }, [pathRequest]);

  return (
    <form className="tab-body" onSubmit={run}>
      <div className="field-label">From</div>
      <NodePicker label="Path start" value={pathFrom} onSelect={setPathFrom} onClear={() => setPathFrom(null)} />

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
      {hasConduits && mode === "hops" && (
        <label className="toggle" title="Follow only paths the network conduits allow (Admin → Server → Network conduits)">
          <input type="checkbox" checked={network} onChange={(e) => setNetwork(e.target.checked)} />
          Only paths the network allows
        </label>
      )}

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

      <details className="kind-filter">
        <summary>
          Excluded edge kinds {exclude.size > 0 && <span className="tag">{exclude.size}</span>}
        </summary>
        <label className="toggle" title={GLOSSARY.traversable}>
          <input type="checkbox" checked={allEdges} onChange={(e) => setAllEdges(e.target.checked)} />
          Include non-traversable edge kinds
        </label>
        <CategoryChecklist label="Edge kinds to exclude" items={items} checked={exclude} onChange={setExclude} filterable open={false} />
      </details>

      <div className="row gap">
        <button type="submit" className="primary" disabled={!canRun}>
          {running ? "Searching…" : mode === "hops" ? "Find shortest path" : "Find cheapest path"}
        </button>
        <button
          type="button"
          onClick={() => {
            const f = pathFrom;
            setPathFrom(pathTo);
            setPathTo(f);
          }}
          disabled={toTier0 || (!pathFrom && !pathTo)}
          title="Swap start and end"
        >
          Swap
        </button>
      </div>

      {status && <p className={status.error ? "error" : "muted"}>{status.text}</p>}
      {status?.hint && <p className="small-text path-hint">{status.hint}</p>}
      {result && <PathHops hops={hopsOf(result)} nodes={result.nodes} costs={result.cost?.hop_costs} />}
      {result && (
        <button type="button" className="small path-export" onClick={() => downloadPathCsv(allHops(result), result.nodes)} title="One row per step: path, step, source, edge, target">
          Export hops (CSV)
        </button>
      )}
    </form>
  );
}

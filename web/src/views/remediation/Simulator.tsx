import { useEffect, useMemo, useState } from "react";
import { api, errorMessage } from "../../api/client";
import type { Node, SimulateResponse } from "../../api/types";
import { CategoryChecklist } from "../../components/CategoryChecklist";
import { ExposureBars } from "../../components/ExposureReport";
import { KindBadge } from "../../components/KindBadge";
import { EmptyState } from "../../components/StatusView";
import { ZoneSelect } from "../../components/ZoneSelect";
import { useApp } from "../../state/AppContext";
import { useCatalog } from "../../state/CatalogContext";
import { HandOffDialog } from "../../components/HandOffDialog";
import { useFixList, type FixEdge, type FixList } from "../../state/FixListContext";
import { useZones } from "../../state/ZonesContext";
import { pctText } from "../../util/format";

const fmt = new Intl.NumberFormat();

type Presence = "present" | "gone" | "unknown";
const edgeKey = (e: FixEdge) => `${e.src.objectid}|${e.kind}|${e.dst.objectid}`;
const listKey = (l: FixList) => JSON.stringify([l.zone, l.edges.map(edgeKey), l.kinds, l.nodes.map((n) => n.objectid)]);
/** Most edges checked after a re-ingest (one request each). */
const CHECK_MAX = 200;

interface Check {
  generation: number;
  key: string;
  edges: Map<string, Presence>;
  nodes: Map<string, Presence>;
  /** The objects as they are in the current graph (new ids). */
  current: Map<string, Node>;
}

/** Does the edge still exist? Looked up from both ends; "unknown" when both lists were cut short. */
async function edgePresence(src: Node | undefined, dst: Node | undefined, kind: string): Promise<Presence> {
  if (!src || !dst) return "gone";
  const out = await api.nodeEdges(src.id, "out", kind);
  if (out.edges.some((e) => e.src === src.id && e.dst === dst.id && e.kind === kind)) return "present";
  if (!out.truncated) return "gone";
  const inn = await api.nodeEdges(dst.id, "in", kind);
  if (inn.edges.some((e) => e.src === src.id && e.dst === dst.id && e.kind === kind)) return "present";
  return inn.truncated ? "unknown" : "gone";
}

const PRESENCE_TAG: Record<Presence, { label: string; cls: string; title: string }> = {
  present: { label: "still present", cls: "", title: "Still in the current graph" },
  gone: { label: "gone", cls: "ok", title: "Not in the current graph any more: fixed, or no longer collected" },
  unknown: { label: "not checked", cls: "off", title: "Too many edges to look this one up" },
};

function ResultCards({ r }: { r: SimulateResponse }) {
  return (
    <div className="sim-cards">
      <div className="stat">
        <span className="stat-label">Before</span>
        <span className="stat-value">{fmt.format(r.before.exposed_principals)}</span>
        <span className="stat-label">exposed principals · depth {r.before.max_depth}</span>
      </div>
      <div className="stat">
        <span className="stat-label">After</span>
        <span className="stat-value">{fmt.format(r.after.exposed_principals)}</span>
        <span className="stat-label">exposed principals · depth {r.after.max_depth}</span>
      </div>
      <div className={`stat reduction ${r.reduction > 0 ? "good" : ""}`}>
        <span className="stat-label">Reduction</span>
        <span className="stat-value">{pctText(r.reduction_percent)}</span>
        <span className="stat-label">{fmt.format(r.reduction)} principals lose every path</span>
      </div>
    </div>
  );
}

function PresenceTag({ p }: { p: Presence }) {
  const t = PRESENCE_TAG[p];
  return (
    <span className={`tag small-tag ${t.cls}`} title={t.title}>
      {t.label}
    </span>
  );
}

export function Simulator() {
  const fix = useFixList();
  const { edgeKinds } = useCatalog();
  const { zone } = useZones();
  const { track, notify } = useApp();
  const [result, setResult] = useState<SimulateResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [running, setRunning] = useState(false);
  const [handOff, setHandOff] = useState(false);
  /** The list the shown result was simulated for. */
  const [resultFor, setResultFor] = useState<string | null>(null);
  /** The list before "Clear fix list", for Undo. */
  const [cleared, setCleared] = useState<FixList | null>(null);
  const [check, setCheck] = useState<Check | null>(null);
  const { generation } = useCatalog();
  const { list } = fix;
  const key = listKey(list);
  const stale = result !== null && resultFor !== key;

  // After a re-ingest (the list was made on an older graph), look up every item in the new one.
  const reingested = generation !== null && list.generation !== null && list.generation !== generation;
  useEffect(() => {
    if (!reingested || generation === null) return;
    if (check && check.generation === generation && check.key === key) return;
    let live = true;
    void (async () => {
      const oids = [...new Set([...list.edges.flatMap((e) => [e.src.objectid, e.dst.objectid]), ...list.nodes.map((n) => n.objectid)])];
      const found = await api.resolve(oids);
      const current = new Map(found.map((n) => [n.objectid.toUpperCase(), n]));
      const get = (n: Node) => current.get(n.objectid.toUpperCase());
      const edges = new Map<string, Presence>();
      for (const [i, e] of list.edges.entries()) {
        edges.set(edgeKey(e), i < CHECK_MAX ? await edgePresence(get(e.src), get(e.dst), e.kind) : "unknown");
        if (!live) return;
      }
      const nodes = new Map<string, Presence>(list.nodes.map((n) => [n.objectid, get(n) ? "present" : "gone"]));
      if (live) setCheck({ generation, key, edges, nodes, current });
    })().catch(() => undefined);
    return () => {
      live = false;
    };
    // `check` is read only to skip work already done.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [reingested, generation, key]);
  const shownCheck = check && check.generation === generation && check.key === key ? check : null;
  const goneCount = shownCheck ? [...shownCheck.edges.values(), ...shownCheck.nodes.values()].filter((p) => p === "gone").length : 0;

  const clearList = () => {
    setCleared(list);
    setResult(null);
    setResultFor(null);
    fix.clear();
  };
  const undoClear = () => {
    if (cleared) fix.replace(cleared);
    setCleared(null);
  };
  // Undo is offered until the list changes again.
  useEffect(() => {
    if (cleared && fix.size > 0) setCleared(null);
  }, [cleared, fix.size]);

  /** Drops the items the new graph no longer has; the rest get the new graph's ids. */
  const removeResolved = () => {
    if (!shownCheck || generation === null) return;
    const now = (n: Node) => shownCheck.current.get(n.objectid.toUpperCase()) ?? n;
    fix.replace({
      ...list,
      edges: list.edges.filter((e) => shownCheck.edges.get(edgeKey(e)) !== "gone").map((e) => ({ ...e, src: now(e.src), dst: now(e.dst) })),
      nodes: list.nodes.filter((n) => shownCheck.nodes.get(n.objectid) !== "gone").map(now),
      generation,
    });
    notify(`Removed ${goneCount} resolved item${goneCount === 1 ? "" : "s"} from the fix list.`);
  };

  const kindItems = useMemo(
    () => edgeKinds.filter((k) => k.traversable).map((k) => ({ name: k.name, category: k.category, count: k.count })),
    [edgeKinds],
  );

  const run = async () => {
    setRunning(true);
    setError(null);
    try {
      const { request, missing, list: used } = await track(fix.prepare());
      if (missing > 0) notify(`${missing} fix-list item${missing === 1 ? " is" : "s are"} no longer in the graph and were dropped.`, "warn");
      const r = await track(api.simulate(request));
      setResult(r);
      setResultFor(listKey(used));
    } catch (e) {
      setResult(null);
      setError(errorMessage(e));
    } finally {
      setRunning(false);
    }
  };

  return (
    <section className="card pane" aria-labelledby="sim-title">
      {handOff && <HandOffDialog edges={list.edges} title="Fix list remediation" onClose={() => setHandOff(false)} />}
      <div className="section-head">
        <h2 id="sim-title">Fix list</h2>
        <div className="head-actions">
          <button type="button" className="small" onClick={() => setHandOff(true)} disabled={list.edges.length === 0} title="Commands and tickets for the edges in the fix list">
            Fix commands & tickets…
          </button>
          <button type="button" className="small" onClick={clearList} disabled={fix.size === 0}>
            Clear fix list
          </button>
        </div>
      </div>
      {fix.saveError && (
        <p className="error" role="alert">
          The fix list could not be saved on the server ({fix.saveError}). This browser keeps it; the next change tries again.
        </p>
      )}
      {fix.merged && (
        <p className="muted small-text" role="status">
          The list had changed in this browser and in another one, so both are shown together. Items removed in one of them may be back.
        </p>
      )}
      {cleared && (
        <p className="notice row gap" role="status">
          <span>Fix list cleared.</span>
          <button type="button" className="small" onClick={undoClear}>
            Undo
          </button>
        </p>
      )}
      {reingested && (list.edges.length > 0 || list.nodes.length > 0) && (
        <p className="notice row gap wrap" role="status">
          <span>
            The graph was rebuilt since these items were added.{" "}
            {shownCheck ? (
              goneCount > 0 ? (
                <>
                  <strong>{goneCount}</strong> {goneCount === 1 ? "is" : "are"} gone from the current graph.
                </>
              ) : (
                "Every item is still present."
              )
            ) : (
              "Checking each item against the current graph…"
            )}
          </span>
          {goneCount > 0 && (
            <button type="button" className="small" onClick={removeResolved}>
              Remove resolved
            </button>
          )}
        </p>
      )}
      <div className="form-grid">
        <label htmlFor="sim-zone">Protect zone</label>
        <ZoneSelect id="sim-zone" value={list.zone} onChange={fix.setZone} />
      </div>

      <h3>
        Edges <span className="muted num">{list.edges.length}</span>
      </h3>
      {list.edges.length === 0 ? (
        <EmptyState title="No edges yet">
          Add edges from a finding (“Add to fix list”), from a choke point (＋), or by right-clicking an edge on the canvas.
        </EmptyState>
      ) : (
        <ul className="fix-list">
          {list.edges.map((e) => (
            <li key={`${e.src.objectid}|${e.kind}|${e.dst.objectid}`}>
              <span className="fix-edge">
                <KindBadge kind={e.src.kind} dotOnly /> <span className="ellipsis">{e.src.name}</span>
                <span className="edge-kind">{e.kind} →</span>
                <KindBadge kind={e.dst.kind} dotOnly /> <span className="ellipsis">{e.dst.name}</span>
              </span>
              {shownCheck?.edges.has(edgeKey(e)) && <PresenceTag p={shownCheck.edges.get(edgeKey(e))!} />}
              <button type="button" className="icon-btn" aria-label={`Remove ${e.kind} edge from the fix list`} onClick={() => fix.removeEdge(e)}>
                ×
              </button>
            </li>
          ))}
        </ul>
      )}

      <h3>
        Objects <span className="muted num">{list.nodes.length}</span>
      </h3>
      {list.nodes.length === 0 ? (
        <p className="muted small-text">Right-click a node on the canvas → “Add to fix list (remove object)”.</p>
      ) : (
        <ul className="fix-list">
          {list.nodes.map((n) => (
            <li key={n.objectid}>
              <span className="fix-edge">
                <KindBadge kind={n.kind} /> <span className="ellipsis">{n.name}</span>
              </span>
              {shownCheck?.nodes.has(n.objectid) && <PresenceTag p={shownCheck.nodes.get(n.objectid)!} />}
              <button type="button" className="icon-btn" aria-label={`Keep ${n.name}`} onClick={() => fix.removeNode(n)}>
                ×
              </button>
            </li>
          ))}
        </ul>
      )}

      <details className="kind-filter">
        <summary>
          Edge kinds to remove entirely {list.kinds.length > 0 && <span className="tag">{list.kinds.length}</span>}
        </summary>
        <CategoryChecklist
          label="Edge kinds to remove"
          items={kindItems}
          checked={new Set(list.kinds)}
          onChange={(s) => fix.setKinds([...s])}
          filterable
          open={false}
        />
      </details>

      <div className="row gap">
        <button type="button" className="primary" onClick={() => void run()} disabled={running || fix.size === 0}>
          {running ? "Simulating…" : "Run simulation"}
        </button>
        <span className="muted small-text">{fix.size} change{fix.size === 1 ? "" : "s"} · zone {zone(list.zone)?.name ?? list.zone}</span>
      </div>
      {error && (
        <p className="error" role="alert">
          {error}
        </p>
      )}
      {result && (
        <div className={`sim-result ${stale ? "stale" : ""}`} aria-live="polite">
          {stale && (
            <p className="notice small-text">
              <span>This result is for a previous fix list. Run the simulation again for the current one.</span>
            </p>
          )}
          <ResultCards r={result} />
          <h3>Exposure by kind — before → after</h3>
          <ExposureBars rows={result.before.exposure} after={result.after.exposure} label="Exposure by kind before and after the simulated fixes" />
          <p className="muted small-text">Simulated in {result.elapsed_ms.toFixed(1)} ms.</p>
        </div>
      )}
    </section>
  );
}

import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { api, errorMessage } from "../api/client";
import type { CostProfile, Direction, Edge, GraphResult, MarksRequest, Node, NodeId } from "../api/types";
import { allHops } from "../graph/hops";
import { runLayout } from "../graph/layout";
import { GraphStore, nodeKey } from "../graph/store";
import { useSettings } from "../settings/SettingsContext";
import { useCatalog } from "./CatalogContext";
import { useZones } from "./ZonesContext";
import { ownLimitReached } from "../util/queryLimit";

export type SidebarTab = "path" | "queries" | "tier0";
export type SettingsSection = "appearance" | "filters" | "layout" | "behaviour";

export interface TableData {
  title: string;
  columns: string[];
  rows: unknown[][];
  truncated: boolean;
  /** The query's own LIMIT stopped it (shown instead of "truncated"). */
  limit?: number;
}

export interface Notice {
  id: number;
  text: string;
  kind: "info" | "warn" | "error";
}

/** A path search handed to the Path tab by another panel; it runs at once. */
export interface PathRequest {
  from: Node;
  /** Absent: any Tier Zero object. */
  to?: Node;
  mode: "hops" | CostProfile;
  nonce: number;
}

export interface LoadOptions {
  /** Path results use the hierarchical layout and are highlighted. */
  path?: boolean;
  /** Always merge, ignoring the "Add to canvas" setting (expansions, search picks). */
  forceMerge?: boolean;
  select?: NodeId;
}

interface AppState {
  store: GraphStore;
  selectedId: NodeId | null;
  select: (id: NodeId | null) => void;
  pathFrom: Node | null;
  pathTo: Node | null;
  setPathFrom: (n: Node | null) => void;
  setPathTo: (n: Node | null) => void;
  /** Results are added to the canvas instead of replacing it (the `addToCanvas` setting). */
  addToCanvas: boolean;
  setAddToCanvas: (v: boolean) => void;
  table: TableData | null;
  setTable: (t: TableData | null) => void;
  notices: Notice[];
  notify: (text: string, kind?: Notice["kind"]) => void;
  dismiss: (id: number) => void;
  tab: SidebarTab;
  setTab: (t: SidebarTab) => void;
  settingsSection: SettingsSection | null;
  openSettings: (section: SettingsSection | null) => void;
  /** Bumped whenever marks change so views can refetch. */
  marksVersion: number;
  busy: boolean;
  track: <T>(p: Promise<T>) => Promise<T>;
  loadResult: (result: GraphResult, opts?: LoadOptions) => void;
  /** Selects an object from the server's current graph, drawing it first when needed. */
  openNode: (n: Node) => void;
  /** Re-applies the configured layout to the whole canvas. */
  relayout: (onDone?: () => void) => void;
  expand: (id: NodeId, dir: Direction, kind?: string) => Promise<void>;
  /** False when the marks were not changed (the reason was shown). */
  setMarks: (id: NodeId, marks: MarksRequest) => Promise<boolean>;
  /** Node whose Tier Zero mark is about to be removed (confirmation dialog open). */
  tier0Unmark: Node | null;
  requestTier0Unmark: (node: Node | null) => void;
  /** Canvas ids belong to an older graph generation than the server's. */
  stale: boolean;
  /** Re-resolves canvas nodes (by objectid when stale) and redraws them. */
  reloadCanvas: () => Promise<void>;
  /** Query text handed to the Queries tab editor ("open in editor"). */
  editorRequest: { text: string; nonce: number } | null;
  openInEditor: (text: string) => void;
  pathRequest: PathRequest | null;
  /** Opens the Path tab with these endpoints and mode and runs the search. */
  requestPath: (req: Omit<PathRequest, "nonce">) => void;
}

const Ctx = createContext<AppState | null>(null);

/** Max ids per /nodes, /nodes/resolve and /subgraph call. */
const BATCH = 5000;
const STALE_CANVAS = "The data was rebuilt since this canvas was drawn. Reload the canvas first.";
const REPLACED_CANVAS = "The data was rebuilt since the last canvas was drawn, so this result replaced it.";

export function AppProvider({ children }: { children: ReactNode }) {
  const { settings, update } = useSettings();
  const catalog = useCatalog();
  const { refreshHealth } = catalog;
  const { reload: reloadZones } = useZones();
  const [store] = useState(() => new GraphStore());
  const [selectedId, setSelectedId] = useState<NodeId | null>(null);
  const [pathFrom, setPathFrom] = useState<Node | null>(null);
  const [pathTo, setPathTo] = useState<Node | null>(null);
  const addToCanvas = settings.addToCanvas;
  const setAddToCanvas = useCallback((v: boolean) => update({ addToCanvas: v }), [update]);
  const [tier0Unmark, requestTier0Unmark] = useState<Node | null>(null);
  const [table, setTable] = useState<TableData | null>(null);
  const [notices, setNotices] = useState<Notice[]>([]);
  const [tab, setTab] = useState<SidebarTab>("path");
  const [settingsSection, openSettings] = useState<SettingsSection | null>(null);
  const [marksVersion, setMarksVersion] = useState(0);
  const [pending, setPending] = useState(0);
  const [, setStoreVersion] = useState(0);
  const [editorRequest, setEditorRequest] = useState<{ text: string; nonce: number } | null>(null);
  const openInEditor = useCallback((text: string) => {
    setEditorRequest((r) => ({ text, nonce: (r?.nonce ?? 0) + 1 }));
    setTab("queries");
  }, []);
  const [pathRequest, setPathRequest] = useState<PathRequest | null>(null);
  const requestPath = useCallback((req: Omit<PathRequest, "nonce">) => {
    setPathRequest((r) => ({ ...req, nonce: (r?.nonce ?? 0) + 1 }));
    setTab("path");
  }, []);
  const noticeSeq = useRef(0);

  store.maxNodes = settings.maxNodes;
  useEffect(() => store.subscribe(() => setStoreVersion(store.version())), [store]);

  const generation = catalog.generation;
  const stale = store.graph.order > 0 && store.generation !== null && generation !== null && store.generation !== generation;

  // Selection would point at a different object in the new graph.
  useEffect(() => {
    if (stale) setSelectedId(null);
  }, [stale]);

  const dismiss = useCallback((id: number) => setNotices((ns) => ns.filter((n) => n.id !== id)), []);

  const notify = useCallback(
    (text: string, kind: Notice["kind"] = "info") => {
      const id = ++noticeSeq.current;
      // The same message from two places (e.g. the global 403 toast and the caller) shows once.
      setNotices((ns) => (ns.some((n) => n.text === text) ? ns : [...ns.slice(-4), { id, text, kind }]));
      window.setTimeout(() => dismiss(id), kind === "error" ? 9000 : 5000);
    },
    [dismiss],
  );

  const track = useCallback(<T,>(p: Promise<T>): Promise<T> => {
    setPending((n) => n + 1);
    return p.finally(() => setPending((n) => n - 1));
  }, []);

  const relayout = useCallback(
    (onDone?: () => void) => {
      store.layoutStarted();
      runLayout(store.graph, {
        mode: settings.layout,
        fa2: settings.fa2,
        onDone: (finished) => {
          if (finished) store.requestFit();
          onDone?.();
        },
      });
    },
    [settings.layout, settings.fa2, store],
  );

  // A drawn node's id would load another object from the rebuilt graph.
  const select = useCallback(
    (id: NodeId | null) => {
      if (id !== null && stale) {
        notify(STALE_CANVAS, "warn");
        return;
      }
      setSelectedId(id);
    },
    [notify, stale],
  );

  const loadResult = useCallback(
    (result: GraphResult, opts: LoadOptions = {}) => {
      const from = result.generation ?? generation;
      // Ids of two generations never share a canvas: they name different objects.
      const outdated =
        store.graph.order > 0 && ((store.generation !== null && from !== null && store.generation !== from) || result.nodes.some((n) => store.isOther(n)));
      if (outdated && (addToCanvas || opts.forceMerge)) notify(REPLACED_CANVAS, "warn");
      // The server is ahead of (or behind) the last health check: ask again.
      if (outdated || from !== generation) refreshHealth();
      const replace = outdated || (!addToCanvas && !opts.forceMerge);
      const fresh = replace || store.graph.order === 0;
      // Merge first: Back must save the old canvas with the generation its ids belong to.
      const outcome = store.merge(result, replace);
      if (fresh) store.generation = from;
      if (opts.path) {
        store.path = { paths: allHops(result), nodes: result.nodes };
        store.setHighlight(result.nodes.map((n) => n.id), result.edges);
      }

      if (opts.path) {
        store.layoutStarted();
        // Paths are always laid out as layers; direction follows the hierarchical setting.
        runLayout(store.graph, {
          mode: settings.layout === "hierarchical-tb" ? "hierarchical-tb" : "hierarchical-lr",
          fa2: settings.fa2,
          nodeIds: result.nodes.map((n) => n.id),
          paths: result.paths ?? [],
          besideExisting: !replace,
          onDone: (finished) => finished && store.requestFit(),
        });
      } else if (outcome.added.length > 0 && settings.autoLayout) {
        const layered = settings.layout.startsWith("hierarchical");
        store.layoutStarted();
        runLayout(store.graph, {
          mode: settings.layout,
          fa2: settings.fa2,
          nodeIds: layered ? result.nodes.map((n) => n.id) : undefined,
          besideExisting: layered && !replace,
          onDone: (finished) => finished && store.requestFit(),
        });
      } else if (outcome.added.length > 0 || replace) {
        // No layout ran: still frame what was added (e.g. one searched object).
        store.requestFit();
      }
      if (opts.select !== undefined && store.has(opts.select)) setSelectedId(opts.select);
      if (outcome.dropped > 0) {
        notify(`Canvas is capped at ${store.maxNodes} nodes: ${outcome.dropped} nodes were not drawn.`, "warn");
      }
      // A query that stopped at its own LIMIT is not truncated in any surprising way.
      if (result.truncated && ownLimitReached(result) === null) notify("The server truncated this result (limit reached).", "warn");
    },
    [addToCanvas, generation, notify, refreshHealth, settings.autoLayout, settings.fa2, settings.layout, store],
  );

  const openNode = useCallback(
    (n: Node) => {
      if (!stale && store.has(n.id) && !store.isOther(n)) {
        setSelectedId(n.id);
        return;
      }
      loadResult({ nodes: [n], edges: [], truncated: false, elapsed_ms: 0 }, { forceMerge: true, select: n.id });
    },
    [loadResult, stale, store],
  );

  const expand = useCallback(
    async (id: NodeId, dir: Direction, kind?: string) => {
      // The id would name another object in the rebuilt graph.
      if (stale) {
        notify(STALE_CANVAS, "warn");
        return;
      }
      try {
        const res = await track(api.nodeEdges(id, dir, kind));
        if (res.edges.length === 0) {
          notify(`No ${dir === "out" ? "outbound" : "inbound"} ${kind ? `${kind} ` : ""}edges.`);
        }
        loadResult(res, { forceMerge: true });
      } catch (e) {
        notify(errorMessage(e), "error");
      }
    },
    [loadResult, notify, stale, track],
  );

  const setMarks = useCallback(
    async (id: NodeId, marks: MarksRequest) => {
      const onCanvas = store.has(id);
      if (stale && onCanvas) {
        notify(STALE_CANVAS, "warn");
        return false;
      }
      // The server checks the generation too: an ingest can finish between
      // loading the node and marking it.
      const from = (onCanvas ? store.generation : generation) ?? undefined;
      try {
        const node = await track(api.setMarks(id, { ...marks, generation: from }));
        store.updateNode(node);
        setMarksVersion((v) => v + 1);
        // Zone counts, members and canvas rings follow the Tier Zero marks.
        if (marks.tier0 !== undefined) reloadZones();
        return true;
      } catch (e) {
        notify(errorMessage(e), "error");
        return false;
      }
    },
    [generation, notify, reloadZones, stale, store, track],
  );

  const reloadCanvas = useCallback(async () => {
    const g = store.graph;
    if (g.order === 0) return;
    const old = g.nodes().map((k) => g.getNodeAttributes(k));

    if (!stale) {
      // Same graph: just refresh flags (tier0/owned may have been changed by someone else).
      try {
        const ids = old.map((a) => a.node.id);
        for (let i = 0; i < ids.length; i += BATCH) {
          for (const n of await track(api.nodes(ids.slice(i, i + BATCH)))) store.updateNode(n);
        }
        notify("Canvas refreshed.");
      } catch (e) {
        notify(errorMessage(e), "error");
      }
      return;
    }

    // New graph: ids are meaningless, objectids are stable. Resolve them in bulk, then
    // fetch every edge among the resolved nodes in one subgraph call (v1.1 extras).
    const byObjectId = new Map<string, Node>();
    let edges: Edge[] = [];
    try {
      const objectids = old.map((a) => a.node.objectid);
      for (let i = 0; i < objectids.length; i += BATCH) {
        for (const n of await track(api.resolve(objectids.slice(i, i + BATCH)))) byObjectId.set(n.objectid.toUpperCase(), n);
      }
      const ids = [...byObjectId.values()].map((n) => n.id);
      // The canvas is capped well below the 5000-id limit in most setups; chunking keeps
      // larger canvases working, at the cost of edges between chunks.
      for (let i = 0; i < ids.length; i += BATCH) edges = edges.concat((await track(api.subgraph(ids.slice(i, i + BATCH)))).edges);
    } catch (e) {
      notify(`Reload failed: ${errorMessage(e)}`, "error");
      return;
    }

    const missing = old.length - byObjectId.size;
    store.merge({ nodes: [...byObjectId.values()], edges }, true);
    store.generation = generation;
    for (const a of old) {
      const n = byObjectId.get(a.node.objectid.toUpperCase());
      if (n) g.mergeNodeAttributes(nodeKey(n.id), { x: a.x, y: a.y });
    }
    store.touch();
    store.requestFit();
    setSelectedId(null);
    const remap = (n: Node | null) => (n ? (byObjectId.get(n.objectid.toUpperCase()) ?? null) : null);
    setPathFrom(remap);
    setPathTo(remap);
    notify(
      missing > 0
        ? `Canvas reloaded: ${byObjectId.size} nodes found, ${missing} no longer exist.`
        : `Canvas reloaded: all ${byObjectId.size} nodes found.`,
      missing > 0 ? "warn" : "info",
    );
  }, [generation, notify, stale, store, track]);

  const value = useMemo<AppState>(
    () => ({
      store,
      selectedId,
      select,
      openNode,
      pathFrom,
      pathTo,
      setPathFrom,
      setPathTo,
      addToCanvas,
      setAddToCanvas,
      table,
      setTable,
      notices,
      notify,
      dismiss,
      tab,
      setTab,
      settingsSection,
      openSettings,
      marksVersion,
      busy: pending > 0,
      track,
      loadResult,
      relayout,
      expand,
      setMarks,
      tier0Unmark,
      requestTier0Unmark,
      stale,
      reloadCanvas,
      editorRequest,
      openInEditor,
      pathRequest,
      requestPath,
    }),
    [
      store,
      selectedId,
      pathFrom,
      pathTo,
      addToCanvas,
      setAddToCanvas,
      table,
      notices,
      notify,
      dismiss,
      tab,
      settingsSection,
      marksVersion,
      pending,
      track,
      select,
      openNode,
      loadResult,
      relayout,
      expand,
      setMarks,
      tier0Unmark,
      stale,
      reloadCanvas,
      editorRequest,
      openInEditor,
      pathRequest,
      requestPath,
    ],
  );

  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useApp(): AppState {
  const v = useContext(Ctx);
  if (!v) throw new Error("useApp must be used inside AppProvider");
  return v;
}

// Holds the canvas graph (graphology) and the bits of view state the renderer needs.
// React subscribes through useSyncExternalStore on `version`.

import { MultiDirectedGraph } from "graphology";
import type { Edge, GraphResult, Hop, Node, NodeId } from "../api/types";
import { NODE_CAP_DEFAULT } from "../settings/settings";
import { kindColor } from "./kinds";

export interface NodeAttrs {
  x: number;
  y: number;
  size: number;
  label: string;
  color: string;
  node: Node;
}

export interface EdgeAttrs {
  kind: string;
  /** Shown when edge labels are enabled. */
  label: string;
  size: number;
}

export type CanvasGraph = MultiDirectedGraph<NodeAttrs, EdgeAttrs>;

export interface MergeOutcome {
  /** Node keys that were not on the canvas before. */
  added: string[];
  /** Result nodes dropped because of the render cap (`maxNodes`). */
  dropped: number;
}

export const nodeKey = (id: NodeId) => String(id);
export const edgeKey = (e: Edge) => `${e.src}|${e.kind}|${e.dst}`;

function nodeSize(n: Node): number {
  if (n.kind === "Domain" || n.kind === "AZTenant") return 11;
  return n.tier0 ? 9 : 6;
}

type Listener = () => void;

/** Options of a fit request. */
export interface FitOptions {
  /** Skip the fit when the user has zoomed or panned since the last one. */
  soft?: boolean;
}

/** The most recent path drawn on the canvas, for the hop-list export. */
export interface CanvasPath {
  /** One hop list per path. */
  paths: Hop[][];
  nodes: Node[];
}

/**
 * Stable pseudo-random number in [0, 1) for a string (FNV-1a), so the same
 * objects always start from the same positions and layouts are repeatable.
 */
export function seeded(key: string, salt = 0): number {
  let h = 0x811c9dc5 ^ salt;
  for (let i = 0; i < key.length; i++) {
    h ^= key.charCodeAt(i);
    h = Math.imul(h, 0x01000193);
  }
  h ^= h >>> 13;
  h = Math.imul(h, 0x5bd1e995);
  h ^= h >>> 15;
  return (h >>> 0) / 4294967296;
}

/** A saved canvas state for Back / Forward. */
interface Snapshot {
  nodes: { key: string; attrs: NodeAttrs }[];
  edges: { key: string; source: string; target: string; attrs: EdgeAttrs }[];
  highlight: { nodes: string[]; edges: string[] };
  path: CanvasPath | null;
  generation: number | null;
}

/** Canvas states kept for Back. */
const HISTORY_MAX = 30;

export class GraphStore {
  readonly graph: CanvasGraph = new MultiDirectedGraph<NodeAttrs, EdgeAttrs>();
  /** Edges/nodes of the most recent path result, drawn highlighted. */
  highlight = { nodes: new Set<string>(), edges: new Set<string>() };
  /** Number of nodes dropped by the render cap in the last merge (0 = none). */
  capDropped = 0;
  /** Render cap, from settings. */
  maxNodes = NODE_CAP_DEFAULT;
  /** Server graph generation the canvas ids belong to (null = empty canvas). */
  generation: number | null = null;
  private versionNo = 0;
  private listeners = new Set<Listener>();
  /** Hops of the last path result (null when the canvas holds none). */
  path: CanvasPath | null = null;
  private fitListeners = new Set<(opts: FitOptions) => void>();
  private layoutListeners = new Set<Listener>();
  private focusListeners = new Set<(key: string) => void>();
  private past: Snapshot[] = [];
  private future: Snapshot[] = [];

  private snapshot(): Snapshot {
    const g = this.graph;
    return {
      nodes: g.mapNodes((key, attrs) => ({ key, attrs: { ...attrs } })),
      edges: g.mapEdges((key, attrs, source, target) => ({ key, source, target, attrs: { ...attrs } })),
      highlight: { nodes: [...this.highlight.nodes], edges: [...this.highlight.edges] },
      path: this.path,
      generation: this.generation,
    };
  }

  private restore(s: Snapshot): void {
    const g = this.graph;
    g.clear();
    for (const n of s.nodes) g.addNode(n.key, { ...n.attrs });
    for (const e of s.edges) g.addDirectedEdgeWithKey(e.key, e.source, e.target, { ...e.attrs });
    this.highlight = { nodes: new Set(s.highlight.nodes), edges: new Set(s.highlight.edges) };
    this.path = s.path;
    this.generation = s.generation;
    this.capDropped = 0;
  }

  /**
   * Saves the current canvas before a change (result, path, expansion, clear) so
   * Back can return to it. An empty canvas is kept only as the very first state.
   */
  private checkpoint(): void {
    if (this.graph.order === 0 && this.past.length > 0) return;
    this.past.push(this.snapshot());
    if (this.past.length > HISTORY_MAX) this.past.shift();
    this.future = [];
  }

  canBack = (): boolean => this.past.length > 0;
  canForward = (): boolean => this.future.length > 0;

  /** Returns to the canvas before the last change. */
  back(): boolean {
    const s = this.past.pop();
    if (!s) return false;
    this.future.push(this.snapshot());
    this.restore(s);
    this.emit();
    this.requestFit();
    return true;
  }

  /** Re-applies a change undone with {@link back}. */
  forward(): boolean {
    const s = this.future.pop();
    if (!s) return false;
    this.past.push(this.snapshot());
    this.restore(s);
    this.emit();
    this.requestFit();
    return true;
  }

  subscribe = (l: Listener): (() => void) => {
    this.listeners.add(l);
    return () => this.listeners.delete(l);
  };
  version = (): number => this.versionNo;

  private emit(): void {
    this.versionNo++;
    this.listeners.forEach((l) => l());
  }

  onFitRequest(l: (opts: FitOptions) => void): () => void {
    this.fitListeners.add(l);
    return () => this.fitListeners.delete(l);
  }
  requestFit(opts: FitOptions = {}): void {
    this.fitListeners.forEach((l) => l(opts));
  }

  /** A layout started moving nodes (the renderer follows them until the fit at its end). */
  onLayoutStart(l: Listener): () => void {
    this.layoutListeners.add(l);
    return () => this.layoutListeners.delete(l);
  }
  layoutStarted(): void {
    this.layoutListeners.forEach((l) => l());
  }

  onFocusRequest(l: (key: string) => void): () => void {
    this.focusListeners.add(l);
    return () => this.focusListeners.delete(l);
  }
  /** Ask the renderer to centre the camera on a node. */
  requestFocus(id: NodeId): void {
    const k = nodeKey(id);
    if (this.graph.hasNode(k)) this.focusListeners.forEach((l) => l(k));
  }

  has(id: NodeId): boolean {
    return this.graph.hasNode(nodeKey(id));
  }

  merge(result: Pick<GraphResult, "nodes" | "edges">, replace: boolean): MergeOutcome {
    const g = this.graph;
    const changes =
      replace || result.nodes.some((n) => !g.hasNode(nodeKey(n.id))) || result.edges.some((e) => !g.hasEdge(edgeKey(e)));
    if (changes) this.checkpoint();
    if (replace) {
      g.clear();
      this.highlight = { nodes: new Set(), edges: new Set() };
      this.path = null;
    }
    const added: string[] = [];
    let dropped = 0;
    const center = this.center();
    for (const n of result.nodes) {
      const k = nodeKey(n.id);
      if (g.hasNode(k)) {
        this.applyNode(k, n);
        continue;
      }
      if (g.order >= this.maxNodes) {
        dropped++;
        continue;
      }
      const angle = seeded(k) * Math.PI * 2;
      const r = 20 + seeded(k, 1) * 40;
      g.addNode(k, {
        x: center.x + Math.cos(angle) * r,
        y: center.y + Math.sin(angle) * r,
        size: nodeSize(n),
        label: n.name,
        color: kindColor(n.kind),
        node: n,
      });
      added.push(k);
    }
    for (const e of result.edges) {
      const s = nodeKey(e.src);
      const d = nodeKey(e.dst);
      const k = edgeKey(e);
      if (!g.hasNode(s) || !g.hasNode(d) || g.hasEdge(k)) continue;
      g.addDirectedEdgeWithKey(k, s, d, { kind: e.kind, label: e.kind, size: 1.6 });
    }
    this.placeNearNeighbours(added);
    this.capDropped = dropped;
    this.emit();
    return { added, dropped };
  }

  /** Move freshly added nodes next to an already placed neighbour so layouts start sensibly. */
  private placeNearNeighbours(added: string[]): void {
    const fresh = new Set(added);
    for (const k of added) {
      const anchor = this.graph.neighbors(k).find((n) => !fresh.has(n));
      if (!anchor) continue;
      const a = this.graph.getNodeAttributes(anchor);
      const angle = seeded(k, 2) * Math.PI * 2;
      this.graph.mergeNodeAttributes(k, { x: a.x + Math.cos(angle) * 15, y: a.y + Math.sin(angle) * 15 });
    }
  }

  private center(): { x: number; y: number } {
    const g = this.graph;
    if (g.order === 0) return { x: 0, y: 0 };
    let x = 0;
    let y = 0;
    g.forEachNode((_, a) => {
      x += a.x;
      y += a.y;
    });
    return { x: x / g.order, y: y / g.order };
  }

  private applyNode(k: string, n: Node): void {
    this.graph.mergeNodeAttributes(k, { node: n, label: n.name, size: nodeSize(n), color: kindColor(n.kind) });
  }

  /** Move nodes to saved positions (canvas import). */
  setPositions(pos: Map<NodeId, { x: number; y: number }>): void {
    for (const [id, p] of pos) {
      const k = nodeKey(id);
      if (this.graph.hasNode(k)) this.graph.mergeNodeAttributes(k, p);
    }
    this.emit();
  }

  /** Re-apply default kind colours (shared styles changed). */
  recolor(): void {
    this.graph.updateEachNodeAttributes((_, a) => ({ ...a, color: kindColor(a.node.kind) }));
    this.emit();
  }

  /** The canvas holds another object under this id: the ids are from two graph generations. */
  isOther(n: Node): boolean {
    const k = nodeKey(n.id);
    return this.graph.hasNode(k) && this.graph.getNodeAttribute(k, "node").objectid.toUpperCase() !== n.objectid.toUpperCase();
  }

  /** New flags or name of a drawn node. Ignored when the id now names another object (rebuilt graph). */
  updateNode(n: Node): void {
    if (!this.has(n.id) || this.isOther(n)) return;
    const k = nodeKey(n.id);
    this.applyNode(k, n);
    this.emit();
  }

  removeNode(id: NodeId): void {
    const k = nodeKey(id);
    if (!this.graph.hasNode(k)) return;
    this.checkpoint();
    this.graph.dropNode(k);
    this.highlight.nodes.delete(k);
    if (this.path?.nodes.some((n) => n.id === id)) this.path = null;
    this.emit();
  }

  removeEdge(key: string): void {
    if (!this.graph.hasEdge(key)) return;
    this.graph.dropEdge(key);
    this.highlight.edges.delete(key);
    this.emit();
  }

  clear(): void {
    if (this.graph.order > 0) this.checkpoint();
    this.graph.clear();
    this.highlight = { nodes: new Set(), edges: new Set() };
    this.path = null;
    this.capDropped = 0;
    this.generation = null;
    this.emit();
  }

  /** Force a re-render of subscribers (e.g. after positions were rewritten). */
  touch(): void {
    this.emit();
  }

  setHighlight(nodeIds: NodeId[], edges: Edge[]): void {
    this.highlight = { nodes: new Set(nodeIds.map(nodeKey)), edges: new Set(edges.map(edgeKey)) };
    this.emit();
  }

  /** Node kinds currently on the canvas with counts (legend, filters). */
  kinds(): Map<string, number> {
    const m = new Map<string, number>();
    this.graph.forEachNode((_, a) => m.set(a.node.kind, (m.get(a.node.kind) ?? 0) + 1));
    return m;
  }

  /** Edge kinds currently on the canvas with counts. */
  edgeKinds(): Map<string, number> {
    const m = new Map<string, number>();
    this.graph.forEachEdge((_, a) => m.set(a.kind, (m.get(a.kind) ?? 0) + 1));
    return m;
  }
}

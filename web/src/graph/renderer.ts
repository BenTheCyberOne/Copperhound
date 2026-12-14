// Sigma setup: programs, theme- and settings-aware reducers, hover drawing and PNG export.

import { createEdgeCurveProgram } from "@sigma/edge-curve";
import { createNodeBorderProgram } from "@sigma/node-border";
import Sigma from "sigma";
import { createEdgeArrowProgram, type NodeHoverDrawingFunction, type NodeLabelDrawingFunction } from "sigma/rendering";
import type { Settings as SigmaSettings } from "sigma/settings";
import type { CameraState, EdgeDisplayData, NodeDisplayData } from "sigma/types";
import { edgeLabelsShown, type Settings } from "../settings/settings";
import { OWNED_RING_COLOR } from "./kinds";
import type { CanvasGraph, EdgeAttrs, GraphStore, NodeAttrs } from "./store";

export interface ThemeColors {
  background: string;
  surface: string;
  text: string;
  textMuted: string;
  edge: string;
  accent: string;
  tier0Ring: string;
}

export function readThemeColors(): ThemeColors {
  const css = getComputedStyle(document.documentElement);
  const v = (name: string) => css.getPropertyValue(name).trim();
  return {
    background: v("--canvas-bg"),
    surface: v("--surface-2"),
    text: v("--text"),
    textMuted: v("--text-muted"),
    edge: v("--graph-edge"),
    accent: v("--accent"),
    tier0Ring: v("--tier0-ring"),
  };
}

export interface ViewState {
  colors: ThemeColors;
  settings: Settings;
  isTraversable: (edgeKind: string) => boolean;
  selected: string | null;
  hoveredNode: string | null;
  hoveredEdge: string | null;
  /** Colour of the first visible zone the node belongs to, if any. */
  zoneColor: (nodeKey: string) => string | null;
}

type DisplayNode = Partial<NodeDisplayData> & Record<string, unknown>;
type DisplayEdge = Partial<EdgeDisplayData> & EdgeAttrs & Record<string, unknown>;

const NodeProgram = createNodeBorderProgram<NodeAttrs, EdgeAttrs>({
  borders: [
    { size: { attribute: "ringTier0", defaultValue: 0 }, color: { attribute: "ringTier0Color", defaultValue: "#ffffff" } },
    { size: { attribute: "ringGap", defaultValue: 0 }, color: { attribute: "ringGapColor", defaultValue: "#000000" } },
    { size: { attribute: "ringZone", defaultValue: 0 }, color: { attribute: "ringZoneColor", defaultValue: "#ffffff" } },
    { size: { attribute: "ringOwned", defaultValue: 0 }, color: { value: OWNED_RING_COLOR } },
    { size: { fill: true }, color: { attribute: "color" } },
  ],
});

const ArrowProgram = createEdgeArrowProgram<NodeAttrs, EdgeAttrs>();
const CurvedArrowProgram = createEdgeCurveProgram<NodeAttrs, EdgeAttrs>({
  arrowHead: { extremity: "target", lengthToThicknessRatio: 2.5, widenessToThicknessRatio: 2 },
});

/** Mixes two #rrggbb colours; returns `a` unchanged if either is not a hex colour. */
function mix(a: string, b: string, t: number): string {
  const parse = (c: string) => (/^#[0-9a-f]{6}$/i.test(c) ? [1, 3, 5].map((i) => parseInt(c.slice(i, i + 2), 16)) : null);
  const x = parse(a);
  const y = parse(b);
  if (!x || !y) return a;
  return `#${x.map((v, i) => Math.round(v * (1 - t) + y[i]! * t).toString(16).padStart(2, "0")).join("")}`;
}

/** Hex colour with an alpha channel (rgba()); returns the colour unchanged if it is not #rrggbb. */
function withAlpha(c: string, a: number): string {
  if (!/^#[0-9a-f]{6}$/i.test(c)) return c;
  const [r, g, b] = [1, 3, 5].map((i) => parseInt(c.slice(i, i + 2), 16));
  return `rgba(${r}, ${g}, ${b}, ${a})`;
}

function hoverRenderer(view: { current: ViewState }): NodeHoverDrawingFunction<NodeAttrs, EdgeAttrs> {
  return (ctx, data, settings) => {
    const { colors } = view.current;
    const d = data as typeof data & { selectedMark?: boolean; ownedMark?: boolean };
    if (d.selectedMark) {
      // Selection: a soft halo and a dashed ring, so it never reads as the (solid red) owned ring.
      ctx.beginPath();
      ctx.arc(data.x, data.y, data.size + 10, 0, Math.PI * 2);
      ctx.fillStyle = withAlpha(colors.accent, 0.28);
      ctx.fill();
      ctx.beginPath();
      ctx.arc(data.x, data.y, data.size + 5, 0, Math.PI * 2);
      ctx.setLineDash([4, 3]);
      ctx.strokeStyle = colors.accent;
      ctx.lineWidth = 2.5;
      ctx.stroke();
      ctx.setLineDash([]);
    } else {
      ctx.beginPath();
      ctx.arc(data.x, data.y, data.size + 3, 0, Math.PI * 2);
      ctx.strokeStyle = colors.accent;
      ctx.lineWidth = 1.5;
      ctx.stroke();
    }
    if (view.current.settings.labelMode === "off") return;
    const label = typeof data.label === "string" ? data.label : "";
    if (!label) return;
    const size = settings.labelSize;
    ctx.font = `${d.ownedMark ? 700 : 600} ${size}px ${settings.labelFont}`;
    const w = ctx.measureText(label).width;
    const pad = 4;
    const x0 = data.x + data.size + (d.selectedMark ? 8 : 2);
    ctx.fillStyle = colors.surface;
    ctx.shadowColor = "rgba(0,0,0,0.45)";
    ctx.shadowBlur = 10;
    ctx.beginPath();
    ctx.roundRect(x0, data.y - size / 2 - pad, w + pad * 2, size + pad * 2, 4);
    ctx.fill();
    ctx.shadowBlur = 0;
    ctx.fillStyle = d.ownedMark ? OWNED_RING_COLOR : colors.text;
    ctx.fillText(label, x0 + pad, data.y + size / 3);
  };
}

/**
 * Node labels: owned objects in bold red. In "auto" label mode a label is cut
 * short (…) before the next node on its row, and skipped when it would overlap
 * a label already drawn this frame; hover or select the node to read it in
 * full. `reset` starts a new frame.
 */
function labelRenderer(view: { current: ViewState }): {
  draw: NodeLabelDrawingFunction<NodeAttrs, EdgeAttrs>;
  reset: (sigma: Sigma<NodeAttrs, EdgeAttrs>) => void;
} {
  let boxes: { x0: number; y0: number; x1: number; y1: number }[] = [];
  let discs: { key: string; x: number; y: number; r: number }[] = [];
  /** Set at the start of a frame; node positions are read at the first label, once the frame's camera is set. */
  let pending: Sigma<NodeAttrs, EdgeAttrs> | null = null;
  const readDiscs = (sigma: Sigma<NodeAttrs, EdgeAttrs>) => {
    discs = [];
    const graph = sigma.getGraph();
    if (view.current.settings.labelMode !== "auto" || graph.order > 1500) return;
    graph.forEachNode((key) => {
      const d = sigma.getNodeDisplayData(key);
      if (!d || d.hidden) return;
      const p = sigma.framedGraphToViewport(d);
      discs.push({ key, x: p.x, y: p.y, r: sigma.scaleSize(d.size) });
    });
  };
  const draw: NodeLabelDrawingFunction<NodeAttrs, EdgeAttrs> = (ctx, data, settings) => {
    if (!data.label) return;
    const owned = (data as { ownedMark?: boolean }).ownedMark === true;
    const size = settings.labelSize;
    ctx.font = `${owned ? 700 : settings.labelWeight} ${size}px ${settings.labelFont}`;
    const x = data.x + data.size + 3;
    let label = data.label;
    if (pending) {
      readDiscs(pending);
      pending = null;
    }
    if (view.current.settings.labelMode === "auto") {
      // Room up to the next node on the same row.
      const key = (data as { key?: string }).key;
      let room = Infinity;
      for (const d of discs) {
        if (d.key === key || d.x <= data.x || Math.abs(d.y - data.y) > Math.max(size * 0.8, d.r + 2)) continue;
        room = Math.min(room, d.x - d.r - 5 - x);
      }
      if (ctx.measureText(label).width > room) {
        let n = label.length - 1;
        while (n >= 4 && ctx.measureText(`${label.slice(0, n)}…`).width > room) n--;
        if (n < 4) return;
        label = `${label.slice(0, n)}…`;
      }
      const box = { x0: x - 2, y0: data.y - size * 0.8, x1: x + ctx.measureText(label).width + 4, y1: data.y + size * 0.55 };
      if (boxes.some((b) => box.x0 < b.x1 && box.x1 > b.x0 && box.y0 < b.y1 && box.y1 > b.y0)) return;
      boxes.push(box);
    }
    // A box in the canvas colour keeps the label readable where an edge runs under it.
    ctx.fillStyle = view.current.colors.background;
    ctx.fillRect(x - 2, data.y - size * 0.7, ctx.measureText(label).width + 4, size * 1.3);
    ctx.fillStyle = owned ? OWNED_RING_COLOR : view.current.colors.text;
    ctx.fillText(label, x, data.y + size / 3);
  };
  return {
    draw,
    reset: (sigma) => {
      boxes = [];
      discs = [];
      pending = sigma;
    },
  };
}

type BBox = { x: [number, number]; y: [number, number] };

/**
 * The graph extent, widened on the right so that the labels drawn beside the
 * right-most nodes stay on screen once the camera frames it. Sigma frames node
 * positions only, which cuts long labels off at the right edge.
 */
export function labelAwareBBox(sigma: Sigma<NodeAttrs, EdgeAttrs>): BBox | null {
  sigma.setCustomBBox(null);
  sigma.refresh();
  const bbox = sigma.getBBox();
  const { width, height } = sigma.getDimensions();
  const pad = sigma.getSetting("stagePadding") ?? 0;
  const availW = width - 2 * pad;
  const availH = height - 2 * pad;
  const graph = sigma.getGraph();
  if (availW <= 0 || availH <= 0 || graph.order === 0 || graph.order > 5000 || !sigma.getSetting("renderLabels")) return null;
  const ctx = document.createElement("canvas").getContext("2d");
  if (!ctx) return null;
  const size = sigma.getSetting("labelSize");
  ctx.font = `${sigma.getSetting("labelWeight")} ${size}px ${sigma.getSetting("labelFont")}`;
  // Pixel width each label needs to the right of its node centre.
  const labels: { x: number; w: number }[] = [];
  graph.forEachNode((_, a) => {
    if (a.label) labels.push({ x: a.x, w: a.size + 20 + ctx.measureText(a.label).width });
  });
  // A single object (or several at one spot) has no extent: give the box one so the
  // object is centred. Widening a zero-width box for its label would push the
  // object to the left edge of the view.
  if (bbox.x[1] - bbox.x[0] < 1e-6 && bbox.y[1] - bbox.y[0] < 1e-6) {
    const [cx, cy] = [bbox.x[0], bbox.y[0]];
    return { x: [cx - 50, cx + 50], y: [cy - 50, cy + 50] };
  }
  const [x0] = bbox.x;
  let x1 = bbox.x[1];
  const ySpan = bbox.y[1] - bbox.y[0];
  // Widening the box shrinks the scale, which makes labels take more graph
  // units; a few rounds settle it.
  for (let i = 0; i < 4; i++) {
    const span = Math.max(x1 - x0, 1e-9);
    const scale = Math.min(availW / span, ySpan > 0 ? availH / ySpan : Infinity);
    let need = bbox.x[1];
    for (const l of labels) need = Math.max(need, l.x + l.w / scale);
    if (need <= x1 + 1e-9 && i > 0) break;
    x1 = need;
  }
  return { x: [x0, x1], y: bbox.y };
}

/**
 * Camera state that frames the graph (as a camera reset does) while keeping
 * the left `inset` pixels clear, e.g. for an open legend. Needs the custom bbox
 * of {@link labelAwareBBox} (or sigma's own extent) to be current.
 */
export function fitCameraState(sigma: Sigma<NodeAttrs, EdgeAttrs>, inset: number): CameraState {
  const base: CameraState = { x: 0.5, y: 0.5, ratio: 1, angle: 0 };
  const graph = sigma.getGraph();
  if (inset <= 0 || graph.order === 0 || graph.order > 5000) return base;
  const { width, height } = sigma.getDimensions();
  const regionL = inset + 12;
  const regionR = width - 12;
  if (regionR - regionL < 80) return base;
  // Node positions on screen at the plain fit, and the label width beside each:
  // labels keep their pixel size when the view is scaled down.
  const ctx = sigma.getSetting("renderLabels") ? document.createElement("canvas").getContext("2d") : null;
  if (ctx) ctx.font = `${sigma.getSetting("labelWeight")} ${sigma.getSetting("labelSize")}px ${sigma.getSetting("labelFont")}`;
  const pts: { x: number; w: number }[] = [];
  graph.forEachNode((_, a) => {
    const p = sigma.graphToViewport({ x: a.x, y: a.y }, { cameraState: base });
    pts.push({ x: p.x, w: a.size + 4 + (ctx && a.label ? ctx.measureText(a.label).width : 0) });
  });
  const c = width / 2;
  const extent = (scale: number) => {
    let lo = Infinity;
    let hi = -Infinity;
    for (const p of pts) {
      const x = c + (p.x - c) * scale;
      lo = Math.min(lo, x - 12);
      hi = Math.max(hi, x + p.w);
    }
    return { lo, hi };
  };
  const plain = extent(1);
  if (plain.lo >= regionL && plain.hi <= width) return base;
  // Largest scale (at most 1) whose drawing, labels included, fits beside the inset.
  let lo = 0.02;
  let hi = 1;
  if (plain.hi - plain.lo <= regionR - regionL) lo = 1;
  else {
    for (let i = 0; i < 30; i++) {
      const mid = (lo + hi) / 2;
      const e = extent(mid);
      if (e.hi - e.lo <= regionR - regionL) lo = mid;
      else hi = mid;
    }
  }
  // Long labels in a narrow region (a phone) would shrink the graph to a dot: keep it
  // readable and let the labels run off the right edge instead.
  const scale = Math.max(lo, 0.35);
  const e = extent(scale);
  // Slide the drawing to the middle of the free region (or to its left edge when it is wider).
  const fits = e.hi - e.lo <= regionR - regionL;
  const shift = fits ? (regionL + regionR) / 2 - (e.lo + e.hi) / 2 : regionL - e.lo;
  const ratio = 1 / scale;
  const centre = sigma.viewportToFramedGraph({ x: c - shift, y: height / 2 }, { cameraState: { ...base, ratio } });
  return { x: centre.x, y: centre.y, ratio, angle: 0 };
}

/** Pixel width of a node label as sigma draws it. */
export function labelWidth(sigma: Sigma<NodeAttrs, EdgeAttrs>, label: string): number {
  if (!label) return 0;
  const ctx = document.createElement("canvas").getContext("2d");
  if (!ctx) return 0;
  ctx.font = `${sigma.getSetting("labelWeight")} ${sigma.getSetting("labelSize")}px ${sigma.getSetting("labelFont")}`;
  return ctx.measureText(label).width + 12;
}

/**
 * The edge whose label (drawn at the middle of the edge, beside it) is at the
 * viewport point, if edge labels are shown. Straight edges only; curved edges
 * are matched at the middle of their chord.
 */
export function edgeLabelAt(sigma: Sigma<NodeAttrs, EdgeAttrs>, x: number, y: number): string | null {
  if (!sigma.getSetting("renderEdgeLabels")) return null;
  const graph = sigma.getGraph();
  if (graph.size > 2000) return null;
  const ctx = document.createElement("canvas").getContext("2d");
  if (!ctx) return null;
  const size = sigma.getSetting("edgeLabelSize");
  ctx.font = `${sigma.getSetting("edgeLabelWeight")} ${size}px ${sigma.getSetting("edgeLabelFont")}`;
  let best: { key: string; d: number } | null = null;
  graph.forEachEdge((key, attrs, s, t) => {
    const e = sigma.getEdgeDisplayData(key);
    const a = sigma.getNodeDisplayData(s);
    const b = sigma.getNodeDisplayData(t);
    if (!e || e.hidden || !e.label || !a || !b || a.hidden || b.hidden) return;
    const p = sigma.framedGraphToViewport(a);
    const q = sigma.framedGraphToViewport(b);
    const len = Math.hypot(q.x - p.x, q.y - p.y);
    if (len < 1) return;
    const ux = (q.x - p.x) / len;
    const uy = (q.y - p.y) / len;
    const mx = (p.x + q.x) / 2;
    const my = (p.y + q.y) / 2;
    const along = (x - mx) * ux + (y - my) * uy;
    const across = Math.abs(-(x - mx) * uy + (y - my) * ux);
    const half = ctx.measureText(String(attrs.label)).width / 2 + 4;
    if (Math.abs(along) <= half && across <= size + 8 && (!best || across < best.d)) best = { key, d: across };
  });
  return best ? (best as { key: string }).key : null;
}

function baseSize(attrs: NodeAttrs, graph: CanvasGraph, key: string, mode: Settings["nodeSize"]): number {
  if (mode === "fixed") return attrs.size;
  const boost = attrs.node.kind === "Domain" || attrs.node.kind === "AZTenant" ? 3 : 0;
  return Math.min(22, 4 + boost + 2.2 * Math.sqrt(graph.degree(key)));
}

/** Up to this many nodes, "auto" labels do not depend on the zoom: zooming out to
 * fit (beside an open legend, a drawer) must not hide them. Sigma's label grid
 * still keeps them from overlapping. */
export const AUTO_LABEL_ALL_MAX = 300;

/** Settings that depend on the appearance options rather than on individual items. */
export function sigmaSettingsFor(view: ViewState, edgeCount: number, nodeCount: number): Partial<SigmaSettings<NodeAttrs, EdgeAttrs>> {
  const { settings, colors } = view;
  return {
    labelColor: { color: colors.text },
    edgeLabelColor: { color: colors.textMuted },
    renderLabels: settings.labelMode !== "hover" && settings.labelMode !== "off",
    renderEdgeLabels: edgeLabelsShown(settings.edgeLabels, edgeCount),
    labelRenderedSizeThreshold: settings.labelMode === "auto" && nodeCount > AUTO_LABEL_ALL_MAX ? 6 : 0,
  };
}

export function createRenderer(
  container: HTMLElement,
  store: GraphStore,
  view: { current: ViewState },
): Sigma<NodeAttrs, EdgeAttrs> {
  const graph: CanvasGraph = store.graph;
  const labels = labelRenderer(view);
  const sigma = new Sigma<NodeAttrs, EdgeAttrs>(graph, container, {
    allowInvalidContainer: true,
    enableEdgeEvents: true,
    defaultNodeType: "ring",
    defaultEdgeType: "arrow",
    nodeProgramClasses: { ring: NodeProgram },
    edgeProgramClasses: { arrow: ArrowProgram, curved: CurvedArrowProgram },
    labelFont: "Inter, 'Segoe UI', system-ui, sans-serif",
    labelSize: 12,
    labelWeight: "500",
    edgeLabelSize: 11,
    stagePadding: 64,
    zIndex: true,
    minCameraRatio: 0.02,
    maxCameraRatio: 20,
    defaultDrawNodeHover: hoverRenderer(view),
    defaultDrawNodeLabel: labels.draw,
    // Colliding labels are skipped when drawn, so the grid may offer more of them.
    labelDensity: 2,
    // Gentler wheel zoom (sigma's default is 1.7 per notch).
    zoomingRatio: 1.3,
    ...sigmaSettingsFor(view.current, graph.size, graph.order),
    nodeReducer: (key, attrs) => {
      const { colors, selected, hoveredNode, settings } = view.current;
      const n = attrs.node;
      const res: DisplayNode = { ...attrs };
      if (settings.hiddenNodeKinds.includes(n.kind)) {
        res.hidden = true;
        return res;
      }
      res.color = settings.kindColors[n.kind] ?? attrs.color;
      res.size = baseSize(attrs, graph, key, settings.nodeSize);
      if (n.tier0) {
        res.ringTier0 = 0.22;
        res.ringTier0Color = colors.tier0Ring;
        res.ringGap = 0.08;
        res.ringGapColor = colors.background;
      }
      const zc = view.current.zoneColor(key);
      if (zc) {
        res.ringZone = 0.3;
        res.ringZoneColor = zc;
      }
      if (n.owned) {
        // As visible as the Tier Zero ring: a thick red ring on a slightly larger node.
        res.ringOwned = 0.42;
        res.size = Math.max(res.size as number, 7) * 1.2;
        res.ownedMark = true;
      }

      const onPath = store.highlight.nodes.has(key);
      if (settings.dimOffPath && store.highlight.nodes.size > 0 && !onPath && key !== selected) {
        res.color = mix(res.color as string, colors.background, 0.75);
        res.label = "";
      }
      if (settings.labelMode === "always") res.forceLabel = true;
      if (settings.labelMode === "selected") {
        if (key === selected || key === hoveredNode) res.forceLabel = true;
        else res.label = "";
      }
      if (key === selected) {
        res.highlighted = true;
        res.selectedMark = true;
        res.zIndex = 2;
        res.size = (res.size as number) * 1.35;
      } else if (onPath) {
        res.zIndex = 1;
      }
      return res;
    },
    edgeReducer: (key, attrs) => {
      const { colors, selected, hoveredEdge, settings, isTraversable } = view.current;
      const traversable = isTraversable(attrs.kind);
      // Non-traversable kinds (trust records, TrustedBy, SyncedToADGroup, ADCS plumbing …) are
      // informational: drawn faded and thinner so attack edges stand out.
      const res: DisplayEdge = { ...attrs, color: traversable ? colors.edge : mix(colors.edge, colors.background, 0.55) };
      if (!traversable) res.size = Math.max(0.5, (attrs.size ?? 1) * 0.6);
      if (settings.hiddenEdgeKinds.includes(attrs.kind) || (settings.hideNonTraversable && !traversable)) {
        res.hidden = true;
        return res;
      }
      const src = graph.source(key);
      const dst = graph.target(key);
      if (settings.edgeCurves) {
        res.type = "curved";
        // Spread parallel edges between the same pair so every kind stays visible.
        res.curvature = 0.2 + 0.18 * Math.max(0, graph.edges(src, dst).indexOf(key));
      }
      const highlighted = store.highlight.edges.has(key);
      if (highlighted) {
        const style = settings.pathHighlight;
        res.color = style === "thick" ? colors.edge : colors.accent;
        res.size = style === "accent" ? 3 : 5;
        res.zIndex = 1;
      } else if (settings.dimOffPath && store.highlight.edges.size > 0) {
        res.color = mix(colors.edge, colors.background, 0.6);
        res.label = "";
      }
      if (selected && (src === selected || dst === selected)) {
        res.size = Math.max(res.size, 2.4);
        res.zIndex = 1;
      }
      if (key === hoveredEdge) {
        res.color = colors.accent;
        res.size = Math.max(res.size, 3.5);
        res.zIndex = 2;
      }
      return res;
    },
  });
  sigma.on("beforeRender", () => labels.reset(sigma));
  widenEdgeHits(sigma);
  return sigma;
}

/** Offsets (pixels) tried around the pointer when looking for an edge: thin edges are hard to hit. */
const EDGE_HIT_OFFSETS: [number, number][] = [[0, 0]];
for (const r of [3, 6]) {
  for (let i = 0; i < 8; i++) {
    const a = (i / 8) * Math.PI * 2;
    EDGE_HIT_OFFSETS.push([Math.round(Math.cos(a) * r), Math.round(Math.sin(a) * r)]);
  }
}

/** Lets edge hover and clicks hit within about 6 px of an edge instead of its exact pixels. */
function widenEdgeHits(sigma: Sigma<NodeAttrs, EdgeAttrs>): void {
  const s = sigma as unknown as { getEdgeAtPoint: (x: number, y: number) => string | null };
  const exact = s.getEdgeAtPoint.bind(sigma);
  s.getEdgeAtPoint = (x, y) => {
    for (const [dx, dy] of EDGE_HIT_OFFSETS) {
      const e = exact(x + dx, y + dy);
      if (e) return e;
    }
    return null;
  };
}

/** Flattens sigma's layered canvases into one PNG and downloads it. */
export function exportPng(sigma: Sigma<NodeAttrs, EdgeAttrs>, background: string): void {
  sigma.refresh(); // synchronous render so WebGL buffers are still populated below
  const layers = sigma.getCanvases();
  const ref = layers.edges ?? Object.values(layers)[0];
  if (!ref) return;
  const out = document.createElement("canvas");
  out.width = ref.width;
  out.height = ref.height;
  const ctx = out.getContext("2d");
  if (!ctx) return;
  ctx.fillStyle = background;
  ctx.fillRect(0, 0, out.width, out.height);
  for (const id of ["edges", "edgeLabels", "nodes", "labels", "hovers", "hoverNodes"]) {
    const layer = layers[id];
    if (layer) ctx.drawImage(layer, 0, 0, out.width, out.height);
  }
  out.toBlob((blob) => {
    if (!blob) return;
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `copperhound-${new Date().toISOString().replace(/[:.]/g, "-")}.png`;
    a.click();
    window.setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  });
}

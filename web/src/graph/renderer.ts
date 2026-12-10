// Sigma setup: programs, theme- and settings-aware reducers, hover drawing and PNG export.

import { createEdgeCurveProgram } from "@sigma/edge-curve";
import { createNodeBorderProgram } from "@sigma/node-border";
import Sigma from "sigma";
import { createEdgeArrowProgram, type NodeHoverDrawingFunction } from "sigma/rendering";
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

function hoverRenderer(view: { current: ViewState }): NodeHoverDrawingFunction<NodeAttrs, EdgeAttrs> {
  return (ctx, data, settings) => {
    const { colors } = view.current;
    ctx.beginPath();
    ctx.arc(data.x, data.y, data.size + 3, 0, Math.PI * 2);
    ctx.strokeStyle = colors.accent;
    ctx.lineWidth = 2;
    ctx.stroke();
    if (view.current.settings.labelMode === "off") return;
    const label = typeof data.label === "string" ? data.label : "";
    if (!label) return;
    const size = settings.labelSize;
    ctx.font = `600 ${size}px ${settings.labelFont}`;
    const w = ctx.measureText(label).width;
    const pad = 4;
    ctx.fillStyle = colors.surface;
    ctx.shadowColor = "rgba(0,0,0,0.45)";
    ctx.shadowBlur = 10;
    ctx.beginPath();
    ctx.roundRect(data.x + data.size + 2, data.y - size / 2 - pad, w + pad * 2, size + pad * 2, 4);
    ctx.fill();
    ctx.shadowBlur = 0;
    ctx.fillStyle = colors.text;
    ctx.fillText(label, data.x + data.size + 2 + pad, data.y + size / 3);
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
    if (a.label) labels.push({ x: a.x, w: a.size + 4 + ctx.measureText(a.label).width });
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
  return new Sigma<NodeAttrs, EdgeAttrs>(graph, container, {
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
    labelDensity: 0.9,
    stagePadding: 64,
    zIndex: true,
    minCameraRatio: 0.02,
    maxCameraRatio: 20,
    defaultDrawNodeHover: hoverRenderer(view),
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
      if (n.owned) res.ringOwned = 0.24;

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

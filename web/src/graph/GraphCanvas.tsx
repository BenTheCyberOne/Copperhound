import { useCallback, useEffect, useRef, useState, useSyncExternalStore } from "react";
import type Sigma from "sigma";
import type { Node } from "../api/types";
import { Derivation } from "../components/Derivation";
import { EdgeHelpView } from "../components/EdgeHelp";
import { KindBadge } from "../components/KindBadge";
import { SessionInfo } from "../components/SessionInfo";
import { useNodeActions, type NodeAction } from "../components/useNodeActions";
import { edgeLabelsShown, EDGE_LABELS_AUTO_MAX } from "../settings/settings";
import { useSettings } from "../settings/SettingsContext";
import { useApp } from "../state/AppContext";
import { useCatalog } from "../state/CatalogContext";
import { GetStarted } from "../components/GetStarted";
import { useFixList } from "../state/FixListContext";
import { useZones } from "../state/ZonesContext";
import { downloadCanvas, parseCanvasFile, positionsOf, resolveCanvasFile } from "./canvasFile";
import { ContextMenu } from "./ContextMenu";
import { downloadPathCsv } from "./hops";
import { stopForceLayout } from "./layout";
import { Legend } from "./Legend";
import { AUTO_LABEL_ALL_MAX, createRenderer, exportPng, fitCameraState, labelAwareBBox, readThemeColors, sigmaSettingsFor, type ViewState } from "./renderer";
import type { EdgeAttrs, NodeAttrs } from "./store";

type MenuState = { type: "node" | "edge" | "export"; id: string; x: number; y: number };

/** Width of the open legend (bottom left) that a fitted graph should keep clear of. */
function legendInset(container: HTMLElement): number {
  const legend = container.parentElement?.querySelector<HTMLElement>(".legend");
  if (!legend || !legend.querySelector(".legend-body")) return 0;
  // Only worth avoiding when it covers a real share of the canvas height.
  if (legend.offsetHeight < container.clientHeight * 0.25) return 0;
  return legend.offsetLeft + legend.offsetWidth;
}

function NodeMenu({ node, x, y, onClose }: { node: Node; x: number; y: number; onClose: () => void }) {
  const actions = useNodeActions(node, { includeRemove: true });
  return <ContextMenu title={node.name} actions={actions} x={x} y={y} onClose={onClose} />;
}

/** Details for a clicked edge: every kind between the two nodes, with its help text. */
function EdgePanel({ edgeKey, onClose }: { edgeKey: string; onClose: () => void }) {
  const { store, select, notify } = useApp();
  const { isComposite } = useCatalog();
  const fixList = useFixList();
  const g = store.graph;
  const s = g.source(edgeKey);
  const d = g.target(edgeKey);
  const src = g.getNodeAttribute(s, "node");
  const dst = g.getNodeAttribute(d, "node");
  const kinds = g.edges(s, d).map((e) => g.getEdgeAttribute(e, "kind"));
  const clicked = g.getEdgeAttribute(edgeKey, "kind");
  const ordered = [clicked, ...kinds.filter((k) => k !== clicked)];
  return (
    <aside className="edge-panel" aria-label="Edge details">
      <div className="drawer-head">
        <h2 className="drawer-title">{kinds.length > 1 ? `${kinds.length} edges` : "Edge"}</h2>
        <button type="button" className="icon-btn" aria-label="Close edge details" onClick={onClose}>
          ×
        </button>
      </div>
      <div className="edge-panel-body">
        <div className="edge-ends">
          <button type="button" className="hop-node" onClick={() => select(src.id)} title="Show details">
            <KindBadge kind={src.kind} />
            <span className="ellipsis">{src.name}</span>
          </button>
          <span className="muted" aria-hidden="true">
            ↓
          </span>
          <button type="button" className="hop-node" onClick={() => select(dst.id)} title="Show details">
            <KindBadge kind={dst.kind} />
            <span className="ellipsis">{dst.name}</span>
          </button>
        </div>
        {ordered.map((kind) => (
          <div key={kind} className="edge-panel-kind">
            <EdgeHelpView kind={kind} />
            {isComposite(kind) && <Derivation key={`${src.id}-${dst.id}-${kind}`} src={src.id} dst={dst.id} kind={kind} />}
            {kind === "HasSession" && <SessionInfo src={src.id} dst={dst.id} />}
            <button
              type="button"
              className="small"
              onClick={() => {
                const added = fixList.addEdges([{ src, dst, kind }]);
                notify(added > 0 ? `Added ${kind} edge to the fix list (Remediation).` : "That edge is already in the fix list.");
              }}
            >
              Add to fix list
            </button>
          </div>
        ))}
      </div>
    </aside>
  );
}

interface Tooltip {
  x: number;
  y: number;
  kinds: string[];
  src: string;
  dst: string;
}

export function GraphCanvas({
  active,
  tableOpen,
  onToggleTable,
}: {
  active: boolean;
  tableOpen: boolean;
  onToggleTable: (open: boolean) => void;
}) {
  const { store, selectedId, select, addToCanvas, setAddToCanvas, relayout, openSettings, stale, reloadCanvas, notify } = useApp();
  const { settings, theme, update } = useSettings();
  const { isTraversable, generation, kindStylesVersion, health } = useCatalog();
  useEffect(() => {
    if (kindStylesVersion > 0) store.recolor();
  }, [kindStylesVersion, store]);
  const importInput = useRef<HTMLInputElement>(null);
  const importCanvas = async (file: File) => {
    try {
      const f = parseCanvasFile(await file.text());
      const r = await resolveCanvasFile(f);
      store.clear();
      store.generation = generation;
      store.merge({ nodes: r.nodes, edges: r.edges }, true);
      store.setPositions(positionsOf(f, r.nodes));
      store.requestFit();
      select(null);
      const missing = [
        r.missingNodes > 0 ? `${r.missingNodes} objects` : null,
        r.missingEdges > 0 ? `${r.missingEdges} relationships` : null,
      ].filter(Boolean);
      notify(
        `Imported ${r.nodes.length} nodes and ${r.edges.length} edges.${missing.length > 0 ? ` Not in the current graph: ${missing.join(", ")}.` : ""}`,
        missing.length > 0 ? "warn" : "info",
      );
    } catch (e) {
      notify(`Canvas import failed: ${e instanceof Error ? e.message : String(e)}`, "error");
    }
  };
  const { zones, members } = useZones();
  const fixList = useFixList();
  const containerRef = useRef<HTMLDivElement>(null);
  const sigmaRef = useRef<Sigma<NodeAttrs, EdgeAttrs> | null>(null);
  const view = useRef<ViewState>({
    colors: readThemeColors(),
    settings,
    isTraversable,
    selected: null,
    hoveredNode: null,
    hoveredEdge: null,
    zoneColor: () => null,
  });
  const selectRef = useRef(select);
  selectRef.current = select;
  const [menu, setMenu] = useState<MenuState | null>(null);
  /** Edge whose details panel is open (clicked, or "About this edge"). */
  const [edgePanel, setEdgePanel] = useState<string | null>(null);
  const [tooltip, setTooltip] = useState<Tooltip | null>(null);
  const [layingOut, setLayingOut] = useState(false);
  const [reloading, setReloading] = useState(false);

  useSyncExternalStore(store.subscribe, store.version);
  const g = store.graph;

  useEffect(() => {
    const container = containerRef.current;
    if (!container) return;
    const sigma = createRenderer(container, store, view);
    sigmaRef.current = sigma;
    // Reducers only re-run for re-processed items, so hover changes refresh just those items.
    const refreshItems = (nodes: string[], edges: string[]) => sigma.refresh({ partialGraph: { nodes, edges } });

    let dragged: string | null = null;
    sigma.on("clickNode", ({ node }) => {
      selectRef.current(Number(node));
      setMenu(null);
    });
    sigma.on("rightClickNode", ({ node, event }) => {
      event.original.preventDefault();
      setMenu({ type: "node", id: node, x: event.x, y: event.y });
    });
    sigma.on("rightClickEdge", ({ edge, event }) => {
      event.original.preventDefault();
      setMenu({ type: "edge", id: edge, x: event.x, y: event.y });
    });
    sigma.on("clickEdge", ({ edge }) => {
      setEdgePanel(edge);
      setMenu(null);
      // The panel shows the same and more; the tooltip would sit on top of it.
      setTooltip(null);
    });
    sigma.on("clickStage", () => setMenu(null));
    sigma.on("enterNode", ({ node }) => {
      view.current.hoveredNode = node;
      if (view.current.settings.labelMode === "selected") refreshItems([node], []);
    });
    sigma.on("leaveNode", ({ node }) => {
      view.current.hoveredNode = null;
      if (view.current.settings.labelMode === "selected") refreshItems([node], []);
    });
    sigma.on("enterEdge", ({ edge, event }) => {
      view.current.hoveredEdge = edge;
      const s = store.graph.source(edge);
      const d = store.graph.target(edge);
      setTooltip({
        x: event.x,
        y: event.y,
        kinds: store.graph.edges(s, d).map((e) => store.graph.getEdgeAttribute(e, "kind")),
        src: store.graph.getNodeAttribute(s, "label"),
        dst: store.graph.getNodeAttribute(d, "label"),
      });
      refreshItems([], [edge]);
    });
    sigma.on("leaveEdge", ({ edge }) => {
      view.current.hoveredEdge = null;
      setTooltip(null);
      refreshItems([], [edge]);
    });

    // Node dragging, with the primary button only: a right-click opens the
    // context menu, whose release never reaches the canvas.
    sigma.on("downNode", ({ node, event }) => {
      const o = event.original;
      if ("button" in o && o.button !== 0) return;
      dragged = node;
      stopForceLayout();
      if (!sigma.getCustomBBox()) sigma.setCustomBBox(sigma.getBBox());
    });
    sigma.on("moveBody", ({ event }) => {
      if (!dragged) return;
      // The release happened elsewhere (outside the canvas, over a menu or dialog).
      const o = event.original;
      if ("buttons" in o && (o.buttons & 1) === 0) {
        dragged = null;
        return;
      }
      const pos = sigma.viewportToGraph(event);
      store.graph.mergeNodeAttributes(dragged, { x: pos.x, y: pos.y });
      event.preventSigmaDefault();
      event.original.preventDefault();
    });
    const endDrag = () => {
      dragged = null;
    };
    sigma.on("upNode", endDrag);
    sigma.on("upStage", endDrag);

    const preventNative = (e: MouseEvent) => e.preventDefault();
    container.addEventListener("contextmenu", preventNative);

    // Whether the user zoomed or panned since the last fit: if so, resizes and
    // soft fit requests keep their view instead of reframing the graph.
    let userMoved = false;
    let panning = false;
    sigma.on("downStage", () => {
      panning = true;
    });
    const onWheel = () => {
      userMoved = true;
    };
    const onPointerMove = (e: PointerEvent) => {
      if (panning && e.buttons !== 0) userMoved = true;
    };
    const onPointerUp = () => {
      panning = false;
    };
    const onTouchMove = (e: TouchEvent) => {
      if (e.touches.length > 1) userMoved = true;
    };
    container.addEventListener("wheel", onWheel, { passive: true });
    container.addEventListener("pointermove", onPointerMove);
    window.addEventListener("pointerup", onPointerUp);
    container.addEventListener("touchmove", onTouchMove, { passive: true });

    const fit = (animate: boolean) => {
      if (container.clientWidth === 0 || container.clientHeight === 0) return;
      // Full refresh recomputes the graph extent (partial refreshes after
      // per-node position updates do not), so the reset frames everything,
      // including the labels beside the right-most nodes.
      const bbox = labelAwareBBox(sigma);
      if (bbox) sigma.setCustomBBox(bbox);
      sigma.refresh();
      const target = fitCameraState(sigma, legendInset(container));
      userMoved = false;
      const cam = sigma.getCamera();
      if (animate) void cam.animate(target, { duration: 400 });
      else cam.setState(target);
    };

    // The details drawer, the bottom dock and the window all resize the canvas:
    // keep the graph framed unless the user has moved the view themselves.
    let size = { w: container.clientWidth, h: container.clientHeight };
    let frame = 0;
    const resizeObs = new ResizeObserver(() => {
      window.cancelAnimationFrame(frame);
      frame = window.requestAnimationFrame(() => {
        const w = container.clientWidth;
        const h = container.clientHeight;
        if (w === 0 || h === 0 || (w === size.w && h === size.h)) return;
        size = { w, h };
        // Pixels per unit of the framed graph: sigma rescales the drawing with the
        // canvas, so a narrower canvas (an opened drawer) would squeeze it.
        const probe = () => {
          const a = sigma.framedGraphToViewport({ x: 0, y: 0 });
          const b = sigma.framedGraphToViewport({ x: 1, y: 0 });
          return Math.hypot(b.x - a.x, b.y - a.y);
        };
        const before = probe();
        sigma.resize();
        const sel = view.current.selected;
        const d = sel ? sigma.getNodeDisplayData(sel) : undefined;
        if (!d && !userMoved && store.graph.order > 0) {
          fit(false);
          return;
        }
        // A node is selected (its drawer opened) or the view was moved by hand: keep
        // the on-screen scale, so labels do not pile up, and bring the selected node
        // back into view if the narrower canvas hid it.
        const cam = sigma.getCamera();
        const after = probe();
        if (before > 0 && after > 0) cam.setState({ ratio: cam.ratio * (after / before) });
        sigma.refresh();
        if (d) {
          const p = sigma.framedGraphToViewport({ x: d.x, y: d.y });
          const margin = 40;
          if (p.x < margin || p.y < margin || p.x > w - margin || p.y > h - margin) {
            void cam.animate({ x: d.x, y: d.y }, { duration: 300 });
          }
        }
      });
    });
    resizeObs.observe(container);

    const offFit = store.onFitRequest(({ soft }) => {
      if (soft && userMoved) return;
      fit(true);
    });

    // While a layout moves nodes, let sigma frame the moving graph (the custom box
    // would leave it off screen); the fit at the end of the layout frames it again.
    const offLayout = store.onLayoutStart(() => {
      sigma.setCustomBBox(null);
      if (!userMoved) sigma.getCamera().setState({ x: 0.5, y: 0.5, ratio: 1, angle: 0 });
    });

    // Centre the camera on a node (canvas table double-click, search pick).
    const offFocus = store.onFocusRequest((key) => {
      const d = sigma.getNodeDisplayData(key);
      if (!d) return;
      const cam = sigma.getCamera();
      userMoved = true;
      void cam.animate({ x: d.x, y: d.y, ratio: Math.min(cam.ratio, 0.6) }, { duration: 400 });
    });

    return () => {
      offFit();
      offLayout();
      offFocus();
      window.cancelAnimationFrame(frame);
      resizeObs.disconnect();
      container.removeEventListener("wheel", onWheel);
      container.removeEventListener("pointermove", onPointerMove);
      window.removeEventListener("pointerup", onPointerUp);
      container.removeEventListener("touchmove", onTouchMove);
      container.removeEventListener("contextmenu", preventNative);
      stopForceLayout();
      sigma.kill();
      sigmaRef.current = null;
    };
  }, [store]);

  // Edge labels in "auto" mode follow the canvas size.
  const edgeLabelsOn = edgeLabelsShown(settings.edgeLabels, g.size);
  const allLabels = g.order <= AUTO_LABEL_ALL_MAX;

  // Push theme / settings / catalog changes into the renderer.
  useEffect(() => {
    view.current.colors = readThemeColors();
    view.current.settings = settings;
    view.current.isTraversable = isTraversable;
    const sigma = sigmaRef.current;
    if (!sigma) return;
    sigma.setSettings(sigmaSettingsFor(view.current, store.graph.size, store.graph.order));
    sigma.refresh();
  }, [theme, settings, isTraversable, edgeLabelsOn, allLabels, store]);

  // Zone rings: first zone (in list order) the node belongs to whose ring is enabled.
  useEffect(() => {
    const visible = zones.filter((z) => !settings.hiddenZoneRings.includes(z.id) && members.has(z.id));
    view.current.zoneColor = (key) => {
      const id = Number(key);
      return visible.find((z) => members.get(z.id)!.has(id))?.color ?? null;
    };
    sigmaRef.current?.refresh();
  }, [zones, members, settings.hiddenZoneRings]);

  // The canvas is kept mounted while other views are shown; re-measure when it returns.
  useEffect(() => {
    if (!active) return;
    sigmaRef.current?.resize();
    sigmaRef.current?.refresh();
  }, [active]);

  useEffect(() => {
    view.current.selected = selectedId === null ? null : String(selectedId);
    sigmaRef.current?.refresh();
  }, [selectedId]);

  const closeMenu = useCallback(() => setMenu(null), []);

  const runRelayout = () => {
    setLayingOut(true);
    sigmaRef.current?.setCustomBBox(null);
    relayout(() => setLayingOut(false));
  };

  const clear = () => {
    if (settings.confirmClear && !window.confirm(`Remove all ${g.order} nodes from the canvas?`)) return;
    store.clear();
    select(null);
  };

  const reload = async () => {
    setReloading(true);
    await reloadCanvas();
    setReloading(false);
  };

  const menuNode = menu?.type === "node" && g.hasNode(menu.id) ? g.getNodeAttribute(menu.id, "node") : null;
  const edgeActions = (key: string): NodeAction[] => {
    const src = g.getNodeAttribute(g.source(key), "node");
    const dst = g.getNodeAttribute(g.target(key), "node");
    const kind = g.getEdgeAttribute(key, "kind");
    return [
      { id: "about", label: "About this edge", run: () => setEdgePanel(key) },
      {
        id: "fix",
        separatorBefore: true,
        label: "Add edge to fix list",
        run: () => {
          const added = fixList.addEdges([{ src, dst, kind }]);
          notify(added > 0 ? `Added ${kind} edge to the fix list (Remediation).` : "That edge is already in the fix list.");
        },
      },
      { id: "src", label: `Select ${src.name}`, separatorBefore: true, run: () => select(src.id) },
      { id: "dst", label: `Select ${dst.name}`, run: () => select(dst.id) },
      { id: "drop", label: "Remove edge from canvas", danger: true, separatorBefore: true, run: () => store.removeEdge(key) },
    ];
  };
  const menuEdge = menu?.type === "edge" && g.hasEdge(menu.id) ? menu.id : null;
  const path = store.path;
  const exportActions: NodeAction[] = [
    {
      id: "png",
      label: "Image (PNG)",
      run: () => sigmaRef.current && exportPng(sigmaRef.current, view.current.colors.background),
    },
    {
      id: "json",
      label: "Canvas (JSON)",
      title: "Objects, relationships and positions; load it again with Import",
      run: () => downloadCanvas(store),
    },
    {
      id: "path",
      label: path && path.paths.length > 1 ? `Path hops (CSV, ${path.paths.length} paths)` : "Path hops (CSV)",
      title: path ? "One row per step: path, step, source, edge, target" : "Draw a path first (Path tab or a path query)",
      disabled: !path,
      run: () => path && downloadPathCsv(path.paths, path.nodes),
    },
  ];
  const toggleEdgeLabels = () => {
    if (edgeLabelsOn) update({ edgeLabels: "off" });
    // Back to automatic when that shows them; otherwise always on.
    else update({ edgeLabels: g.size > 0 && g.size <= EDGE_LABELS_AUTO_MAX ? "auto" : "on" });
  };
  const edgeLabelsTitle =
    settings.edgeLabels === "auto"
      ? `Edge labels: automatic (shown for up to ${EDGE_LABELS_AUTO_MAX} edges). Click to turn ${edgeLabelsOn ? "off" : "on"}.`
      : `Edge labels: ${settings.edgeLabels}. Click to turn ${edgeLabelsOn ? "off" : "on"}.`;
  const panelEdge = edgePanel !== null && g.hasEdge(edgePanel) ? edgePanel : null;
  const empty = g.order === 0;
  const hiddenCount = g.reduceNodes((n, _, a) => n + (settings.hiddenNodeKinds.includes(a.node.kind) ? 1 : 0), 0);
  const filtersActive =
    settings.hiddenNodeKinds.length + settings.hiddenEdgeKinds.length > 0 || settings.hideNonTraversable || settings.dimOffPath;

  return (
    <div className="canvas-wrap">
      <div className="canvas-toolbar" role="toolbar" aria-label="Canvas">
        <button type="button" onClick={runRelayout} disabled={empty || layingOut} title="Apply the layout chosen in Preferences → Layout">
          {layingOut ? "Laying out…" : "Re-layout"}
        </button>
        <button type="button" onClick={() => store.requestFit()} disabled={empty} title="Fit graph to view">
          Fit
        </button>
        <button type="button" onClick={clear} disabled={empty}>
          Clear
        </button>
        <button
          type="button"
          disabled={empty}
          aria-haspopup="menu"
          aria-expanded={menu?.type === "export"}
          title="Save the canvas as an image or JSON, or the current path as a hop list"
          onClick={(e) => {
            const b = e.currentTarget;
            setMenu(menu?.type === "export" ? null : { type: "export", id: "", x: b.offsetLeft + 10, y: b.offsetTop + b.offsetHeight + 14 });
          }}
        >
          Export ▾
        </button>
        <button type="button" onClick={() => importInput.current?.click()} title="Load a canvas saved with Export JSON (re-resolved against the current graph)">
          Import
        </button>
        <input
          ref={importInput}
          type="file"
          accept=".json,application/json"
          hidden
          onChange={(e) => {
            const file = e.target.files?.[0];
            e.target.value = "";
            if (file) void importCanvas(file);
          }}
        />
        <button
          type="button"
          className={filtersActive ? "active-filter" : ""}
          onClick={() => openSettings("filters")}
          aria-label={filtersActive ? "Filters (active)" : "Filters"}
        >
          Filters{filtersActive ? " •" : ""}
        </button>
        <button
          type="button"
          className={edgeLabelsOn ? "active-filter" : ""}
          aria-pressed={edgeLabelsOn}
          onClick={toggleEdgeLabels}
          disabled={empty}
          title={edgeLabelsTitle}
        >
          Edge labels
        </button>
        <button type="button" onClick={() => void reload()} disabled={empty || reloading} title="Re-fetch canvas nodes from the server">
          {reloading ? "Refreshing…" : "Refresh"}
        </button>
        <button
          type="button"
          className={tableOpen ? "active-filter" : ""}
          aria-pressed={tableOpen}
          onClick={() => onToggleTable(!tableOpen)}
          title="Show the canvas nodes as a sortable table"
        >
          Table
        </button>
        <label className="toggle" title="When on, query, path and “Show on canvas” results are added to what is on the canvas; when off they replace it">
          <input type="checkbox" checked={addToCanvas} onChange={(e) => setAddToCanvas(e.target.checked)} />
          Add to canvas
        </label>
        <span className="muted canvas-count">
          {g.order} nodes · {g.size} edges{hiddenCount > 0 ? ` · ${hiddenCount} hidden` : ""}
        </span>
      </div>

      <div className="canvas-banners">
        {stale && (
          <div className="canvas-banner stale" role="alert">
            <span>Graph was rebuilt — canvas ids are stale.</span>
            <button type="button" className="small primary" onClick={() => void reload()} disabled={reloading}>
              {reloading ? "Reloading…" : "Reload canvas"}
            </button>
            <button type="button" className="small" onClick={() => store.clear()}>
              Clear
            </button>
          </div>
        )}
        {store.capDropped > 0 && (
          <div className="canvas-banner" role="status">
            Rendering capped at {store.maxNodes.toLocaleString()} nodes — {store.capDropped} nodes from the last result are not
            shown. Narrow the query, turn off “Add to canvas”, or raise the cap in Preferences → Behaviour.
          </div>
        )}
      </div>

      <div ref={containerRef} className="sigma-container" aria-label="Graph canvas" />

      {empty && (
        <div className="canvas-empty">
          {health && !health.graph_loaded ? (
            <GetStarted compact />
          ) : (
            <>
              <p>The canvas is empty.</p>
              <p className="muted">Search for an object above, run a prebuilt query, or find a path.</p>
            </>
          )}
        </div>
      )}

      {tooltip && (
        <div className="edge-tooltip" style={{ left: tooltip.x + 14, top: tooltip.y + 14 }} role="tooltip">
          <div className="edge-tooltip-kinds">{tooltip.kinds.join(" · ")}</div>
          <div className="muted">
            {tooltip.src} → {tooltip.dst}
          </div>
        </div>
      )}

      {menu && menuNode && <NodeMenu node={menuNode} x={menu.x} y={menu.y} onClose={closeMenu} />}
      {menu?.type === "export" && <ContextMenu title="Export" actions={exportActions} x={menu.x} y={menu.y} onClose={closeMenu} />}
      {menu && menuEdge && (
        <ContextMenu
          title={`${g.getEdgeAttribute(menuEdge, "kind")} edge`}
          actions={edgeActions(menuEdge)}
          x={menu.x}
          y={menu.y}
          onClose={closeMenu}
        />
      )}

      {panelEdge && <EdgePanel edgeKey={panelEdge} onClose={() => setEdgePanel(null)} />}

      <Legend />
    </div>
  );
}

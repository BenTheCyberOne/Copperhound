import { useCallback, useEffect, useRef, useState, useSyncExternalStore } from "react";
import type Sigma from "sigma";
import type { Node } from "../api/types";
import { useNodeActions, type NodeAction } from "../components/useNodeActions";
import { edgeLabelsShown, EDGE_LABELS_AUTO_MAX } from "../settings/settings";
import { useSettings } from "../settings/SettingsContext";
import { useApp } from "../state/AppContext";
import { useConfirm } from "../components/ConfirmDialog";
import { useCatalog } from "../state/CatalogContext";
import { GetStarted } from "../components/GetStarted";
import { useFixList } from "../state/FixListContext";
import { useZones } from "../state/ZonesContext";
import { downloadCanvas, parseCanvasFile, positionsOf, resolveCanvasFile } from "./canvasFile";
import { dismissActionToast, drawAnyway, showEdge, useActionToast, useActivity, useShownEdge } from "./canvasUi";
import { ContextMenu } from "./ContextMenu";
import { downloadPathCsv } from "./hops";
import { setViewAspect, stopForceLayout } from "./layout";
import { Legend } from "./Legend";
import { AUTO_LABEL_ALL_MAX, createRenderer, edgeLabelAt, exportPng, fitCameraState, labelAwareBBox, labelWidth, readThemeColors, sigmaSettingsFor, type ViewState } from "./renderer";
import type { EdgeAttrs, NodeAttrs } from "./store";
import { useListOnly } from "./useListOnly";

type MenuState = { type: "node" | "edge" | "export" | "more"; id: string; x: number; y: number };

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

/** Typing in a field, or a dialog / the Help panel is open: canvas keys stay off. */
function keysBlocked(e: KeyboardEvent): boolean {
  const t = e.target;
  if (t instanceof HTMLElement && (t.isContentEditable || t.closest("input, textarea, select") !== null)) return true;
  return document.querySelector("dialog[open], .help-panel, .modal-backdrop") !== null;
}

/** Toolbar layout by canvas width: everything, the common buttons plus "⋯", or the fewest. */
type ToolbarMode = "full" | "compact" | "narrow";

function toolbarMode(width: number): ToolbarMode {
  return width >= 940 ? "full" : width >= 540 ? "compact" : "narrow";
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
  const activity = useActivity();
  const actionToast = useActionToast();
  const shownEdge = useShownEdge();
  const { listOnly, signature } = useListOnly();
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
  const wrapRef = useRef<HTMLDivElement>(null);
  const toolbarRef = useRef<HTMLDivElement>(null);
  const [mode, setMode] = useState<ToolbarMode>("full");
  /** Height the toolbar takes at the top: the graph is drawn below it. */
  const [toolbarH, setToolbarH] = useState(46);
  const [tooltip, setTooltip] = useState<Tooltip | null>(null);
  const [layingOut, setLayingOut] = useState(false);
  const [reloading, setReloading] = useState(false);

  useSyncExternalStore(store.subscribe, store.version);
  const g = store.graph;
  const [confirm, confirmDialog] = useConfirm();

  useEffect(() => {
    const container = containerRef.current;
    if (!container) return;
    const sigma = createRenderer(container, store, view);
    sigmaRef.current = sigma;
    // Reducers only re-run for re-processed items, so hover changes refresh just those items.
    const refreshItems = (nodes: string[], edges: string[]) => sigma.refresh({ partialGraph: { nodes, edges } });

    let dragged: string | null = null;
    sigma.on("clickNode", ({ node }) => {
      showEdge(null);
      selectRef.current(Number(node));
      setMenu(null);
    });
    sigma.on("rightClickNode", ({ node, event }) => {
      event.original.preventDefault();
      setMenu({ type: "node", id: node, x: event.x, y: event.y + container.offsetTop });
    });
    sigma.on("rightClickEdge", ({ edge, event }) => {
      event.original.preventDefault();
      setMenu({ type: "edge", id: edge, x: event.x, y: event.y + container.offsetTop });
    });
    const openEdge = (edge: string) => {
      showEdge(edge);
      setMenu(null);
      // The drawer shows the same and more.
      setTooltip(null);
    };
    sigma.on("clickEdge", ({ edge }) => openEdge(edge));
    sigma.on("clickStage", ({ event }) => {
      setMenu(null);
      // Edge labels are clickable too: they sit beside the edge, outside its hit area.
      const hit = edgeLabelAt(sigma, event.x, event.y);
      if (hit) openEdge(hit);
    });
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
      container.style.cursor = "pointer";
      const s = store.graph.source(edge);
      const d = store.graph.target(edge);
      setTooltip({
        x: event.x,
        y: event.y + container.offsetTop,
        kinds: store.graph.edges(s, d).map((e) => store.graph.getEdgeAttribute(e, "kind")),
        src: store.graph.getNodeAttribute(s, "label"),
        dst: store.graph.getNodeAttribute(d, "label"),
      });
      refreshItems([], [edge]);
    });
    sigma.on("leaveEdge", ({ edge }) => {
      view.current.hoveredEdge = null;
      container.style.cursor = "";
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
        setViewAspect(w / h);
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
        // The drawer opened or closed, or the window changed: reframe the graph,
        // labels included, unless the user moved the view themselves.
        if (!userMoved && store.graph.order > 0) {
          fit(false);
          return;
        }
        // The view was moved by hand: keep the on-screen scale, and bring the selected
        // node (and its label) back into view if the narrower canvas hid it.
        const cam = sigma.getCamera();
        const after = probe();
        if (before > 0 && after > 0) cam.setState({ ratio: cam.ratio * (after / before) });
        sigma.refresh();
        if (d) {
          const p = sigma.framedGraphToViewport({ x: d.x, y: d.y });
          const margin = 40;
          const label = labelWidth(sigma, d.label ?? "");
          if (p.x < margin || p.y < margin || p.x + label > w - margin || p.y > h - margin) {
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

    // Highlight changes (a path picked in the hop list) are not graph events: redraw on store changes.
    const offStore = store.subscribe(() => sigma.scheduleRefresh());

    // Centre the camera on a node (canvas table double-click, search pick).
    const offFocus = store.onFocusRequest((key) => {
      const d = sigma.getNodeDisplayData(key);
      if (!d) return;
      const cam = sigma.getCamera();
      userMoved = true;
      void cam.animate({ x: d.x, y: d.y, ratio: Math.min(cam.ratio, 0.6) }, { duration: 400 });
    });

    return () => {
      offStore();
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

  // Toolbar layout follows the canvas width; the graph is drawn below the toolbar.
  useEffect(() => {
    const wrap = wrapRef.current;
    const bar = toolbarRef.current;
    if (!wrap || !bar) return;
    const obs = new ResizeObserver(() => {
      if (wrap.clientWidth > 0) setMode(toolbarMode(wrap.clientWidth));
      if (bar.offsetHeight > 0) setToolbarH(bar.offsetTop + bar.offsetHeight + 6);
    });
    obs.observe(wrap);
    obs.observe(bar);
    return () => obs.disconnect();
  }, []);

  // An open edge that is no longer drawn (Back, Clear, a new result) closes.
  useEffect(() => {
    if (shownEdge !== null && !g.hasEdge(shownEdge)) showEdge(null);
  });

  const goBack = useCallback(() => {
    if (!store.back()) return;
    stopForceLayout();
    if (selectedId !== null && !store.has(selectedId)) select(null);
  }, [select, selectedId, store]);
  const goForward = useCallback(() => {
    if (!store.forward()) return;
    stopForceLayout();
    if (selectedId !== null && !store.has(selectedId)) select(null);
  }, [select, selectedId, store]);

  // Ctrl+Z / Ctrl+Shift+Z (or Ctrl+Y): canvas back and forward. Esc closes the details drawer.
  useEffect(() => {
    if (!active) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.defaultPrevented || e.isComposing || keysBlocked(e)) return;
      const mod = e.ctrlKey || e.metaKey;
      const key = e.key.toLowerCase();
      if (mod && !e.altKey && key === "z") {
        e.preventDefault();
        if (e.shiftKey) goForward();
        else goBack();
      } else if (mod && !e.altKey && !e.shiftKey && key === "y") {
        e.preventDefault();
        goForward();
      } else if (e.key === "Escape" && !mod && document.querySelector(".context-menu") === null) {
        if (shownEdge !== null) {
          e.preventDefault();
          showEdge(null);
        } else if (selectedId !== null) {
          e.preventDefault();
          select(null);
        }
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [active, goBack, goForward, select, selectedId, shownEdge]);

  const runRelayout = () => {
    setLayingOut(true);
    sigmaRef.current?.setCustomBBox(null);
    relayout(() => setLayingOut(false));
  };

  const clear = async () => {
    if (
      settings.confirmClear &&
      !(await confirm({ title: `Remove all ${g.order} nodes from the canvas?`, body: "◀ Back brings them back.", confirmLabel: "Clear canvas" }))
    )
      return;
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
      { id: "about", label: "About this edge", run: () => showEdge(key) },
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
      { id: "drop", label: "Remove edge from canvas", separatorBefore: true, run: () => store.removeEdge(key) },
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
  const empty = g.order === 0;
  const hiddenCount = g.reduceNodes((n, _, a) => n + (settings.hiddenNodeKinds.includes(a.node.kind) ? 1 : 0), 0);
  const filtersActive =
    settings.hiddenNodeKinds.length + settings.hiddenEdgeKinds.length > 0 || settings.hideNonTraversable || settings.dimOffPath;
  const canBack = store.canBack();
  const canForward = store.canForward();

  // Buttons that move into the "⋯" menu when the canvas is narrow.
  const moreActions: NodeAction[] = [
    ...(mode === "narrow"
      ? [
          { id: "relayout", label: "Re-layout", disabled: empty || layingOut, run: runRelayout },
          { id: "clear", label: "Clear canvas", disabled: empty, run: clear },
        ]
      : []),
    { id: "export-png", label: "Export image (PNG)", separatorBefore: mode === "narrow", disabled: empty, run: exportActions[0]!.run },
    { id: "export-json", label: "Export canvas (JSON)", title: exportActions[1]!.title, disabled: empty, run: exportActions[1]!.run },
    { id: "export-path", label: exportActions[2]!.label, title: exportActions[2]!.title, disabled: !path, run: exportActions[2]!.run },
    { id: "import", label: "Import canvas…", run: () => importInput.current?.click() },
    { id: "filters", label: filtersActive ? "Filters (active)…" : "Filters…", separatorBefore: true, run: () => openSettings("filters") },
    { id: "edge-labels", label: edgeLabelsOn ? "Hide edge labels" : "Show edge labels", title: edgeLabelsTitle, disabled: empty, run: toggleEdgeLabels },
    { id: "refresh", label: "Refresh from server", disabled: empty || reloading, run: () => void reload() },
    {
      id: "add",
      label: addToCanvas ? "✓ Add results to canvas" : "Add results to canvas",
      title: "When on, query, path and “Show on canvas” results are added to what is on the canvas; when off they replace it",
      separatorBefore: true,
      run: () => setAddToCanvas(!addToCanvas),
    },
  ];
  const toggleMore = (e: React.MouseEvent<HTMLButtonElement>) => {
    const b = e.currentTarget;
    setMenu(menu?.type === "more" ? null : { type: "more", id: "", x: b.offsetLeft, y: b.offsetTop + b.offsetHeight + 6 });
  };

  const full = mode === "full";
  const narrow = mode === "narrow";

  return (
    <div ref={wrapRef} className={`canvas-wrap tb-${mode}`}>
      {confirmDialog}
      <div ref={toolbarRef} className="canvas-toolbar" role="toolbar" aria-label="Canvas">
        <span className="tb-group">
          <button type="button" className="tb-icon" onClick={goBack} disabled={!canBack} aria-label="Back" title="Back to the previous canvas (Ctrl+Z)">
            ◀
          </button>
          <button type="button" className="tb-icon" onClick={goForward} disabled={!canForward} aria-label="Forward" title="Forward (Ctrl+Shift+Z)">
            ▶
          </button>
        </span>
        {!narrow && (
          <button type="button" onClick={runRelayout} disabled={empty || layingOut} title="Apply the layout chosen in Preferences → Layout">
            {layingOut ? "Laying out…" : "Re-layout"}
          </button>
        )}
        <button type="button" onClick={() => store.requestFit()} disabled={empty} title="Fit graph to view">
          Fit
        </button>
        {!narrow && (
          <button type="button" onClick={() => void clear()} disabled={empty} title="Remove everything from the canvas (Back brings it back)">
            Clear
          </button>
        )}
        {full && (
          <>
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
          </>
        )}
        <button
          type="button"
          className={tableOpen ? "active-filter" : ""}
          aria-pressed={tableOpen}
          onClick={() => onToggleTable(!tableOpen)}
          title="Show the canvas nodes as a sortable table"
        >
          Table
        </button>
        {full ? (
          <label className="toggle" title="When on, query, path and “Show on canvas” results are added to what is on the canvas; when off they replace it">
            <input type="checkbox" checked={addToCanvas} onChange={(e) => setAddToCanvas(e.target.checked)} />
            Add to canvas
          </label>
        ) : (
          <button
            type="button"
            className={`tb-icon ${filtersActive ? "active-filter" : ""}`}
            aria-haspopup="menu"
            aria-expanded={menu?.type === "more"}
            aria-label={filtersActive ? "More canvas actions (filters active)" : "More canvas actions"}
            title="More: export, import, filters, edge labels, refresh, add to canvas"
            onClick={toggleMore}
          >
            ⋯{filtersActive ? " •" : ""}
          </button>
        )}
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
        <span className="muted canvas-count">
          {g.order} nodes · {g.size} edges{hiddenCount > 0 ? ` · ${hiddenCount} hidden` : ""}
        </span>
      </div>

      <div className="canvas-banners" style={{ top: toolbarH }}>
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

      <div
        ref={containerRef}
        className={`sigma-container ${listOnly ? "list-only" : ""}`}
        style={{ top: toolbarH }}
        aria-label="Graph canvas"
      />

      {listOnly && !activity && (
        <div className="canvas-empty canvas-list-only">
          <div className="canvas-card">
            <p>
              <strong>{g.order.toLocaleString()} objects</strong>, no relationships between them.
            </p>
            <p className="muted">They are listed in the table below.</p>
            <button type="button" className="small" onClick={() => drawAnyway(signature)}>
              Draw them anyway
            </button>
          </div>
        </div>
      )}

      {empty && !activity && (
        <div className="canvas-empty">
          {health && !health.graph_loaded ? (
            <GetStarted compact />
          ) : (
            <>
              <p>The canvas is empty.</p>
              <p className="muted">Search for an object above, run a prebuilt query, or find a path.</p>
              {canBack && (
                <p>
                  <button type="button" className="small canvas-empty-action" onClick={goBack}>
                    ◀ Back to the previous canvas
                  </button>
                </p>
              )}
            </>
          )}
        </div>
      )}

      {activity && (
        <div className="canvas-activity" role="status" aria-live="polite">
          <div className="canvas-card">
            <span className="spinner" aria-hidden="true" />
            <span>{activity.label}</span>
            {activity.cancel && (
              <button type="button" className="small" onClick={activity.cancel}>
                Cancel
              </button>
            )}
          </div>
        </div>
      )}

      {tooltip && (
        <div className="edge-tooltip" style={{ left: tooltip.x + 14, top: tooltip.y + 14 }} role="tooltip">
          <div className="edge-tooltip-kinds">{tooltip.kinds.join(" · ")}</div>
          <div className="muted">
            {tooltip.src} → {tooltip.dst}
          </div>
          <div className="muted small-text">Click for details</div>
        </div>
      )}

      {menu && menuNode && <NodeMenu node={menuNode} x={menu.x} y={menu.y} onClose={closeMenu} />}
      {menu?.type === "export" && <ContextMenu title="Export" actions={exportActions} x={menu.x} y={menu.y} onClose={closeMenu} />}
      {menu?.type === "more" && <ContextMenu title="Canvas" actions={moreActions} x={menu.x} y={menu.y} onClose={closeMenu} />}
      {menu && menuEdge && (
        <ContextMenu
          title={`${g.getEdgeAttribute(menuEdge, "kind")} edge`}
          actions={edgeActions(menuEdge)}
          x={menu.x}
          y={menu.y}
          onClose={closeMenu}
        />
      )}

      {actionToast && (
        <div className="action-toast" role="status">
          <span>{actionToast.text}</span>
          <div className="action-toast-actions">
            {actionToast.actions.map((a) => (
              <button
                key={a.label}
                type="button"
                className="small"
                onClick={() => {
                  dismissActionToast();
                  a.run();
                }}
              >
                {a.label}
              </button>
            ))}
            <button type="button" className="icon-btn" aria-label="Dismiss" onClick={dismissActionToast}>
              ×
            </button>
          </div>
        </div>
      )}

      <Legend />
    </div>
  );
}

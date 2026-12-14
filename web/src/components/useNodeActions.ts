import { api } from "../api/client";
import type { Node, NodeDetail } from "../api/types";
import { showActionToast } from "../graph/canvasUi";
import { OWNED_TO_TIER0, reachQuery, requestQueryRun } from "../tabs/queries/runRequest";
import { useApp } from "../state/AppContext";
import { useFixList } from "../state/FixListContext";
import { useSession } from "../state/SessionContext";
import { useZones } from "../state/ZonesContext";

export interface NodeAction {
  id: string;
  label: string;
  run: () => void;
  danger?: boolean;
  separatorBefore?: boolean;
  /** Shown disabled (with `title` explaining why) instead of hidden. */
  disabled?: boolean;
  title?: string;
}

/** Actions shared by the canvas context menu and the details drawer. */
export function useNodeActions(node: Node | null, opts: { includeRemove: boolean }): NodeAction[] {
  const { expand, setMarks, setPathFrom, setPathTo, setTab, store, select, selectedId, notify, requestPath, requestTier0Unmark } = useApp();
  const fixList = useFixList();
  const { gate } = useSession();
  const { openAddToZone } = useZones();
  if (!node) return [];
  const markGate = gate("analyst");
  const inSimulation = fixList.list.nodes.some((n) => n.objectid === node.objectid);
  const actions: NodeAction[] = [
    { id: "out", label: "Expand outbound", run: () => void expand(node.id, "out") },
    { id: "in", label: "Expand inbound", run: () => void expand(node.id, "in") },
    {
      id: "path-t0",
      label: "Path to Tier Zero",
      title: "Shortest path from this object to any Tier Zero object",
      separatorBefore: true,
      run: () => {
        requestPath({ from: node, mode: "hops" });
        // On a phone the drawer covers the screen: close it so the result shows.
        if (window.matchMedia("(max-width: 700px)").matches) select(null);
      },
    },
    {
      id: "from",
      label: "Set as path start",
      run: () => {
        setPathFrom(node);
        setTab("path");
      },
    },
    {
      id: "to",
      label: "Set as path end",
      run: () => {
        setPathTo(node);
        setTab("path");
      },
    },
    {
      id: "owned",
      label: node.owned ? "Unmark owned" : "Mark owned",
      separatorBefore: true,
      run: () => {
        if (node.owned) {
          void setMarks(node.id, { owned: false });
          return;
        }
        void (async () => {
          await setMarks(node.id, { owned: true });
          // setMarks reports its own errors: offer the next steps only once the mark is set.
          const now = store.has(node.id) ? store.graph.getNodeAttribute(String(node.id), "node") : await api.node(node.id).catch(() => null);
          if (!now?.owned) return;
          showActionToast(`${node.name} is marked owned. Next:`, [
            { label: "Paths from owned to Tier Zero", run: () => requestQueryRun(OWNED_TO_TIER0, "Shortest paths from owned to Tier Zero") },
            { label: "What it can reach", run: () => requestQueryRun(reachQuery(node.objectid), `What ${node.name} can reach`) },
          ]);
        })();
      },
      ...markGate,
    },
    {
      id: "tier0",
      label: node.tier0 ? "Unmark Tier Zero" : (node as NodeDetail).tier0_unmarked ? "Restore Tier Zero (undo unmark)" : "Mark Tier Zero",
      // Unmarking changes findings and exposure for everyone: confirm first.
      run: () => (node.tier0 ? requestTier0Unmark(node) : void setMarks(node.id, { tier0: true })),
      ...markGate,
    },
    { id: "zone", label: "Add to zone…", run: () => openAddToZone([node]), ...markGate },
  ];
  actions.push({
    id: "simulate",
    label: inSimulation ? "Take out of fix list" : "Add to fix list (remove object)",
    title: "The fix list (Remediation) simulates removing edges and objects",
    separatorBefore: true,
    run: () => {
      if (inSimulation) fixList.removeNode(node);
      else {
        fixList.addNode(node);
        notify(`Added ${node.name} to the fix list (Remediation).`);
      }
    },
  });
  if (opts.includeRemove && store.has(node.id)) {
    actions.push({
      id: "remove",
      label: "Remove from canvas",
      danger: true,
      separatorBefore: true,
      run: () => {
        store.removeNode(node.id);
        if (selectedId === node.id) select(null);
      },
    });
  }
  return actions;
}

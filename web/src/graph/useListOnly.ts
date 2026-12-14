import { useSyncExternalStore } from "react";
import { useApp } from "../state/AppContext";
import { canvasSignature, LIST_ONLY_MIN, useDrawnAnyway } from "./canvasUi";

/**
 * Many objects and no relationships (a member list) with the result table open:
 * the table is shown instead of a grid of dots, unless the user asks for the drawing.
 */
export function useListOnly(): { listOnly: boolean; signature: string } {
  const { store, table } = useApp();
  useSyncExternalStore(store.subscribe, store.version);
  const anyway = useDrawnAnyway();
  const g = store.graph;
  const signature = canvasSignature(g.order, g.order > 0 ? g.nodes()[0] : undefined);
  const listOnly = table !== null && g.size === 0 && g.order > LIST_ONLY_MIN && anyway !== signature;
  return { listOnly, signature };
}

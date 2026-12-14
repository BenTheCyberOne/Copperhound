// Small shared stores for the canvas: the long operation in progress (overlay
// with Cancel), a toast with follow-up actions, and the edge shown in the details
// drawer. Each is a tiny external store read with useSyncExternalStore.

import { useSyncExternalStore } from "react";

type Listener = () => void;

function createStore<T>(initial: T) {
  let value = initial;
  const listeners = new Set<Listener>();
  return {
    get: () => value,
    set: (v: T) => {
      value = v;
      listeners.forEach((l) => l());
    },
    subscribe: (l: Listener) => {
      listeners.add(l);
      return () => {
        listeners.delete(l);
      };
    },
  };
}

// ---------------------------------------------------------------- activity

export interface Activity {
  id: number;
  /** "Finding path from X…", "Running query…" */
  label: string;
  /** Absent: the operation cannot be stopped. */
  cancel?: () => void;
}

const activity = createStore<Activity | null>(null);
let activitySeq = 0;

/** Shows the canvas overlay for a long operation; call the returned function when it ends. */
export function startActivity(label: string, cancel?: () => void): () => void {
  const id = ++activitySeq;
  activity.set({ id, label, cancel });
  return () => {
    if (activity.get()?.id === id) activity.set(null);
  };
}

export function useActivity(): Activity | null {
  return useSyncExternalStore(activity.subscribe, activity.get);
}

// ---------------------------------------------------------------- action toast

export interface ToastAction {
  label: string;
  run: () => void;
}

export interface ActionToast {
  id: number;
  text: string;
  actions: ToastAction[];
}

const toast = createStore<ActionToast | null>(null);
let toastSeq = 0;
let toastTimer = 0;

/** A toast with buttons (e.g. what to do after marking an object owned). Replaces the previous one. */
export function showActionToast(text: string, actions: ToastAction[], ms = 12000): void {
  const id = ++toastSeq;
  toast.set({ id, text, actions });
  window.clearTimeout(toastTimer);
  toastTimer = window.setTimeout(() => {
    if (toast.get()?.id === id) toast.set(null);
  }, ms);
}

export function dismissActionToast(): void {
  toast.set(null);
}

export function useActionToast(): ActionToast | null {
  return useSyncExternalStore(toast.subscribe, toast.get);
}

// ---------------------------------------------------------------- edge in the drawer

const edge = createStore<string | null>(null);

/** Shows a canvas edge (by key) in the details drawer; null closes it. */
export function showEdge(key: string | null): void {
  edge.set(key);
}

export function useShownEdge(): string | null {
  return useSyncExternalStore(edge.subscribe, edge.get);
}

// ---------------------------------------------------------------- list-only results

/** Signature of the canvas content the user chose to draw anyway. */
const drawnAnyway = createStore<string | null>(null);

/** Identifies the current canvas content (node count and first key). */
export function canvasSignature(order: number, firstKey: string | undefined): string {
  return `${order}|${firstKey ?? ""}`;
}

export function drawAnyway(signature: string): void {
  drawnAnyway.set(signature);
}

export function useDrawnAnyway(): string | null {
  return useSyncExternalStore(drawnAnyway.subscribe, drawnAnyway.get);
}

/** Above this many objects, a result without relationships is shown as a list, not drawn. */
export const LIST_ONLY_MIN = 20;

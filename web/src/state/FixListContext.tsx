// The fix list: edges, edge kinds and nodes to remove in a simulation.
// Stored on the server per account (GET/PUT /me/fixlist), so it follows the user
// across browsers; localStorage is the fallback for older servers and offline use.
// Node ids are re-resolved by objectid when the graph generation changed since
// items were added.

import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { ApiError, api, errorMessage } from "../api/client";
import type { Node, SimulateRequest } from "../api/types";
import { readLocal, writeLocal } from "../hooks/localStore";
import { useCatalog } from "./CatalogContext";

/** The browser copy is per account, so a shared browser never hands one user's list to another. */
const keyFor = (username: string) => `copperhound.fixList.${encodeURIComponent(username)}`;
/** Before lists were per account: not migrated (we can't tell whose it was), only removed. */
const LEGACY_KEY = "copperhound.fixList";

export interface FixEdge {
  src: Node;
  dst: Node;
  kind: string;
}

export interface FixList {
  zone: string;
  edges: FixEdge[];
  kinds: string[];
  nodes: Node[];
  /** Generation the node ids belong to. */
  generation: number | null;
}

const EMPTY: FixList = { zone: "tier0", edges: [], kinds: [], nodes: [], generation: null };

/** Saves to the server this long after the last change. */
const SAVE_DELAY_MS = 700;

/** Save functions of mounted providers (one per signed-in user). */
const flushers = new Set<() => Promise<void>>();

/** Saves a fix list change still waiting for its delayed save. Sign-out awaits
 * this first: after it, the session token no longer works. */
export async function flushFixLists(): Promise<void> {
  await Promise.all([...flushers].map((f) => f()));
}

function load(key: string): FixList {
  return sanitize(readLocal<unknown>(key, {}));
}

/** A stored list (local or server), field by field; anything malformed is dropped. */
function sanitize(input: unknown): FixList {
  const raw = (input && typeof input === "object" ? input : {}) as Partial<FixList>;
  const isNode = (n: unknown): n is Node => !!n && typeof n === "object" && typeof (n as Node).objectid === "string";
  return {
    zone: typeof raw.zone === "string" ? raw.zone : "tier0",
    edges: Array.isArray(raw.edges) ? raw.edges.filter((e) => isNode(e?.src) && isNode(e?.dst) && typeof e.kind === "string") : [],
    kinds: Array.isArray(raw.kinds) ? raw.kinds.filter((k): k is string => typeof k === "string") : [],
    nodes: Array.isArray(raw.nodes) ? raw.nodes.filter(isNode) : [],
    generation: typeof raw.generation === "number" ? raw.generation : null,
  };
}

const edgeKey = (e: FixEdge) => `${e.src.objectid}|${e.kind}|${e.dst.objectid}`;

/** Set while the browser holds a list the server did not take: it wins at the next sign-in. */
const unsavedKey = (key: string) => `${key}.unsaved`;

/** Only what a list needs of a node: results carry more (properties, reasons). */
const slim = ({ id, objectid, name, kind, tier0, owned, enabled }: Node): Node => ({ id, objectid, name, kind, tier0, owned, enabled });

interface FixListState {
  list: FixList;
  /** Why the last save to the server failed; the browser keeps the list. */
  saveError: string | null;
  size: number;
  addEdges: (edges: FixEdge[]) => number;
  removeEdge: (e: FixEdge) => void;
  setKinds: (kinds: string[]) => void;
  addNode: (n: Node) => void;
  removeNode: (n: Node) => void;
  setZone: (zone: string) => void;
  clear: () => void;
  /** Puts back a whole list (Undo after Clear; "Remove resolved" after a re-ingest). */
  replace: (l: FixList) => void;
  /** Builds a request with ids valid for the current graph; reports items no longer found. */
  prepare: () => Promise<{ request: SimulateRequest; missing: number }>;
}

const Ctx = createContext<FixListState | null>(null);

export function FixListProvider({ username, children }: { username: string; children: ReactNode }) {
  const { generation } = useCatalog();
  const KEY = keyFor(username);
  const [list, setList] = useState<FixList>(() => load(KEY));
  /** "pending" until the server answered; "local" for servers without /me/fixlist. */
  const where = useRef<"pending" | "server" | "local">("pending");
  /** The list changed before the server answered: the local one wins. */
  const changedEarly = useRef(false);
  /** The next list came from the server: nothing to save. */
  const fromServer = useRef(false);
  const [saveError, setSaveError] = useState<string | null>(null);

  /** A change not saved to the server yet. */
  const unsaved = useRef<FixList | null>(null);
  const put = useCallback(
    (l: FixList, keepalive: boolean) =>
      api.saveFixList(l as unknown as Record<string, unknown>, keepalive).then(
        () => {
          // A newer change is still to be saved: its own save clears the mark.
          if (!unsaved.current) writeLocal(unsavedKey(KEY), false);
          setSaveError(null);
        },
        (e: unknown) => {
          unsaved.current ??= l;
          // Only a browser copy that is this list may win later (storage can be full).
          const local = load(KEY);
          writeLocal(unsavedKey(KEY), local.edges.length === l.edges.length && local.nodes.length === l.nodes.length);
          setSaveError(errorMessage(e));
        },
      ),
    [KEY],
  );

  // Load the account's list after sign-in (this provider is mounted per user).
  useEffect(() => {
    let live = true;
    let timer = 0;
    let tries = 0;
    const attempt = () =>
      api.fixList().then(
        (stored) => {
          if (!live) return;
          where.current = "server";
          try {
            localStorage.removeItem(LEGACY_KEY);
          } catch {
            // storage unavailable
          }
          const local = load(KEY);
          const localSize = local.edges.length + local.kinds.length + local.nodes.length;
          const localWins = changedEarly.current || readLocal<boolean>(unsavedKey(KEY), false) === true;
          if (stored && !localWins) {
            fromServer.current = true;
            const next = sanitize(stored);
            writeLocal(KEY, next);
            setList(next);
          } else if ((stored === null && localSize > 0) || localWins) {
            // First sign-in with a server that stores lists, or a list the
            // server did not take last time: move the browser's list up.
            void put(local, false);
          }
        },
        (e: unknown) => {
          if (!live) return;
          // An older server without /me/fixlist: the list stays in the browser.
          if (e instanceof ApiError && e.status === 404) {
            where.current = "local";
            return;
          }
          // Anything else (no connection, a restart) passes: ask again. Changes
          // made meanwhile stay local and are uploaded once the server answers.
          tries += 1;
          timer = window.setTimeout(attempt, Math.min(60_000, 2_000 * 2 ** Math.min(tries, 5)));
        },
      );
    void attempt();
    return () => {
      live = false;
      window.clearTimeout(timer);
    };
  }, [KEY, put]);

  const save = useCallback((keepalive: boolean) => {
    const l = unsaved.current;
    if (!l || where.current !== "server") return Promise.resolve();
    unsaved.current = null;
    return put(l, keepalive);
  }, [put]);

  // Save every change to the server, debounced.
  useEffect(() => {
    if (fromServer.current) {
      fromServer.current = false;
      return;
    }
    if (where.current !== "server") return;
    unsaved.current = list;
    const timer = window.setTimeout(() => void save(false), SAVE_DELAY_MS);
    return () => window.clearTimeout(timer);
  }, [list, save]);

  // A change made just before the tab closes or the user signs out is saved
  // at once; otherwise the next sign-in would load the older server copy.
  useEffect(() => {
    const flush = () => save(true);
    const onHide = () => void flush();
    flushers.add(flush);
    window.addEventListener("pagehide", onHide);
    return () => {
      window.removeEventListener("pagehide", onHide);
      flushers.delete(flush);
      void flush();
    };
  }, [save]);

  const update = useCallback(
    (f: (l: FixList) => FixList) =>
      setList((l) => {
        const next = f(l);
        writeLocal(KEY, next);
        if (where.current === "pending") changedEarly.current = true;
        return next;
      }),
    [KEY],
  );

  /** Adds edges not already listed; returns how many were new. */
  const addEdges = useCallback(
    (edges: FixEdge[]) => {
      const have = new Set(list.edges.map(edgeKey));
      const fresh: FixEdge[] = [];
      for (const e of edges) {
        if (have.has(edgeKey(e))) continue;
        have.add(edgeKey(e));
        // Only what the list needs (finding items also carry keys and acceptances).
        fresh.push({ src: slim(e.src), dst: slim(e.dst), kind: e.kind });
      }
      if (fresh.length > 0) {
        update((l) => ({ ...l, edges: [...l.edges, ...fresh], generation: l.generation ?? generation }));
      }
      return fresh.length;
    },
    [generation, list.edges, update],
  );

  const prepare = useCallback(async () => {
    let current = list;
    let missing = 0;
    if (current.generation !== null && generation !== null && current.generation !== generation) {
      const objectids = [...new Set([...current.edges.flatMap((e) => [e.src.objectid, e.dst.objectid]), ...current.nodes.map((n) => n.objectid)])];
      const resolved = new Map((await api.resolve(objectids)).map((n) => [n.objectid.toUpperCase(), n]));
      const get = (n: Node) => resolved.get(n.objectid.toUpperCase());
      const edges = current.edges.flatMap((e) => {
        const src = get(e.src);
        const dst = get(e.dst);
        return src && dst ? [{ src, dst, kind: e.kind }] : [];
      });
      const nodes = current.nodes.flatMap((n) => {
        const r = get(n);
        return r ? [r] : [];
      });
      missing = current.edges.length - edges.length + current.nodes.length - nodes.length;
      current = { ...current, edges, nodes, generation };
      update(() => current);
    }
    return {
      request: {
        zone: current.zone,
        remove_edges: current.edges.map((e) => ({ src: e.src.id, dst: e.dst.id, kind: e.kind })),
        remove_kinds: current.kinds,
        remove_nodes: current.nodes.map((n) => n.id),
      },
      missing,
    };
  }, [generation, list, update]);

  const value = useMemo<FixListState>(
    () => ({
      list,
      saveError,
      size: list.edges.length + list.kinds.length + list.nodes.length,
      addEdges,
      removeEdge: (e) => update((l) => ({ ...l, edges: l.edges.filter((x) => edgeKey(x) !== edgeKey(e)) })),
      setKinds: (kinds) => update((l) => ({ ...l, kinds })),
      addNode: (n) =>
        update((l) =>
          l.nodes.some((x) => x.objectid === n.objectid) ? l : { ...l, nodes: [...l.nodes, slim(n)], generation: l.generation ?? generation },
        ),
      removeNode: (n) => update((l) => ({ ...l, nodes: l.nodes.filter((x) => x.objectid !== n.objectid) })),
      setZone: (zone) => update((l) => ({ ...l, zone })),
      clear: () => update((l) => ({ ...EMPTY, zone: l.zone })),
      replace: (next) => update(() => next),
      prepare,
    }),
    [list, saveError, addEdges, update, generation, prepare],
  );
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useFixList(): FixListState {
  const v = useContext(Ctx);
  if (!v) throw new Error("useFixList must be used inside FixListProvider");
  return v;
}

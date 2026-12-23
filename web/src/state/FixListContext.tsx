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

// Every save gives the list a new revision (`revs`: the last ones, newest at
// the end; the server stores the object as it is). At sign-in they tell whether
// the server's list changed since this browser last had it, and the server
// refuses (409) a save that does not build on the list it has.

/** Most revisions kept with a list. */
const MAX_REVS = 30;

const newRev = () => `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`;

function revsOf(stored: unknown): string[] {
  const revs = (stored as { revs?: unknown } | null)?.revs;
  return Array.isArray(revs) ? revs.filter((r): r is string => typeof r === "string") : [];
}

/** Everything in either list (both changed: nothing is lost, removed items may come back). */
function mergeLists(server: FixList, local: FixList): FixList {
  const edges = new Map([...server.edges, ...local.edges].map((e) => [edgeKey(e), e]));
  const nodes = new Map([...server.nodes, ...local.nodes].map((n) => [n.objectid, n]));
  // The ids may be from two graphs; no generation makes `prepare` look them all up.
  const generation = server.generation === local.generation ? local.generation : null;
  return { zone: local.zone, edges: [...edges.values()], kinds: [...new Set([...server.kinds, ...local.kinds])], nodes: [...nodes.values()], generation };
}

/** The server revisions the browser's copy is based on. */
const baseKey = (key: string) => `${key}.base`;
/** Set while the browser holds a change the server has not confirmed: `true`, or the revisions it was sent as. */
const unsavedKey = (key: string) => `${key}.unsaved`;

/** Only what a list needs of a node: results carry more (properties, reasons). */
const slim = ({ id, objectid, name, kind, tier0, owned, enabled }: Node): Node => ({ id, objectid, name, kind, tier0, owned, enabled });

interface FixListState {
  list: FixList;
  /** Why the last save to the server failed; the browser keeps the list. */
  saveError: string | null;
  /** The list was put together from this browser's and the server's: both had changed. */
  merged: boolean;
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
  /** Builds a request with ids valid for the current graph; reports items no longer found and the list it was built from. */
  prepare: () => Promise<{ request: SimulateRequest; missing: number; list: FixList }>;
}

const Ctx = createContext<FixListState | null>(null);

export function FixListProvider({ username, children }: { username: string; children: ReactNode }) {
  const { generation } = useCatalog();
  const KEY = keyFor(username);
  const [list, setList] = useState<FixList>(() => load(KEY));
  /** The newest list, also between renders. */
  const latest = useRef(list);
  /** "pending" until the server answered; "local" for servers without /me/fixlist. */
  const where = useRef<"pending" | "server" | "local">("pending");
  /** See `unsavedKey`; here too for browsers that store nothing. */
  const mark = useRef<boolean | string[]>(readLocal<boolean | string[]>(unsavedKey(KEY), false));
  /** The next list came from the server: nothing to save. */
  const fromServer = useRef(false);
  /** Revisions of the server's list that this one contains (null: never seen it). */
  const base = useRef<string[] | null>(readLocal<string[] | null>(baseKey(KEY), null));
  const [saveError, setSaveError] = useState<string | null>(null);
  const [merged, setMerged] = useState(false);

  /** A change not saved to the server yet. */
  const unsaved = useRef<FixList | null>(null);
  /** The save under way: the next one waits, so an older list never lands last. */
  const saving = useRef<Promise<void> | null>(null);

  const setBase = useCallback(
    (revs: string[]) => {
      base.current = revs;
      writeLocal(baseKey(KEY), revs);
    },
    [KEY],
  );

  const setMark = useCallback(
    (m: boolean | string[], stored = true) => {
      mark.current = m;
      writeLocal(unsavedKey(KEY), stored && m);
    },
    [KEY],
  );

  /** Settles this browser's list with the server's `stored` one. */
  const reconcile = useCallback(
    (stored: Record<string, unknown> | null) => {
      const local = latest.current;
      if (stored === null) {
        // First sign-in with a server that stores lists: move the browser's list up.
        if (local.edges.length + local.kinds.length + local.nodes.length > 0) unsaved.current = local;
        return;
      }
      const revs = revsOf(stored);
      const last = revs.at(-1);
      const theirs = sanitize(stored);
      // Its answer got lost (the page closed), but the save did arrive.
      const arrived = Array.isArray(mark.current) && mark.current.some((r) => revs.includes(r));
      if (mark.current === false || arrived) {
        fromServer.current = true;
        unsaved.current = null;
        setBase(revs);
        latest.current = theirs;
        writeLocal(KEY, theirs);
        setMark(false);
        setList(theirs);
      } else if (base.current !== null && (last === undefined || base.current.includes(last))) {
        // Only this browser changed it.
        unsaved.current = local;
      } else {
        const both = mergeLists(theirs, local);
        setBase(revs);
        latest.current = both;
        unsaved.current = both;
        setMark(true, writeLocal(KEY, both));
        setMerged(true);
        setList(both);
      }
    },
    [KEY, setBase, setMark],
  );

  const put = useCallback(
    (l: FixList, keepalive: boolean): Promise<void> => {
      const rev = newRev();
      const revs = [...(base.current ?? []), rev].slice(-MAX_REVS);
      // The page may be gone before the answer: the next sign-in recognises this revision.
      if (latest.current === l) setMark(Array.isArray(mark.current) ? [...mark.current, rev] : [rev]);
      return api.saveFixList({ ...l, revs }, keepalive).then(
        () => {
          setBase(revs);
          // A newer change is still to be saved: its own save clears the mark.
          if (latest.current === l) setMark(false);
          setSaveError(null);
        },
        async (e: unknown) => {
          unsaved.current ??= l;
          // It may have arrived all the same; what is saved next contains it.
          setBase(revs);
          if (e instanceof ApiError && e.status === 409) {
            // Another browser saved since: take its list in, then save again.
            try {
              reconcile(await api.fixList());
              setSaveError(null);
              return;
            } catch (e2) {
              setSaveError(errorMessage(e2));
              return;
            }
          }
          setSaveError(errorMessage(e));
        },
      );
    },
    [reconcile, setBase, setMark],
  );

  const save = useCallback(async () => {
    while (saving.current) await saving.current;
    const l = unsaved.current;
    if (!l || where.current !== "server") return;
    unsaved.current = null;
    const p = put(l, false).finally(() => {
      saving.current = null;
    });
    saving.current = p;
    await p;
  }, [put]);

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
          reconcile(stored);
          void save();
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
  }, [reconcile, save]);

  // Save every change to the server, debounced.
  useEffect(() => {
    if (fromServer.current) {
      fromServer.current = false;
      return;
    }
    if (where.current !== "server") return;
    unsaved.current = list;
    const timer = window.setTimeout(() => void save(), SAVE_DELAY_MS);
    return () => window.clearTimeout(timer);
  }, [list, save]);

  // A change made just before the user signs out or the tab closes is saved at
  // once. A closing page cannot wait for a save under way, and a large list may
  // not get through: the mark then brings it back at the next sign-in.
  useEffect(() => {
    const onHide = () => {
      const l = unsaved.current;
      if (!l || where.current !== "server") return;
      unsaved.current = null;
      void put(l, true);
    };
    flushers.add(save);
    window.addEventListener("pagehide", onHide);
    return () => {
      window.removeEventListener("pagehide", onHide);
      flushers.delete(save);
      void save();
    };
  }, [put, save]);

  const update = useCallback(
    (f: (l: FixList) => FixList) => {
      const next = f(latest.current);
      if (next === latest.current) return;
      latest.current = next;
      // Marked at once: a tab closed before the save must not lose the change.
      // Not when the browser could not store it, for its copy is then an older one.
      setMark(true, writeLocal(KEY, next));
      setList(next);
    },
    [KEY, setMark],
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
    // Always by objectid: an item may come from a view or canvas drawn on an
    // older graph than the list says, and an old id names another object.
    if (current.edges.length + current.nodes.length > 0) {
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
      const idsOf = (l: { edges: FixEdge[]; nodes: Node[] }) => [...l.edges.flatMap((e) => [e.src.id, e.dst.id]), ...l.nodes.map((n) => n.id)].join();
      const changed = missing > 0 || (generation !== null && current.generation !== generation) || idsOf(current) !== idsOf({ edges, nodes });
      if (changed) {
        const next = { ...current, edges, nodes, generation };
        current = next;
        // Not over a change made while the lookup ran.
        update((l) => (l === list ? next : l));
      }
    }
    return {
      request: {
        zone: current.zone,
        remove_edges: current.edges.map((e) => ({ src: e.src.id, dst: e.dst.id, kind: e.kind })),
        remove_kinds: current.kinds,
        remove_nodes: current.nodes.map((n) => n.id),
      },
      missing,
      list: current,
    };
  }, [generation, list, update]);

  const value = useMemo<FixListState>(
    () => ({
      list,
      saveError,
      merged,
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
    [list, saveError, merged, addEdges, update, generation, prepare],
  );
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useFixList(): FixListState {
  const v = useContext(Ctx);
  if (!v) throw new Error("useFixList must be used inside FixListProvider");
  return v;
}

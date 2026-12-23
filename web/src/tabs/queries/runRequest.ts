// Ask the Queries tab to run a query from elsewhere (e.g. the "marked owned"
// toast); the tab opens, shows the text in the editor and runs it.

import { useSyncExternalStore } from "react";

export interface QueryRunRequest {
  query: string;
  title?: string;
  nonce: number;
}

let current: QueryRunRequest | null = null;
let seq = 0;
const listeners = new Set<() => void>();

export function requestQueryRun(query: string, title?: string): void {
  current = { query, title, nonce: ++seq };
  listeners.forEach((l) => l());
}

/** Drops a request once it runs: the next sign-in in this tab must not run it again. */
export function clearQueryRun(r: QueryRunRequest): void {
  if (current !== r) return;
  current = null;
  listeners.forEach((l) => l());
}

export function useQueryRunRequest(): QueryRunRequest | null {
  return useSyncExternalStore(
    (l) => {
      listeners.add(l);
      return () => {
        listeners.delete(l);
      };
    },
    () => current,
  );
}

/** CHQL string literal. */
export function chqlString(s: string): string {
  return `'${s.replace(/\\/g, "\\\\").replace(/'/g, "\\'")}'`;
}

/** Prebuilt "owned-to-tier0": one shortest path from each owned object to Tier Zero. */
export const OWNED_TO_TIER0 = "MATCH p = shortestPath((o {owned:true})-[*1..]->(t {tier0:true})) RETURN p";

/** What an object can reach over attack edges: one shortest path per target, the first 200. */
export function reachQuery(objectid: string): string {
  return `MATCH p = (o {objectid:${chqlString(objectid)}})-[*1..]->(m) RETURN p LIMIT 200`;
}

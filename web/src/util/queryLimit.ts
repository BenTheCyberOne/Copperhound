import type { GraphResult } from "../api/types";

/**
 * The query's own LIMIT, when the result stopped there (rather than at the
 * server's or the request's limit): then "truncated" is just the LIMIT at work.
 */
export function ownLimitReached(res: GraphResult): number | null {
  const n = res.query_limit;
  if (!res.truncated || n === null || n === undefined) return null;
  const counts = [res.rows?.length, res.nodes.length, res.paths?.length].filter((c): c is number => c !== undefined);
  return counts.includes(n) ? n : null;
}

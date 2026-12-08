// Hop lists of path results, and their text export.

import type { GraphResult, Hop, Node, NodeId } from "../api/types";
import { downloadCsv } from "../util/csv";

/**
 * Hops of path `i` of a result: `hops` (POST /path) or `path_hops` (queries), falling
 * back to matching `paths` against `edges` for servers that predate v1.1.
 */
export function hopsOf(result: GraphResult, i = 0): Hop[] {
  if (i === 0 && result.hops) return result.hops;
  const explicit = result.path_hops?.[i];
  if (explicit) return explicit;
  const path = result.paths?.[i] ?? [];
  return path.slice(1).flatMap((dst, j) => {
    const src = path[j]!;
    const e = result.edges.find((x) => x.src === src && x.dst === dst);
    return e ? [e] : [{ src, dst, kind: "?" }];
  });
}

/** Most paths kept for the export of one result. */
const MAX_PATHS = 5000;

/** Every path of a result as hop lists (one list for a single-path result). */
export function allHops(result: GraphResult): Hop[][] {
  const n = Math.max(result.paths?.length ?? 0, result.path_hops?.length ?? 0, result.hops ? 1 : 0);
  const out: Hop[][] = [];
  for (let i = 0; i < Math.min(n, MAX_PATHS); i++) {
    const h = hopsOf(result, i);
    if (h.length > 0) out.push(h);
  }
  return out;
}

/** Downloads paths as CSV: one row per hop (path, step, source, edge, target). */
export function downloadPathCsv(paths: Hop[][], nodes: Node[]): void {
  const byId = new Map<NodeId, Node>(nodes.map((n) => [n.id, n]));
  const name = (id: NodeId) => byId.get(id)?.name ?? `#${id}`;
  const kind = (id: NodeId) => byId.get(id)?.kind ?? "";
  const oid = (id: NodeId) => byId.get(id)?.objectid ?? "";
  const rows = paths.flatMap((hops, p) =>
    hops.map((h, i) => [p + 1, i + 1, name(h.src), kind(h.src), h.kind, name(h.dst), kind(h.dst), oid(h.src), oid(h.dst)]),
  );
  downloadCsv(
    `copperhound-path-${new Date().toISOString().replace(/[:.]/g, "-")}.csv`,
    ["path", "step", "source", "source_kind", "edge", "target", "target_kind", "source_objectid", "target_objectid"],
    rows,
  );
}

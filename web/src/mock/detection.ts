// Mock detection coverage (GET /detection, PUT/DELETE /detection/coverage,
// GET /detection/export), following ch_analysis::detection on the demo graph.

import type { DetectionCoverage, DetectionKind, DetectionReport, DetectionState } from "../api/types";
import { edges, nodes } from "./data";
import { EDGE_DETECT } from "./edgeDetect";
import { EDGE_HELP } from "./edgeHelp";
import { computeExposure, tier0Targets } from "./exposure";
import { publicNode } from "./graph";

const PRINCIPALS = new Set(["User", "Computer", "AZUser", "AZServicePrincipal", "AZDevice"]);
const PASSIVE = new Set(["MemberOf", "Contains", "AZContains", "AZMemberOf", "AZHasRole", "ClaimSpecialIdentity", "SyncedToEntraUser", "SyncedToADUser", "SyncedToEntraGroup"]);

let coverage: DetectionCoverage | null = null;

const TECH = /^T\d{4}(\.\d{3})?$/;

export function parseCoverage(text: string): string[] | string {
  const t = text.trim();
  const out = new Set<string>();
  if (t.startsWith("{")) {
    let v: { techniques?: { techniqueID?: string; enabled?: boolean; score?: number }[] };
    try {
      v = JSON.parse(t);
    } catch (e) {
      return `not a Navigator layer: ${String(e)}`;
    }
    if (!Array.isArray(v.techniques)) return 'a Navigator layer needs a "techniques" list';
    for (const e of v.techniques) {
      const id = (e.techniqueID ?? "").trim().toUpperCase();
      if (e.enabled === false || (typeof e.score === "number" && e.score <= 0)) continue;
      if (TECH.test(id)) out.add(id);
    }
  } else {
    for (const tok of t.split(/[^A-Za-z0-9.]+/)) {
      const id = tok.replace(/\.$/, "").toUpperCase();
      if (TECH.test(id)) out.add(id);
    }
  }
  if (out.size === 0) return "no ATT&CK technique ids found (expected ids like T1003.006)";
  return [...out].sort();
}

export function setCoverage(text: string, source: string | undefined, who: string): DetectionCoverage | string {
  const list = parseCoverage(text);
  if (typeof list === "string") return list;
  let name = source ?? "";
  if (!name) {
    try {
      name = (JSON.parse(text) as { name?: string }).name ?? "";
    } catch {
      // plain text
    }
  }
  coverage = { techniques: list.length, list, source: name, updated_at: new Date().toISOString(), updated_by: who };
  return coverage;
}

export function clearCoverage(): void {
  coverage = null;
}

const covered = (set: Set<string>, t: string) => set.has(t) || set.has(t.split(".")[0]!);

function stateOf(kind: string, set: Set<string>): DetectionState | "passive" {
  if (PASSIVE.has(kind)) return "passive";
  const d = EDGE_DETECT[kind];
  if (!d) return "unknown";
  const n = d.techniques.filter((t) => covered(set, t)).length;
  return n === 0 ? "undetected" : n === d.techniques.length ? "detected" : "partly";
}

function analyse() {
  const set = new Set(coverage?.list ?? []);
  const targets = tier0Targets();
  const all = computeExposure(targets);
  const detectedKinds = new Set([...new Set(edges.map((e) => e.kind))].filter((k) => stateOf(k, set) === "detected"));
  const silent = computeExposure(targets, { kinds: detectedKinds });
  const principals = (ids: number[]) => ids.filter((id) => PRINCIPALS.has(nodes[id]!.kind));
  const onPaths = new Map<string, typeof edges>();
  for (const e of edges) {
    if (targets.has(e.src) || !all.next.has(e.dst)) continue;
    onPaths.set(e.kind, [...(onPaths.get(e.kind) ?? []), e]);
  }
  const kinds: DetectionKind[] = [...onPaths]
    .filter(([k]) => stateOf(k, set) !== "passive")
    .map(([kind, es]) => {
      const d = EDGE_DETECT[kind];
      return {
        kind,
        state: stateOf(kind, set) as DetectionState,
        on_paths: es.length,
        techniques: (d?.techniques ?? []).map((id) => ({ id, covered: covered(set, id) })),
        signals: d?.signals ?? [],
      };
    })
    .sort((a, b) => b.on_paths - a.on_paths || a.kind.localeCompare(b.kind));
  return { set, all, silent, kinds, onPaths, principals };
}

export function detectionReport(): DetectionReport {
  const { set, all, silent, kinds, principals } = analyse();
  const choke = [...silent.flow]
    .filter(([e]) => !PASSIVE.has(e.kind))
    .sort((a, b) => b[1] - a[1])
    .slice(0, 15)
    .map(([e, flow]) => ({ src: publicNode(nodes[e.src]!), dst: publicNode(nodes[e.dst]!), kind: e.kind, flow }));
  return {
    coverage,
    techniques_covered: set.size,
    tier0_nodes: tier0Targets().size,
    exposed_principals: principals(all.exposed).length,
    silent_principals: principals(silent.exposed).length,
    total_principals: nodes.filter((n) => PRINCIPALS.has(n.kind) && !n.tier0).length,
    kinds,
    silent_choke_points: choke,
    elapsed_ms: 4,
  };
}

const LABEL: Record<DetectionState, string> = { detected: "detected", partly: "partly detected", undetected: "not detected", unknown: "no detection data" };

function csvField(s: string): string {
  const v = /^[=+\-@]/.test(s) ? `'${s}` : s;
  return /[",\r\n]/.test(v) ? `"${v.replace(/"/g, '""')}"` : v;
}

export function detectionExport(format: string): { text: string; type: string; filename: string } | null {
  const { kinds, onPaths } = analyse();
  const rank = (s: DetectionState) => (s === "undetected" || s === "unknown" ? 0 : s === "partly" ? 1 : 2);
  const cases = [...kinds]
    .sort((a, b) => rank(a.state) - rank(b.state) || b.on_paths - a.on_paths || a.kind.localeCompare(b.kind))
    .map((k, i) => ({
      id: `CH-${String(i + 1).padStart(3, "0")}`,
      kind: k.kind,
      state: k.state,
      techniques: k.techniques,
      on_paths: k.on_paths,
      examples: (onPaths.get(k.kind) ?? []).slice(0, 3).map((e) => [nodes[e.src]!.name, nodes[e.dst]!.name]),
      procedure: EDGE_HELP[k.kind]?.abuse ?? "",
      expected: k.signals,
    }));
  if (format === "navigator") {
    const by = new Map<string, { n: number; kinds: string[]; covered: boolean }>();
    for (const k of kinds)
      for (const t of k.techniques) {
        const e = by.get(t.id) ?? { n: 0, kinds: [], covered: t.covered };
        e.n += k.on_paths;
        e.kinds.push(k.kind);
        by.set(t.id, e);
      }
    const layer = {
      name: "CopperHound attack paths (demo)",
      versions: { layer: "4.5", navigator: "5.1.0" },
      domain: "enterprise-attack",
      techniques: [...by].sort().map(([id, e]) => ({ techniqueID: id, score: e.n, enabled: true, comment: `${e.n} edges (${e.kinds.join(", ")})`, metadata: [{ name: "coverage", value: e.covered ? "covered" : "not covered" }] })),
    };
    return { text: JSON.stringify(layer, null, 2), type: "application/json", filename: "copperhound-attack-layer-demo.json" };
  }
  if (format === "json") {
    return { text: JSON.stringify({ coverage, cases }, null, 2), type: "application/json", filename: "copperhound-test-plan-demo.json" };
  }
  if (format !== "csv") return null;
  const rows = cases.map((c) =>
    [
      c.id,
      c.kind,
      c.techniques.map((t) => `${t.id}${t.covered ? " (covered)" : ""}`).join("; "),
      LABEL[c.state],
      String(c.on_paths),
      c.examples[0] ? `${c.examples[0][0]} -[${c.kind}]-> ${c.examples[0][1]}` : "",
      c.procedure,
      c.expected.join(" | "),
      "",
      "",
      "",
    ]
      .map(csvField)
      .join(","),
  );
  const head = "ID,Edge kind,ATT&CK techniques,Coverage,Edges on paths,Example,Procedure,Expected signals,Executed,Detected,Notes";
  return { text: `${[head, ...rows].join("\r\n")}\r\n`, type: "text/csv", filename: "copperhound-test-plan-demo.csv" };
}

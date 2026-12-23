// In-browser implementation of the REST API for `npm run dev:mock`.
// Only loaded via dynamic import when import.meta.env.VITE_MOCK === "1".

import type { ApiRequest, ApiResponse, Backend } from "../api/client";
import { clearCoverage, detectionExport, detectionReport, setCoverage } from "./detection";
import {
  ADCS_KINDS,
  AD_KINDS,
  AZURE_KINDS,
  type Edge,
  type EdgeKindInfo,
  type ErrorCode,
  type GraphResult,
  type Health,
  type Job,
  type JobPhase,
  type MarksRequest,
  type NodeDetail,
  type NodeId,
  type NodeKindInfo,
  type PathRequest,
  type PlanRequest,
  type QueryRequest,
  type SavedQuery,
  type SavedQueryInput,
  type SimulateRequest,
  type Stats,
  type UploadInfo,
  type ZoneInput,
  type CollectorInfo,
  type ExtensionSummary,
  type KindStyle,
  type NetworkConfig,
  type EdgeRef,
  type FixItem,
  type TicketCreated,
  type TicketRecord,
  type TicketTarget,
  type TicketTargetIn,
  type SiemConfig,
  type SiemDest,
  type SiemDestIn,
  type SiemStatus,
  type CollectorKind,
  type NewCollectorResponse,
  type SamlConfig,
  type SamlSettingsResponse,
} from "../api/types";
import {
  computingProgress,
  deleteSnapshot,
  deleteZone,
  setZoneWeight,
  zoneObjects,
  findingDetail,
  acceptances,
  itemAcceptances,
  findingsResponse,
  NOT_EVALUATED,
  identityList,
  nodeRisk,
  installSnapshot,
  listZones,
  complianceResponse,
  posture,
  postureDiff,
  remediationPlan,
  saveZone,
  simulate,
  state,
  ZoneError,
  zoneMembers,
  zoneReviews,
  zoneSelectorMatches,
  zoneTargets,
} from "./analysis";
import { atLeast, audited, authenticate, denied, ingestSettings, login, logout, oidcExchange, requiredRole, routeAccounts, uploaderMay, type Principal } from "./accounts";
import { EDGE_HELP } from "./edgeHelp";
import { columns, filterNodes } from "./filter";
import {
  deleteSchedule,
  evaluateAlerts,
  getChannels,
  getRules,
  listAlerts,
  listSchedules,
  putChannels,
  putRules,
  runSchedule,
  saveSchedule,
  testChannel,
} from "./notify";
import { getSsoSettings, providers, putSsoSettings, testSso } from "./sso";
import { placeholderPdf, renderReport } from "./report";
import { pqcReport } from "./pqc";
import { edgeCategory, edges, nodeCategory, NON_TRAVERSABLE, nodes, prebuiltQueries, type MockNode } from "./data";
import { exposureReport, tier0Targets } from "./exposure";
import { getNode, inAdj, outAdj, publicNode, resultFrom, shortestPath } from "./graph";
import { parseChql, ChqlError, runChql } from "./chql";
import { buildManifest, nodeSources, sourcesResponse, uploadsWithSources } from "./sources";


const LIMITS: Health["limits"] = {
  max_query_limit: 100000,
  default_query_timeout_ms: 30000,
  max_query_timeout_ms: 300000,
  upload_extensions: [".json", ".zip", ".ldif", ".ldf", ".ldif.gz", ".dat", ".csv", ".txt"],
  max_upload_bytes: 512 * 1024 * 1024,
};

// Two dated SharpHound collections of CORP.LOCAL, an LDIF dated only by whenChanged
// (a lower bound next to SharpHound data) and an undated AzureHound dump.
const uploads: UploadInfo[] = [
  { name: "20261104091200_BloodHound.zip", size: 1_482_331, uploaded_at: "2026-11-04T09:12:44Z" },
  { name: "20261020083000_BloodHound.zip", size: 1_391_027, uploaded_at: "2026-11-04T09:12:45Z" },
  { name: "corp_dc01_export.ldif", size: 9_612_904, uploaded_at: "2026-11-04T09:13:30Z" },
  { name: "azurehound_corp.json", size: 3_904_118, uploaded_at: "2026-11-04T09:15:02Z" },
];
const initialManifest = buildManifest(uploads, "newest");
const jobs: Job[] = [
  {
    id: "j-1",
    state: "done",
    trigger: "manual",
    phase: "done",
    percent: 100,
    created_at: "2026-11-04T09:16:00Z",
    started_at: "2026-11-04T09:16:00Z",
    finished_at: "2026-11-04T09:16:02Z",
    message: `ingested ${nodes.length} nodes`,
    report: {
      files: uploads.length,
      records: nodes.length,
      nodes: nodes.length,
      edges: edges.length,
      parse_errors: 0,
      seconds: 1.9,
      merge_policy: initialManifest.merge_policy,
      superseded_objects: initialManifest.superseded_objects,
      superseded_edges: initialManifest.superseded_edges,
      sources: initialManifest.sources.length,
    },
  },
];

const ok = (body: unknown): ApiResponse => ({ status: 200, body });
const fail = (status: number, error: string, position?: number | null, code?: ErrorCode): ApiResponse => ({
  status,
  body: { error, ...(position === undefined ? {} : { position }), ...(code ? { code } : {}) },
});
const delay = (ms: number) => new Promise((r) => setTimeout(r, ms));

function resolveNode(ref: NodeId | string | undefined): MockNode | undefined {
  if (ref === undefined || ref === "") return undefined;
  if (typeof ref === "number" || /^\d+$/.test(ref)) return getNode(Number(ref));
  const up = ref.toUpperCase();
  return nodes.find((n) => n.name.toUpperCase() === up || n.objectid.toUpperCase() === up);
}

function stats(): Stats {
  const count = <T,>(xs: T[], key: (x: T) => string) =>
    xs.reduce<Record<string, number>>((acc, x) => ((acc[key(x)] = (acc[key(x)] ?? 0) + 1), acc), {});
  return {
    nodes: nodes.length,
    edges: edges.length,
    tier0: nodes.filter((n) => n.tier0).length,
    owned: nodes.filter((n) => n.owned).length,
    node_kinds: count(nodes, (n) => n.kind),
    edge_kinds: count(edges, (x) => x.kind),
    loaded_at: state.loadedAt,
    generation: state.generation,
    snapshot_id: state.snapshotId,
  };
}

/** Built-in Tier Zero by object id (Domain Admins, Enterprise Admins, domain controllers, ...). */
function builtinTier0(oid: string): boolean {
  return /-(512|516|518|519|498|520|526|527)$/.test(oid) || /S-1-5-(9|32-544|32-548|32-549|32-551)$/.test(oid);
}

function detail(n: MockNode): NodeDetail {
  const countKinds = (es: Edge[]) =>
    es.reduce<Record<string, number>>((acc, x) => ((acc[x.kind] = (acc[x.kind] ?? 0) + 1), acc), {});
  const flags = Object.entries(n.properties)
    .filter(([, v]) => v === true)
    .map(([k]) => k);
  if (n.enabled) flags.unshift("enabled");
  const srcs = nodeSources(n);
  return {
    ...publicNode(n),
    properties: srcs ? { ...n.properties, _sources: srcs } : n.properties,
    flags,
    tier0_builtin: builtinTier0(n.objectid),
    in_degree: inAdj[n.id]!.length,
    out_degree: outAdj[n.id]!.length,
    edge_counts: { out: countKinds(outAdj[n.id]!), in: countKinds(inAdj[n.id]!) },
  };
}

/** v1.1 ranking: exact name/objectid, then name prefix, then name substring; shorter names first, then alphabetically. */
function search(q: string, limit: number, kind: string | undefined) {
  const up = q.toUpperCase();
  const pool = nodes.filter((n) => !kind || n.kind === kind);
  const byLength = (a: MockNode, b: MockNode) => a.name.length - b.name.length || a.name.localeCompare(b.name);
  const exact = pool.filter((n) => n.name.toUpperCase() === up || n.objectid.toUpperCase() === up);
  const prefix = pool.filter((n) => !exact.includes(n) && n.name.toUpperCase().startsWith(up)).sort(byLength);
  const substring = pool
    .filter((n) => !exact.includes(n) && !n.name.toUpperCase().startsWith(up) && n.name.toUpperCase().includes(up))
    .sort(byLength);
  return [...exact, ...prefix, ...substring].slice(0, limit).map(publicNode);
}

function nodeKinds(): NodeKindInfo[] {
  const all = [...AD_KINDS, ...ADCS_KINDS, ...AZURE_KINDS, "Unknown"];
  return all.map((name) => ({ name, category: nodeCategory(name), count: nodes.filter((n) => n.kind === name).length }));
}

function edgeKinds(): EdgeKindInfo[] {
  const counts = new Map<string, number>();
  for (const x of edges) counts.set(x.kind, (counts.get(x.kind) ?? 0) + 1);
  return [...counts.entries()]
    .sort((a, b) => a[0].localeCompare(b[0]))
    .map(([name, count]) => ({
      name,
      traversable: !NON_TRAVERSABLE.has(name),
      category: edgeCategory(name),
      count,
      help: EDGE_HELP[name] ?? null,
      composite: COMPOSITE.has(name),
    }));
}

/** Derived kinds the real server explains (ch_ingest::postprocess::explain). */
const COMPOSITE = new Set([
  "DCSync", "SyncLAPSPassword", "CoerceToTGT", "HasTrustKeys", "GoldenCert", "ADCSESC1", "ADCSESC3", "ADCSESC4", "ADCSESC6a", "ADCSESC6b",
  "ADCSESC9a", "ADCSESC9b", "ADCSESC10a", "ADCSESC10b", "ADCSESC13", "AZGlobalAdmin", "AZPrivilegedRoleAdmin",
  "AZPrivilegedAuthAdmin", "AZAddMembers", "AZAddSecret", "AZAddOwner", "AZExecuteCommand", "AZResetPassword", "AZMGAddSecret",
  "AZMGAddOwner", "AZMGAddMember", "AZMGGrantAppRoles", "AZMGGrantRole", "SyncedToEntraUser", "SyncedToADUser",
  "SyncedToEntraGroup", "SyncedToADGroup", "EntraConnectCredentials", "SeamlessSSO",
]);

/** Mock composition: the source's group chain and the other edges into the target. */
function composition(src: NodeId, dst: NodeId, kind: string): ApiResponse {
  if (!COMPOSITE.has(kind)) return fail(400, `${kind} is not a derived edge kind`);
  const edge = edges.find((e) => e.src === src && e.dst === dst && e.kind === kind);
  if (!edge) return fail(404, "edge not found");
  const groups = new Set([src]);
  const chain = edges.filter((e) => e.src === src && e.kind === "MemberOf");
  for (const e of chain) groups.add(e.dst);
  const into = edges.filter((e) => groups.has(e.src) && e.dst === dst && e.kind !== kind);
  const used = [...chain.filter((e) => into.some((i) => i.src === e.dst)), ...into];
  const ids = new Set([src, dst, ...used.flatMap((e) => [e.src, e.dst])]);
  return ok({
    ...resultFrom(ids, used, { generation: state.generation }),
    edge,
    notes: [`Mock data: ${kind} is shown with the source's other edges into the target.`],
    complete: used.length > 0,
  });
}

function path(req: PathRequest): ApiResponse {
  const from = resolveNode(req.from);
  if (!from) return fail(404, `start node not found: ${String(req.from)}`);
  const to = req.to_tier0 ? undefined : resolveNode(req.to);
  if (!req.to_tier0 && !to) return fail(404, `target node not found: ${String(req.to ?? "")}`);
  const filter = { exclude: new Set(req.exclude), allEdges: req.all_edges };
  const isTarget = req.to_tier0 ? (id: NodeId) => nodes[id]!.tier0 && id !== from.id : (id: NodeId) => id === to!.id;
  const hops = shortestPath(from.id, isTarget, filter);
  if (!hops) {
    return ok({ nodes: [], edges: [], paths: [], hops: [], truncated: false, elapsed_ms: 0.2, generation: state.generation } satisfies GraphResult);
  }
  // Demo costs: the mock does not search by cost, it prices the shortest path.
  const costOf = (kind: string): number =>
    req.cost === "stealth"
      ? ({ MemberOf: 0, DCSync: 8, ForceChangePassword: 6, AdminTo: 3, HasSession: 3, AddMember: 3 } as Record<string, number>)[kind] ?? 2
      : ({ MemberOf: 0, AdminTo: 1, HasSession: 2, GenericAll: 1, AddMember: 1, ForceChangePassword: 1, DCSync: 1, WriteSPN: 4 } as Record<string, number>)[kind] ?? 2;
  const hopCosts = hops.map((h) => costOf(h.kind));
  return ok(
    resultFrom([from.id], hops, {
      paths: [[from.id, ...hops.map((x) => x.dst)]],
      hops: hops.map((x) => ({ ...x })),
      ...(req.cost ? { cost: { profile: req.cost, total: hopCosts.reduce((a, b) => a + b, 0), hop_costs: hopCosts } } : {}),
      elapsed_ms: 0.4,
      generation: state.generation,
    }),
  );
}

// --- ingest jobs -------------------------------------------------------------

const PHASES: JobPhase[] = ["extracting", "scanning", "parsing", "merging", "building", "post-processing", "writing", "loading"];

let jobSeq = jobs.length;
function startIngest(trigger: Job["trigger"]): string {
  const job: Job = {
    id: `j-${++jobSeq}`,
    state: "queued",
    phase: "queued",
    percent: 0,
    created_at: new Date().toISOString(),
    trigger,
  };
  jobs.unshift(job);
  let step = 0;
  const tick = () => {
    if (step === 0) {
      job.state = "running";
      job.started_at = new Date().toISOString();
    }
    if (step < PHASES.length) {
      job.phase = PHASES[step];
      job.percent = Math.round(((step + 0.5) / PHASES.length) * 100);
      job.message = `${job.phase}…`;
      step++;
      setTimeout(tick, 700);
      return;
    }
    job.state = "done";
    job.phase = "done";
    job.percent = 100;
    job.finished_at = new Date().toISOString();
    job.message = `ingested ${nodes.length} nodes`;
    const m = buildManifest(uploads, ingestSettings().merge_policy);
    job.report = {
      files: uploads.length,
      records: nodes.length + 3,
      nodes: nodes.length,
      edges: edges.length,
      parse_errors: m.sources.reduce((a, s) => a + s.parse_errors, 0),
      seconds: 5.6,
      merge_policy: m.merge_policy,
      superseded_objects: m.superseded_objects,
      superseded_edges: m.superseded_edges,
      sources: m.sources.length,
    };
    // The mock keeps the same data, but a rebuilt graph always gets a new generation
    // and snapshot, and the analysis endpoints answer 202 for a few seconds.
    const previous = state.snapshotId;
    installSnapshot();
    evaluateAlerts(state.snapshotId, previous);
  };
  setTimeout(tick, 1000);
  return job.id;
}

// --- saved queries -------------------------------------------------------------

const savedQueries: SavedQuery[] = [
  {
    id: "sq-1",
    name: "Finance group members",
    category: "Team: Red",
    description: "Who is in FINANCE",
    query: "MATCH (u:User)-[:MemberOf]->(g:Group {name:'FINANCE@CORP.LOCAL'}) RETURN u, g",
    created_at: "2026-11-01T10:00:00Z",
    updated_at: "2026-11-01T10:00:00Z",
  },
];
let savedSeq = savedQueries.length;

function saveQuery(input: Partial<SavedQueryInput>, existing?: SavedQuery): ApiResponse {
  if (!input.name?.trim()) return fail(400, "name is required");
  if (!input.query?.trim()) return fail(400, "query is required");
  try {
    parseChql(input.query);
  } catch (e) {
    if (e instanceof ChqlError) return fail(400, e.message, e.position, e.code);
    throw e;
  }
  const now = new Date().toISOString();
  const fields = {
    name: input.name.trim(),
    category: input.category?.trim() || "Custom",
    description: input.description?.trim() ?? "",
    query: input.query.trim(),
  };
  if (existing) {
    Object.assign(existing, fields, { updated_at: now });
    return ok(existing);
  }
  const created: SavedQuery = { id: `sq-${++savedSeq}`, ...fields, created_at: now, updated_at: now };
  savedQueries.push(created);
  return ok(created);
}

// --- queries with timeout / cancel ------------------------------------------------

const runningQueries = new Map<string, () => void>();

function runQuery(body: Partial<QueryRequest>): Promise<ApiResponse> {
  const text = body.query ?? "";
  const timeout = Math.min(body.timeout_ms || LIMITS.default_query_timeout_ms, LIMITS.max_query_timeout_ms);
  // Path queries are artificially slow so cancel and timeout can be tried out.
  const latency = /shortestpath/i.test(text) ? 1800 : 350;
  return new Promise((resolve) => {
    const finish = (res: ApiResponse) => {
      window.clearTimeout(work);
      window.clearTimeout(timer);
      if (body.query_id) runningQueries.delete(body.query_id);
      resolve(res);
    };
    const work = window.setTimeout(() => {
      try {
        const res = { ...runChql(text, Math.min(body.limit ?? 1000, LIMITS.max_query_limit)), generation: state.generation } as GraphResult;
        finish(ok(body.snapshot ? pastResult(res, body.snapshot) : res));
      } catch (e) {
        if (e instanceof ChqlError) finish(fail(400, e.message, e.position, e.code));
        else finish(fail(500, String(e)));
      }
    }, latency);
    const timer = window.setTimeout(
      () => finish(fail(408, `query exceeded the ${timeout} ms timeout`, undefined, "timeout")),
      timeout,
    );
    if (body.query_id) {
      runningQueries.set(body.query_id, () => finish(fail(409, "query was cancelled", undefined, "cancelled")));
    }
  });
}

// --- past graphs (GET /history/graphs, POST /query with snapshot, /query/compare) ----------

const DAY = 86_400_000;
/** Two fabricated past graphs: a week and a month old. */
function mockHistory() {
  const now = Date.now();
  const id = (ms: number) => `g-${String(ms).padStart(15, "0")}`;
  return {
    keep: 3,
    graphs: [
      { snapshot_id: id(now), created_at: new Date(now).toISOString(), active: true, nodes: 2410, edges: 18233, findings: 61, hygiene: 48 },
      { snapshot_id: id(now - 7 * DAY), created_at: new Date(now - 7 * DAY).toISOString(), active: false, nodes: 2388, edges: 17901, findings: 66, hygiene: 44 },
      { snapshot_id: id(now - 30 * DAY), created_at: new Date(now - 30 * DAY).toISOString(), active: false, nodes: 2301, edges: 17320, findings: 74, hygiene: 39 },
    ],
  };
}

/** Deterministic "was it there then": about one in six items is newer than the snapshot. */
function inPast(key: string, snapshot: string): boolean {
  let h = 2166136261;
  for (const c of key + snapshot) h = Math.imul(h ^ c.charCodeAt(0), 16777619);
  return (h >>> 0) % 6 !== 0;
}

function pastResult(res: GraphResult, snapshot: string): GraphResult {
  const nodes = res.nodes.filter((n) => inPast(n.objectid, snapshot));
  const keep = new Set(nodes.map((n) => n.id));
  return {
    ...res,
    nodes,
    edges: res.edges.filter((e) => keep.has(e.src) && keep.has(e.dst)),
    rows: res.rows?.filter((r) => inPast(JSON.stringify(r), snapshot)),
    paths: [],
    path_hops: undefined,
    generation: undefined,
    snapshot,
  };
}

function compareMock(text: string, snapshot: string): ApiResponse {
  let now: GraphResult;
  try {
    now = runChql(text, LIMITS.max_query_limit) as GraphResult;
  } catch (e) {
    if (e instanceof ChqlError) return fail(400, e.message, e.position, e.code);
    throw e;
  }
  const then = pastResult(now, snapshot);
  const side = <T,>(b: T[], a: T[], key: (x: T) => string) => {
    const bk = new Set(b.map(key));
    const ak = new Set(a.map(key));
    const added = a.filter((x) => !bk.has(key(x)));
    const removed = b.filter((x) => !ak.has(key(x)));
    return { before: b.length, after: a.length, added_count: added.length, removed_count: removed.length, added, removed };
  };
  const node = (n: GraphResult["nodes"][number]) => ({ objectid: n.objectid, name: n.name, kind: n.kind });
  const byId = new Map(now.nodes.map((n) => [n.id, node(n)]));
  const edge = (e: GraphResult["edges"][number]) => ({ src: byId.get(e.src)!, kind: e.kind, dst: byId.get(e.dst)! });
  return ok({
    from: snapshot,
    to: mockHistory().graphs[0]!.snapshot_id,
    truncated: now.truncated,
    ...(now.columns && now.rows ? { columns: now.columns, rows: side(then.rows ?? [], now.rows, (r) => JSON.stringify(r)) } : {}),
    nodes: side(then.nodes.map(node), now.nodes.map(node), (n) => n.objectid),
    edges: side(then.edges.map(edge), now.edges.map(edge), (e) => `${e.src.objectid}|${e.kind}|${e.dst.objectid}`),
  });
}

// --- v1.2 routes ------------------------------------------------------------------------

function zoneFail(e: unknown): ApiResponse {
  if (e instanceof ZoneError) return fail(e.message.includes("not found") ? 404 : 400, e.message, e.position ?? undefined, e.code);
  throw e;
}

function routeV12(
  method: ApiRequest["method"],
  p: string,
  str: (k: string) => string | undefined,
  num: (k: string, d: number) => number,
  body: unknown,
): ApiResponse | null {
  let m: RegExpExecArray | null;
  // Analysis-backed endpoints are unavailable for a few seconds after an ingest.
  const progress = computingProgress();
  const analysis = /^\/(findings|posture)/.test(p) || /^\/zones\/[^/]+\/exposure$/.test(p);
  if (analysis && method === "GET" && progress !== null) return { status: 202, body: { status: "computing", progress } };

  if (method === "GET" && p === "/zones") return ok(listZones());
  if (method === "POST" && p === "/zones") {
    try {
      return ok(saveZone((body ?? {}) as Partial<ZoneInput>));
    } catch (e) {
      return zoneFail(e);
    }
  }
  if ((m = /^\/zones\/([^/]+)$/.exec(p))) {
    const id = decodeURIComponent(m[1]!);
    try {
      if (method === "PUT") return ok(saveZone((body ?? {}) as Partial<ZoneInput>, id));
      if (method === "DELETE") {
        deleteZone(id);
        return ok({});
      }
    } catch (e) {
      return zoneFail(e);
    }
  }
  if (method === "POST" && (m = /^\/zones\/([^/]+)\/objects$/.exec(p))) {
    try {
      return ok(zoneObjects(decodeURIComponent(m[1]!), (body ?? {}) as { add?: string[]; remove?: string[] }));
    } catch (e) {
      return zoneFail(e);
    }
  }
  if (method === "PUT" && (m = /^\/zones\/([^/]+)\/weight$/.exec(p))) {
    try {
      return ok(setZoneWeight(decodeURIComponent(m[1]!), (body as { weight?: unknown } | undefined)?.weight));
    } catch (e) {
      if (e instanceof ZoneError) return fail(e.message.includes("not found") ? 404 : 400, e.message);
      throw e;
    }
  }
  if (method === "GET" && (m = /^\/zones\/([^/]+)\/members$/.exec(p))) {
    const members = zoneMembers(decodeURIComponent(m[1]!));
    if (!members) return fail(404, "zone not found");
    const offset = num("offset", 0);
    return ok({ total: members.length, items: members.slice(offset, offset + num("limit", 200)).map(publicNode) });
  }
  if ((m = /^\/zones\/([^/]+)\/review$/.exec(p))) {
    const id = decodeURIComponent(m[1]!);
    if (id === "tier0") return fail(400, "Tier Zero is reviewed with marks, not zone review");
    const matched = zoneSelectorMatches(id);
    if (!matched) return fail(404, `no zone '${id}'`);
    if (!zoneReviews.has(id)) zoneReviews.set(id, new Map());
    const dec = zoneReviews.get(id)!;
    if (method === "POST") {
      const r = (body ?? {}) as { objectids?: string[]; status?: string; note?: string };
      if (!["certified", "revoked", "pending"].includes(r.status ?? "")) return fail(400, "status must be certified, revoked or pending");
      for (const o of r.objectids ?? []) {
        const k = o.toUpperCase();
        if (r.status === "pending") dec.delete(k);
        else dec.set(k, { status: r.status as "certified" | "revoked", by: "admin", at: new Date().toISOString(), note: r.note || undefined });
      }
      return ok({ zone: id, updated: r.objectids?.length ?? 0, status: r.status });
    }
    const counts = { pending: 0, certified: 0, revoked: 0 };
    const want = str("status") ?? "";
    const rows = matched.flatMap((n) => {
      const d = dec.get(n.objectid.toUpperCase()) ?? null;
      const status = d?.status ?? "pending";
      counts[status] += 1;
      return !want || want === status ? [{ node: publicNode(n), status, decision: d }] : [];
    });
    const offset = num("offset", 0);
    return ok({ zone: id, counts, total: rows.length, offset, items: rows.slice(offset, offset + num("limit", 200)) });
  }
  if (method === "GET" && (m = /^\/zones\/([^/]+)\/exposure$/.exec(p))) {
    const targets = zoneTargets(decodeURIComponent(m[1]!));
    return targets ? ok(exposureReport(targets, num("top", 25))) : fail(404, "zone not found");
  }
  if (method === "GET" && p === "/findings") return ok(findingsResponse());
  if (method === "GET" && p === "/identities") {
    const band = str("band") ?? "";
    if (band && !["low", "medium", "high", "critical"].includes(band)) return fail(400, `unknown band '${band}'`);
    return ok(identityList({ kind: str("kind"), band, q: str("q"), offset: num("offset", 0), limit: Math.min(1000, num("limit", 100)) }));
  }
  if (method === "GET" && (m = /^\/nodes\/(\d+)\/risk$/.exec(p))) {
    const r = nodeRisk(Number(m[1]));
    return r ? ok(r) : fail(404, "no such node");
  }
  if (method === "GET" && (m = /^\/findings\/([^/]+)\/history$/.exec(p))) {
    const id = decodeURIComponent(m[1]!);
    const f = findingsResponse().findings.find((x) => x.id === id);
    if (!f) return fail(404, "no finding");
    const day = (d: number) => new Date(Date.now() - d * 86400_000).toISOString();
    const counts = [f.count + 3, f.count + 1, f.count + 2, f.count];
    return ok({
      id,
      points: counts.map((count, i) => ({ snapshot_id: `snap-${i}`, created_at: day(3 - i), count })),
      latest_change: { from: "snap-2", to: "snap-3", from_at: day(1), to_at: day(0), added: 1, removed: 3, added_sample: ["NEWUSER@CORP.LOCAL"], removed_sample: ["OLDUSER@CORP.LOCAL"], truncated: id === "acl-write-users" },
      not_evaluated: id === "acl-write-users" ? ["snap-failed"] : [],
    });
  }
  if (method === "GET" && p === "/detection") return ok(detectionReport());
  if (p === "/detection/coverage" && method === "DELETE") {
    clearCoverage();
    return ok({ coverage: null });
  }
  if (p === "/detection/coverage" && method === "PUT") {
    const r = (body ?? {}) as { text?: string; source?: string };
    const c = setCoverage(r.text ?? "", r.source, "admin");
    return typeof c === "string" ? fail(400, c) : ok({ coverage: c });
  }
  if ((m = /^\/findings\/([^/]+)\/acceptance$/.exec(p))) {
    const id = decodeURIComponent(m[1]!);
    const item = str("item");
    if (method === "DELETE" && typeof item === "string") {
      return itemAcceptances.get(id)?.delete(item) ? ok({ id, item, acceptance: null }) : fail(404, "item not accepted");
    }
    if (method === "DELETE") return acceptances.delete(id) ? ok({ id, acceptance: null }) : fail(404, "not accepted");
    if (method === "PUT") {
      const r = (body ?? {}) as { reason?: string; expires_days?: number; items?: string[] };
      if (!r.reason?.trim()) return fail(400, "a reason (1-2000 characters) is required");
      const a = {
        reason: r.reason.trim(),
        accepted_by: "admin",
        accepted_at: new Date().toISOString(),
        ...(r.expires_days ? { expires_at: new Date(Date.now() + r.expires_days * 86400_000).toISOString() } : {}),
      };
      if (r.items) {
        const m2 = itemAcceptances.get(id) ?? new Map();
        for (const k of r.items) m2.set(k, a);
        itemAcceptances.set(id, m2);
        return ok({ id, items: r.items, acceptance: a });
      }
      acceptances.set(id, a);
      return ok({ id, acceptance: a });
    }
  }
  if (method === "GET" && (m = /^\/findings\/([^/]+)$/.exec(p))) {
    const f = findingDetail(decodeURIComponent(m[1]!), num("offset", 0), num("limit", 100));
    const failed = NOT_EVALUATED.find((n) => n.id === decodeURIComponent(m![1]!));
    if (failed) return fail(404, `finding '${failed.id}' could not be evaluated: ${failed.error}`);
    return f ? ok(f) : fail(404, "finding not found");
  }
  if (method === "POST" && p === "/simulate") {
    const r = simulate((body ?? {}) as SimulateRequest);
    return r ? ok(r) : fail(404, "zone not found");
  }
  if (method === "POST" && p === "/remediation-plan") {
    try {
      const r = remediationPlan((body ?? {}) as PlanRequest);
      return r ? ok(r) : fail(404, "zone not found");
    } catch (e) {
      if (e instanceof ZoneError) return fail(400, e.message);
      throw e;
    }
  }
  if (method === "GET" && p === "/posture") return ok(posture());
  if (method === "GET" && p === "/pqc") return ok(pqcReport());
  if (method === "GET" && p === "/compliance") return ok(complianceResponse());
  if (method === "GET" && p === "/tiers")
    return ok({
      tiered: true,
      computers: { tier0: 3, tier1: 4, tier2: 7, untiered: 1 },
      accounts: { tier0: 6, tier1: 3, tier2: 2, tier1_and_tier2: 1 },
    });
  if (method === "GET" && p === "/posture/diff") {
    const d = postureDiff(str("from") ?? "", str("to") ?? "");
    return d ? ok(d) : fail(404, "snapshot not found");
  }
  if (method === "DELETE" && (m = /^\/posture\/([^/]+)$/.exec(p))) {
    return deleteSnapshot(decodeURIComponent(m[1]!)) ? ok({}) : fail(404, "snapshot not found (the current snapshot cannot be deleted)");
  }
  return null;
}

// --- routing -------------------------------------------------------------------------

/** Authenticates, enforces the role for the route, routes, and writes the audit trail. */
function route(req: ApiRequest): ApiResponse {
  if (req.path === "/health" || req.path === "/login" || req.path.startsWith("/auth/")) return routePublic(req);
  const who = authenticate(req.token);
  if (!who) return fail(401, "unauthorized");
  const need = requiredRole(req.method, req.path);
  if (who.role === "uploader" ? !uploaderMay(req.method, req.path) : !atLeast(who, need)) return denied(who, req, need);
  return audited(who, req, routeAccounts(who, req) ?? routeData(req, who));
}

/** Mock ticket targets and created tickets. */
let mockTicketTargets: TicketTarget[] = [
  { id: "jira", name: "Security Jira", type: "jira", enabled: true, url: "https://jira.example.com", username: "bot@example.com", token_set: true, project: "SEC", issue_type: "Task", table: "", labels: ["copperhound"], fields: {} },
];
const mockTickets: TicketRecord[] = [];

/** Mock SIEM export: one healthy destination, one failing. */
const SIEM_DEFAULTS: Omit<SiemDest, "id" | "name" | "type" | "token_set" | "status"> = {
  enabled: true, kinds: [], min_severity: "info", host: "", port: 0, transport: "tls", format: "cef", framing: "octet", facility: 16, url: "",
  header: "", index: "", sourcetype: "", tenant_id: "", client_id: "", dcr_id: "", stream: "", authority: "", ca_pem: "",
};
const SIEM_OK: SiemStatus = { cursor: 4210, pending: 0, delivered: 4210, skipped: 0, last_ok: "2026-11-04T09:14:02Z", last_error: null, failures: 0 };
let mockSiem: SiemConfig = {
  enabled: true,
  latest_seq: 4210,
  oldest_seq: 1,
  destinations: [
    { ...SIEM_DEFAULTS, id: "s-qradar", name: "QRadar", type: "syslog", host: "qradar.example.com", port: 6514, token_set: false, status: SIEM_OK },
    {
      ...SIEM_DEFAULTS, id: "s-splunk", name: "Splunk", type: "splunk", url: "https://splunk.example.com:8088", index: "security", token_set: true,
      status: { ...SIEM_OK, cursor: 4172, pending: 38, delivered: 4160, skipped: 12, last_error: "2026-11-04T09:13:40Z: HTTP 503 Service Unavailable: server is busy", failures: 3 },
    },
  ],
};

function mockFixCommand(kind: string, s: MockNode, d: MockNode): string | null {
  if (kind === "MemberOf" && d.kind === "Group") return `Import-Module ActiveDirectory\n# Remove ${s.name} from ${d.name}\nRemove-ADGroupMember -Identity '${d.objectid}' -Members '${s.objectid}' -Confirm:$false`;
  if (kind === "AdminTo") return `# Remove ${s.name} from the local Administrators group on ${d.name}\nInvoke-Command -ComputerName '${d.name}' -ScriptBlock { Remove-LocalGroupMember -SID 'S-1-5-32-544' -Member '${s.objectid}' }`;
  if (kind === "HasSession") return `# ${d.name} has a session on ${s.name}: list sessions, then sign it out\nquery user /server:'${s.name}'`;
  return null;
}

/** Mock shared kind styles. */
let mockKindStyles: Record<string, KindStyle> = { Domain: { icon: "🏰" } };
let mockExtensions: ExtensionSummary[] = [
  {
    name: "SCCM",
    display_name: "SCCM",
    version: "v0.0.1",
    installed_at: "2026-11-20T09:12:00Z",
    source: "upload",
    node_kinds: 5,
    relationship_kinds: 24,
    traversable: 22,
    not_traversable: 2,
    ignored: [],
  },
];
let mockNetwork: NetworkConfig | null = null;
let pathCostOverrides: { effort: Record<string, number>; stealth: Record<string, number> } = { effort: {}, stealth: {} };

/** Mock LDAP collection targets. */
let mockLdap: Record<string, unknown>[] = [];
let mockEntra: Record<string, unknown>[] = [];

/** Mock two-factor state of the signed-in account. */
const mockMfa = { enabled: false, pending: false };
/** GET/PUT /me/fixlist */
let mockFixList: Record<string, unknown> | null = null;

/** Mock collector clients (in memory). */
const mockCollectors: CollectorInfo[] = [
  {
    id: "c1",
    name: "corp.local DC01",
    kind: "sharphound",
    interval_hours: 24,
    username: "collector-corp-local-dc01",
    token_id: "t1",
    created_at: "2026-10-01T08:00:00Z",
    created_by: "admin",
    last_upload_at: "2026-11-04T02:05:00Z",
    last_files: ["20261104020000_BloodHound.zip"],
    uploads: 34,
    status: "stale",
  },
  {
    id: "c2",
    name: "HQ session agent",
    kind: "agent",
    interval_hours: 1,
    username: "collector-hq-session-agent",
    token_id: "t2",
    created_at: "2026-11-20T08:00:00Z",
    created_by: "admin",
    last_upload_at: "2026-12-01T10:00:41Z",
    last_files: ["agent-collector-hq-session-agent-20261201T100041.json"],
    uploads: 312,
    status: "ok",
    last_stats: { targets: 1840, reachable: 1702, failed_calls: 96, sessions: 5311, seconds: 41 },
  },
];

/** Mock SAML settings (in memory). */
let mockSaml: SamlConfig = {
  enabled: false,
  display_name: "SAML single sign-on",
  idp_metadata: "",
  sp_entity_id: "",
  acs_url: "",
  username_attribute: "",
  groups_attribute: "groups",
  email_attribute: "email",
  role_mapping: { admin: [], analyst: [], viewer: [] },
  default_role: "deny",
  allowed_email_domains: [],
};

/** v1.4: notification channels, scheduled reports, alerts, SSO settings. */
function routeV14(method: ApiRequest["method"], p: string, str: (k: string) => string | undefined, num: (k: string, d: number) => number, body: unknown): ApiResponse | null {
  let m: RegExpExecArray | null;
  const b = (body ?? {}) as Record<string, unknown>;
  if (p === "/settings/sso") {
    if (method === "GET") return getSsoSettings();
    if (method === "PUT") return putSsoSettings(b);
  }
  if (method === "POST" && p === "/settings/sso/test") return testSso(b);
  if (p === "/collectors") {
    if (method === "GET") return ok(mockCollectors);
    if (method === "POST") {
      const r = b as { name?: string; kind?: CollectorKind; interval_hours?: number };
      if (!r.name?.trim()) return fail(400, "name must be 1-64 characters with at least one letter or digit");
      const slug = r.name.trim().toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
      const c: CollectorInfo = {
        id: Math.random().toString(16).slice(2, 10),
        name: r.name.trim(),
        kind: r.kind ?? "sharphound",
        interval_hours: r.interval_hours ?? 24,
        username: `collector-${slug}`,
        token_id: "t-mock",
        created_at: new Date().toISOString(),
        created_by: "admin",
        last_upload_at: null,
        last_files: [],
        uploads: 0,
        status: "never",
      };
      mockCollectors.push(c);
      const token = "cht_mock" + Math.random().toString(16).slice(2);
      return ok({
        collector: c,
        token,
        note: "store this token now; it is not shown again",
        commands:
          c.kind === "agent"
            ? {
                script_name: "install-agent.ps1",
                setup: "",
                script: `$dir = 'C:\\CopperHound'\nSet-Content -Path "$dir\\agent-${c.username.replace(/^collector-/, "")}.token" -Value '${token}' -NoNewline -Encoding ascii\n& "$dir\\copperhound-agent.exe" run --server ${location.origin} --token-file "$dir\\agent-${c.username.replace(/^collector-/, "")}.token"`,
                schedule: `schtasks /Create /TN CopperHound-Agent-${c.username.replace(/^collector-/, "")} /SC HOURLY /MO ${c.interval_hours} /RU CORP\\svc-agent /RP * /TR "..."`,
              }
            : {
                script_name: `collect-${c.username.replace(/^collector-/, "")}.ps1`,
                setup: `Set-Content -Path "C:\\CopperHound\\upload-${c.username.replace(/^collector-/, "")}.token" -Value '${token}' -NoNewline -Encoding ascii`,
                script: `$token = (Get-Content "C:\\CopperHound\\upload-${c.username.replace(/^collector-/, "")}.token" -Raw).Trim()\n& C:\\CopperHound\\SharpHound.exe -c All --outputdirectory C:\\CopperHound\ncurl.exe -H "Authorization: Bearer $token" -F "files=@..." ${location.origin}/api/v1/upload`,
                schedule: `schtasks /Create /TN CopperHound-Collect-${c.username.replace(/^collector-/, "")} /SC HOURLY /MO ${c.interval_hours} ...`,
              },
      } satisfies NewCollectorResponse);
    }
  }
  if ((m = /^\/collectors\/([^/]+)$/.exec(p)) && method === "DELETE") {
    const i = mockCollectors.findIndex((c) => c.id === m![1]);
    if (i < 0) return fail(404, "no such collector");
    mockCollectors.splice(i, 1);
    return ok({});
  }
  if (p === "/me/fixlist" && method === "GET") return ok(mockFixList);
  if (p === "/me/fixlist" && method === "PUT") {
    mockFixList = body && typeof body === "object" ? (body as Record<string, unknown>) : null;
    return ok({});
  }
  if (p === "/me/mfa" && method === "GET") return ok({ enabled: mockMfa.enabled, pending: mockMfa.pending, recovery_codes_left: mockMfa.enabled ? 10 : 0 });
  if (p === "/me/mfa/setup" && method === "POST") {
    mockMfa.pending = true;
    const qr = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><rect width="10" height="10" fill="#fff"/><rect x="1" y="1" width="3" height="3"/><rect x="6" y="1" width="3" height="3"/><rect x="1" y="6" width="3" height="3"/><rect x="5" y="5" width="2" height="2"/></svg>';
    return ok({ secret: "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP", uri: "otpauth://totp/CopperHound:admin?secret=JBSWY3DPEHPK3PXP", qr_svg: qr });
  }
  if (p === "/me/mfa/enable" && method === "POST") {
    if ((b as { code?: string }).code !== "123456") return fail(400, "that code is not valid; check the device clock (mock: use 123456)");
    mockMfa.enabled = true;
    mockMfa.pending = false;
    return ok({ enabled: true, recovery_codes: Array.from({ length: 10 }, (_, i) => `mock-${i}abc-def${i}`) });
  }
  if (p === "/me/mfa/disable" && method === "POST") {
    mockMfa.enabled = false;
    return ok({ enabled: false });
  }
  if (p === "/network") {
    if (method === "PUT") mockNetwork = b as unknown as NetworkConfig;
    if (method === "DELETE") mockNetwork = null;
    return ok({ conduits: mockNetwork, zones: mockNetwork ? [{ name: mockNetwork.attacker_zone, hosts: 0 }] : [], error: null });
  }
  if (p === "/network/exposure") {
    if (!mockNetwork) return fail(400, "no network conduits configured");
    const zone = str("zone") ?? "tier0";
    if (!zoneTargets(zone)) return fail(404, "zone not found");
    return ok({ zone, identity_exposed: 0, network_exposed: 0, total_principals: 0, elapsed_ms: 0.4 });
  }
  if (p === "/kind-styles") {
    if (method === "PUT") mockKindStyles = b as Record<string, KindStyle>;
    return ok(mockKindStyles);
  }
  if (p === "/extensions") {
    if (method === "GET") return ok({ extensions: mockExtensions });
    const x = b as { schema?: { name?: string; display_name?: string; version?: string }; node_kinds?: unknown[]; relationship_kinds?: { name: string; is_traversable?: boolean }[] };
    const name = x.schema?.name?.trim();
    if (!name) return fail(400, "schema.name is required: 1-100 letters, digits, spaces or _ - . ( )");
    const rels = x.relationship_kinds ?? [];
    const core = (k: string) => !/^(SCCM_|MSSQL_)/.test(k) && /^(MemberOf|AdminTo|HasSession|GenericAll|AZ)/.test(k);
    const summary: ExtensionSummary = {
      name,
      display_name: x.schema?.display_name ?? "",
      version: x.schema?.version ?? "",
      installed_at: new Date().toISOString(),
      source: "api",
      node_kinds: x.node_kinds?.length ?? 0,
      relationship_kinds: rels.length,
      traversable: rels.filter((r) => r.is_traversable === true && !core(r.name)).length,
      not_traversable: rels.filter((r) => r.is_traversable === false && !core(r.name)).length,
      ignored: rels.filter((r) => r.is_traversable !== undefined && core(r.name)).map((r) => r.name),
    };
    mockExtensions = [...mockExtensions.filter((e) => e.name !== name), summary].sort((a, c) => a.name.localeCompare(c.name));
    return ok({ extension: summary, reanalysing: summary.traversable + summary.not_traversable > 0 });
  }
  if ((m = /^\/extensions\/([^/]+)$/.exec(p)) && method === "DELETE") {
    const name = decodeURIComponent(m[1]!);
    if (!mockExtensions.some((e) => e.name === name)) return fail(404, "no such extension");
    mockExtensions = mockExtensions.filter((e) => e.name !== name);
    return ok({ deleted: name, reanalysing: true });
  }
  if (p === "/collect/ldap") {
    if (method === "GET") return ok(mockLdap);
    if (method === "PUT") {
      const t = b as Record<string, unknown>;
      const id = (t.id as string) || Math.random().toString(16).slice(2, 8);
      const rec = { ...t, id, password_set: true, running: false, last_run: null, last_ok: null, last_error: null, last_objects: 0, last_seconds: 0 };
      delete (rec as Record<string, unknown>).password;
      const i = mockLdap.findIndex((x) => x.id === id);
      if (i >= 0) mockLdap[i] = rec;
      else mockLdap.push(rec);
      return ok(rec);
    }
  }
  if ((m = /^\/collect\/ldap\/([^/]+)(\/(run|test))?$/.exec(p))) {
    const id = m[1]!;
    if (method === "DELETE") {
      mockLdap = mockLdap.filter((x) => x.id !== id);
      return ok({});
    }
    if (m[3] === "test") return ok({ ok: false, error: "mock mode: no domain controller to reach" });
    if (m[3] === "run") return ok({ started: id });
  }
  if (p === "/collect/entra") {
    if (method === "GET") return ok(mockEntra);
    if (method === "PUT") {
      const t = b as Record<string, unknown>;
      const id = (t.id as string) || Math.random().toString(16).slice(2, 8);
      const rec = { ...t, id, secret_set: true, running: false, last_run: null, last_ok: null, last_error: null, last_policies: 0, last_grants: 0, last_seconds: 0 };
      delete (rec as Record<string, unknown>).client_secret;
      const i = mockEntra.findIndex((x) => x.id === id);
      if (i >= 0) mockEntra[i] = rec;
      else mockEntra.push(rec);
      return ok(rec);
    }
  }
  if ((m = /^\/collect\/entra\/([^/]+)(\/(run|test))?$/.exec(p))) {
    const id = m[1]!;
    if (method === "DELETE") {
      mockEntra = mockEntra.filter((x) => x.id !== id);
      return ok({});
    }
    if (m[3] === "test") return ok({ ok: false, error: "mock mode: no tenant to sign in to" });
    if (m[3] === "run") return ok({ started: id });
  }
  if (method === "GET" && p === "/environments") {
    return ok([
      { id: "S-1-5-21-3623811015-3361044348-30300820", name: "CORP.LOCAL", kind: "ad", objects: 60 },
      { id: "6c12b0b0-0000-4000-8000-000000000001", name: "CORP", kind: "tenant", objects: 14 },
    ]);
  }
  if (method === "GET" && p === "/quality") {
    return ok({
      domains: [
        { type: "ad", id: 0, name: "CORP.LOCAL", objectid: "S-1-5-21-3623811015-3361044348-30300820", users: 15, users_enabled: 14, groups: 12, computers: 8, computers_enabled: 8,
          session_coverage: 37.5, local_group_coverage: 62.5, acl_coverage: 100, collected_at: "2026-11-04T09:12:00Z", collected_at_exact: true, age_days: 6, sources: 6, warnings: [] },
      ],
      tenants: [
        { type: "tenant", id: 1, name: "CORP", objectid: "6c12b0b0-0000-4000-8000-000000000001", users: 5, groups: 2, apps: 2, service_principals: 3, devices: 1, roles: 4,
          role_assignments: 3, memberships: 4, app_owner_coverage: 50, device_owner_coverage: 0, subscriptions: 0, collected_at: "2026-11-04T09:15:02Z", collected_at_exact: false, age_days: 6, sources: 1,
          warnings: ["No Azure subscriptions."], warning_codes: ["az_subscriptions"] },
      ],
      unknown_objects: 2,
      advice: {
        az_subscriptions: "Azure RBAC (resource) paths are not covered: collect with an identity that can read subscriptions.",
        unknown: "Objects referenced by SID or id that no collected record describes: principals of domains or forests not collected, deleted objects, or well-known SIDs. Their paths are real, but their kind is unknown.",
      },
      not_checked: [
        {
          source: "conditional_access",
          label: "Conditional Access",
          how: "Add the tenant under Admin → Collectors → Entra.",
          findings: [
            { id: "entra-privileged-no-mfa", title: "Privileged Entra users without enforced MFA", severity: "critical" },
            { id: "entra-users-no-mfa", title: "Enabled Entra users without enforced MFA", severity: "medium" },
          ],
        },
        {
          source: "sccm",
          label: "SCCM",
          how: "Upload SCCM data as OpenGraph JSON; see docs/SCCM_MSSQL.md.",
          findings: [{ id: "sccm-tier0-deploy", title: "SCCM administrators can run code on Tier Zero hosts", severity: "critical" }],
        },
      ],
    });
  }
  if (method === "POST" && p === "/database/clear") {
    if (b.confirm !== "DELETE") return fail(400, 'set "confirm": "DELETE" to clear data');
    return ok({
      ...(b.uploads ? { uploads_removed: [] } : {}),
      ...(b.graph ? { graph_snapshots_removed: 0 } : {}),
      ...(b.marks ? { marks_cleared: true } : {}),
      ...(b.zones ? { zones_cleared: true } : {}),
      ...(b.saved_queries ? { saved_queries_cleared: true } : {}),
      ...(b.posture_history ? { posture_history_cleared: true } : {}),
      ...(b.rebuild ? { job_id: null } : {}),
    });
  }
  if (p === "/settings/saml") {
    if (method === "PUT") mockSaml = { ...mockSaml, ...(b as Partial<SamlConfig>) };
    return ok({
      config: mockSaml,
      sp_entity_id_effective: `${location.origin}/api/v1/auth/saml/metadata`,
      acs_url_effective: `${location.origin}/api/v1/auth/saml/acs`,
      metadata_url: `${location.origin}/api/v1/auth/saml/metadata`,
      identity_error:
        mockSaml.sp_entity_id && mockSaml.acs_url
          ? null
          : "SAML sign-in needs a fixed address for this server: set COPPERHOUND_PUBLIC_URL, or both sp_entity_id and acs_url",
      idp: mockSaml.idp_metadata ? { entity_id: "https://idp.example.com/saml", sso_url: "https://idp.example.com/sso", certificates: ["AB:CD:EF"] } : null,
    } satisfies SamlSettingsResponse);
  }
  if (p === "/remediation/commands" && method === "POST") {
    const refs = ((b as { edges?: EdgeRef[] })?.edges ?? []) as EdgeRef[];
    const items: FixItem[] = [];
    const missing: EdgeRef[] = [];
    for (const e of refs) {
      const s = resolveNode(e.src);
      const d = resolveNode(e.dst);
      if (!s || !d) {
        missing.push(e);
        continue;
      }
      items.push({ src: publicNode(s), dst: publicNode(d), kind: e.kind, guidance: EDGE_HELP[e.kind]?.remediation ?? null, command: mockFixCommand(e.kind, s, d) });
    }
    return ok({ items, missing });
  }
  if (p === "/tickets/targets") {
    if (method === "PUT") {
      const list = ((b as { targets?: TicketTargetIn[] })?.targets ?? []) as TicketTargetIn[];
      mockTicketTargets = list.map((t, i) => {
        const old = mockTicketTargets.find((o) => o.id === t.id);
        return {
          id: t.id || `t-${Date.now().toString(16)}${i}`,
          name: t.name,
          type: t.type,
          enabled: t.enabled,
          url: t.url,
          username: t.username ?? "",
          token_set: t.token === undefined ? (old?.token_set ?? false) : t.token !== "",
          project: t.project ?? "",
          issue_type: t.issue_type || (t.type === "jira" ? "Task" : ""),
          table: t.table || (t.type === "servicenow" ? "incident" : ""),
          labels: t.labels ?? [],
          fields: t.fields ?? {},
        };
      });
    }
    return ok(mockTicketTargets);
  }
  if ((m = /^\/tickets\/targets\/([^/]+)\/test$/.exec(p)) && method === "POST") {
    const t = mockTicketTargets.find((x) => x.id === decodeURIComponent(m![1]!));
    if (!t) return fail(404, "no ticket target");
    return ok(t.token_set || t.type === "webhook" ? { ok: true, detail: t.type === "jira" ? "signed in as Demo Bot" : "connected" } : { ok: false, error: "HTTP 401: unauthorized" });
  }
  if (p === "/siem") {
    if (method === "PUT") {
      const r = (b ?? {}) as { enabled?: boolean; destinations?: SiemDestIn[] };
      mockSiem = {
        ...mockSiem,
        enabled: !!r.enabled,
        destinations: (r.destinations ?? []).map((d, i) => {
          const old = mockSiem.destinations.find((o) => o.id === d.id);
          const { token, ...rest } = d;
          return {
            ...SIEM_DEFAULTS,
            ...rest,
            id: d.id || `s-${Date.now().toString(16)}${i}`,
            port: d.type === "syslog" ? d.port || (d.transport === "tls" || !d.transport ? 6514 : 514) : 0,
            stream: d.type === "sentinel" ? d.stream || "Custom-CopperHound_CL" : "",
            token_set: token === undefined ? (old?.token_set ?? false) : token !== "",
            status: old?.status ?? { ...SIEM_OK, cursor: mockSiem.latest_seq, delivered: 0, last_ok: null },
          };
        }),
      };
    }
    return ok(mockSiem);
  }
  if ((m = /^\/siem\/destinations\/([^/]+)\/(test|skip)$/.exec(p)) && method === "POST") {
    const d = mockSiem.destinations.find((x) => x.id === decodeURIComponent(m![1]!));
    if (!d) return fail(404, "no such destination");
    if (m[2] === "test") return ok(d.status.last_error ? { ok: false, error: "HTTP 503 Service Unavailable: server is busy" } : { ok: true });
    d.status = { ...d.status, skipped: d.status.skipped + d.status.pending, cursor: mockSiem.latest_seq, pending: 0, last_error: null, failures: 0 };
    return ok(mockSiem);
  }
  if (p === "/siem/events") return ok({ events: [], next: mockSiem.latest_seq, skipped: 0, latest: mockSiem.latest_seq });
  if (p === "/tickets") {
    if (method === "GET") return ok([...mockTickets].reverse());
    if (method === "POST") {
      const r = (b ?? {}) as { target?: string; edges?: EdgeRef[]; title?: string; split?: boolean };
      const t = mockTicketTargets.find((x) => x.id === r.target);
      if (!t) return fail(404, "no ticket target");
      const edgesIn = r.edges ?? [];
      const groups = r.split ? edgesIn.map((e) => [e]) : [edgesIn];
      const created: TicketCreated[] = groups.map((g, i) => {
        const key = t.type === "jira" ? `${t.project || "SEC"}-${101 + mockTickets.length + i}` : t.type === "servicenow" ? `INC00${10001 + mockTickets.length + i}` : "sent";
        const title = !r.split && r.title ? r.title : g.length === 1 ? `Remove ${g[0]!.kind} edge` : `Remove ${g.length} attack path edges (CopperHound)`;
        return { key, url: t.type === "jira" ? `${t.url}/browse/${key}` : null, title, edges: g.length };
      });
      for (const c of created) mockTickets.push({ at: new Date().toISOString(), by: "admin", target: t.id, target_name: t.name, key: c.key, url: c.url, title: c.title, edges: [] });
      return ok({ created, errors: [], missing: [] });
    }
  }
  if (p === "/notify/channels") {
    if (method === "GET") return getChannels();
    if (method === "PUT") return putChannels(b);
  }
  if (p === "/schedules") {
    if (method === "GET") return listSchedules();
    if (method === "POST") return saveSchedule(b);
  }
  if ((m = /^\/schedules\/([^/]+)$/.exec(p))) {
    const id = decodeURIComponent(m[1]!);
    if (method === "PUT") return saveSchedule(b, id);
    if (method === "DELETE") return deleteSchedule(id);
  }
  if (method === "POST" && (m = /^\/schedules\/([^/]+)\/run$/.exec(p))) {
    return runSchedule(decodeURIComponent(m[1]!), computingProgress() === null);
  }
  if (p === "/alerts/rules") {
    if (method === "GET") return getRules();
    if (method === "PUT") return putRules(b);
  }
  if (method === "GET" && p === "/alerts") return listAlerts(num("limit", 100));
  if (method === "POST" && p === "/nodes/filter") return filterNodes(b);
  if (method === "GET" && p === "/columns") return columns();
  return null;
}

function routePublic(req: ApiRequest): ApiResponse {
  const { method, path: p, body } = req;
  if (method === "GET" && p === "/auth/providers") return ok(providers());
  if (method === "POST" && p === "/auth/oidc/exchange") return oidcExchange(String((body as { code?: unknown } | undefined)?.code ?? ""));
  if (method === "GET" && p === "/health") {
    return ok({
      status: "ok",
      graph_loaded: true,
      version: "1.0.2-mock",
      generation: state.generation,
      limits: LIMITS,
      snapshot_id: state.snapshotId,
    } satisfies Health);
  }
  if (method === "POST" && p === "/login") {
    const { username, password } = (body ?? {}) as { username?: string; password?: string };
    return login(username ?? "", password ?? "");
  }
  return fail(404, "no such endpoint");
}

function routeData(req: ApiRequest, who: Principal): ApiResponse {
  const { method, path: p, query = {}, body } = req;

  const str = (k: string) => (query[k] === undefined ? undefined : String(query[k]));
  const num = (k: string, d: number) => (query[k] === undefined ? d : Number(query[k]));
  let m: RegExpExecArray | null;

  if (method === "POST" && p === "/logout") {
    logout(req.token ?? "");
    return ok({});
  }
  if (method === "GET" && p === "/stats") return ok(stats());
  if (method === "GET" && p === "/search") return ok(search(str("q") ?? "", num("limit", 20), str("kind")));
  if (method === "GET" && p === "/nodes") {
    const ids = (str("ids") ?? "").split(",").filter(Boolean).slice(0, 5000).map(Number);
    return ok(ids.flatMap((id) => {
      const n = getNode(id);
      return n ? [publicNode(n)] : [];
    }));
  }
  if (method === "GET" && (m = /^\/nodes\/(\d+)$/.exec(p))) {
    const n = getNode(Number(m[1]));
    return n ? ok(detail(n)) : fail(404, "node not found");
  }
  if (method === "GET" && (m = /^\/nodes\/(\d+)\/edges$/.exec(p))) {
    const n = getNode(Number(m[1]));
    if (!n) return fail(404, "node not found");
    const dir = str("dir") === "in" ? "in" : "out";
    const kind = str("kind");
    const limit = num("limit", 500);
    const all = (dir === "out" ? outAdj : inAdj)[n.id]!.filter((x) => !kind || x.kind === kind);
    return ok(resultFrom([n.id], all.slice(0, limit), { truncated: all.length > limit, elapsed_ms: 0.1 }));
  }
  if (method === "POST" && (m = /^\/nodes\/(\d+)\/marks$/.exec(p))) {
    const n = getNode(Number(m[1]));
    if (!n) return fail(404, "node not found");
    const marks = (body ?? {}) as MarksRequest;
    if (marks.generation !== undefined && marks.generation !== state.generation) {
      return fail(409, "the data was rebuilt since this object was loaded; reload and try again");
    }
    if (marks.tier0 === false && n.tier0) {
      if (!marks.reason?.trim()) return fail(400, "a reason is required to remove a Tier Zero mark");
      if (builtinTier0(n.objectid) && !marks.confirm_builtin) return fail(409, `${n.name} is built-in Tier Zero. Set confirm_builtin to unmark it anyway.`);
    }
    if (typeof marks.owned === "boolean") n.owned = marks.owned;
    if (typeof marks.tier0 === "boolean") n.tier0 = marks.tier0;
    return ok(publicNode(n));
  }
  if (method === "POST" && p === "/path") return path(body as PathRequest);
  if (method === "GET" && p === "/tier0") return ok(exposureReport(tier0Targets(), num("top", 25)));
  if (method === "POST" && p === "/nodes/resolve") {
    const ids = new Set(((body as { objectids?: string[] })?.objectids ?? []).slice(0, 5000).map((o) => o.toUpperCase()));
    return ok(nodes.filter((n) => ids.has(n.objectid.toUpperCase())).map(publicNode));
  }
  if (method === "POST" && p === "/subgraph") {
    const ids = new Set(((body as { ids?: NodeId[] })?.ids ?? []).slice(0, 5000).filter((id) => getNode(id)));
    const es = edges.filter((e) => ids.has(e.src) && ids.has(e.dst));
    return ok(resultFrom(ids, es, { generation: state.generation }));
  }
  const v12 = routeV12(method, p, str, num, body);
  if (v12) return v12;
  const v14 = routeV14(method, p, str, num, body);
  if (v14) return v14;
  if (method === "DELETE" && (m = /^\/query\/(.+)$/.exec(p))) {
    const cancel = runningQueries.get(decodeURIComponent(m[1]!));
    cancel?.();
    return ok({ cancelled: cancel !== undefined });
  }
  if (method === "GET" && p === "/queries") return ok(prebuiltQueries);
  if (method === "GET" && p === "/saved-queries") return ok(savedQueries);
  if (method === "POST" && p === "/saved-queries") return saveQuery((body ?? {}) as Partial<SavedQueryInput>);
  if ((m = /^\/saved-queries\/(.+)$/.exec(p))) {
    const id = decodeURIComponent(m[1]!);
    const i = savedQueries.findIndex((q) => q.id === id);
    if (i < 0) return fail(404, "saved query not found");
    if (method === "PUT") return saveQuery((body ?? {}) as Partial<SavedQueryInput>, savedQueries[i]);
    if (method === "DELETE") {
      savedQueries.splice(i, 1);
      return ok({});
    }
  }
  if (method === "GET" && p === "/edge-kinds") return ok(edgeKinds());
  if (method === "GET" && p === "/edges/composition") return composition(num("src", -1), num("dst", -1), str("kind") ?? "");
  if (method === "GET" && p === "/tier0/cheapest") {
    // Demo: fewest hops to Tier Zero stands in for the cost search.
    const profile = str("profile") === "stealth" ? "stealth" : "effort";
    const rows = nodes
      .filter((n) => !n.tier0 && (n.kind === "User" || n.kind === "Computer"))
      .flatMap((n) => {
        const hops = shortestPath(n.id, (id) => nodes[id]!.tier0, { exclude: new Set<string>(), allEdges: false });
        return hops ? [{ node: publicNode(n), cost: hops.reduce((a, h) => a + (h.kind === "MemberOf" ? 0 : profile === "stealth" ? 3 : 2), 0) }] : [];
      })
      .sort((a, b) => a.cost - b.cost || a.node.name.localeCompare(b.node.name));
    const counts = new Map<number, number>();
    for (const r of rows) counts.set(r.cost, (counts.get(r.cost) ?? 0) + 1);
    return ok({
      profile,
      items: rows.slice(0, num("limit", 25)),
      reachable: rows.length,
      by_cost: [...counts].sort((a, b) => a[0] - b[0]).map(([cost, count]) => ({ cost, count })),
      session_reference: 0,
      elapsed_ms: 3,
      generation: state.generation,
    });
  }
  if (p === "/path-costs") {
    if (method === "PUT") {
      const o = (body ?? {}) as { effort?: Record<string, number>; stealth?: Record<string, number> };
      pathCostOverrides = { effort: o.effort ?? {}, stealth: o.stealth ?? {} };
      return ok({ overrides: pathCostOverrides });
    }
    if (method === "GET") {
      // Demo defaults: membership is free, everything else costs 2 (effort) / 3 (stealth).
      const kinds = edgeKinds().filter((k) => k.traversable).map((k) => k.name);
      const table = (n: number) => Object.fromEntries(kinds.map((k) => [k, k === "MemberOf" ? 0 : n]));
      return ok({ overrides: pathCostOverrides, defaults: { effort: table(2), stealth: table(3) }, default_custom: 2, max: 1000 });
    }
  }
  if (method === "GET" && p === "/edges/session") {
    // Demo data: every session was last seen by Defender XDR two days ago.
    const t = new Date(Date.now() - 2 * 86_400_000).toISOString().slice(0, 19) + "Z";
    return ok({ src: num("src", -1), dst: num("dst", -1), first_seen: t, last_seen: t, sources: ["defender"], logon_types: [10] });
  }
  if (method === "GET" && p === "/node-kinds") return ok(nodeKinds());
  if (method === "GET" && p === "/uploads") return ok(uploadsWithSources(uploads));
  if (method === "GET" && p === "/sources") return ok(sourcesResponse(state.generation));
  if (method === "DELETE" && (m = /^\/uploads\/(.+)$/.exec(p))) {
    const name = decodeURIComponent(m[1]!);
    const i = uploads.findIndex((u) => u.name === name);
    if (i < 0) return fail(404, "upload not found");
    uploads.splice(i, 1);
    return ok({});
  }
  if (method === "POST" && p === "/ingest") {
    if (uploads.length === 0) return fail(400, "no uploads to ingest");
    return ok({ job_id: startIngest(who.viaToken ? "api" : "manual") });
  }
  if (method === "GET" && p === "/jobs") return ok(jobs);
  if (method === "GET" && (m = /^\/jobs\/(.+)$/.exec(p))) {
    const job = jobs.find((j) => j.id === decodeURIComponent(m![1]!));
    return job ? ok(job) : fail(404, "job not found");
  }
  return fail(404, `no route for ${method} ${p}`);
}

// Deep-copy so UI code can never mutate the mock's state by reference.
const copy = (res: ApiResponse): ApiResponse => ({ status: res.status, body: JSON.parse(JSON.stringify(res.body)) as unknown });

export const mockBackend: Backend = {
  async request(req) {
    if (req.method === "POST" && req.path === "/query" && authenticate(req.token)) {
      return copy(await runQuery((req.body ?? {}) as Partial<QueryRequest>));
    }
    if (req.method === "POST" && req.path === "/query/compare" && authenticate(req.token)) {
      await delay(500);
      const b = (req.body ?? {}) as { query?: string; snapshot?: string };
      return copy(compareMock(b.query ?? "", b.snapshot ?? ""));
    }
    if (req.method === "GET" && req.path === "/history/graphs" && authenticate(req.token)) {
      return copy(ok(mockHistory()));
    }
    // Channel tests take a while (retries on a real server); admin-only.
    const test = /^\/notify\/channels\/([^/]+)\/test$/.exec(req.path);
    if (req.method === "POST" && test) {
      const who = authenticate(req.token);
      if (!who) return fail(401, "unauthorized");
      if (!atLeast(who, "admin")) return denied(who, req, "admin");
      return copy(audited(who, req, await testChannel(decodeURIComponent(test[1]!))));
    }
    await delay(80 + Math.random() * 120);
    return copy(route(req));
  },

  async upload(files, token, onProgress) {
    const who = authenticate(token);
    if (!who) return fail(401, "unauthorized");
    if (who.role !== "uploader" && !atLeast(who, "analyst")) return denied(who, { method: "POST", path: "/upload", token }, "analyst");
    const bad = files.find((f) => !LIMITS.upload_extensions.some((ext) => f.name.toLowerCase().endsWith(ext)));
    if (bad) return fail(400, `unsupported file type: ${bad.name}`);
    for (let i = 1; i <= 10; i++) {
      await delay(120);
      onProgress(i / 10);
    }
    const now = new Date().toISOString();
    for (const f of files) {
      const existing = uploads.findIndex((u) => u.name === f.name);
      if (existing >= 0) uploads.splice(existing, 1);
      uploads.push({ name: f.name, size: f.size, uploaded_at: now });
    }
    return ok({ uploaded: files.map((f) => f.name) });
  },

  async restore(_file, token) {
    await delay(300);
    const req: ApiRequest = { method: "POST", path: "/restore", token };
    const who = authenticate(token);
    if (!who) return fail(401, "unauthorized");
    if (!atLeast(who, "admin")) return denied(who, req, "admin");
    return audited(who, req, ok({ staged_files: 12, includes_uploads: false, backup_created_at: new Date().toISOString() }));
  },

  async fetchFile(req) {
    await delay(300);
    const who = authenticate(req.token);
    if (!who) return { status: 401, body: { error: "unauthorized" }, blob: null, filename: null };
    if (req.path === "/backup") {
      if (!atLeast(who, "admin")) return { ...denied(who, req, "admin"), blob: null, filename: null };
      // An empty zip archive.
      const zip = new Uint8Array(22);
      zip.set([0x50, 0x4b, 0x05, 0x06]);
      return { status: 200, body: null, blob: new Blob([zip], { type: "application/zip" }), filename: "copperhound-backup.zip" };
    }
    const progress = computingProgress();
    if (progress !== null) return { status: 202, body: { status: "computing", progress }, blob: null, filename: null };
    const q = req.query ?? {};
    if (req.path === "/detection/export") {
      const f = detectionExport(String(q.format ?? "csv"));
      if (!f) return { status: 400, body: { error: "format must be csv, json or navigator" }, blob: null, filename: null };
      return { status: 200, body: null, blob: new Blob([f.text], { type: `${f.type};charset=utf-8` }), filename: f.filename };
    }
    const format = String(q.format ?? "html");
    if (format !== "html" && format !== "pdf" && format !== "md" && format !== "csv") {
      return { status: 400, body: { error: "format must be html, pdf, md or csv" }, blob: null, filename: null };
    }
    const kind = String(q.kind ?? "full");
    if (kind !== "full" && kind !== "executive") return { status: 400, body: { error: "kind must be full or executive" }, blob: null, filename: null };
    if (kind === "executive" && format === "csv") {
      return { status: 400, body: { error: "the executive summary is html, pdf or md" }, blob: null, filename: null };
    }
    const title = String(q.title ?? "").trim() || "Attack path assessment";
    const stem = kind === "executive" ? "copperhound-executive-summary" : "copperhound-report";
    const filename = q.download ? `${stem}-${state.snapshotId}.${format}` : null;
    if (format === "pdf") {
      // The demo has no PDF renderer: a one-page placeholder.
      return { status: 200, body: null, blob: new Blob([placeholderPdf(title)], { type: "application/pdf" }), filename };
    }
    const { text, type } = renderReport(format, {
      title: kind === "executive" ? `${title} — executive summary` : title,
      planSteps: Math.min(50, Number(q.plan_steps ?? 10)),
      items: Math.min(10000, Number(q.items ?? 25)),
    });
    return { status: 200, body: null, blob: new Blob([text], { type: `${type};charset=utf-8` }), filename };
  },
};

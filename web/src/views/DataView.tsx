import { useCallback, useEffect, useRef, useState, type DragEvent } from "react";
import { api, errorMessage } from "../api/client";
import type { Job, QualityResponse, Source, SourcesResponse, Stats, UploadInfo } from "../api/types";
import { useConfirm } from "../components/ConfirmDialog";
import { useAnalysis } from "../hooks/useAnalysis";
import { navigate, routeHref } from "../hooks/useRoute";
import { useApp } from "../state/AppContext";
import { useCatalog } from "../state/CatalogContext";
import { collectedWhen, when } from "../util/format";
import { lockedProps, ReadOnlyNote, useSession } from "../state/SessionContext";
import { DatabaseManagement } from "./DatabaseManagement";
import { DataQuality } from "./DataQuality";
import { MergeHelp } from "../components/MergeHelp";
import { collectedSourceLabel, LOGON_FORMATS, MERGE_POLICY_HELP, sourceWarnings } from "../util/sources";
import { SourcesSection } from "./SourcesSection";
import { EmptyState } from "../components/StatusView";
import { acceptAttr, DEFAULT_EXTENSIONS } from "../util/uploads";

const fmt = new Intl.NumberFormat();
/** Fallback when /health has no limits (older servers). */

/**
 * The file picker matches `accept` against the last extension only, so ".ldif.gz" also
 * needs ".gz" there; the full name is still checked before uploading.
 */
function humanSize(bytes: number): string {
  const units = ["B", "KB", "MB", "GB", "TB"];
  let v = bytes;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v.toFixed(i === 0 ? 0 : 1)} ${units[i]}`;
}

const TRIGGER_TITLE: Record<NonNullable<Job["trigger"]>, string> = {
  manual: "Started from the UI (Rebuild graph)",
  watch: "Started by the watch folder",
  api: "Started through the API with a token",
};

const isActive = (j: Job) => j.state === "queued" || j.state === "running";

const TOP = 12;

/** Kind → count table: the top 12, with "Show all (N)" for the rest. */
function KindCounts({ title, counts }: { title: string; counts: Record<string, number> }) {
  const [all, setAll] = useState(false);
  const rows = Object.entries(counts).sort((a, b) => b[1] - a[1]);
  const shown = all ? rows : rows.slice(0, TOP);
  return (
    <div>
      <table className="data-table compact">
        <thead>
          <tr>
            <th>{title}</th>
            <th className="num">Count</th>
          </tr>
        </thead>
        <tbody>
          {shown.map(([k, v]) => (
            <tr key={k}>
              <td>{k}</td>
              <td className="num">{fmt.format(v)}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {rows.length > TOP && (
        <button type="button" className="link-btn small-text" aria-expanded={all} onClick={() => setAll((x) => !x)}>
          {all ? `Show top ${TOP}` : `Show all (${rows.length})`}
        </button>
      )}
    </div>
  );
}

/** Which sources an upload produced (one per zip entry), collapsed by default. */
function UploadSources({ upload, all }: { upload: UploadInfo; all: Source[] }) {
  const srcs = upload.sources ?? [];
  if (srcs.length === 0) return null;
  const warned = srcs.filter((s) => sourceWarnings(s, all).length > 0).length;
  const dates = [...new Set(srcs.map((s) => (s.collected_at ? collectedWhen(s.collected_at, s.collected_at_source) : "undated")))];
  return (
    <details className="upload-sources">
      <summary>
        {srcs.length} source{srcs.length === 1 ? "" : "s"} · {dates.length === 1 ? dates[0] : `${dates.length} collection times`}
        {warned > 0 && <span className="warn-text"> · ⚠ {warned} without a reliable time</span>}
      </summary>
      <ul>
        {srcs.map((s) => (
          <li key={s.id}>
            <span className="muted num">#{s.id}</span> {s.entry ?? s.format}
            {s.kind && <span className="muted"> · {s.kind}</span>} ·{" "}
            {s.collected_at ? (
              <>
                {collectedWhen(s.collected_at, s.collected_at_source)} <span className="muted">({collectedSourceLabel(s.collected_at_source)})</span>
              </>
            ) : (
              <span className="warn-text" title="Merged as union: prefix the file name with YYYYMMDD_ or YYYYMMDDHHMMSS_ to order it.">
                undated
              </span>
            )}{" "}
            {LOGON_FORMATS.has(s.format) ? (
              <span title="Logon records become HasSession edges">· {fmt.format(s.records)} logon records (→ HasSession edges)</span>
            ) : (
              <>
                · {fmt.format(s.objects)} objects
                {s.superseded_objects > 0 && <span className="muted"> ({fmt.format(s.superseded_objects)} superseded)</span>}
              </>
            )}
          </li>
        ))}
      </ul>
    </details>
  );
}

function StatsSummary({ stats }: { stats: Stats }) {
  if (stats.nodes === 0 && !stats.loaded_at) {
    return (
      <EmptyState title="No graph loaded yet">
        Upload collector data, then press Rebuild graph. Findings, paths and reports appear once it is loaded.
      </EmptyState>
    );
  }
  return (
    <>
      <div className="stat-grid">
        <div className="stat">
          <span className="stat-value">{fmt.format(stats.nodes)}</span>
          <span className="stat-label">nodes</span>
        </div>
        <div className="stat">
          <span className="stat-value">{fmt.format(stats.edges)}</span>
          <span className="stat-label">edges</span>
        </div>
        <div className="stat">
          <span className="stat-value">{fmt.format(stats.tier0)}</span>
          <span className="stat-label">Tier Zero</span>
        </div>
        <div className="stat">
          <span className="stat-value">{fmt.format(stats.owned)}</span>
          <span className="stat-label">owned</span>
        </div>
      </div>
      {stats.rebuild_recommended && (
        <p className="warn-text">
          ⚠ This graph was built by an older version. Press <strong>Rebuild graph</strong> once so Tier Zero follows the current
          rules (until then, unmarking a group may leave its members Tier Zero).
        </p>
      )}
      <p className="muted small-text">
        Graph loaded: {stats.loaded_at ? when(stats.loaded_at) : "no graph loaded yet"}
        {stats.snapshot_id && <> · snapshot <code>{stats.snapshot_id}</code></>} · generation {stats.generation}
      </p>
      {stats.nodes > 0 && (
        <div className="two-col">
          <KindCounts title="Node kind" counts={stats.node_kinds} />
          <KindCounts title="Edge kind" counts={stats.edge_kinds} />
        </div>
      )}
    </>
  );
}

const TABS = [
  { id: "upload", label: "Upload & rebuild" },
  { id: "graph", label: "Loaded graph & data quality" },
  { id: "sources", label: "Sources" },
  { id: "danger", label: "Danger zone", admin: true },
] as const;
type Tab = (typeof TABS)[number]["id"];

/** #/data/<tab>; older links: #/data/not-checked (Data quality's list) opens the graph tab. */
function tabOf(section: string | null | undefined): Tab {
  if (section === "not-checked" || section === "quality") return "graph";
  return TABS.some((t) => t.id === section) ? (section as Tab) : "upload";
}

/** One line: what the newest ingest job is doing or did. */
function JobLine({ job }: { job: Job | undefined }) {
  if (!job) return <p className="muted small-text">No graph built yet: upload files, then press Rebuild graph.</p>;
  if (isActive(job)) {
    return (
      <div className="progress small" role="progressbar" aria-label={`Job ${job.id} progress`} aria-valuemin={0} aria-valuemax={100} aria-valuenow={job.percent ?? 0}>
        <div className="progress-fill" style={{ width: `${job.percent ?? 0}%` }} />
        <span className="progress-text">
          Rebuilding: {job.phase ?? job.state} · {Math.round(job.percent ?? 0)}%
        </span>
      </div>
    );
  }
  return (
    <p className="small-text job-line" role="status">
      Last rebuild <span className={`tag state-${job.state}`}>{job.state}</span> {when(job.created_at)}
      {job.report && (
        <span className="muted">
          {" "}
          · {fmt.format(job.report.files)} files → {fmt.format(job.report.nodes)} nodes, {fmt.format(job.report.edges)} edges in {job.report.seconds.toFixed(1)} s
        </span>
      )}
      {job.state === "failed" && job.message && <span className="error"> · {job.message}</span>}
    </p>
  );
}

/** Ingest history as a compact table; the full report of a job is in its row's details. */
function JobsTable({ jobs }: { jobs: Job[] }) {
  if (jobs.length === 0) return <p className="muted small-text">No ingest jobs yet.</p>;
  return (
    <div className="x-scroll">
      <table className="data-table compact jobs-table">
        <thead>
          <tr>
            <th>Started</th>
            <th>State</th>
            <th>Trigger</th>
            <th className="num">Files</th>
            <th className="num">Nodes</th>
            <th className="num">Edges</th>
            <th className="num">Parse errors</th>
            <th className="num">Time</th>
            <th>Details</th>
          </tr>
        </thead>
        <tbody>
          {jobs.map((j) => (
            <tr key={j.id}>
              <td className="nowrap" title={j.id}>
                {when(j.created_at)}
              </td>
              <td>
                <span className={`tag state-${j.state}`}>{isActive(j) ? `${j.phase ?? j.state} ${Math.round(j.percent ?? 0)}%` : j.state}</span>
              </td>
              <td>{j.trigger ? <span title={TRIGGER_TITLE[j.trigger]}>{j.trigger}</span> : <span className="muted">—</span>}</td>
              <td className="num">{j.report ? fmt.format(j.report.files) : "—"}</td>
              <td className="num">{j.report ? fmt.format(j.report.nodes) : "—"}</td>
              <td className="num">{j.report ? fmt.format(j.report.edges) : "—"}</td>
              <td className={`num ${j.report && j.report.parse_errors > 0 ? "warn-text" : ""}`}>{j.report ? fmt.format(j.report.parse_errors) : "—"}</td>
              <td className="num">{j.report ? `${j.report.seconds.toFixed(1)} s` : "—"}</td>
              <td className="small-text">
                {j.message && !isActive(j) && <span className={j.state === "failed" ? "error" : ""}>{j.message}</span>}
                {j.report && (j.report.merge_policy || j.report.sources !== undefined) && (
                  <span className="muted">
                    {j.report.merge_policy && <span title={MERGE_POLICY_HELP[j.report.merge_policy]}> · merge: {j.report.merge_policy}</span>}
                    {j.report.sources !== undefined && <> · {fmt.format(j.report.sources)} sources</>}
                    {(j.report.superseded_objects ?? 0) + (j.report.superseded_edges ?? 0) > 0 && (
                      <span title="Records overridden by a newer collection (objects / edges)">
                        {" "}
                        · superseded {fmt.format(j.report.superseded_objects ?? 0)} / {fmt.format(j.report.superseded_edges ?? 0)}
                      </span>
                    )}
                  </span>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/**
 * Shown once the newest rebuild finished: what loaded and where to go next. Counts come
 * from /stats, /findings and /quality; a link appears only when its number is known.
 */
function GraphReady({ stats, generation }: { stats: Stats; generation: number }) {
  const findings = useAnalysis(() => api.findings(), `ready-${generation}`);
  const [quality, setQuality] = useState<QualityResponse | null>(null);
  useEffect(() => {
    let live = true;
    api.quality().then(
      (q) => live && setQuality(q),
      () => undefined,
    );
    return () => {
      live = false;
    };
  }, [generation]);
  const sum = findings.data?.summary;
  const severe = sum ? sum.critical + sum.high : null;
  const unchecked = findings.data?.not_evaluated?.length ?? 0;
  const gaps = quality ? (quality.not_checked ?? []).length : null;
  return (
    <section className="card graph-ready" aria-labelledby="graph-ready-title">
      <h2 id="graph-ready-title">Graph ready</h2>
      <p className="small-text">
        {fmt.format(stats.nodes)} nodes, {fmt.format(stats.edges)} edges, {fmt.format(stats.tier0)} Tier Zero objects
        {stats.loaded_at && <span className="muted"> · loaded {when(stats.loaded_at)}</span>}
      </p>
      <ul className="next-steps">
        <li>
          {severe === null && findings.error ? (
            <span className="error">Could not load the findings: {findings.error}</span>
          ) : severe === null ? (
            <span className="muted">{findings.progress !== null ? `Findings are being computed (${Math.round(findings.progress)}%)…` : "Counting findings…"}</span>
          ) : (
            <a href={routeHref("findings")}>
              {fmt.format(severe)} critical or high finding{severe === 1 ? "" : "s"}
              {unchecked > 0 && `, ${fmt.format(unchecked)} could not be checked`} → Findings
            </a>
          )}
        </li>
        {gaps !== null && (
          <li>
            <a href={routeHref("data", "not-checked")}>
              {gaps === 0 ? "Every check had the data it needs → Data quality" : `${fmt.format(gaps)} missing data source${gaps === 1 ? "" : "s"}, so some checks could not run → Data quality`}
            </a>
          </li>
        )}
        <li>
          <a href={routeHref("zones")}>Review Tier Zero → Tier Zero &amp; zones</a>
        </li>
      </ul>
    </section>
  );
}

export function DataView({ section }: { section?: string | null }) {
  const { track, notify } = useApp();
  const { health, refreshHealth } = useCatalog();
  const { lock, atLeast } = useSession();
  const modify = lock("analyst");
  const canModify = atLeast("analyst");
  const isAdmin = atLeast("admin");
  const tab = tabOf(section);
  const extensions = health?.limits.upload_extensions ?? DEFAULT_EXTENSIONS;
  const maxBytes = health?.limits.max_upload_bytes ?? null;
  const [stats, setStats] = useState<Stats | null>(null);
  const [uploads, setUploads] = useState<UploadInfo[]>([]);
  const [jobs, setJobs] = useState<Job[]>([]);
  // undefined = not loaded yet; null = the server has no /sources (before v1.5).
  const [sources, setSources] = useState<SourcesResponse | null | undefined>(undefined);
  const [progress, setProgress] = useState<number | null>(null);
  const [dragging, setDragging] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const fileInput = useRef<HTMLInputElement>(null);
  const [confirm, confirmDialog] = useConfirm();

  const refresh = useCallback(async () => {
    try {
      const [s, u, j, src] = await track(Promise.all([api.stats(), api.uploads(), api.jobs(), api.sources().catch(() => null)]));
      setStats(s);
      setUploads(u);
      setJobs(j);
      setSources(src);
      setError(null);
    } catch (e) {
      setError(errorMessage(e));
    }
  }, [track]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  // Poll every running job every 2 s until it finishes.
  const activeIds = jobs.filter(isActive).map((j) => j.id);
  const activeKey = activeIds.join(",");
  useEffect(() => {
    if (!activeKey) return;
    const ids = activeKey.split(",");
    const timer = window.setInterval(() => {
      void Promise.all(ids.map((id) => api.job(id)))
        .then((fresh) => {
          setJobs((js) => js.map((j) => fresh.find((f) => f.id === j.id) ?? j));
          for (const f of fresh) {
            if (f.state === "done") {
              notify(`Ingest ${f.id} finished: ${f.message ?? "done"}.`);
              void api.stats().then(setStats, () => undefined);
              void api.sources().then(setSources, () => setSources(null));
              void api.uploads().then(setUploads, () => undefined);
              // Picks up the new generation right away (stale-canvas banner, kind lists).
              refreshHealth();
            } else if (f.state === "failed") {
              notify(`Ingest ${f.id} failed: ${f.message ?? "unknown error"}`, "error");
            }
          }
        })
        .catch((e: unknown) => setError(errorMessage(e)));
    }, 2000);
    return () => window.clearInterval(timer);
  }, [activeKey, notify, refreshHealth]);

  const upload = async (list: FileList | File[]) => {
    const files = [...list];
    // Validate against the server's limits before sending anything.
    const badType = files.filter((f) => !extensions.some((ext) => f.name.toLowerCase().endsWith(ext.toLowerCase())));
    const tooBig = maxBytes === null ? [] : files.filter((f) => f.size > maxBytes);
    const ok = files.filter((f) => !badType.includes(f) && !tooBig.includes(f));
    if (badType.length > 0) {
      notify(`Skipped ${badType.map((f) => f.name).join(", ")}: accepted types are ${extensions.join(", ")}.`, "warn");
    }
    if (tooBig.length > 0 && maxBytes !== null) {
      notify(`Skipped ${tooBig.map((f) => f.name).join(", ")}: larger than the ${humanSize(maxBytes)} limit.`, "warn");
    }
    if (ok.length === 0) return;
    setProgress(0);
    try {
      const res = await api.upload(ok, setProgress);
      notify(`Uploaded ${res.uploaded.length} file${res.uploaded.length === 1 ? "" : "s"}. Rebuild the graph to load them.`);
      setUploads(await api.uploads());
    } catch (e) {
      notify(errorMessage(e), "error");
    } finally {
      setProgress(null);
      if (fileInput.current) fileInput.current.value = "";
    }
  };

  const remove = async (name: string) => {
    const ok = await confirm({
      title: `Delete upload ${name}?`,
      body: "The file is removed now; its objects and relationships leave the graph at the next Rebuild graph.",
      confirmLabel: "Delete",
      danger: true,
    });
    if (!ok) return;
    try {
      await track(api.deleteUpload(name));
      setUploads((u) => u.filter((x) => x.name !== name));
    } catch (e) {
      notify(errorMessage(e), "error");
    }
  };

  const ingest = async () => {
    try {
      const { job_id } = await track(api.ingest());
      notify(`Ingest job ${job_id} started.`);
      setJobs(await api.jobs());
    } catch (e) {
      notify(errorMessage(e), "error");
    }
  };

  const onDrop = (e: DragEvent) => {
    e.preventDefault();
    setDragging(false);
    if (!canModify) {
      notify(modify.title ?? "Uploading requires the analyst role", "warn");
      return;
    }
    if (progress === null && e.dataTransfer.files.length > 0) void upload(e.dataTransfer.files);
  };

  const latest = jobs[0];
  const running = activeIds.length > 0;
  const notLoaded = uploads.filter((u) => u.in_graph === false).length;
  const rebuildLock = canModify
    ? lockedProps(uploads.length === 0 || running, running ? "A rebuild is already running" : "Upload files first", "Rebuild the graph from all uploads")
    : modify;
  const graphLoaded = !!stats && stats.nodes > 0;
  const showReady = graphLoaded && latest?.state === "done" && !running;

  return (
    <div className="view-page">
      <header className="view-head">
        <div>
          <h1>Data</h1>
          <p className="muted">Collector uploads, graph rebuilds and what is loaded right now.</p>
        </div>
        <button type="button" onClick={() => void refresh()}>
          Refresh
        </button>
      </header>
      <div className="tabs inline-tabs x-scroll" role="tablist" aria-label="Data sections">
        {TABS.filter((t) => !("admin" in t) || isAdmin).map((t) => (
          <button key={t.id} type="button" role="tab" aria-selected={tab === t.id} className={tab === t.id ? "active" : ""} onClick={() => navigate("data", t.id === "upload" ? null : t.id)}>
            {t.label}
          </button>
        ))}
      </div>
      {error && <p className="error">{error}</p>}

      {tab === "upload" && (
        <>
          <ReadOnlyNote need="analyst" what="uploading, deleting uploads and rebuilding the graph" />
          {showReady && stats && <GraphReady stats={stats} generation={stats.generation} />}
          <div className="split-grid even">
            <section className="card form-stack">
              <h2>Upload collector data</h2>
              <div
                className={`dropzone compact ${dragging ? "over" : ""}`}
                onDragOver={(e) => {
                  e.preventDefault();
                  setDragging(true);
                }}
                onDragLeave={() => setDragging(false)}
                onDrop={onDrop}
              >
                {progress === null ? (
                  <>
                    <p>Drop files here, or</p>
                    <button type="button" onClick={() => fileInput.current?.click()} {...modify}>
                      Choose files…
                    </button>
                    <p className="muted small-text">
                      {extensions.join(" ")}
                      {maxBytes !== null && <> · up to {humanSize(maxBytes)} per file</>}
                    </p>
                  </>
                ) : (
                  <div className="progress" role="progressbar" aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(progress * 100)}>
                    <div className="progress-fill" style={{ width: `${progress * 100}%` }} />
                    <span className="progress-text">Uploading… {Math.round(progress * 100)}%</span>
                  </div>
                )}
                <input ref={fileInput} type="file" accept={acceptAttr(extensions)} multiple hidden onChange={(e) => e.target.files && void upload(e.target.files)} />
              </div>
              <details className="upload-formats">
                <summary className="small-text">What can I upload?</summary>
                <p className="muted small-text upload-help">
                  SharpHound / AzureHound JSON or zip, LDIF exports (<code>ldapsearch</code>, <code>ldifde</code>; also gzipped) and
                  Sysinternals AD Explorer snapshots (<code>.dat</code>), OpenGraph JSON for custom node and edge kinds from any other
                  system, and logon data for sessions (<code>Export-CopperHoundLogons.ps1</code> output, Defender XDR{" "}
                  <code>DeviceLogonEvents</code> as JSON or CSV), and DSInternals <code>Test-PasswordQuality</code> reports (text or
                  JSON) for weak and shared passwords, and <code>Export-CopperHoundSysvol.ps1</code> output for Group Policy local
                  groups and stored passwords.
                </p>
              </details>
            </section>
            <section className="card form-stack">
              <div className="section-head">
                <h2>Rebuild graph</h2>
                <MergeHelp />
              </div>
              <p className="muted small-text">Builds the graph from all uploads below and swaps it in when done.</p>
              <div className="row gap wrap">
                <button type="button" className="primary" onClick={() => void ingest()} {...rebuildLock}>
                  {notLoaded > 0 && !running ? "Rebuild now" : "Rebuild graph"}
                </button>
                {notLoaded > 0 && !running && (
                  <span className="small-text">
                    {notLoaded} upload{notLoaded === 1 ? " is" : "s are"} not in the graph yet.
                  </span>
                )}
              </div>
              <JobLine job={latest} />
            </section>
          </div>
          <section className="card">
            <div className="section-head">
              <h2>
                Uploads <span className="muted num">{uploads.length}</span>
              </h2>
            </div>
            {uploads.length === 0 ? (
              <p className="muted small-text">No uploads yet.</p>
            ) : (
              <div className="x-scroll">
                <table className="data-table compact uploads-table">
                  <thead>
                    <tr>
                      <th>File</th>
                      <th className="num">Size</th>
                      <th>Uploaded</th>
                      <th>Status</th>
                      <th>Sources</th>
                      <th>
                        <span className="sr-only">Actions</span>
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {uploads.map((u) => (
                      <tr key={u.name}>
                        <td className="break" title={u.name}>
                          {u.name}
                        </td>
                        <td className="num nowrap">{humanSize(u.size)}</td>
                        <td className="nowrap small-text">{when(u.uploaded_at)}</td>
                        <td>
                          {u.in_graph === undefined ? (
                            <span className="muted">—</span>
                          ) : u.in_graph ? (
                            <span className="tag ok small-tag" title="This file is part of the loaded graph">
                              in graph
                            </span>
                          ) : (
                            <span className="tag small-tag" title="Not part of the loaded graph yet: rebuild the graph to load it">
                              not loaded
                            </span>
                          )}
                        </td>
                        <td>
                          <UploadSources upload={u} all={sources?.sources ?? []} />
                        </td>
                        <td className="row-actions">
                          <button type="button" className="small" aria-label={`Delete ${u.name}`} onClick={() => void remove(u.name)} {...modify}>
                            Delete
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
          <section className="card">
            <h2>Ingest history</h2>
            <JobsTable jobs={jobs} />
          </section>
        </>
      )}

      {tab === "graph" && (
        <div className="data-grid">
          <section className="card">
            <div className="section-head">
              <h2>Loaded graph</h2>
              <MergeHelp />
            </div>
            {stats ? <StatsSummary stats={stats} /> : !error && <p className="muted">Loading…</p>}
          </section>
          <DataQuality generation={health?.generation ?? null} loaded={!!health?.graph_loaded} />
        </div>
      )}

      {tab === "sources" &&
        (sources !== undefined && graphLoaded ? (
          <SourcesSection data={sources} />
        ) : (
          <EmptyState title="No sources yet">Sources appear here once a graph is built from uploads.</EmptyState>
        ))}

      {tab === "danger" && isAdmin && (
        <section className="danger-zone" aria-labelledby="danger-zone-title">
          <h2 id="danger-zone-title">Danger zone</h2>
          <p className="muted small-text">Permanent deletions. Nothing here can be undone.</p>
          <DatabaseManagement onCleared={() => void refresh()} />
        </section>
      )}
      {tab === "danger" && !isAdmin && (
        <EmptyState icon="lock" title="Administrators only">
          Clearing the database needs the admin role.
        </EmptyState>
      )}
      {confirmDialog}
    </div>
  );
}

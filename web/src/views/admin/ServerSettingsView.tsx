import { Fragment, useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import { api, errorMessage } from "../../api/client";
import type { AnalysisSettings, Health, IngestSettings, ServerSettings, SettingsResponse, WatchSettings } from "../../api/types";
import { useConfirm } from "../../components/ConfirmDialog";
import { MergeHelp } from "../../components/MergeHelp";
import { NumberField } from "../../components/NumberField";
import { openHelp } from "../../help/events";
import { blockNavigation, navigate, routeHref } from "../../hooks/useRoute";
import { useApp } from "../../state/AppContext";
import { lockedProps, useSession } from "../../state/SessionContext";
import { when } from "../../util/format";
import { BackupPanel } from "./BackupPanel";
import { ExtensionsPanel } from "./ExtensionsPanel";
import { KindStylesPanel } from "./KindStylesPanel";
import { NetworkPanel } from "./NetworkPanel";
import { PathCostsPanel } from "./PathCostsPanel";
import { RetentionPanel } from "./RetentionPanel";
import { UpdatesPanel } from "./UpdatesPanel";
import { SettingsPageContext, useSettingsPage, useUnsaved, type SettingsPage, type UnsavedEntry } from "./settingsGuard";

const POLL_MS = 10_000;

const TABS = [
  { id: "ingest", label: "Ingest & watch folder" },
  { id: "analysis", label: "Analysis" },
  { id: "retention", label: "Retention & backup" },
  { id: "appearance", label: "Appearance" },
  { id: "extensions", label: "Extensions & network" },
  { id: "system", label: "System" },
] as const;
type Tab = (typeof TABS)[number]["id"];

/** The settings page's own address, any tab: moving between tabs never asks. */
const isSettingsHash = (h: string) => /^#\/admin\/settings(?:[/?]|$)/.test(h);

function WatchStatusPanel({ data }: { data: SettingsResponse }) {
  const s = data.watch_status;
  const enabled = data.settings.watch.enabled;
  return (
    <section className="card" aria-live="polite">
      <div className="section-head">
        <h2>Watch status</h2>
        <span className={`tag ${enabled ? "ok" : "off"}`}>{enabled ? "watching" : "off"}</span>
      </div>
      <dl className="fields wide-fields">
        <dt>Folder</dt>
        <dd>
          <code className="break">{data.watch_dir_resolved}</code>
        </dd>
        <dt>Last scan</dt>
        <dd>{when(s.last_scan)}</dd>
        <dt>Last import</dt>
        <dd>{when(s.last_import)}</dd>
        <dt>Last job</dt>
        <dd>{s.last_job ? <a href={routeHref("data")}>{s.last_job}</a> : "—"}</dd>
        <dt>Files imported</dt>
        <dd className="num">{s.imported_files.toLocaleString()}</dd>
        <dt>Waiting to settle</dt>
        <dd>
          {s.pending.length === 0 ? (
            <span className="muted">none</span>
          ) : (
            <ul className="plain-list">
              {s.pending.map((f) => (
                <li key={f}>
                  <code>{f}</code>
                </li>
              ))}
            </ul>
          )}
        </dd>
        {s.last_error && (
          <>
            <dt>Last error</dt>
            <dd className="error">{s.last_error}</dd>
          </>
        )}
      </dl>
      <p className="muted small-text">Refreshes every {POLL_MS / 1000} s.</p>
    </section>
  );
}

const DEFAULT_ANALYSIS: AnalysisSettings = { unified_tier0: true };
const DEFAULT_INGEST: IngestSettings = { merge_policy: "newest", session_window_hours: 0, session_max_age_days: 0, esc15_unpatched_cas: false, password_writeback: false };

/**
 * PUT /settings replaces the whole object and omitted sections reset to their defaults,
 * so every save starts from everything the server last returned and changes one section.
 */
function withSection(data: SettingsResponse, patch: Partial<ServerSettings>): ServerSettings {
  return { ...data.settings, ...patch };
}

/** "Changes apply to the next ingest" with a button to rebuild now. */
function NextIngestNote({ dirty }: { dirty: boolean }) {
  const { notify, track } = useApp();
  const gate = useSession().gate("analyst");
  const [confirm, confirmDialog] = useConfirm();
  const off = gate.disabled || dirty;
  const rebuild = async () => {
    const ok = await confirm({
      title: "Rebuild the graph now?",
      body: "The graph is rebuilt from all current uploads with the saved settings. Node ids change, so open canvases go stale.",
      confirmLabel: "Rebuild graph",
    });
    if (!ok) return;
    try {
      const { job_id } = await track(api.ingest());
      notify(`Ingest job ${job_id} started. Follow it on the Data page.`);
    } catch (err) {
      notify(errorMessage(err), "error");
    }
  };
  return (
    <div className="notice row gap wrap">
      <span>
        Changes apply to the <strong>next ingest</strong> (Rebuild graph, the API or the watch folder). The loaded graph keeps the
        settings it was built with.
      </span>
      {/* aria-disabled, not disabled: stays focusable so the reason can be read. */}
      <button
        type="button"
        className="small"
        onClick={() => void rebuild()}
        {...lockedProps(off, dirty ? "Save the settings first" : gate.title, "Rebuild the graph from all uploads with the saved settings")}
      >
        Rebuild graph now
      </button>
      {confirmDialog}
    </div>
  );
}

/** Analysis options (v1.4): saved as soon as they change. */
function AnalysisPanel({ data }: { data: SettingsResponse }) {
  const { notify, track } = useApp();
  const page = useSettingsPage();
  const current = data.settings.analysis ?? DEFAULT_ANALYSIS;
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const setUnified = async (unified: boolean) => {
    setBusy(true);
    setError(null);
    try {
      const latest = page.latest();
      const r = await track(api.saveServerSettings(withSection(latest, { analysis: { ...(latest.settings.analysis ?? DEFAULT_ANALYSIS), unified_tier0: unified } })));
      page.saved(r);
      notify(unified ? "Unified Tier Zero on: AD and Entra ID are analysed as one target set." : "Unified Tier Zero off: AD and Entra ID are analysed separately.");
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className="card form-stack">
      <h2>Tier Zero</h2>
      {data.settings.analysis === undefined && <p className="muted small-text">This server does not support analysis settings.</p>}
      <label className="toggle">
        <input type="checkbox" checked={current.unified_tier0} disabled={busy || data.settings.analysis === undefined} onChange={(e) => void setUnified(e.target.checked)} />
        <strong>Unified Tier Zero</strong> (AD + Entra ID as one target set)
      </label>
      <p className="small-text">
        <strong>On</strong> (default): Active Directory and Entra ID Tier Zero form one target set. Exposure, choke points and
        paths follow the hybrid edges (<code>SyncedToEntraUser</code>, <code>SyncedToEntraGroup</code>, <code>SeamlessSSO</code>,{" "}
        <code>EntraConnectCredentials</code>, …), so an on-premises user who can reach Global Administrator through a synced
        group counts as exposed.
      </p>
      <p className="muted small-text">
        <strong>Off</strong>: no edge between an AD object and an Azure object is followed. AD principals are measured against AD
        Tier Zero only and Entra principals against Entra Tier Zero only. Changing this recomputes the Tier Zero report. Saved as
        soon as you change it.
      </p>
      {error && (
        <p className="error" role="alert">
          {error}
        </p>
      )}
    </section>
  );
}

type IngestKey = keyof IngestSettings;

/**
 * One part of `settings.ingest` (merge policy here, analysis assumptions there). Saves only
 * its own keys, on top of the newest server copy, so the two parts never overwrite each other.
 */
function useIngestPart(data: SettingsResponse, keys: IngestKey[], id: string, label: string) {
  const { track } = useApp();
  const page = useSettingsPage();
  const pick = useCallback((s: IngestSettings) => Object.fromEntries(keys.map((k) => [k, s[k] ?? DEFAULT_INGEST[k]])) as Partial<IngestSettings>, [keys]);
  const saved = pick(data.settings.ingest ?? DEFAULT_INGEST);
  const [form, setForm] = useState<Partial<IngestSettings>>(saved);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const dirty = JSON.stringify(form) !== JSON.stringify(saved);

  const save = async (): Promise<boolean> => {
    setBusy(true);
    setError(null);
    try {
      const latest = page.latest();
      const ingest = { ...DEFAULT_INGEST, ...(latest.settings.ingest ?? {}), ...form } as IngestSettings;
      const r = await track(api.saveServerSettings(withSection(latest, { ingest })));
      page.saved(r);
      setForm(pick(r.settings.ingest ?? ingest));
      return true;
    } catch (err) {
      setError(errorMessage(err));
      return false;
    } finally {
      setBusy(false);
    }
  };
  const discard = () => setForm(saved);
  useUnsaved(id, label, dirty, save, discard);
  const set = <K extends IngestKey>(k: K, v: IngestSettings[K]) => setForm((f) => ({ ...f, [k]: v }));
  return { form, set, dirty, busy, error, save, discard, supported: data.settings.ingest !== undefined };
}

const MERGE_KEYS: IngestKey[] = ["merge_policy", "session_window_hours"];
const ASSUME_KEYS: IngestKey[] = ["session_max_age_days", "esc15_unpatched_cas", "password_writeback"];

function SaveRow({ dirty, busy, disabled, label, onDiscard }: { dirty: boolean; busy: boolean; disabled?: boolean; label: string; onDiscard: () => void }) {
  return (
    <div className="row gap wrap">
      <button type="submit" className="primary" disabled={busy || !dirty || disabled}>
        {busy ? "Saving…" : label}
      </button>
      {dirty && (
        <button type="button" onClick={onDiscard}>
          Discard changes
        </button>
      )}
    </div>
  );
}

/** Merge policy for multiple dumps (v1.5). Applies to the next ingest. */
function MergePanel({ data }: { data: SettingsResponse }) {
  const { notify } = useApp();
  const p = useIngestPart(data, MERGE_KEYS, "merge", "Ingest: multiple dumps");
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (await p.save()) notify(`Merge policy “${p.form.merge_policy}” saved. It applies to the next graph rebuild.`);
  };
  return (
    <form className="card form-stack" onSubmit={(e) => void submit(e)}>
      <div className="section-head">
        <h2>Ingest: multiple dumps</h2>
        <MergeHelp />
      </div>
      {!p.supported && <p className="muted small-text">This server does not support ingest settings.</p>}
      <fieldset className="role-choice" disabled={!p.supported || p.busy}>
        <legend>Merge policy</legend>
        <label className="check role-option">
          <input type="radio" name="merge_policy" checked={p.form.merge_policy === "newest"} onChange={() => p.set("merge_policy", "newest")} />
          <strong>Newest wins</strong> (default)
          <span className="muted small-text">
            When several dated collections describe one object, the newest defines its name, kind and flags (properties merge
            per key), and the relationships its record lists (ACEs, members, sessions, …) replace older ones, so removed rights
            disappear. Undated files are merged as a union.
          </span>
        </label>
        <label className="check role-option">
          <input type="radio" name="merge_policy" checked={p.form.merge_policy === "union"} onChange={() => p.set("merge_policy", "union")} />
          <strong>Union</strong>
          <span className="muted small-text">
            Every edge from every file is kept, flags are OR&apos;d and the last record&apos;s properties win (the older
            behaviour). Stale rights from old dumps stay in the graph.
          </span>
        </label>
      </fieldset>
      <div className="form-grid">
        <label htmlFor="session-window">Session window (hours)</label>
        <NumberField id="session-window" min={0} max={8760} value={p.form.session_window_hours ?? 0} onCommit={(v) => p.set("session_window_hours", Math.round(v))} />
      </div>
      <span className="muted small-text">
        Newest wins only. 0 keeps just each computer&apos;s newest session data; N also keeps <code>HasSession</code> edges from
        collections up to N hours older, useful when sessions are collected separately and often (0–8760).
      </span>
      <NextIngestNote dirty={p.dirty} />
      {p.error && (
        <p className="error" role="alert">
          {p.error}
        </p>
      )}
      <SaveRow dirty={p.dirty} busy={p.busy} disabled={!p.supported} label="Save ingest settings" onDiscard={p.discard} />
    </form>
  );
}

/** What the collected data cannot show, so an admin states it (session age, ESC15, writeback). */
function AssumptionsPanel({ data }: { data: SettingsResponse }) {
  const { notify } = useApp();
  const p = useIngestPart(data, ASSUME_KEYS, "assumptions", "Assumptions");
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (await p.save()) notify("Assumptions saved. They apply to the next graph rebuild.");
  };
  return (
    <form className="card form-stack" onSubmit={(e) => void submit(e)}>
      <h2>Assumptions</h2>
      <p className="muted small-text">Things collected data cannot show. They change which attack paths the next ingest builds.</p>
      {!p.supported && <p className="muted small-text">This server does not support ingest settings.</p>}
      <div className="form-grid">
        <label htmlFor="session-max-age">Session max age (days)</label>
        <NumberField id="session-max-age" min={0} max={3650} value={p.form.session_max_age_days ?? 0} onCommit={(v) => p.set("session_max_age_days", Math.round(v))} />
      </div>
      <span className="muted small-text">
        Drop sessions last seen more than N days before the newest time in the uploaded data (collection times and logon times),
        so old logons stop counting as attack paths. 0 keeps every session; sessions with no known time are kept.
      </span>
      <label className="toggle">
        <input type="checkbox" checked={p.form.esc15_unpatched_cas ?? false} onChange={(e) => p.set("esc15_unpatched_cas", e.target.checked)} />
        CAs lack the November 2024 update (ESC15)
      </label>
      <span className="muted small-text">
        Version 1 templates that let the requester supply the subject become <code>ADCSESC15</code> attack paths on CAs without the
        CVE-2024-49019 fix. Collected data cannot show whether a CA is patched, so this is off by default; the{" "}
        <em>Schema v1 templates with a supplied subject</em> finding lists the templates either way.
      </span>
      <label className="toggle">
        <input type="checkbox" checked={p.form.password_writeback ?? false} onChange={(e) => p.set("password_writeback", e.target.checked)} />
        Entra Connect password writeback is on
      </label>
      <span className="muted small-text">
        Then whoever can reset a synced user&apos;s password in Entra ID also sets it in AD, so synced Entra users get a{" "}
        <code>SyncedToADUser</code> path to their AD account. Writeback is off unless someone configured it, and collected data
        cannot show it.
      </span>
      <NextIngestNote dirty={p.dirty} />
      {p.error && (
        <p className="error" role="alert">
          {p.error}
        </p>
      )}
      <SaveRow dirty={p.dirty} busy={p.busy} disabled={!p.supported} label="Save assumptions" onDiscard={p.discard} />
    </form>
  );
}

function WatchFolderPanel({ data }: { data: SettingsResponse }) {
  const { notify, track } = useApp();
  const page = useSettingsPage();
  const [form, setForm] = useState<WatchSettings>(data.settings.watch);
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const set = <K extends keyof WatchSettings>(k: K, v: WatchSettings[K]) => setForm((f) => ({ ...f, [k]: v }));
  const dirty = JSON.stringify(form) !== JSON.stringify(data.settings.watch);

  const save = async (): Promise<boolean> => {
    setSaving(true);
    setError(null);
    try {
      // Keep the other sections: omitted ones would be reset to their defaults.
      const r = await track(api.saveServerSettings(withSection(page.latest(), { watch: form })));
      page.saved(r);
      setForm(r.settings.watch);
      notify(form.enabled ? `Watching ${r.watch_dir_resolved}.` : "Watch folder disabled.");
      return true;
    } catch (err) {
      setError(errorMessage(err));
      return false;
    } finally {
      setSaving(false);
    }
  };
  const discard = () => setForm(data.settings.watch);
  useUnsaved("watch", "Watch folder", dirty, save, discard);

  return (
    <form
      className="card form-stack"
      onSubmit={(e) => {
        e.preventDefault();
        void save();
      }}
    >
      <h2>Watch folder</h2>
      <p className="muted small-text">
        Drop collector output (.json / .zip, LDIF, AD Explorer snapshots or logon data .csv) here, for example from a scheduled
        SharpHound task, and CopperHound imports it and rebuilds the graph.
      </p>
      <label className="toggle">
        <input type="checkbox" checked={form.enabled} onChange={(e) => set("enabled", e.target.checked)} />
        Import files dropped into the watch folder
      </label>
      <label>
        Folder
        <input value={form.dir} onChange={(e) => set("dir", e.target.value)} placeholder={data.watch_dir_resolved} spellCheck={false} />
        <span className="muted small-text">
          Leave empty for <code>&lt;data&gt;/watch</code>. It must not be the data, uploads or graphs directory.
        </span>
      </label>
      <fieldset className="role-choice">
        <legend>Mode</legend>
        <label className="check role-option">
          <input type="radio" name="mode" checked={form.mode === "replace"} onChange={() => set("mode", "replace")} />
          <strong>Replace</strong>
          <span className="muted small-text">
            New files replace all current uploads, so the graph shows only the latest collection. Use this for scheduled full
            collections.
          </span>
        </label>
        <label className="check role-option">
          <input type="radio" name="mode" checked={form.mode === "merge"} onChange={() => set("mode", "merge")} />
          <strong>Merge</strong>
          <span className="muted small-text">
            New files are added next to existing uploads (a file with the same name is replaced). Use this when different
            collectors or domains drop files separately; the ingest merge policy decides which data wins.
          </span>
        </label>
      </fieldset>
      <div className="form-grid">
        <label htmlFor="settle">Settle time (s)</label>
        <NumberField id="settle" min={5} max={86400} value={form.settle_seconds} onCommit={(v) => set("settle_seconds", Math.round(v))} />
      </div>
      <span className="muted small-text">A file is imported only after its size has not changed for this long, so half-copied zips are never read.</span>
      <label className="toggle">
        <input type="checkbox" checked={form.archive} onChange={(e) => set("archive", e.target.checked)} />
        Archive replaced uploads instead of deleting them
      </label>
      <div className="form-grid">
        <label htmlFor="keep">Archives to keep</label>
        <NumberField id="keep" min={1} max={100} value={form.keep_archives} onCommit={(v) => set("keep_archives", Math.round(v))} />
      </div>
      <p className="notice">
        <span>
          Imported files are <strong>moved out</strong> of the watch folder into the uploads directory, so the folder empties
          itself. Other file types are left alone.
        </span>
      </p>
      {error && (
        <p className="error" role="alert">
          {error}
        </p>
      )}
      <SaveRow dirty={dirty} busy={saving} label="Save watch folder" onDiscard={discard} />
    </form>
  );
}

/** Read-only facts about this server: only what the API reports, the rest points at the docs. */
function SystemPanel({ data }: { data: SettingsResponse }) {
  const [health, setHealth] = useState<Health | null>(null);
  const [healthError, setHealthError] = useState<string | null>(null);
  const [ready, setReady] = useState<"ready" | "standby" | "unknown" | null>(null);
  useEffect(() => {
    let live = true;
    api.health().then(
      (h) => live && setHealth(h),
      (e: unknown) => live && setHealthError(errorMessage(e)),
    );
    fetch("/api/v1/ready").then(
      (r) => live && setReady(r.ok ? "ready" : r.status === 503 ? "standby" : "unknown"),
      () => live && setReady("unknown"),
    );
    return () => {
      live = false;
    };
  }, []);
  const lim = health?.limits;
  const envRows: [string, string][] = [
    ["Listen address", "COPPERHOUND_LISTEN"],
    ["Data directory", "COPPERHOUND_DATA_DIR"],
    ["TLS", "COPPERHOUND_TLS, COPPERHOUND_TLS_CERT / _KEY"],
    ["Public URL", "COPPERHOUND_PUBLIC_URL"],
  ];
  return (
    <div className="split-grid even">
      <section className="card">
        <h2>Server</h2>
        {healthError && <p className="error">Could not read /health: {healthError}</p>}
        <dl className="fields wide-fields">
          <dt>Version</dt>
          <dd>{health ? health.version : "…"}</dd>
          <dt>Health</dt>
          <dd>{health ? <span className={`tag ${health.status === "ok" ? "ok" : "warn"}`}>{health.status}</span> : "…"}</dd>
          <dt>Readiness</dt>
          <dd>
            {ready === null ? (
              "…"
            ) : ready === "ready" ? (
              <span className="tag ok">ready</span>
            ) : ready === "standby" ? (
              <span className="tag warn">standby</span>
            ) : (
              <span className="muted">not reported</span>
            )}
          </dd>
          <dt>Graph</dt>
          <dd>{health ? (health.graph_loaded ? `loaded (generation ${health.generation})` : "none loaded") : "…"}</dd>
          {health?.snapshot_id && (
            <>
              <dt>Snapshot</dt>
              <dd>
                <code>{health.snapshot_id}</code>
              </dd>
            </>
          )}
          <dt>Watch folder</dt>
          <dd>
            <code className="break">{data.watch_dir_resolved}</code>
          </dd>
          {lim && (
            <>
              <dt>Largest upload</dt>
              <dd>{lim.max_upload_bytes == null ? "no limit" : `${(lim.max_upload_bytes / 1024 / 1024).toLocaleString()} MB`}</dd>
              <dt>Query timeout</dt>
              <dd>
                {(lim.default_query_timeout_ms / 1000).toLocaleString()} s by default, at most {(lim.max_query_timeout_ms / 1000).toLocaleString()} s
              </dd>
              <dt>Query row limit</dt>
              <dd className="num">{lim.max_query_limit.toLocaleString()}</dd>
            </>
          )}
          <dt>This connection</dt>
          <dd>{window.location.protocol === "https:" ? "HTTPS" : "HTTP (not encrypted)"}</dd>
        </dl>
      </section>
      <section className="card">
        <h2>Set at start-up</h2>
        <p className="muted small-text">
          These come from environment variables (or command-line flags) and are not shown or changed here. See{" "}
          <button type="button" className="link-btn inline" onClick={() => openHelp({ tab: "docs", doc: "DEPLOYMENT.md" })}>
            Deployment docs
          </button>
          .
        </p>
        <dl className="fields wide-fields">
          {envRows.map(([k, v]) => (
            <Fragment key={k}>
              <dt>{k}</dt>
              <dd>
                <code className="small-text">{v}</code>
              </dd>
            </Fragment>
          ))}
        </dl>
      </section>
    </div>
  );
}

/** #/admin/settings?tab=ingest|analysis|retention|appearance|extensions|system */
export function ServerSettingsView({ tab: rawTab }: { tab: string | null }) {
  const tab: Tab = TABS.some((t) => t.id === rawTab) ? (rawTab as Tab) : "ingest";
  const [data, setData] = useState<SettingsResponse | null>(null);
  const latestRef = useRef<SettingsResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [unsaved, setUnsaved] = useState<Record<string, UnsavedEntry>>({});
  const [busy, setBusy] = useState(false);
  const [confirm, confirmDialog] = useConfirm();
  const dirty = Object.keys(unsaved).length > 0;

  useEffect(() => {
    let live = true;
    const load = () =>
      api.serverSettings().then(
        (r) => {
          if (!live) return;
          latestRef.current = r;
          setData(r);
        },
        (e: unknown) => live && setError(errorMessage(e)),
      );
    void load();
    const t = window.setInterval(() => void load(), POLL_MS);
    return () => {
      live = false;
      window.clearInterval(t);
    };
  }, []);

  const page = useMemo<SettingsPage>(
    () => ({
      report: (key, entry) =>
        setUnsaved((u) => {
          if (!entry && !(key in u)) return u;
          const next = { ...u };
          if (entry) next[key] = entry;
          else delete next[key];
          return next;
        }),
      latest: () => latestRef.current!,
      saved: (r) => {
        latestRef.current = r;
        setData(r);
      },
    }),
    [],
  );

  const saveAll = async (): Promise<boolean> => {
    setBusy(true);
    try {
      // One after another: each /settings save builds on the answer of the one before.
      for (const e of Object.values(unsaved)) if (!(await e.save())) return false;
      return true;
    } finally {
      setBusy(false);
    }
  };
  const discardAll = () => Object.values(unsaved).forEach((e) => e.discard());

  // Leaving with unsaved edits: closing the tab gets the browser's prompt; following a link
  // inside the app is undone and asked about first.
  const dirtyRef = useRef(dirty);
  dirtyRef.current = dirty;
  const here = useRef(window.location.hash);
  const leaving = useRef(false);
  useEffect(() => {
    const onUnload = (e: BeforeUnloadEvent) => {
      if (!dirtyRef.current) return;
      e.preventDefault();
      e.returnValue = "";
    };
    // The router's blocker runs before any other listener, so the page is never unmounted
    // for an address we undo.
    const unblock = blockNavigation((target) => {
      if (isSettingsHash(target)) {
        here.current = target;
        return false;
      }
      if (!dirtyRef.current || leaving.current) return false;
      window.history.replaceState(null, "", here.current);
      void confirm({
        title: "Leave without saving?",
        body: "Your changes on this page are not saved yet. Leave and they are lost.",
        confirmLabel: "Discard and leave",
        cancelLabel: "Stay",
        danger: true,
      }).then((ok) => {
        if (!ok) return;
        leaving.current = true;
        window.location.hash = target;
      });
      return true;
    });
    window.addEventListener("beforeunload", onUnload);
    return () => {
      unblock();
      window.removeEventListener("beforeunload", onUnload);
    };
  }, [confirm]);

  const labels = Object.values(unsaved).map((e) => e.label);

  return (
    <SettingsPageContext.Provider value={page}>
      <div className="view-page settings-page">
        <header className="view-head">
          <div>
            <h1>Settings</h1>
            <p className="muted">Server-wide settings for everyone. Your own display preferences are under Preferences in the account menu.</p>
          </div>
        </header>
        <div className="tabs inline-tabs x-scroll" role="tablist" aria-label="Settings sections">
          {TABS.map((t) => (
            <button
              key={t.id}
              type="button"
              role="tab"
              aria-selected={tab === t.id}
              className={tab === t.id ? "active" : ""}
              onClick={() => navigate("admin", "settings", { tab: t.id })}
            >
              {t.label}
            </button>
          ))}
        </div>
        {error && (
          <p className="error" role="alert">
            {error}
          </p>
        )}
        {!data && !error && <p className="muted">Loading settings…</p>}
        {data && (
          // Every tab stays mounted, so edits survive switching tabs; the bar below lists them.
          <>
            <div role="tabpanel" hidden={tab !== "ingest"} className="split-grid">
              <WatchFolderPanel data={data} />
              <div className="form-stack">
                <WatchStatusPanel data={data} />
                <MergePanel data={data} />
              </div>
            </div>
            <div role="tabpanel" hidden={tab !== "analysis"} className="form-stack">
              <div className="split-grid even">
                <AnalysisPanel data={data} />
                <AssumptionsPanel data={data} />
              </div>
              <PathCostsPanel />
            </div>
            <div role="tabpanel" hidden={tab !== "retention"} className="split-grid even">
              <RetentionPanel data={data} />
              <BackupPanel />
            </div>
            <div role="tabpanel" hidden={tab !== "appearance"} className="form-stack">
              <KindStylesPanel />
            </div>
            <div role="tabpanel" hidden={tab !== "extensions"} className="split-grid even">
              <ExtensionsPanel />
              <NetworkPanel />
            </div>
            <div role="tabpanel" hidden={tab !== "system"} className="form-stack">
              {/* Server facts load only when shown; the update check is a form, so it stays mounted. */}
              {tab === "system" && <SystemPanel data={data} />}
              <UpdatesPanel data={data} />
            </div>
          </>
        )}
        {dirty && (
          <div className="unsaved-bar" role="status">
            <span>
              <strong>You have unsaved changes</strong> <span className="muted">in {labels.join(", ")}</span>
            </span>
            <span className="spacer" />
            <button type="button" onClick={discardAll} disabled={busy}>
              Discard
            </button>
            <button type="button" className="primary" onClick={() => void saveAll()} disabled={busy}>
              {busy ? "Saving…" : "Save"}
            </button>
          </div>
        )}
        {confirmDialog}
      </div>
    </SettingsPageContext.Provider>
  );
}

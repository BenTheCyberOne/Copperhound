// Admin → Server → Data retention: how long history and raw data are kept.

import { useState } from "react";
import { api, errorMessage } from "../../api/client";
import type { RetentionReport, RetentionSettings, ServerSettings, SettingsResponse } from "../../api/types";
import { useConfirm } from "../../components/ConfirmDialog";
import { NumberField } from "../../components/NumberField";
import { useApp } from "../../state/AppContext";
import { useSettingsPage, useUnsaved } from "./settingsGuard";

const NONE: RetentionSettings = { history_days: 0, archive_days: 0, uploads_days: 0, audit_days: 0, keep_graphs: 3 };

const FIELDS: { key: Exclude<keyof RetentionSettings, "keep_graphs">; label: string; help: string }[] = [
  { key: "history_days", label: "Posture history", help: "Snapshots, the finding details behind trends, and past graphs. The latest is always kept." },
  { key: "archive_days", label: "Archived uploads", help: "Older collections the watch folder replaced." },
  { key: "uploads_days", label: "Uploads", help: "Collector files not updated for this long. Their data leaves the graph at once." },
  { key: "audit_days", label: "Audit log and alerts", help: "Audit entries, fired alerts and the SIEM export queue." },
];

function summary(r: RetentionReport): string {
  const parts: [number, string, string][] = [
    [r.snapshots.length, "snapshot", "snapshots"],
    [r.graphs?.length ?? 0, "past graph", "past graphs"],
    [r.archives.length, "archive", "archives"],
    [r.uploads.length, "upload", "uploads"],
    [r.audit_entries, "audit entry", "audit entries"],
    [r.alert_entries, "alert", "alerts"],
    [r.siem_events ?? 0, "SIEM event", "SIEM events"],
  ];
  const text = parts.filter(([n]) => n > 0).map(([n, one, many]) => `${n} ${n === 1 ? one : many}`);
  return text.length ? text.join(", ") : "nothing";
}

export function RetentionPanel({ data }: { data: SettingsResponse }) {
  const { notify, track } = useApp();
  const page = useSettingsPage();
  const [confirm, confirmDialog] = useConfirm();
  const saved = data.settings.retention ?? NONE;
  const [form, setForm] = useState<RetentionSettings>(saved);
  const [error, setError] = useState<string | null>(null);
  const [preview, setPreview] = useState<RetentionReport | null>(null);
  const dirty = JSON.stringify(form) !== JSON.stringify(saved);

  const save = async (): Promise<boolean> => {
    setError(null);
    try {
      const settings: ServerSettings = { ...page.latest().settings, retention: form };
      page.saved(await track(api.saveServerSettings(settings)));
      notify("Retention saved. It runs daily.");
    } catch (err) {
      setError(errorMessage(err));
      return false;
    }
    try {
      setPreview((await api.retention()).would_remove);
    } catch {
      // The preview is a nicety; the save itself worked.
    }
    return true;
  };
  useUnsaved("retention", "Data retention", dirty, save, () => setForm(saved));

  const runNow = async () => {
    try {
      const p = await track(api.retention());
      const ok = await confirm({
        title: "Run retention now?",
        body: `This removes ${summary(p.would_remove)}. It cannot be undone.`,
        confirmLabel: "Remove now",
        danger: true,
      });
      if (!ok) return;
      const r = await track(api.runRetention());
      setPreview(null);
      notify(`Removed ${summary(r.removed)}.`);
    } catch (err) {
      notify(errorMessage(err), "error");
    }
  };

  return (
    <form
      className="card form-stack"
      onSubmit={(e) => {
        e.preventDefault();
        void save();
      }}
    >
      <h2>Data retention</h2>
      <p className="muted small-text">Days to keep each kind of data. 0 keeps it forever.</p>
      {FIELDS.map((f) => (
        <div key={f.key}>
          <div className="form-grid">
            <label htmlFor={`ret-${f.key}`}>{f.label}</label>
            <NumberField id={`ret-${f.key}`} min={0} max={36500} value={form[f.key]} onCommit={(v) => setForm((x) => ({ ...x, [f.key]: Math.round(v) }))} />
          </div>
          <span className="muted small-text">{f.help}</span>
        </div>
      ))}
      <div>
        <div className="form-grid">
          <label htmlFor="ret-keep_graphs">Past graphs kept</label>
          <NumberField id="ret-keep_graphs" min={0} max={100} value={form.keep_graphs ?? 3} onCommit={(v) => setForm((x) => ({ ...x, keep_graphs: Math.round(v) }))} />
        </div>
        <span className="muted small-text">
          A count, not days. Earlier graphs you can run queries against and compare with. Each takes as much disk as the
          current graph; 0 keeps none.
        </span>
      </div>
      {preview && <p className="small-text">Next run removes {summary(preview)}.</p>}
      {error && (
        <p className="error" role="alert">
          {error}
        </p>
      )}
      <div className="row gap">
        <button type="submit" className="primary" disabled={!dirty}>
          Save
        </button>
        {dirty && (
          <button type="button" onClick={() => setForm(saved)}>
            Discard changes
          </button>
        )}
        <button type="button" onClick={() => !dirty && void runNow()} aria-disabled={dirty || undefined} title={dirty ? "Save or discard your changes first" : undefined}>
          Run now
        </button>
      </div>
      {confirmDialog}
    </form>
  );
}

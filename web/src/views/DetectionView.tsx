import { useRef, useState } from "react";
import { api, errorMessage } from "../api/client";
import type { DetectionExportFormat, DetectionReport, DetectionState } from "../api/types";
import { EdgeKindLabel } from "../components/EdgeHelp";
import { KindBadge } from "../components/KindBadge";
import { EmptyState, StatusView } from "../components/StatusView";
import { useAnalysis } from "../hooks/useAnalysis";
import { routeHref } from "../hooks/useRoute";
import { Term } from "../components/Term";
import { useApp } from "../state/AppContext";
import { useCatalog } from "../state/CatalogContext";
import { ReadOnlyNote, useSession } from "../state/SessionContext";
import { when } from "../util/format";
import { mitreHref, mitreTitle } from "../util/glossary";
import { useConfirm } from "../components/ConfirmDialog";

const fmt = new Intl.NumberFormat();

const STATE: Record<DetectionState, { label: string; tone: string }> = {
  detected: { label: "detected", tone: "ok" },
  partly: { label: "partly", tone: "warn" },
  undetected: { label: "not detected", tone: "off" },
  unknown: { label: "no data", tone: "" },
};

const EXPORTS: { format: DetectionExportFormat; label: string; title: string }[] = [
  { format: "csv", label: "Test plan (CSV)", title: "One test case per edge kind on paths to Tier Zero, with examples and expected signals" },
  { format: "json", label: "Test plan (JSON)", title: "The same test plan as JSON" },
  { format: "navigator", label: "ATT&CK Navigator layer", title: "Techniques on paths to Tier Zero, scored by edge count" },
];

function saveBlob(blob: Blob, filename: string): void {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  a.click();
  window.setTimeout(() => URL.revokeObjectURL(a.href), 2000);
}

/** The techniques the team detects: shown, replaced from a file or pasted text, or cleared. */
function CoverageCard({ r, onChange }: { r: DetectionReport; onChange: () => void }) {
  const [confirm, confirmDialog] = useConfirm();
  const { atLeast, lock } = useSession();
  const { notify } = useApp();
  const [editing, setEditing] = useState(false);
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const file = useRef<HTMLInputElement>(null);
  const canEdit = atLeast("analyst");
  const c = r.coverage;

  const save = async (body: string, source?: string) => {
    setBusy(true);
    setError(null);
    try {
      const res = await api.setDetectionCoverage({ text: body, source });
      notify(`Detection coverage saved: ${res.coverage.techniques} techniques`, "info");
      setEditing(false);
      setText("");
      onChange();
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };
  const fromFile = async (f: File | undefined) => {
    if (!f) return;
    const body = await f.text();
    const isLayer = body.trim().startsWith("{");
    await save(body, isLayer ? undefined : f.name);
  };
  const clear = async () => {
    if (!(await confirm({ title: "Clear the detection coverage?", body: "Every attack path will count as silent again until you load coverage again.", confirmLabel: "Clear", danger: true }))) return;
    try {
      await api.clearDetectionCoverage();
      onChange();
    } catch (e) {
      notify(errorMessage(e), "error");
    }
  };

  return (
    <section className="card">
      <div className="section-head">
        <h2>Your detections</h2>
        {/* Shown to everyone; below analyst they are locked with the reason (as on other pages). */}
        <div className="head-actions">
          <input ref={file} type="file" accept=".json,.txt,.csv,application/json,text/plain" hidden onChange={(e) => void fromFile(e.target.files?.[0]).finally(() => (e.target.value = ""))} />
          <button type="button" className="small" onClick={() => file.current?.click()} disabled={busy} {...lock("analyst")}>
            Upload layer or list…
          </button>
          <button type="button" className="small" onClick={() => setEditing((v) => !v)} disabled={busy} {...lock("analyst")}>
            {editing ? "Cancel" : "Paste"}
          </button>
          {c && (
            <button type="button" className="small danger" onClick={() => void clear()} disabled={busy} {...lock("analyst")}>
              Clear
            </button>
          )}
        </div>
      </div>
      <ReadOnlyNote need="analyst" what="changing the detection coverage" />
      {c ? (
        <p className="small-text">
          <strong>{fmt.format(c.techniques)} techniques</strong>
          {c.source && <> from {c.source}</>} · updated {when(c.updated_at)}
          {c.updated_by && <> by {c.updated_by}</>}
        </p>
      ) : (
        <p className="muted small-text">
          Not configured yet. Upload an ATT&CK Navigator layer of what your SIEM or EDR rules detect, or paste technique ids like
          T1003.006.{canEdit ? "" : " An analyst can add them."}
        </p>
      )}
      {c && (
        <details className="advanced">
          <summary>Covered techniques</summary>
          <p className="technique-list small-text">{c.list.join(" · ")}</p>
        </details>
      )}
      {editing && (
        <div className="coverage-paste">
          <textarea
            aria-label="Techniques or Navigator layer"
            rows={5}
            value={text}
            placeholder="T1003.006, T1558.003, T1021.002 … or a Navigator layer (JSON)"
            onChange={(e) => setText(e.target.value)}
          />
          <button type="button" onClick={() => void save(text)} disabled={busy || !text.trim()}>
            Save
          </button>
        </div>
      )}
      {error && <p className="error small-text">{error}</p>}
      {confirmDialog}
    </section>
  );
}

/** Detection coverage of attack paths and purple-team exports (GET /detection). */
export function DetectionView() {
  const { generation } = useCatalog();
  const { notify } = useApp();
  const state = useAnalysis(api.detection, `detection|${generation}`);
  const [exporting, setExporting] = useState<string | null>(null);
  const [open, setOpen] = useState<Set<string>>(new Set());
  const r = state.data;

  const download = async (format: DetectionExportFormat) => {
    setExporting(format);
    try {
      const { blob, filename } = await api.detectionExport(format);
      saveBlob(blob, filename);
    } catch (e) {
      notify(errorMessage(e), "error");
    } finally {
      setExporting(null);
    }
  };
  const toggle = (k: string) =>
    setOpen((cur) => {
      const next = new Set(cur);
      if (next.has(k)) next.delete(k);
      else next.add(k);
      return next;
    });
  const pct = (a: number, b: number) => (b > 0 ? `${Math.round((100 * a) / b)}%` : "—");

  return (
    <div className="view-page">
      <header className="view-head">
        <div>
          <h1>Detection</h1>
          <p className="muted">
            Which attack paths to Tier Zero your detections would notice, and a test plan to check them with your red team.
          </p>
        </div>
        <div className="head-actions">
          {EXPORTS.map((x) => (
            <button key={x.format} type="button" title={x.title} onClick={() => void download(x.format)} disabled={!r || exporting !== null}>
              {exporting === x.format ? "Exporting…" : x.label}
            </button>
          ))}
        </div>
      </header>

      <StatusView state={state} what="detection coverage" />
      {r && (
        <>
          <CoverageCard r={r} onChange={state.reload} />

          {r.coverage ? (
            <div className="stat-grid">
              <div className="stat">
                <span className="stat-value">{fmt.format(r.exposed_principals)}</span>
                <span className="stat-label">
                  <Term k="principals">principals</Term> with a path to <Term k="tier0">Tier Zero</Term>
                </span>
              </div>
              <div className="stat">
                <span className={`stat-value ${r.silent_principals > 0 ? "warn-text" : ""}`}>{fmt.format(r.silent_principals)}</span>
                <span className="stat-label">
                  with a silent path ({pct(r.silent_principals, r.exposed_principals)}): no step your detections cover
                </span>
              </div>
              <div className="stat">
                <span className="stat-value">
                  {r.kinds.filter((k) => k.state === "detected").length} / {r.kinds.length}
                </span>
                <span className="stat-label">edge kinds on those paths fully detected</span>
              </div>
            </div>
          ) : (
            <section className="card notice-card" role="status">
              <h2>Detection coverage not configured</h2>
              <p className="small-text">
                Without it every path counts as silent, so there are no percentages yet. Export your SIEM or EDR rules as an ATT&CK
                Navigator layer (or list technique ids such as T1003.006) and add them under <strong>Your detections</strong> above.
              </p>
              <p className="muted small-text">
                {fmt.format(r.exposed_principals)} <Term k="principals">principals</Term> have a path to <Term k="tier0">Tier Zero</Term>; the steps
                they use are listed below with their ATT&CK techniques.
              </p>
            </section>
          )}

          {r.kinds.length === 0 ? (
            <EmptyState title="No attack paths to Tier Zero">Nothing outside Tier Zero can reach it in this graph.</EmptyState>
          ) : (
            <section className="card">
              <h2>Steps on attack paths</h2>
              <p className="muted small-text">
                A step is detected when every technique used to abuse it is covered. Membership and containment need no action, so they aren't
                listed.
              </p>
              <div className="table-card">
                <table className="data-table detection-table">
                  <thead>
                    <tr>
                      <th>Edge kind</th>
                      <th className="num">Edges</th>
                      <th>ATT&CK techniques</th>
                      <th>Coverage</th>
                    </tr>
                  </thead>
                  <tbody>
                    {r.kinds.map((k) => (
                      <tr key={k.kind}>
                        <td>
                          <EdgeKindLabel kind={k.kind} />
                          {k.signals.length > 0 && (
                            <>
                              {" "}
                              <button type="button" className="link-btn small-text" aria-expanded={open.has(k.kind)} onClick={() => toggle(k.kind)}>
                                {open.has(k.kind) ? "hide signals" : "where to look"}
                              </button>
                              {open.has(k.kind) && (
                                <ul className="signals small-text">
                                  {k.signals.map((s) => (
                                    <li key={s}>{s}</li>
                                  ))}
                                </ul>
                              )}
                            </>
                          )}
                        </td>
                        <td className="num">{fmt.format(k.on_paths)}</td>
                        <td>
                          <span className="technique-chips">
                            {k.techniques.map((t) => (
                              <a
                                key={t.id}
                                className={`tag ${t.covered ? "ok" : ""}`}
                                href={mitreHref(t.id)}
                                target="_blank"
                                rel="noreferrer"
                                title={`${mitreTitle(t.id)}: ${!r.coverage ? "detection coverage not configured" : t.covered ? "covered by your detections" : "not covered"}`}
                              >
                                {t.id}
                              </a>
                            ))}
                          </span>
                        </td>
                        <td>
                          {r.coverage ? (
                            <span className={`tag ${STATE[k.state].tone}`}>{STATE[k.state].label}</span>
                          ) : (
                            <span className="muted small-text">not configured</span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          )}

          {r.coverage && r.silent_choke_points.length > 0 && (
            <section className="card">
              <h2>Undetected choke points</h2>
              <p className="muted small-text">
                Relationships your detections don't cover that the most silent paths cross: detect or remove these first. Unlike the{" "}
                <a href={routeHref("zones", "tier0")}>choke points of all paths</a> (Zones), these only count paths nothing would notice.
              </p>
              <div className="table-card">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>From</th>
                      <th>Edge</th>
                      <th>To</th>
                      <th className="num">Paths</th>
                    </tr>
                  </thead>
                  <tbody>
                    {r.silent_choke_points.map((c) => (
                      <tr key={`${c.src.id}|${c.kind}|${c.dst.id}`}>
                        <td>
                          <KindBadge kind={c.src.kind} dotOnly /> {c.src.name}
                        </td>
                        <td>
                          <EdgeKindLabel kind={c.kind} />
                        </td>
                        <td>
                          <KindBadge kind={c.dst.kind} dotOnly /> {c.dst.name}
                        </td>
                        <td className="num">{fmt.format(Math.round(c.flow))}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          )}
        </>
      )}
    </div>
  );
}

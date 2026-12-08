import { useState } from "react";
import { ApiError, ComputingError, api, errorMessage } from "../api/client";
import type { ReportFormat, ReportKind } from "../api/types";
import { EnvironmentSelect } from "../components/EnvironmentSelect";
import { NumberField } from "../components/NumberField";
import { useEnvironment } from "../hooks/useEnvironment";
import { useCatalog } from "../state/CatalogContext";

type Action = { format: ReportFormat; download: boolean };

function saveBlob(blob: Blob, filename: string): void {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  a.click();
  window.setTimeout(() => URL.revokeObjectURL(a.href), 2000);
}

/**
 * Assessment report export. The endpoint needs the bearer header, so the file is
 * fetched as a blob and opened / saved locally instead of linking to it directly.
 */
export function ReportsView() {
  const { generation } = useCatalog();
  const [env, setEnv, envs] = useEnvironment(generation);
  const [kind, setKind] = useState<ReportKind>("full");
  const [title, setTitle] = useState("Attack path assessment");
  const [planSteps, setPlanSteps] = useState(10);
  const [items, setItems] = useState(25);
  const [busy, setBusy] = useState<string | null>(null);
  const [status, setStatus] = useState<{ text: string; kind: "error" | "info" } | null>(null);

  const run = async ({ format, download }: Action) => {
    // Open the tab synchronously (inside the click) so popup blockers allow it.
    const win = download ? null : window.open("", "_blank");
    if (win) {
      win.document.write("<p style='font:14px system-ui;padding:24px'>Generating report…</p>");
      win.document.close();
    }
    setBusy(`${format}-${download}`);
    setStatus(null);
    try {
      const { blob, filename } = await api.report({ format, kind, title, plan_steps: planSteps, items, download, env });
      if (download) {
        const fallback = kind === "executive" ? `copperhound-executive-summary.${format}` : `copperhound-report.${format}`;
        const name = filename.endsWith(`.${format}`) ? filename : fallback;
        saveBlob(blob, name);
        setStatus({ text: `Saved ${name}.`, kind: "info" });
      } else {
        const url = URL.createObjectURL(new Blob([blob], { type: "text/html" }));
        if (win) win.location.href = url;
        else window.open(url, "_blank");
        // Keep the URL alive long enough for the tab to load it.
        window.setTimeout(() => URL.revokeObjectURL(url), 60_000);
        setStatus({ text: "Report opened in a new tab.", kind: "info" });
      }
    } catch (e) {
      win?.close();
      if (e instanceof ComputingError) {
        setStatus({ text: `The analysis for the current graph is still running (${Math.round(e.progress)}%). Try again in a moment.`, kind: "info" });
      } else if (e instanceof ApiError && e.status === 409) {
        setStatus({ text: "No graph is loaded yet. Upload data and rebuild the graph first.", kind: "error" });
      } else {
        setStatus({ text: errorMessage(e), kind: "error" });
      }
    } finally {
      setBusy(null);
    }
  };

  const button = (label: string, a: Action, primary = false) => (
    <button type="button" className={primary ? "primary" : ""} disabled={busy !== null} onClick={() => void run(a)}>
      {busy === `${a.format}-${a.download}` ? "Generating…" : label}
    </button>
  );

  return (
    <div className="view-page">
      <header className="view-head">
        <div>
          <h1>Reports</h1>
          <p className="muted">
            The current snapshot as a document: Tier Zero exposure, findings with their measured impact, the remediation plan and
            the trend.
          </p>
        </div>
      </header>
      <div className="data-grid">
        <section className="card form-stack">
          <h2>Report options</h2>
          <div className="seg" role="radiogroup" aria-label="Report">
            {(["full", "executive"] as const).map((k) => (
              <button key={k} type="button" role="radio" aria-checked={kind === k} className={kind === k ? "on" : ""} onClick={() => setKind(k)}>
                {k === "full" ? "Full report" : "Executive summary"}
              </button>
            ))}
          </div>
          {envs.length > 1 && (
            <label>
              Scope
              <EnvironmentSelect value={env} onChange={setEnv} list={envs} />
            </label>
          )}
          <label>
            Title
            <input value={title} onChange={(e) => setTitle(e.target.value)} maxLength={200} />
          </label>
          <div className="form-grid">
            <label htmlFor="rep-steps">Remediation plan steps</label>
            <NumberField id="rep-steps" min={0} max={50} value={planSteps} onCommit={(v) => setPlanSteps(Math.round(v))} />
            {kind === "full" && (
              <>
                <label htmlFor="rep-items">Items listed per finding</label>
                <NumberField id="rep-items" min={1} max={10000} value={items} onCommit={(v) => setItems(Math.round(v))} />
              </>
            )}
          </div>
          <p className="muted small-text">
            {kind === "full"
              ? "0 plan steps leaves the plan out. The CSV export lists finding items only."
              : "The summary shows the first five plan steps; 0 leaves them out."}
          </p>
          <div className="row gap wrap">
            {button("Download PDF", { format: "pdf", download: true }, true)}
            {button("Open in browser", { format: "html", download: false })}
            {button("Download HTML", { format: "html", download: true })}
            {button("Download Markdown", { format: "md", download: true })}
            {kind === "full" && button("Download CSV", { format: "csv", download: true })}
          </div>
          {status && (
            <p className={status.kind === "error" ? "error" : "muted"} role={status.kind === "error" ? "alert" : "status"}>
              {status.text}
            </p>
          )}
        </section>
        <section className="card">
          <h2>Which one?</h2>
          <p>
            <strong>Executive summary</strong>: one or two pages for people who decide. The grade, how exposure moved since last
            time, the biggest risks in plain words and the first fixes.
          </p>
          <p>
            <strong>Full report</strong>: everything, for the people doing the work. Every finding with sample items, the whole
            plan, zones and choke points.
          </p>
          <p className="muted small-text">
            Both are self-contained: no scripts, nothing loaded from the network, safe to email. Scheduled reports can attach
            either (Admin → Notifications → Scheduled reports).
          </p>
        </section>
      </div>
    </div>
  );
}

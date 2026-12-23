import { useState } from "react";
import { api } from "../../api/client";
import type { ComplianceReport, ControlStatus, FrameworkResult } from "../../api/types";
import { useAnalysis } from "../../hooks/useAnalysis";
import { routeHref } from "../../hooks/useRoute";
import { useCatalog } from "../../state/CatalogContext";
import { SeverityBadge } from "../findings/findingParts";

const STATUS: Record<ControlStatus, { label: string; cls: string }> = {
  fail: { label: "Open findings", cls: "off" },
  partial: { label: "Partly checked", cls: "warn" },
  pass: { label: "No open findings", cls: "ok" },
  not_checked: { label: "Not checked", cls: "" },
};

function tone(score: number | null): string {
  if (score === null) return "";
  return score >= 90 ? "ok-text" : score < 60 ? "danger-text" : "";
}

function Score({ value, label, suffix = "" }: { value: number | null; label: string; suffix?: string }) {
  return (
    <div className="stat">
      <span className={`stat-value ${tone(value)}`}>{value === null ? "—" : `${value}${suffix}`}</span>
      <span className="stat-label">{label}</span>
    </div>
  );
}

function Controls({ fw }: { fw: FrameworkResult }) {
  return (
    <>
      <p className="muted small-text">
        {fw.passed + fw.partial} of {fw.passed + fw.partial + fw.failed} controls have no open findings
        {fw.not_checked > 0 && <> · {fw.not_checked} not checked for lack of data</>} ·{" "}
        <a href={fw.url} target="_blank" rel="noreferrer">
          about {fw.name}
        </a>
      </p>
      <div className="table-scroll">
        <table className="data-table compliance-table">
          <thead>
            <tr>
              <th>Control</th>
              <th>Status</th>
              <th>Findings</th>
            </tr>
          </thead>
          <tbody>
            {fw.controls.map((c) => (
              <tr key={c.id}>
                <td>
                  <code>{c.id}</code>
                  {c.level !== undefined && <span className="muted small-text"> level {c.level}</span>}
                  <div className="small-text">{c.title}</div>
                </td>
                <td>
                  <span className={`tag ${STATUS[c.status].cls}`}>{STATUS[c.status].label}</span>
                </td>
                <td>
                  <ul className="compliance-findings">
                    {c.findings
                      .filter((f) => c.status !== "fail" || (f.count > 0 && !f.accepted))
                      .map((f) => (
                        <li key={f.id}>
                          <SeverityBadge severity={f.severity} />{" "}
                          {f.count > 0 ? <a href={routeHref("findings", f.id)}>{f.title}</a> : <span className="muted">{f.title}</span>}
                          {f.count > 0 && <span className="muted"> · {f.count.toLocaleString()}</span>}
                          {f.accepted && <span className="muted"> · accepted</span>}
                          {f.not_checked && <span className="muted"> · not checked</span>}
                        </li>
                      ))}
                  </ul>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </>
  );
}

/** Hygiene score and CIS / NIST / ANSSI control status (GET /compliance). */
export function ComplianceCard() {
  const { generation } = useCatalog();
  const state = useAnalysis<ComplianceReport>(api.compliance, `compliance|${generation}`);
  const [open, setOpen] = useState<string>("cis");
  const r = state.data;
  if (!r)
    return state.error ? (
      <section className="card">
        <h2>Hygiene and frameworks</h2>
        <p className="error">Could not load the scores: {state.error}</p>
      </section>
    ) : null;
  const fw = r.frameworks.find((f) => f.id === open) ?? r.frameworks[0];
  return (
    <section className="card">
      <div className="section-head">
        <h2>Hygiene and frameworks</h2>
        <span className="muted small-text">What the graph shows against each framework, not a full audit</span>
      </div>
      <div className="stat-grid">
        <Score value={r.hygiene} label="hygiene score" />
        {r.frameworks.map((f) => (
          <Score key={f.id} value={f.score} suffix="%" label={f.name} />
        ))}
      </div>
      <p className="muted small-text">
        Hygiene is the share of checked findings with nothing open, weighted by severity. A framework's score is the
        share of its controls with no open findings. Accepted risks don't count against either.
      </p>
      <div className="seg" role="radiogroup" aria-label="Framework">
        {r.frameworks.map((f) => (
          <button key={f.id} type="button" role="radio" aria-checked={f.id === fw?.id} className={f.id === fw?.id ? "on" : ""} onClick={() => setOpen(f.id)}>
            {f.id === "anssi" ? "ANSSI" : f.id === "cis" ? "CIS" : "NIST"}
          </button>
        ))}
      </div>
      {fw && <Controls fw={fw} />}
    </section>
  );
}

import { useMemo } from "react";
import { api, errorMessage } from "../../api/client";
import { SEVERITIES, type Snapshot } from "../../api/types";
import { formatPercent, TimeChart } from "../../components/charts/TimeChart";
import { EmptyState, StatusView } from "../../components/StatusView";
import { useAnalysis } from "../../hooks/useAnalysis";
import { navigate, routeHref, type Route } from "../../hooks/useRoute";
import { useApp } from "../../state/AppContext";
import { useCatalog } from "../../state/CatalogContext";
import { useSession } from "../../state/SessionContext";
import { SEVERITY_LABEL } from "../findings/findingParts";
import { SnapshotNotEvaluated } from "../findings/NotEvaluatedNotice";
import { PostureDiffView } from "./PostureDiffView";
import { PqcCard } from "./PqcCard";
import { ComplianceCard } from "./ComplianceCard";
import { TiersCard } from "./TiersCard";
import { pctText } from "../../util/format";
import { useConfirm } from "../../components/ConfirmDialog";

const fmt = new Intl.NumberFormat();
const shortDate = (iso: string) => new Date(iso).toLocaleDateString(undefined, { month: "short", day: "numeric" });

export function PostureView({ route }: { route: Route }) {
  const [confirm, confirmDialog] = useConfirm();
  const { generation } = useCatalog();
  const { notify, track } = useApp();
  const isAdmin = useSession().atLeast("admin");
  const state = useAnalysis(api.posture, `posture|${generation}`);
  const snaps: Snapshot[] = useMemo(() => state.data ?? [], [state.data]);
  const from = route.params.get("from");
  const to = route.params.get("to");
  const selected = [from, to].filter((x): x is string => !!x);
  const current = snaps[snaps.length - 1]?.snapshot_id;
  const unchecked = snaps[snaps.length - 1]?.not_evaluated ?? [];

  const toggle = (id: string) => {
    let next = selected.includes(id) ? selected.filter((s) => s !== id) : [...selected, id].slice(-2);
    // Keep chronological order so the diff reads old → new.
    next = next.sort((a, b) => snaps.findIndex((s) => s.snapshot_id === a) - snaps.findIndex((s) => s.snapshot_id === b));
    navigate("posture", null, Object.fromEntries(next.map((id2, i) => [i === 0 ? "from" : "to", id2])));
  };

  const remove = async (s: Snapshot) => {
    if (!(await confirm({ title: `Delete snapshot ${s.snapshot_id}?`, body: "It is removed from the posture history and trends. This cannot be undone.", confirmLabel: "Delete", danger: true }))) return;
    try {
      await track(api.deleteSnapshot(s.snapshot_id));
      if (selected.includes(s.snapshot_id)) navigate("posture");
      state.reload();
    } catch (e) {
      notify(errorMessage(e), "error");
    }
  };

  const labels = snaps.map((s) => shortDate(s.created_at));
  // Snapshots from before 1.0 carry no scores.
  const scored = snaps.filter((s) => s.scores?.hygiene !== undefined);

  return (
    <div className="view-page">
      <header className="view-head">
        <div>
          <h1>Posture</h1>
          <p className="muted">How exposure and findings changed across graph snapshots. Pick two snapshots to compare them.</p>
        </div>
        <div className="head-actions">
          <a className="button-link" href={routeHref("reports")}>
            Export report
          </a>
          <button type="button" onClick={state.reload} disabled={state.loading}>
            Refresh
          </button>
        </div>
      </header>
      <StatusView state={state} what="posture history" />
      {state.data && snaps.length === 0 && <EmptyState title="No snapshots yet">Ingest data to record the first snapshot.</EmptyState>}
      {current && unchecked.length > 0 && <SnapshotNotEvaluated ids={unchecked} snapshot={current} />}
      {snaps.length === 1 && (
        <p className="notice-card card small-text" role="status">
          <strong>Trends appear after the next ingest.</strong> There is one snapshot so far: {pctText(snaps[0]!.exposure_percent)} of{" "}
          {fmt.format(snaps[0]!.total_principals)} principals can reach Tier Zero, with {SEVERITIES.map((sev) => `${snaps[0]!.findings[sev]} ${SEVERITY_LABEL[sev].toLowerCase()}`).join(", ")}{" "}
          findings.
        </p>
      )}
      {snaps.length > 0 && (
        <>
          {snaps.length >= 2 && (
          <div className="chart-grid">
            <section className="card">
              <TimeChart
                title="Exposure — share of principals with a path to Tier Zero"
                mode="area"
                yMax={100}
                formatY={formatPercent}
                xLabels={labels}
                series={[{ key: "exp", label: "Exposure", color: "var(--accent-strong)", values: snaps.map((s) => s.exposure_percent) }]}
              />
            </section>
            <section className="card">
              <TimeChart
                title="Exposed principals"
                mode="line"
                xLabels={labels}
                series={[{ key: "exposed", label: "Exposed principals", color: "var(--accent-strong)", values: snaps.map((s) => s.exposed_principals) }]}
              />
            </section>
            {scored.length >= 2 && (
              <section className="card span-2">
                <TimeChart
                  title="Hygiene score"
                  mode="line"
                  yMax={100}
                  xLabels={scored.map((s) => shortDate(s.created_at))}
                  series={[{ key: "hygiene", label: "Hygiene", color: "var(--accent-strong)", values: scored.map((s) => s.scores!.hygiene!) }]}
                />
              </section>
            )}
            <section className="card span-2">
              <TimeChart
                title="Findings by severity"
                mode="line"
                xLabels={labels}
                series={SEVERITIES.map((sev) => ({
                  key: sev,
                  label: SEVERITY_LABEL[sev],
                  color: `var(--sev-${sev})`,
                  values: snaps.map((s) => s.findings[sev]),
                }))}
              />
            </section>
          </div>
          )}

          <section className="card">
            <div className="section-head">
              <h2>Snapshots</h2>
              <span className="muted small-text">
                {selected.length === 2 ? "Comparing the two selected snapshots below." : "Select two snapshots to compare."}
              </span>
            </div>
            <div className="table-scroll">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Compare</th>
                    <th>Date</th>
                    <th>Snapshot</th>
                    <th className="num">Nodes</th>
                    <th className="num">Edges</th>
                    <th className="num">Exposure</th>
                    <th className="num">Findings (C/H/M/L)</th>
                    <th>
                      <span className="sr-only">Actions</span>
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {[...snaps].reverse().map((s) => (
                    <tr key={s.snapshot_id} className={selected.includes(s.snapshot_id) ? "active" : ""}>
                      <td>
                        <input
                          type="checkbox"
                          aria-label={`Compare ${s.snapshot_id}`}
                          checked={selected.includes(s.snapshot_id)}
                          onChange={() => toggle(s.snapshot_id)}
                        />
                      </td>
                      <td className="nowrap">{new Date(s.created_at).toLocaleString()}</td>
                      <td>
                        <code>{s.snapshot_id}</code> {s.snapshot_id === current && <span className="tag ok">current</span>}
                      </td>
                      <td className="num">{fmt.format(s.nodes)}</td>
                      <td className="num">{fmt.format(s.edges)}</td>
                      <td className="num">
                        {pctText(s.exposure_percent)} <span className="muted small-text">({fmt.format(s.exposed_principals)}/{fmt.format(s.total_principals)})</span>
                      </td>
                      <td className="num sev-counts">
                        {SEVERITIES.map((sev) => (
                          <span key={sev} className={`sev-text sev-${sev}`} title={SEVERITY_LABEL[sev]}>
                            {s.findings[sev]}
                          </span>
                        ))}
                        {(s.not_evaluated?.length ?? 0) > 0 && (
                          <div className="muted small-text" title={`Could not be checked, last known result used: ${s.not_evaluated!.join(", ")}`}>
                            {s.not_evaluated!.length} not checked
                          </div>
                        )}
                      </td>
                      <td>
                        {s.snapshot_id !== current && isAdmin && (
                          <button type="button" className="icon-btn danger" aria-label={`Delete snapshot ${s.snapshot_id}`} onClick={() => void remove(s)}>
                            ×
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>

          {from && to && <PostureDiffView from={from} to={to} snapshots={snaps} />}
        </>
      )}
      <ComplianceCard />
      <TiersCard />
      <PqcCard />
      {confirmDialog}
    </div>
  );
}

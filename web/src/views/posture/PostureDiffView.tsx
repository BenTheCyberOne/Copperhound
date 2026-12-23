import { api } from "../../api/client";
import type { Snapshot } from "../../api/types";
import { EmptyState, StatusView } from "../../components/StatusView";
import { useAnalysis } from "../../hooks/useAnalysis";
import { routeHref } from "../../hooks/useRoute";
import { DataDropsNotice } from "./DataDropsNotice";
import { SEVERITY_RANK, SeverityBadge } from "../findings/findingParts";

const fmt = new Intl.NumberFormat();
const net = (a: number, b: number) => (b - a === 0 ? "no net change" : `${b > a ? "+" : "−"}${fmt.format(Math.abs(b - a))} net`);

/**
 * Object and relationship counts of the two snapshots. Only net counts are recorded per
 * snapshot; which relationships came and went needs a query compare on kept past graphs.
 */
function GraphChanges({ a, b }: { a: Snapshot; b: Snapshot }) {
  return (
    <p className="small-text graph-changes">
      <strong>Graph changes:</strong> {fmt.format(a.nodes)} → {fmt.format(b.nodes)} objects ({net(a.nodes, b.nodes)}), {fmt.format(a.edges)} →{" "}
      {fmt.format(b.edges)} relationships ({net(a.edges, b.edges)}).{" "}
      <span className="muted">
        To see which ones: Explore → Queries, run a query on the earlier snapshot, then Compare with now.
      </span>
    </p>
  );
}

/** Findings that changed between two snapshots; added items in red, resolved in green. */
export function PostureDiffView({ from, to, snapshots }: { from: string; to: string; snapshots?: Snapshot[] }) {
  const a = snapshots?.find((s) => s.snapshot_id === from);
  const b = snapshots?.find((s) => s.snapshot_id === to);
  const state = useAnalysis(() => api.postureDiff(from, to), `${from}|${to}`);
  const findings = [...(state.data?.findings ?? [])].sort(
    (a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] || b.added - a.added,
  );
  const added = findings.reduce((n, f) => n + f.added, 0);
  // Removed items of a finding whose data shrank are not counted as fixed.
  const removed = findings.reduce((n, f) => n + (f.unmeasurable ? 0 : f.removed), 0);
  const unchecked = new Set([...(a?.not_evaluated ?? []), ...(b?.not_evaluated ?? [])]);
  const unmeasurable = findings.reduce((n, f) => n + (f.unmeasurable ? f.removed : 0), 0);

  return (
    <section className="card" aria-labelledby="diff-title">
      <div className="section-head">
        <h2 id="diff-title">
          Changes <code>{from}</code> → <code>{to}</code>
        </h2>
        {state.data && (
          <span className="small-text">
            <span className="diff-added">+{added} new</span> · <span className="diff-removed">−{removed} resolved</span>
            {unmeasurable > 0 && <span className="warn-text"> · {unmeasurable} no longer measurable</span>}
          </span>
        )}
      </div>
      {a && b && <GraphChanges a={a} b={b} />}
      <StatusView state={state} what="the comparison" />
      {state.data?.data_drops && <DataDropsNotice drops={state.data.data_drops} what="between these snapshots" />}
      {state.data && unchecked.size > 0 && (
        <p className="small-text warn-text">
          {unchecked.size} finding{unchecked.size === 1 ? "" : "s"} could not be checked in one of these snapshots; the comparison uses the last known result:{" "}
          {[...unchecked].map((id, i) => (
            <span key={id}>
              {i > 0 && ", "}
              <a href={routeHref("findings", id)}>{id}</a>
            </span>
          ))}
        </p>
      )}
      {state.data && findings.length === 0 && <EmptyState title="No finding changed between these snapshots" />}
      <ul className="diff-list">
        {findings.map((f) => (
          <li key={f.id}>
            <details>
              <summary>
                <SeverityBadge severity={f.severity} />
                <span className="diff-title">{f.title}</span>
                {f.added > 0 && <span className="diff-added">+{f.added}</span>}
                {f.removed > 0 &&
                  (f.unmeasurable ? (
                    <span className="warn-text" title={f.unmeasurable}>
                      {f.removed} no longer measurable
                    </span>
                  ) : (
                    <span className="diff-removed">−{f.removed}</span>
                  ))}
                <a className="small-text" href={routeHref("findings", f.id)} onClick={(e) => e.stopPropagation()}>
                  open finding
                </a>
              </summary>
              {f.truncated && (
                <p className="muted small-text">There are more items than a snapshot keeps, so changes among the others are not counted.</p>
              )}
              <div className="diff-items">
                {f.added_items.length > 0 && (
                  <div>
                    <h4 className="diff-added">New</h4>
                    <ul>
                      {f.added_items.map((i) => (
                        <li key={i.key} className="diff-added">
                          + {i.label}
                        </li>
                      ))}
                      {f.added > f.added_items.length && <li className="muted">… {f.added - f.added_items.length} more</li>}
                    </ul>
                  </div>
                )}
                {f.removed_items.length > 0 && (
                  <div>
                    {f.unmeasurable ? (
                      <>
                        <h4 className="warn-text">No longer measurable</h4>
                        <p className="small-text warn-text">{f.unmeasurable}</p>
                      </>
                    ) : (
                      <h4 className="diff-removed">Resolved</h4>
                    )}
                    <ul>
                      {f.removed_items.map((i) => (
                        <li key={i.key} className={f.unmeasurable ? "muted" : "diff-removed"}>
                          − {i.label}
                        </li>
                      ))}
                      {f.removed > f.removed_items.length && <li className="muted">… {f.removed - f.removed_items.length} more</li>}
                    </ul>
                  </div>
                )}
              </div>
            </details>
          </li>
        ))}
      </ul>
    </section>
  );
}

// A finding across posture snapshots: item count trend and what changed in
// the latest snapshot (GET /findings/{id}/history).

import { useEffect, useState } from "react";
import { api } from "../../api/client";
import type { FindingHistory } from "../../api/types";
import { TimeChart } from "../../components/charts/TimeChart";
import { day } from "../../util/format";

export function FindingTrend({ id, generation }: { id: string; generation: number | null }) {
  const [h, setH] = useState<FindingHistory | null>(null);
  useEffect(() => {
    let live = true;
    api.findingHistory(id).then(
      (r) => live && setH(r),
      () => live && setH(null),
    );
    return () => {
      live = false;
    };
  }, [id, generation]);
  const unchecked = h?.not_evaluated?.length ?? 0;
  if (!h || (h.points.length === 0 && unchecked === 0)) return null;
  const c = h.latest_change;
  return (
    <section className="card finding-trend">
      <h2>Over time</h2>
      {h.points.length > 1 ? (
        <TimeChart
          title="Items per snapshot"
          mode="area"
          height={160}
          xLabels={h.points.map((p) => day(p.created_at))}
          series={[{ key: "n", label: "Items", color: "var(--accent-strong)", values: h.points.map((p) => p.count) }]}
        />
      ) : (
        h.points.length === 1 && <p className="muted small-text">Only one snapshot with a result so far; the trend appears after the next ingest.</p>
      )}
      {unchecked > 0 && (
        <p className="muted small-text">
          This finding could not be checked in {unchecked} snapshot{unchecked === 1 ? "" : "s"}, so {unchecked === 1 ? "it is" : "they are"} left out here.
        </p>
      )}
      {c && (
        <div className="trend-change">
          <p>
            Since the previous snapshot ({day(c.from_at)}): <strong className="warn-text">+{c.added}</strong> new,{" "}
            <strong className="ok-text">−{c.removed}</strong> resolved.
          </p>
          {c.truncated && (
            <p className="muted small-text">There are more items than a snapshot keeps, so changes among the others are not counted.</p>
          )}
          {c.added_sample.length > 0 && (
            <details>
              <summary>New items</summary>
              <ul className="plain-list small-text">
                {c.added_sample.map((l) => (
                  <li key={l}>{l}</li>
                ))}
              </ul>
            </details>
          )}
          {c.removed_sample.length > 0 && (
            <details>
              <summary>Resolved items</summary>
              <ul className="plain-list small-text">
                {c.removed_sample.map((l) => (
                  <li key={l}>{l}</li>
                ))}
              </ul>
            </details>
          )}
        </div>
      )}
    </section>
  );
}

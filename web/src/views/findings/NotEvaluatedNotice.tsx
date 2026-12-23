import { api } from "../../api/client";
import type { NotEvaluated } from "../../api/types";
import { useAnalysis } from "../../hooks/useAnalysis";
import { routeHref } from "../../hooks/useRoute";

/** Findings whose check failed (a timeout or an error): unknown, not fixed. */
export function NotEvaluatedNotice({ items, children }: { items: (Omit<NotEvaluated, "error"> & { error?: string })[]; children: string }) {
  if (items.length === 0) return null;
  return (
    <div className="notice warn small-text not-evaluated" role="status">
      <div>
        <strong>
          {items.length} finding{items.length === 1 ? "" : "s"} could not be checked.
        </strong>{" "}
        {children}
        <ul>
          {items.map((n) => (
            <li key={n.id}>
              <a href={routeHref("findings", n.id)}>{n.title}</a>
              {n.error && <span className="muted">: {n.error}</span>}
            </li>
          ))}
        </ul>
      </div>
    </div>
  );
}

/** The same for the newest snapshot, which only has ids: titles and reasons come from GET /findings. */
export function SnapshotNotEvaluated({ ids, snapshot }: { ids: string[]; snapshot: string }) {
  const findings = useAnalysis(() => api.findings(), `not-evaluated|${snapshot}`);
  const known = new Map((findings.data?.not_evaluated ?? []).map((n) => [n.id, n]));
  return (
    <NotEvaluatedNotice items={ids.map((id) => known.get(id) ?? { id, title: id })}>
      Unknown in the current snapshot does not mean fixed. The numbers here use the last known result, if there is one.
    </NotEvaluatedNotice>
  );
}

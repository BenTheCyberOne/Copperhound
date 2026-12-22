import type { ReactNode } from "react";
import type { AnalysisState } from "../hooks/useAnalysis";
import { useCatalog } from "../state/CatalogContext";
import { GetStarted } from "./GetStarted";

/**
 * Shared loading / computing / error presentation for analysis-backed views.
 * Returns null once data is available so callers can render their content; when
 * refreshing that data failed, a line that says so.
 */
export function StatusView<T>({ state, what }: { state: AnalysisState<T>; what: string }) {
  const { health } = useCatalog();
  if (health && !health.graph_loaded && !state.data) return <GetStarted />;
  if (state.progress !== null) {
    return (
      <div className="status-view" role="status">
        <p>
          <strong>Analysis in progress.</strong> The server is still computing {what} for the new graph. This retries
          automatically.
        </p>
        <div className="progress" role="progressbar" aria-label="Analysis progress" aria-valuemin={0} aria-valuemax={100} aria-valuenow={state.progress}>
          <div className="progress-fill" style={{ width: `${state.progress}%` }} />
          <span className="progress-text">{Math.round(state.progress)}%</span>
        </div>
      </div>
    );
  }
  if (state.error && !state.data) {
    return (
      <div className="status-view error-state" role="alert">
        <p className="error">Could not load {what}: {state.error}</p>
        <button type="button" onClick={state.reload}>
          Retry
        </button>
      </div>
    );
  }
  if (!state.data) {
    return (
      <div className="status-view" role="status">
        <span className="spinner" aria-hidden="true" /> <span className="muted">Loading {what}…</span>
      </div>
    );
  }
  if (state.error) {
    return (
      <p className="error" role="alert">
        Could not refresh {what}: {state.error}{" "}
        <button type="button" className="small" onClick={state.reload}>
          Retry
        </button>
      </p>
    );
  }
  return null;
}

/**
 * The one empty-state look: a small icon, a title, one line and at most one action.
 * Not a warning: use a callout for those.
 */
export function EmptyState({ title, children, action, icon = "empty" }: { title: string; children?: ReactNode; action?: ReactNode; icon?: "empty" | "missing" | "lock" }) {
  return (
    <div className="empty-state">
      <svg viewBox="0 0 24 24" width="28" height="28" aria-hidden="true" className="empty-icon">
        {icon === "missing" ? (
          <>
            <circle cx="11" cy="11" r="6.5" />
            <path d="M16 16l4.5 4.5M9 9l4 4M13 9l-4 4" />
          </>
        ) : icon === "lock" ? (
          <>
            <rect x="5" y="10.5" width="14" height="10" rx="2" />
            <path d="M8.5 10.5V7.5a3.5 3.5 0 0 1 7 0v3" />
          </>
        ) : (
          <>
            <path d="M4 13.5l2.5-7h11l2.5 7v5H4z" />
            <path d="M4 13.5h4.5l1 2h5l1-2H20" />
          </>
        )}
      </svg>
      <p className="empty-title">{title}</p>
      {children && <div className="muted small-text">{children}</div>}
      {action && <div className="empty-action">{action}</div>}
    </div>
  );
}

/** Unknown address (#24): says what was not found and links back instead of showing another page. */
export function NotFound({ title = "Page not found", children, backHref = "#/findings", backLabel = "Go to Findings" }: { title?: string; children?: ReactNode; backHref?: string; backLabel?: string }) {
  return (
    <div className="view-page">
      <EmptyState
        icon="missing"
        title={title}
        action={
          <a className="button-link" href={backHref}>
            {backLabel}
          </a>
        }
      >
        {children ?? "There is nothing at this address. It may have been mistyped, or the page has moved."}
      </EmptyState>
    </div>
  );
}
